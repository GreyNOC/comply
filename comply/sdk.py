"""Dependency-free Python SDK for Comply.

Quick start::

    import os
    from comply import Comply, PolicyDenied, ApprovalRequired

    comply = Comply(api_key=os.environ["COMPLY_API_KEY"])

    @comply.tool("payments:charge", resource="payments/vendor/{vendor_id}",
                 wait_for_approval=True, approval_timeout=300)
    def charge_vendor(vendor_id: str, amount_usd: float, currency: str = "USD"):
        return gateway.charge(vendor_id, amount_usd, currency)

The decorator asks Comply for a decision before running the function. If the
control plane is unreachable, the tool fails closed and never executes.
"""

from __future__ import annotations

import asyncio
import inspect
import json
import os
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable

from .errors import (
    AgentInactive,
    ApprovalDenied,
    ApprovalRequired,
    ApprovalTimeout,
    AuthenticationError,
    ComplyError,
    ComplyRequestError,
    ControlPlaneUnavailable,
    PolicyDenied,
)

DEFAULT_BASE_URL = "http://localhost:8420"
_SKIP = object()


class _HttpError(Exception):
    def __init__(self, status: int, payload: dict[str, Any], reason: str = ""):
        super().__init__(reason or f"HTTP {status}")
        self.status = status
        self.payload = payload
        self.reason = reason


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so credentials are never forwarded to another location."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


@dataclass
class Decision:
    """Result of an authorization request."""

    decision: str
    allowed: bool
    action: str
    resource: str
    code: str
    reason: str
    request_id: str
    trace: dict[str, Any] = field(default_factory=dict)
    approval_id: str | None = None
    approval_url: str | None = None
    expires_at: str | None = None
    approval_status: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Decision":
        trace = data.get("trace") or {"steps": []}
        if isinstance(trace, list):
            trace = {"steps": trace}
        return cls(
            decision=str(data.get("decision", "deny")),
            allowed=bool(data.get("allowed", False)),
            action=str(data.get("action", "")),
            resource=str(data.get("resource", "*")),
            code=str(data.get("code", "")),
            reason=str(data.get("reason", "")),
            request_id=str(data.get("request_id", "")),
            trace=trace,
            approval_id=data.get("approval_id"),
            approval_url=data.get("approval_url"),
            expires_at=data.get("expires_at"),
            approval_status=data.get("approval_status"),
            raw=dict(data),
        )


class Comply:
    """Client for a Comply control plane.

    Args:
        api_key: Agent API key (``cmp_sk_...``). Exchanged for a short-lived
            Ed25519-signed bearer token automatically and refreshed as needed.
        base_url: Control plane URL. Falls back to ``$COMPLY_URL``.
        token: Pre-existing or delegated bearer token. When supplied without an
            API key, the client cannot refresh it after expiry.
        scopes: Optional subset of scopes to request at token exchange.
        ttl_seconds: Optional token lifetime to request (capped by policy).
        capture_args: When True (default), JSON-scalar function arguments are
            automatically attached as authorization context.
        strict_audit: When True, failing to report a tool's execution outcome is
            raised instead of ignored.
    """

    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        *,
        token: str | None = None,
        scopes: Iterable[str] | None = None,
        ttl_seconds: int | None = None,
        purpose: str | None = None,
        timeout: float = 10.0,
        capture_args: bool = True,
        strict_audit: bool = False,
        _token_expires_at: float | None = None,
    ):
        self.api_key = api_key or os.environ.get("COMPLY_API_KEY") or os.environ.get("COMPLY_AGENT_KEY")
        self.base_url = (base_url or os.environ.get("COMPLY_URL") or DEFAULT_BASE_URL).rstrip("/")
        parsed_base = urllib.parse.urlsplit(self.base_url)
        if (
            parsed_base.scheme not in ("http", "https")
            or not parsed_base.netloc
            or parsed_base.query
            or parsed_base.fragment
            or any(ch.isspace() for ch in self.base_url)
        ):
            raise ValueError("base_url must be an http:// or https:// URL without query or fragment")
        self.scopes = list(scopes) if scopes is not None else None
        self.ttl_seconds = int(ttl_seconds) if ttl_seconds is not None else None
        self.purpose = purpose or "agent-sdk"
        self.timeout = float(timeout)
        self.capture_args = capture_args
        self.strict_audit = strict_audit
        self.delegation_chain: list[dict[str, Any]] = []
        self.agent_info: dict[str, Any] | None = None
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_exp: float | None = None
        self._refresh_margin = 5.0
        self._token_scopes: list[str] | None = None

        supplied_token = token or os.environ.get("COMPLY_AGENT_TOKEN")
        if supplied_token:
            self._token = supplied_token
            self._token_exp = _token_expires_at
        if not self.api_key and not self._token:
            raise AuthenticationError(
                "An agent API key or token is required. Pass api_key=... or set COMPLY_API_KEY.",
                code="missing_credentials",
            )

    @classmethod
    def from_env(cls, **kwargs: Any) -> "Comply":
        return cls(**kwargs)

    def __repr__(self) -> str:
        return f"Comply(base_url={self.base_url!r}, has_api_key={bool(self.api_key)}, has_token={bool(self._token)})"

    # ------------------------------------------------------------------
    # HTTP plumbing
    # ------------------------------------------------------------------

    def _token_is_fresh(self) -> bool:
        if not self._token:
            return False
        if self._token_exp is None:
            return True
        return time.time() < self._token_exp - self._refresh_margin

    def _fetch_token(self, *, force: bool = False) -> str:
        if not force and self._token_is_fresh():
            return self._token  # type: ignore[return-value]
        if not self.api_key:
            raise AuthenticationError(
                "The bearer token is missing or expired and no API key is available to refresh it.",
                code="token_expired",
                status=401,
            )
        with self._lock:
            if not force and self._token_is_fresh():
                return self._token  # type: ignore[return-value]
            body: dict[str, Any] = {"purpose": self.purpose}
            if self.scopes is not None:
                body["scopes"] = list(self.scopes)
            if self.ttl_seconds is not None:
                body["ttl_seconds"] = self.ttl_seconds
            try:
                data = self._open("POST", "/v1/auth/token", body, token=None, api_key=self.api_key)
            except _HttpError as exc:
                raise self._translate(exc) from None
            token = data.get("access_token")
            if not token:
                raise AuthenticationError("Comply did not return an access token.", code="invalid_token_response")
            expires_in = float(data.get("expires_in") or 300)
            self._token = str(token)
            self._token_exp = time.time() + expires_in
            self._refresh_margin = min(20.0, expires_in * 0.2)
            self._token_scopes = data.get("scopes")
            self.agent_info = data.get("agent")
            return self._token

    def _translate(self, exc: _HttpError) -> ComplyError:
        payload = exc.payload or {}
        message = payload.get("error") or exc.reason or f"Comply request failed with HTTP {exc.status}"
        code = str(payload.get("code") or "request_failed")
        if exc.status == 401:
            return AuthenticationError(message, code=code, status=401)
        if exc.status == 403 and code == "agent_inactive":
            return AgentInactive(message, status=payload.get("agent_status") or payload.get("status"))
        return ComplyRequestError(message, status=exc.status, code=code, payload=payload)

    def _open(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None,
        *,
        token: str | None,
        api_key: str | None = None,
    ) -> dict[str, Any]:
        url = self.base_url + path
        headers = {
            "Accept": "application/json",
            "User-Agent": "comply-sdk/0.3.5",
        }
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        if api_key:
            headers["X-Comply-Key"] = api_key
        elif token:
            headers["Authorization"] = f"Bearer {token}"


        request = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with _OPENER.open(request, timeout=self.timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                exc.close()
                raise _HttpError(
                    exc.code,
                    {
                        "error": "Comply refused to follow an HTTP redirect; configure base_url with the final control-plane URL.",
                        "code": "unexpected_redirect",
                    },
                    str(exc.reason),
                ) from None
            raw = exc.read()
            try:
                payload = json.loads(raw.decode("utf-8")) if raw else {}
            except (ValueError, UnicodeDecodeError):
                payload = {}
            if not isinstance(payload, dict):
                payload = {}
            raise _HttpError(exc.code, payload, str(exc.reason)) from None
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            raise ControlPlaneUnavailable(
                f"Could not reach the Comply control plane at {self.base_url}: {reason}. "
                "The action was not authorized, so access was denied (fail closed)."
            ) from exc

        if not raw:
            return {}
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ComplyError("Comply returned a response that was not valid JSON.") from exc
        if not isinstance(parsed, dict):
            raise ComplyError("Comply returned an unexpected response shape.")
        return parsed

    def _request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | None = None,
        *,
        auth: bool = True,
        retry_auth: bool = True,
    ) -> dict[str, Any]:
        token = self._fetch_token() if auth else None
        try:
            return self._open(method, path, body, token=token)
        except _HttpError as exc:
            if exc.status == 401 and auth and retry_auth and self.api_key:
                token = self._fetch_token(force=True)
                try:
                    return self._open(method, path, body, token=token)
                except _HttpError as retry_exc:
                    raise self._translate(retry_exc) from None
            raise self._translate(exc) from None

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def authorize(
        self,
        action: str,
        resource: str = "*",
        context: dict[str, Any] | None = None,
        *,
        approval_id: str | None = None,
    ) -> Decision:
        """Ask the control plane for a decision without running a tool."""
        if not isinstance(action, str) or not action.strip():
            raise ValueError("action must be a non-empty string such as 'payments:charge'")
        if not isinstance(resource, str) or not resource.strip():
            raise ValueError("resource must be a non-empty string")
        if context is not None and not isinstance(context, dict):
            raise TypeError("context must be a dict")
        body: dict[str, Any] = {"action": action, "resource": resource, "context": context or {}}
        if approval_id:
            body["approval_id"] = approval_id
        data = self._request("POST", "/v1/authorize", body)
        return Decision.from_dict(data)

    def get_approval(self, approval_id: str) -> dict[str, Any]:
        quoted = urllib.parse.quote(str(approval_id), safe="")
        return self._request("GET", f"/v1/approvals/{quoted}")

    def wait_for_approval(
        self,
        approval_id: str,
        *,
        timeout: float | None = 300.0,
        poll_interval: float = 1.0,
    ) -> dict[str, Any]:
        """Poll an approval until it is approved, denied, expired, or times out."""
        if not approval_id:
            raise ValueError("approval_id is required")
        poll_interval = max(0.05, float(poll_interval))
        deadline = None if timeout is None else time.monotonic() + float(timeout)
        while True:
            approval = self.get_approval(approval_id)
            status = approval.get("status")
            if status == "approved":
                return approval
            if status == "denied":
                raise ApprovalDenied(approval)
            if status == "expired":
                raise ApprovalTimeout(
                    f"Approval {approval_id} expired before a reviewer responded.",
                    approval_id=approval_id,
                )
            if deadline is not None and time.monotonic() >= deadline:
                raise ApprovalTimeout(
                    f"Timed out after {timeout:g}s waiting for approval {approval_id}. "
                    "The action has not run.",
                    approval_id=approval_id,
                )
            sleep_for = poll_interval
            if deadline is not None:
                sleep_for = min(sleep_for, max(0.0, deadline - time.monotonic()))
            time.sleep(max(0.01, sleep_for))

    async def authorize_async(
        self,
        action: str,
        resource: str = "*",
        context: dict[str, Any] | None = None,
        *,
        approval_id: str | None = None,
    ) -> Decision:
        """Async counterpart to :meth:`authorize` (runs the HTTP call off the event loop)."""
        return await asyncio.to_thread(
            self.authorize,
            action,
            resource,
            context,
            approval_id=approval_id,
        )

    async def get_approval_async(self, approval_id: str) -> dict[str, Any]:
        """Async counterpart to :meth:`get_approval`."""
        return await asyncio.to_thread(self.get_approval, approval_id)

    async def wait_for_approval_async(
        self,
        approval_id: str,
        *,
        timeout: float | None = 300.0,
        poll_interval: float = 1.0,
    ) -> dict[str, Any]:
        """Async counterpart to :meth:`wait_for_approval`.

        Polls with ``asyncio.sleep`` so other tasks continue while waiting for a
        human reviewer. Raises :class:`ApprovalDenied` / :class:`ApprovalTimeout`
        with the same semantics as the synchronous method.
        """
        if not approval_id:
            raise ValueError("approval_id is required")
        poll_interval = max(0.05, float(poll_interval))
        deadline = None if timeout is None else time.monotonic() + float(timeout)
        while True:
            approval = await self.get_approval_async(approval_id)
            status = approval.get("status")
            if status == "approved":
                return approval
            if status == "denied":
                raise ApprovalDenied(approval)
            if status == "expired":
                raise ApprovalTimeout(
                    f"Approval {approval_id} expired before a reviewer responded.",
                    approval_id=approval_id,
                )
            if deadline is not None and time.monotonic() >= deadline:
                raise ApprovalTimeout(
                    f"Timed out after {timeout:g}s waiting for approval {approval_id}. "
                    "The action has not run.",
                    approval_id=approval_id,
                )
            sleep_for = poll_interval
            if deadline is not None:
                sleep_for = min(sleep_for, max(0.0, deadline - time.monotonic()))
            await asyncio.sleep(max(0.01, sleep_for))

    def _report_execution(
        self,
        decision: Decision,
        status: str,
        duration_ms: float,
        error: str | None = None,
    ) -> None:
        body: dict[str, Any] = {
            "request_id": decision.request_id,
            "status": status,
            "duration_ms": round(max(0.0, duration_ms), 2),
        }
        if error:
            body["error"] = error[:500]
        try:
            self._request("POST", "/v1/executions", body)
        except ComplyError:
            if self.strict_audit:
                raise

    def _run_guarded(
        self,
        action: str,
        resource: str,
        context: dict[str, Any],
        func: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        wait_for_approval: bool,
        approval_timeout: float,
        poll_interval: float,
        on_approval_required: Callable[[ApprovalRequired], Any] | None = None,
    ) -> Any:
        decision = self.authorize(action, resource, context)
        if decision.decision == "require_approval":
            error = ApprovalRequired(decision)
            if on_approval_required is not None:
                on_approval_required(error)
            if not wait_for_approval:
                raise error
            if not decision.approval_id:
                raise error
            self.wait_for_approval(
                decision.approval_id,
                timeout=approval_timeout,
                poll_interval=poll_interval,
            )
            decision = self.authorize(action, resource, context, approval_id=decision.approval_id)

        if not decision.allowed:
            if decision.decision == "require_approval":
                raise ApprovalRequired(decision)
            raise PolicyDenied(decision)

        started = time.perf_counter()
        try:
            result = func(*args, **kwargs)
        except BaseException as exc:
            duration_ms = (time.perf_counter() - started) * 1000.0
            self._report_execution(decision, "error", duration_ms, f"{type(exc).__name__}: {exc}")
            raise
        duration_ms = (time.perf_counter() - started) * 1000.0
        self._report_execution(decision, "success", duration_ms)
        return result

    async def _report_execution_async(
        self,
        decision: Decision,
        status: str,
        duration_ms: float,
        error: str | None = None,
    ) -> None:
        await asyncio.to_thread(self._report_execution, decision, status, duration_ms, error)

    async def _run_guarded_async(
        self,
        action: str,
        resource: str,
        context: dict[str, Any],
        func: Callable[..., Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        wait_for_approval: bool,
        approval_timeout: float,
        poll_interval: float,
        on_approval_required: Callable[[ApprovalRequired], Any] | None = None,
    ) -> Any:
        decision = await self.authorize_async(action, resource, context)
        if decision.decision == "require_approval":
            error = ApprovalRequired(decision)
            if on_approval_required is not None:
                callback_result = on_approval_required(error)
                if inspect.isawaitable(callback_result):
                    await callback_result
            if not wait_for_approval:
                raise error
            if not decision.approval_id:
                raise error
            await self.wait_for_approval_async(
                decision.approval_id,
                timeout=approval_timeout,
                poll_interval=poll_interval,
            )
            decision = await self.authorize_async(action, resource, context, approval_id=decision.approval_id)

        if not decision.allowed:
            if decision.decision == "require_approval":
                raise ApprovalRequired(decision)
            raise PolicyDenied(decision)

        started = time.perf_counter()
        try:
            result = await func(*args, **kwargs)
        except BaseException as exc:
            duration_ms = (time.perf_counter() - started) * 1000.0
            await self._report_execution_async(decision, "error", duration_ms, f"{type(exc).__name__}: {exc}")
            raise
        duration_ms = (time.perf_counter() - started) * 1000.0
        await self._report_execution_async(decision, "success", duration_ms)
        return result

    def _auto_context(self, bound: inspect.BoundArguments) -> dict[str, Any]:
        captured: dict[str, Any] = {}
        for name, value in bound.arguments.items():
            if name.startswith("_") or name in ("self", "cls"):
                continue
            if isinstance(value, (bool, int, float, str)):
                captured[name] = value
            elif isinstance(value, (list, tuple)) and len(value) <= 25 and all(
                isinstance(item, (bool, int, float, str)) for item in value
            ):
                captured[name] = list(value)
        return captured

    def _resolve_context(
        self,
        context: Any,
        bound: inspect.BoundArguments,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        capture_args: bool | None,
    ) -> dict[str, Any]:
        if callable(context):
            resolved = context(*args, **kwargs)
            if resolved is None:
                return {}
            if not isinstance(resolved, dict):
                raise TypeError("context callable must return a dict")
            return dict(resolved)
        if context is not None:
            if not isinstance(context, dict):
                raise TypeError("context must be a dict or callable")
            return dict(context)
        should_capture = self.capture_args if capture_args is None else bool(capture_args)
        return self._auto_context(bound) if should_capture else {}

    def _prepare_guard_args(
        self,
        func: Callable[..., Any],
        signature: inspect.Signature,
        resource: str | Callable[..., str] | None,
        context: Any,
        capture_args: bool | None,
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[str, dict[str, Any]]:
        bound = signature.bind(*args, **kwargs)
        bound.apply_defaults()
        if resource is None:
            resolved_resource = f"tool/{func.__name__}"
        elif callable(resource):
            resolved_resource = resource(*args, **kwargs)
        elif "{" in resource:
            resolved_resource = resource.format(**bound.arguments)
        else:
            resolved_resource = resource
        if resolved_resource is None or not str(resolved_resource).strip():
            resolved_resource = f"tool/{func.__name__}"
        resolved_context = self._resolve_context(context, bound, args, kwargs, capture_args)
        return str(resolved_resource).strip(), resolved_context

    def tool(
        self,
        action: str,
        resource: str | Callable[..., str] | None = None,
        context: dict[str, Any] | Callable[..., dict[str, Any]] | None = None,
        *,
        wait_for_approval: bool = False,
        approval_timeout: float = 300.0,
        poll_interval: float = 1.0,
        capture_args: bool | None = None,
        on_approval_required: Callable[[ApprovalRequired], Any] | None = None,
    ) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        """Guard a tool or function with a Comply authorization check.

        Args:
            action: Action to authorize, e.g. ``"payments:charge"``.
            resource: Resource string template (``"payments/vendor/{vendor_id}"``),
                a callable receiving the tool's arguments, or None to use
                ``"tool/<function name>"``.
            context: Dict or callable returning extra policy context. When None,
                scalar arguments are auto-captured (unless ``capture_args=False``).
            wait_for_approval: If True, poll for human approval instead of
                raising :class:`ApprovalRequired` immediately.
            approval_timeout: Seconds to wait for approval when polling.
            poll_interval: Seconds between approval polls.
            capture_args: Override the client's auto-capture setting for this tool.
            on_approval_required: Optional callback invoked with the
                :class:`ApprovalRequired` error as soon as approval is required.
                Useful for posting the approval link to a chat channel before
                the SDK blocks waiting for a reviewer. May be sync or async.
            Async: decorating an ``async def`` function returns an async guard
                that awaits authorization, approval polling, the tool body, and
                execution reporting without blocking the event loop.
        """
        action_value = str(action).strip()
        if not action_value:
            raise ValueError("action must be a non-empty string")
        if not (callable(resource) or resource is None or isinstance(resource, str)):
            raise TypeError("resource must be a string, callable, or None")

        def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
            signature = inspect.signature(func)

            def _copy_metadata(wrapper: Callable[..., Any]) -> None:
                wrapper.__name__ = getattr(func, "__name__", "tool")
                wrapper.__qualname__ = getattr(func, "__qualname__", wrapper.__name__)
                wrapper.__doc__ = getattr(func, "__doc__", None)
                wrapper.__module__ = getattr(func, "__module__", wrapper.__module__)
                wrapper.__wrapped__ = func  # type: ignore[attr-defined]

            if inspect.iscoroutinefunction(func):

                async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                    resolved_resource, resolved_context = self._prepare_guard_args(
                        func, signature, resource, context, capture_args, args, kwargs
                    )
                    return await self._run_guarded_async(
                        action_value,
                        resolved_resource,
                        resolved_context,
                        func,
                        args,
                        kwargs,
                        wait_for_approval,
                        approval_timeout,
                        poll_interval,
                        on_approval_required,
                    )

                _copy_metadata(async_wrapper)
                return async_wrapper

            def wrapper(*args: Any, **kwargs: Any) -> Any:
                resolved_resource, resolved_context = self._prepare_guard_args(
                    func, signature, resource, context, capture_args, args, kwargs
                )
                return self._run_guarded(
                    action_value,
                    resolved_resource,
                    resolved_context,
                    func,
                    args,
                    kwargs,
                    wait_for_approval,
                    approval_timeout,
                    poll_interval,
                    on_approval_required,
                )

            _copy_metadata(wrapper)
            return wrapper

        return decorator

    # ``guard`` reads naturally for policy-style usage.
    guard = tool

    def delegate(
        self,
        scopes: Iterable[str],
        *,
        agent_id: str | None = None,
        ttl_seconds: int = 300,
        purpose: str = "Delegated task",
    ) -> "Comply":
        """Exchange the current token for a narrower token, optionally for another agent.

        The parent token must include the ``iam:delegate`` scope. The child token
        can only carry scopes that both the parent and target agent hold.
        """
        scope_list = [str(scope).strip() for scope in scopes if str(scope).strip()]
        if not scope_list:
            raise ValueError("delegate() requires at least one scope")
        body: dict[str, Any] = {
            "scopes": scope_list,
            "ttl_seconds": int(ttl_seconds),
            "purpose": purpose,
        }
        if agent_id:
            body["agent_id"] = agent_id
        data = self._request("POST", "/v1/auth/delegate", body)
        expires_in = float(data.get("expires_in") or ttl_seconds)
        child = Comply(
            base_url=self.base_url,
            token=data["access_token"],
            timeout=self.timeout,
            capture_args=self.capture_args,
            strict_audit=self.strict_audit,
            _token_expires_at=time.time() + expires_in,
        )
        child.delegation_chain = data.get("act") or []
        child.agent_info = data.get("agent")
        return child

    async def delegate_async(
        self,
        scopes: Iterable[str],
        *,
        agent_id: str | None = None,
        ttl_seconds: int = 300,
        purpose: str = "Delegated task",
    ) -> "Comply":
        """Async counterpart to :meth:`delegate`."""
        scope_list = [str(scope).strip() for scope in scopes if str(scope).strip()]
        return await asyncio.to_thread(
            self.delegate,
            scope_list,
            agent_id=agent_id,
            ttl_seconds=ttl_seconds,
            purpose=purpose,
        )

    def me(self) -> dict[str, Any]:
        """Return the authenticated agent's identity and current token details."""
        return self._request("GET", "/v1/me")

    async def me_async(self) -> dict[str, Any]:
        """Async counterpart to :meth:`me`."""
        return await asyncio.to_thread(self.me)
