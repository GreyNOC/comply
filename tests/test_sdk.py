"""End-to-end tests for the dependency-free Python SDK against a live local Comply server."""

from __future__ import annotations

import asyncio
import threading
import time

import pytest

from comply import (
    AgentInactive,
    ApprovalDenied,
    ApprovalRequired,
    ApprovalTimeout,
    AuthenticationError,
    Comply,
    ComplyRequestError,
    ControlPlaneUnavailable,
    PolicyDenied,
)
from comply.server.seed import DEMO_AGENT_KEYS

from conftest import ADMIN, login


def admin_client(app):
    client = app.test_client()
    csrf = login(client, ADMIN)
    return client, csrf


def test_sdk_repr_does_not_leak_key():
    key = DEMO_AGENT_KEYS["agt_finance_ops"]
    client = Comply(base_url="http://localhost:8420", api_key=key)
    assert key not in repr(client)
    assert "has_api_key=True" in repr(client)


def test_sdk_requires_credentials():
    with pytest.raises(AuthenticationError) as exc:
        Comply(base_url="http://localhost:8420")
    assert exc.value.code == "missing_credentials"


def test_sdk_rejects_unsafe_base_urls():
    for url in ("file:///etc/passwd", "ftp://example.com", "http://", "http://example.com?x=1", "http://example.com/#x", "http://exa mple.com"):
        with pytest.raises(ValueError):
            Comply(base_url=url, api_key="cmp_sk_test")


def test_sdk_refuses_redirects_without_forwarding_credentials():
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    captured = []

    class Capture(BaseHTTPRequestHandler):
        def _capture(self):
            captured.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b"{}")

        do_GET = _capture
        do_POST = _capture

        def log_message(self, *args):
            return

    class Redirect(BaseHTTPRequestHandler):
        def _redirect(self):
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{capture_server.server_port}/leak")
            self.end_headers()

        do_GET = _redirect
        do_POST = _redirect

        def log_message(self, *args):
            return

    capture_server = ThreadingHTTPServer(("127.0.0.1", 0), Capture)
    redirect_server = ThreadingHTTPServer(("127.0.0.1", 0), Redirect)
    for server in (capture_server, redirect_server):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        redirect_url = f"http://127.0.0.1:{redirect_server.server_port}"
        key_client = Comply(base_url=redirect_url, api_key=DEMO_AGENT_KEYS["agt_finance_ops"])
        with pytest.raises(ComplyRequestError) as key_exc:
            key_client.me()
        assert key_exc.value.code == "unexpected_redirect"
        assert key_exc.value.status == 302
        token_client = Comply(base_url=redirect_url, token="delegated-secret-token")
        with pytest.raises(ComplyRequestError) as token_exc:
            token_client.me()
        assert token_exc.value.code == "unexpected_redirect"
        assert captured == []
    finally:
        for server in (capture_server, redirect_server):
            server.shutdown()
            server.server_close()


def test_sdk_tool_allow_deny_auto_context_and_audit(app, live_server):
    admin, _ = admin_client(app)
    finance = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_finance_ops"], purpose="sdk-test")
    calls = []

    @finance.tool("payments:charge", resource="payments/vendor/{vendor_id}")
    def charge_vendor(vendor_id: str, amount_usd: float, currency: str = "USD"):
        calls.append((vendor_id, amount_usd))
        return {"charged": amount_usd, "currency": currency}

    result = charge_vendor("cloudsmith", 85)
    assert result == {"charged": 85, "currency": "USD"}
    assert calls == [("cloudsmith", 85)]

    # The SDK automatically captured scalar arguments as context and reported execution.
    events = admin.get("/api/audit?agent_id=agt_finance_ops&limit=2").get_json()["events"]
    assert events[0]["event_type"] == "execution.completed"
    assert events[0]["decision"] == "success"
    assert "Tool executed in" in events[0]["reason"]
    assert events[1]["event_type"] == "authz.allow"
    assert events[1]["resource"] == "payments/vendor/cloudsmith"
    assert events[1]["context"]["amount_usd"] == 85
    assert events[1]["context"]["vendor_id"] == "cloudsmith"
    assert events[0]["request_id"] == events[1]["request_id"]

    # Explicit context replaces auto-capture. Missing amount fails the approval guardrail safe.
    @finance.tool("payments:charge", resource="payments/vendor/explicit", context={})
    def charge_without_context(amount_usd: float):
        calls.append(("should-not-run", amount_usd))
        return "ran"

    with pytest.raises(ApprovalRequired) as exc:
        charge_without_context(85)
    assert exc.value.approval_id.startswith("apr_")
    assert len(calls) == 1

    # Guardrail denial never executes the function body.
    atlas = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_atlas_analyst"])
    blocked_calls = []

    @atlas.tool("data:export", resource="exports/customer-pii")
    def export_data(dataset_id: str, data_classification: str):
        blocked_calls.append(dataset_id)
        return "exported"

    with pytest.raises(PolicyDenied) as denied:
        export_data("customer-pii", "restricted")
    assert blocked_calls == []
    assert denied.value.code == "policy_denied"
    assert "Block restricted data exports" in denied.value.reason
    assert denied.value.request_id.startswith("req_")
    assert denied.value.trace["steps"][-1]["status"] == "deny"

    last = admin.get("/api/audit?agent_id=agt_atlas_analyst&event=authz.deny&limit=1").get_json()["events"][0]
    assert last["action"] == "data:export"
    assert last["context"]["data_classification"] == "restricted"


def test_sdk_context_and_resource_callables(live_server):
    research = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_research_scout"])
    seen = {}

    def build_resource(query: str, **kwargs):
        return f"web/search/{query}"

    def build_context(query: str, **kwargs):
        seen["query"] = query
        return {"query_length": len(query)}

    @research.tool("web:search", resource=build_resource, context=build_context)
    def search(query: str):
        return {"query": query, "hits": 2}

    assert search("agent iam") == {"query": "agent iam", "hits": 2}
    assert seen == {"query": "agent iam"}


def test_sdk_me_returns_identity(live_server):
    research = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_research_scout"])
    me = research.me()
    assert me["agent"]["id"] == "agt_research_scout"
    assert me["token"]["issuer"] == "http://localhost:8420"
    assert "reports:publish" in me["entitlements"]["potential_scopes"]


def test_sdk_approval_wait_approve_executes_once(app, live_server):
    admin, csrf = admin_client(app)
    finance = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_finance_ops"], purpose="approval-wait")
    callback_events = []
    executed = []
    outcome = {}

    context = {"amount_usd": 1300, "currency": "USD", "invoice_id": "INV-SDK-WAIT", "vendor": "WaitCo"}

    @finance.tool(
        "payments:charge",
        resource="payments/vendor/waitco",
        context=context,
        wait_for_approval=True,
        approval_timeout=6,
        poll_interval=0.05,
        on_approval_required=lambda err: callback_events.append(err),
    )
    def charge(vendor_id: str, amount_usd: float):
        executed.append((vendor_id, amount_usd))
        return {"status": "charged", "amount": amount_usd}

    def worker():
        try:
            outcome["result"] = charge("waitco", 1300)
        except BaseException as exc:  # noqa: BLE001
            outcome["error"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    deadline = time.time() + 3
    while not callback_events and time.time() < deadline:
        time.sleep(0.02)
    assert len(callback_events) == 1
    approval_error = callback_events[0]
    assert isinstance(approval_error, ApprovalRequired)
    assert approval_error.approval_id.startswith("apr_")
    assert approval_error.approval_url.endswith(approval_error.approval_id)
    assert executed == []  # not yet approved

    approved = admin.post(
        f"/api/approvals/{approval_error.approval_id}/approve",
        json={"note": "Approved in SDK test"},
        headers=csrf,
    )
    assert approved.status_code == 200
    thread.join(timeout=7)
    assert not thread.is_alive()
    assert "error" not in outcome, outcome.get("error")
    assert outcome["result"] == {"status": "charged", "amount": 1300}
    assert executed == [("waitco", 1300)]  # executed exactly once

    detail = admin.get("/api/approvals?status=all").get_json()["approvals"]
    row = next(a for a in detail if a["id"] == approval_error.approval_id)
    assert row["status"] == "approved"
    assert row["consumed_at"] is not None


def test_sdk_approval_wait_denied_and_timeout(app, live_server):
    admin, csrf = admin_client(app)
    support = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_support_triage"])
    executed = []
    callback = []

    @support.tool(
        "refunds:issue",
        resource="refunds/order/ORD-SDK-DENY",
        context={"amount_usd": 500, "order_id": "ORD-SDK-DENY"},
        wait_for_approval=True,
        approval_timeout=5,
        poll_interval=0.05,
        on_approval_required=callback.append,
    )
    def refund_denied(order_id: str, amount_usd: float):
        executed.append(order_id)
        return "refunded"

    outcome = {}

    def worker():
        try:
            refund_denied("ORD-SDK-DENY", 500)
        except BaseException as exc:  # noqa: BLE001
            outcome["error"] = exc

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    deadline = time.time() + 4
    while not callback and time.time() < deadline:
        time.sleep(0.02)
    assert callback, "on_approval_required callback was not invoked"
    approval_id = callback[0].approval_id
    denied = admin.post(f"/api/approvals/{approval_id}/deny", json={"note": "No"}, headers=csrf)
    assert denied.status_code == 200
    thread.join(timeout=6)
    assert not thread.is_alive()
    assert isinstance(outcome.get("error"), ApprovalDenied)
    assert outcome["error"].approval_id == approval_id
    assert executed == []

    # Timeout path: no reviewer responds.
    timed_out = []

    @support.tool(
        "refunds:issue",
        resource="refunds/order/ORD-SDK-TIMEOUT",
        context={"amount_usd": 700, "order_id": "ORD-SDK-TIMEOUT"},
        wait_for_approval=True,
        approval_timeout=0.25,
        poll_interval=0.05,
        on_approval_required=timed_out.append,
    )
    def refund_timeout(order_id: str, amount_usd: float):
        return "should not run"

    with pytest.raises(ApprovalTimeout) as exc:
        refund_timeout("ORD-SDK-TIMEOUT", 700)
    assert exc.value.approval_id.startswith("apr_")
    assert len(timed_out) == 1


def test_sdk_approval_not_waiting_raises_immediately(live_server):
    support = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_support_triage"])
    seen = []

    @support.tool(
        "refunds:issue",
        resource="refunds/order/ORD-NOWAIT",
        context={"amount_usd": 510, "order_id": "ORD-NOWAIT"},
        on_approval_required=seen.append,
    )
    def refund(order_id: str, amount_usd: float):
        return "must not execute"

    started = time.monotonic()
    with pytest.raises(ApprovalRequired) as exc:
        refund("ORD-NOWAIT", 510)
    assert time.monotonic() - started < 2
    assert exc.value.approval_id.startswith("apr_")
    assert exc.value.approval_url.endswith(exc.value.approval_id)
    assert len(seen) == 1
    assert seen[0].approval_id == exc.value.approval_id


def test_sdk_delegation(live_server):
    research = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_research_scout"])
    worker = research.delegate(
        ["web:search", "docs:read"],
        agent_id="agt_web_worker",
        ttl_seconds=120,
        purpose="SDK delegation test",
    )
    assert worker.delegation_chain == [{"sub": "agt_research_scout", "agent_name": "Research Scout"}]
    assert worker.agent_info["id"] == "agt_web_worker"

    @worker.tool("web:search", resource="web/page/pricing")
    def fetch(url: str):
        return {"url": url, "status": 200}

    assert fetch("https://example.com/pricing")["status"] == 200

    @worker.tool("crm:read", resource="crm/accounts")
    def read_crm(account: str):
        return "leaked"

    with pytest.raises(PolicyDenied) as exc:
        read_crm("acme")
    assert exc.value.code == "token_scope"
    assert "crm:read" in exc.value.reason

    with pytest.raises(ValueError):
        research.delegate([])


def test_sdk_fails_closed_when_control_plane_unreachable():
    client = Comply(base_url="http://127.0.0.1:1", api_key="cmp_sk_missing_0000000000", timeout=0.4)
    executed = []

    @client.tool("web:search", resource="web/search")
    def search(query: str):
        executed.append(query)
        return "result"

    with pytest.raises(ControlPlaneUnavailable):
        search("hello")
    assert executed == []


def test_sdk_invalid_key_raises_authentication_error(live_server):
    client = Comply(base_url=live_server, api_key="cmp_sk_deadbeef_invalid")
    with pytest.raises(AuthenticationError) as exc:
        client.authorize("payments:read", "payments/ledger")
    assert exc.value.code == "invalid_api_key"


def test_sdk_suspended_agent_raises_agent_inactive(app, live_server):
    admin, csrf = admin_client(app)
    finance = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_finance_ops"])
    executed = []

    @finance.tool("payments:read", resource="payments/ledger")
    def read_ledger():
        executed.append(True)
        return "ok"

    assert read_ledger() == "ok"
    assert len(executed) == 1

    suspended = admin.post("/api/agents/agt_finance_ops/suspend", json={"reason": "SDK test"}, headers=csrf)
    assert suspended.status_code == 200

    with pytest.raises(AgentInactive) as exc:
        read_ledger()
    assert "suspended" in str(exc.value).lower()
    assert len(executed) == 1  # second call never ran


def test_sdk_async_tools_helpers_and_delegation(app, live_server):
    admin, _ = admin_client(app)
    finance = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_finance_ops"], purpose="async-sdk-test")
    calls = []

    @finance.tool("payments:charge", resource="payments/vendor/{vendor_id}")
    async def charge(vendor_id: str, amount_usd: float):
        await asyncio.sleep(0.01)
        calls.append((vendor_id, amount_usd))
        return {"ok": True, "amount_usd": amount_usd}

    @finance.tool("data:export", resource="exports/async")
    async def export_data():
        calls.append(("should-not-run", 0))
        return "exported"

    async def run():
        assert await charge("cloudsmith", 85) == {"ok": True, "amount_usd": 85}
        with pytest.raises(ApprovalRequired) as approval:
            await charge("northwind-cloud", 1250)
        assert approval.value.approval_id.startswith("apr_")
        with pytest.raises(PolicyDenied) as denied:
            await export_data()
        assert denied.value.code in ("token_scope", "policy_denied")

        me = await finance.me_async()
        assert me["agent"]["name"] == "Finance Ops"
        decision = await finance.authorize_async("payments:read", "payments/ledger")
        assert decision.allowed is True

        research = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_research_scout"])
        child = await research.delegate_async(["web:search"], ttl_seconds=120, purpose="async delegation")
        assert child.agent_info["name"] == "Research Scout"
        child_me = await child.me_async()
        assert child_me["agent"]["name"] == "Research Scout"
        assert child_me["token"]["delegation_chain"]
        return child

    child = asyncio.run(run())
    assert calls == [("cloudsmith", 85)]

    events = admin.get("/api/audit?agent_id=agt_finance_ops&limit=10").get_json()["events"]
    assert any(event["event_type"] == "execution.completed" for event in events)

    @child.tool("web:search", resource="web/search")
    async def search(query: str):
        return {"query": query}

    assert asyncio.run(search("delegated async")) == {"query": "delegated async"}


def test_sdk_async_approval_wait_with_async_callback(app, live_server):
    admin, csrf = admin_client(app)
    finance = Comply(base_url=live_server, api_key=DEMO_AGENT_KEYS["agt_finance_ops"], purpose="async-approval")
    callback_events = []
    executed = []
    outcome = {}
    context = {"amount_usd": 1350, "currency": "USD", "vendor": "AsyncWaitCo", "invoice_id": "INV-ASYNC-1"}

    async def notify(error: ApprovalRequired):
        await asyncio.sleep(0)
        callback_events.append(error)

    @finance.tool(
        "payments:charge",
        resource="payments/vendor/asyncwait",
        context=context,
        wait_for_approval=True,
        approval_timeout=6,
        poll_interval=0.05,
        on_approval_required=notify,
    )
    async def charge(vendor_id: str, amount_usd: float):
        await asyncio.sleep(0.01)
        executed.append((vendor_id, amount_usd))
        return {"status": "charged", "amount": amount_usd}

    def run():
        try:
            outcome["result"] = asyncio.run(charge("asyncwait", 1350))
        except BaseException as exc:  # noqa: BLE001
            outcome["error"] = exc

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    deadline = time.time() + 5
    while time.time() < deadline and not callback_events:
        time.sleep(0.02)
    assert len(callback_events) == 1
    approval_error = callback_events[0]
    assert isinstance(approval_error, ApprovalRequired)
    assert approval_error.approval_id.startswith("apr_")
    assert executed == []

    approved = admin.post(
        f"/api/approvals/{approval_error.approval_id}/approve",
        json={"note": "Approved for async SDK test"},
        headers=csrf,
    )
    assert approved.status_code == 200
    thread.join(timeout=7)
    assert not thread.is_alive()
    assert "error" not in outcome, outcome.get("error")
    assert outcome["result"] == {"status": "charged", "amount": 1350}
    assert executed == [("asyncwait", 1350)]


def test_sdk_async_fails_closed_when_control_plane_unreachable():
    called = []
    client = Comply(base_url="http://127.0.0.1:1", api_key="cmp_sk_offline_test_key", timeout=0.3)

    @client.tool("payments:read")
    async def read_ledger():
        called.append(True)
        return "ok"

    with pytest.raises(ControlPlaneUnavailable):
        asyncio.run(read_ledger())
    assert called == []
