"""Exception hierarchy for the Comply agent SDK."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .sdk import Decision


class ComplyError(Exception):
    """Base class for all Comply SDK errors."""


class ComplyRequestError(ComplyError):
    """The control plane rejected a request (for example, an ungranted scope)."""

    def __init__(
        self,
        message: str,
        *,
        status: int | None = None,
        code: str = "request_failed",
        payload: dict[str, Any] | None = None,
    ):
        super().__init__(message)
        self.status = status
        self.code = code
        self.payload = payload or {}


class ControlPlaneUnavailable(ComplyError):
    """Raised when the Comply control plane cannot be reached.

    The SDK fails closed: wrapped tools never execute if authorization cannot
    be obtained from the control plane.
    """


class AuthenticationError(ComplyError):
    """The agent API key or token is missing, invalid, expired, or revoked."""

    def __init__(self, message: str, code: str = "authentication_failed", status: int | None = None):
        super().__init__(message)
        self.code = code
        self.status = status


class AgentInactive(ComplyError):
    """The agent is suspended or revoked and may not perform work."""

    def __init__(self, message: str, status: str | None = None):
        super().__init__(message)
        self.status = status


class PolicyDenied(ComplyError):
    """The control plane denied the requested action."""

    def __init__(self, decision: "Decision"):
        super().__init__(decision.reason)
        self.decision = decision
        self.code = decision.code
        self.action = decision.action
        self.resource = decision.resource
        self.reason = decision.reason
        self.request_id = decision.request_id
        self.trace = decision.trace


class ApprovalRequired(ComplyError):
    """The action needs a human approval before it can proceed."""

    def __init__(self, decision: "Decision"):
        super().__init__(decision.reason)
        self.decision = decision
        self.code = decision.code
        self.action = decision.action
        self.resource = decision.resource
        self.reason = decision.reason
        self.request_id = decision.request_id
        self.approval_id = decision.approval_id
        self.approval_url = decision.approval_url
        self.expires_at = decision.expires_at
        self.trace = decision.trace


class ApprovalDenied(ComplyError):
    """A human reviewer denied the approval request."""

    def __init__(self, approval: dict[str, Any]):
        note = approval.get("decision_note") or ""
        who = approval.get("decided_by") or "A reviewer"
        message = f"Approval {approval.get('id', '')} was denied by {who}"
        if note:
            message += f": {note}"
        super().__init__(message)
        self.approval = approval
        self.approval_id = approval.get("id")


class ApprovalTimeout(ComplyError):
    """The approval did not arrive before the SDK's wait deadline."""

    def __init__(self, message: str, approval_id: str | None = None):
        super().__init__(message)
        self.approval_id = approval_id
