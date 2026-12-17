"""Comply — identity and access management for AI agents.

The top-level package exports the dependency-free agent SDK. The control plane
lives in :mod:`comply.server` and is imported only when running the server or CLI.
"""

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
from .sdk import Comply, Decision

__version__ = "0.1.0"

__all__ = [
    "AgentInactive",
    "ApprovalDenied",
    "ApprovalRequired",
    "ApprovalTimeout",
    "AuthenticationError",
    "Comply",
    "ComplyError",
    "ComplyRequestError",
    "ControlPlaneUnavailable",
    "Decision",
    "PolicyDenied",
    "__version__",
]
