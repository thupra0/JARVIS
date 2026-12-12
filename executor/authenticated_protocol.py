"""Compatibility exports for shared authenticated IPC sessions.

Guardian imports the shared implementation from ipc.authenticated_protocol;
the Executor path remains available to existing callers.
"""
from ipc.authenticated_protocol import AuthenticatedFrameRejected, AuthenticatedSession

__all__ = ["AuthenticatedFrameRejected", "AuthenticatedSession"]
