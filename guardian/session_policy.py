"""Pure Windows session policy for Guardian worker launch paths.

Session 0 is reserved for services. CreateProcessW inherits the caller's
session; it does not switch a service-created child into the interactive
user session. The AppContainer Executor launcher must therefore refuse to
run from Session 0 until a separately designed and approved interactive
session launch mechanism exists.
"""


def require_interactive_session_id(session_id: int) -> int:
    """Return a valid interactive session ID, rejecting the service session."""
    if type(session_id) is not int or not 0 <= session_id <= 0xFFFFFFFF:
        raise ValueError("session_id must be an unsigned 32-bit integer")
    if session_id == 0:
        raise RuntimeError(
            "INTERACTIVE_SESSION_REQUIRED: CreateProcessW inherits Session 0; "
            "a Guardian service must not use this launcher for desktop Executor"
        )
    return session_id


def require_same_session(expected_session_id: int, actual_session_id: int) -> None:
    """Fail closed unless a launched worker remains in its expected session."""
    require_interactive_session_id(expected_session_id)
    if type(actual_session_id) is not int or not 0 <= actual_session_id <= 0xFFFFFFFF:
        raise ValueError("actual_session_id must be an unsigned 32-bit integer")
    if actual_session_id != expected_session_id:
        raise RuntimeError("WORKER_SESSION_MISMATCH")
