"""Pure Guardian state-transition rules.

This module describes which state changes are permitted by policy and which
trusted conditions must be established before a guarded transition. It is not
a security boundary: caller-supplied Boolean values are assertions, not proof
of authentication, human intent, process termination, or resource cleanup.

Only the future GuardianController may call this predicate in production, and
it must independently establish each required condition before passing True.
"""

from types import MappingProxyType

from guardian.state import GuardianState


# This is the structural state graph. The conditions for guarded transitions
# are enforced separately below and must ultimately be verified by Guardian.
ALLOWED_TRANSITIONS = MappingProxyType(
    {
        GuardianState.RUNNING: frozenset(
            {
                GuardianState.FROZEN,
                GuardianState.DISENGAGING,
            }
        ),
        GuardianState.FROZEN: frozenset(
            {
                GuardianState.RUNNING,
                GuardianState.DISENGAGING,
            }
        ),
        GuardianState.DISENGAGING: frozenset({GuardianState.DISENGAGED}),
        GuardianState.DISENGAGED: frozenset(),
    }
)


def _require_state(value: object, argument_name: str) -> None:
    if not isinstance(value, GuardianState):
        raise TypeError(f"{argument_name} must be a GuardianState")


def _require_bool(value: object, argument_name: str) -> None:
    # type(...) is bool deliberately rejects integers such as 1 and 0.
    if type(value) is not bool:
        raise TypeError(f"{argument_name} must be a bool")


def is_transition_allowed(
    current_state: GuardianState,
    next_state: GuardianState,
    *,
    human_authorized: bool = False,
    disengage_confirmed: bool = False,
    shutdown_verified: bool = False,
) -> bool:
    """Return whether a transition satisfies the state graph and its guards.

    Guard meanings:
    - human_authorized: Guardian has authenticated the human's request to
      resume from FROZEN.
    - disengage_confirmed: Guardian has received valid, deliberate human
      confirmation before starting shutdown.
    - shutdown_verified: Guardian has verified all required workers and
      tracked child processes have stopped and required cleanup has completed.

    These arguments are strictly type-checked, but they are not credentials or
    proof. The future GuardianController must establish the facts itself and
    must be the only production caller. In particular, this pure function does
    not authenticate a user or inspect Windows processes.
    """
    _require_state(current_state, "current_state")
    _require_state(next_state, "next_state")
    _require_bool(human_authorized, "human_authorized")
    _require_bool(disengage_confirmed, "disengage_confirmed")
    _require_bool(shutdown_verified, "shutdown_verified")

    if next_state not in ALLOWED_TRANSITIONS[current_state]:
        return False

    if current_state == GuardianState.FROZEN and next_state == GuardianState.RUNNING:
        return human_authorized

    if next_state == GuardianState.DISENGAGING:
        return disengage_confirmed

    if current_state == GuardianState.DISENGAGING and next_state == GuardianState.DISENGAGED:
        return shutdown_verified

    return True
