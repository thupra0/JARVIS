from guardian.state import GuardianState


ALLOWED_TRANSITIONS = {
    GuardianState.RUNNING: {
        GuardianState.FROZEN,
        GuardianState.DISENGAGING,
    },
    GuardianState.FROZEN: {
        GuardianState.RUNNING,
        GuardianState.DISENGAGING,
    },
    GuardianState.DISENGAGING: {
        GuardianState.DISENGAGED,
    },
    GuardianState.DISENGAGED: set(),
}


def is_transition_allowed(
    current_state,
    next_state,
    *,
    recovery_authorized=False,
):
    if (
        current_state == GuardianState.DISENGAGING
        and next_state == GuardianState.RUNNING
    ):
        return recovery_authorized

    return next_state in ALLOWED_TRANSITIONS.get(current_state, set())