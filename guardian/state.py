from enum import Enum


class GuardianState(Enum):
    """States owned by the JARVIS Guardian process."""

    RUNNING = "RUNNING"
    FROZEN = "FROZEN"
    DISENGAGING = "DISENGAGING"
    DISENGAGED = "DISENGAGED"
