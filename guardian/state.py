from enum import Enum, auto


class GuardianState(Enum):
    RUNNING = auto()
    FROZEN = auto()
    DISENGAGING = auto()
    DISENGAGED = auto()
    .\.venv\Scripts\python.exe -m py_compile guardian\state.py