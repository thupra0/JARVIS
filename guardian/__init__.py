"""JARVIS Guardian policy and in-process controller core.

Platform adapters for authentication, durable storage, IPC and Windows process
supervision are intentionally separate and are not yet provided.
"""

from guardian.controller import GuardianController
from guardian.state import GuardianState
from guardian.unavailable import create_disabled_guardian_controller

__all__ = [
    "GuardianController",
    "GuardianState",
    "create_disabled_guardian_controller",
]
