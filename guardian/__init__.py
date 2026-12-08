"""JARVIS Guardian policy and in-process controller core.

Platform adapters for authentication, durable storage, IPC and Windows process
supervision are intentionally separate and are not yet provided.
"""

from guardian.controller import GuardianController
from guardian.state import GuardianState

__all__ = ["GuardianController", "GuardianState"]
