"""JARVIS Guardian policy and in-process controller core.

The Guardian-side Windows Hello challenge verifier is in windows_hello.py.
Interactive authentication UI/broker, protected credential storage, durable
rate limiting, production IPC and Windows process supervision remain separate
platform adapters and are not yet provided.
"""

from guardian.controller import GuardianController
from guardian.state import GuardianState
from guardian.unavailable import create_disabled_guardian_controller

__all__ = [
    "GuardianController",
    "GuardianState",
    "create_disabled_guardian_controller",
]
