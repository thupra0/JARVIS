"""Compatibility exports for the shared IPC frame codec.

New Guardian code imports from ipc.protocol directly. This module remains for
existing Executor callers and tests; it does not contain a second parser.
"""
from ipc.protocol import FrameRejected, decode_frame, encode_frame, validate_message

__all__ = ["FrameRejected", "decode_frame", "encode_frame", "validate_message"]
