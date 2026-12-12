"""Authenticated, replay-resistant session framing for the JARVIS IPC codec.

This is a cryptographic message-authentication layer, not a transport, peer
credential check, key exchange, or OS security boundary. Keys and session IDs
must be provisioned by a separately trusted bootstrap mechanism.
"""
from __future__ import annotations

import hashlib
import hmac
import re
import struct
import threading

from .protocol import FrameRejected, decode_frame, encode_frame


_MAGIC = b"JXAU"
_VERSION = 2
_HEADER = struct.Struct(">4sBBQ16sB")
_TAG_BYTES = 32
_LENGTH = struct.Struct(">I")
_MAX_INNER_FRAME = 65_548
_MAX_AUTHENTICATED_FRAME = (
    _HEADER.size + 64 + _TAG_BYTES + _LENGTH.size + _MAX_INNER_FRAME
)
_IDENTITY = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
_DOMAIN = b"JARVIS-EXECUTOR-AUTHENTICATED-FRAME-v2\x00"


class AuthenticatedFrameRejected(ValueError):
    """Stable rejection code for authenticated-session framing."""

    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


class AuthenticatedSession:
    """One-direction-at-a-time authenticated channel over an untrusted stream.

    Each instance has independent send/receive counters. The sender's configured
    peer_id is MAC-bound as the intended recipient; the receiver's local_id must
    match it. Create one instance per endpoint and configure the opposite
    endpoint's identity as peer_id. Use a fresh key/session pair for every
    connection; this class does not provision or persist them. Sequence numbers
    must arrive exactly in order. A failed authentication never advances receive
    state. A valid frame advances it exactly once.
    """

    def __init__(
        self,
        *,
        key: bytes,
        session_id: bytes,
        local_id: str,
        peer_id: str,
    ) -> None:
        if type(key) is not bytes or len(key) < 32:
            raise ValueError("key must be at least 32 exact bytes")
        if type(session_id) is not bytes or len(session_id) != 16:
            raise ValueError("session_id must be exactly 16 bytes")
        for value, label in ((local_id, "local_id"), (peer_id, "peer_id")):
            if type(value) is not str or not _IDENTITY.fullmatch(value):
                raise ValueError(f"{label} is invalid")
            try:
                value.encode("ascii", "strict")
            except UnicodeEncodeError:
                raise ValueError(f"{label} must be ASCII") from None
        if local_id == peer_id:
            raise ValueError("local_id and peer_id must differ")
        self._key = key
        self._session_id = session_id
        self._local_id = local_id
        self._peer_id = peer_id
        self._send_sequence = 0
        self._receive_sequence = 0
        self._send_lock = threading.Lock()
        self._receive_lock = threading.Lock()

    @property
    def local_id(self) -> str:
        """Configured local protocol identity; never treated as OS authentication."""
        return self._local_id

    @property
    def peer_id(self) -> str:
        """Configured remote protocol identity; never treated as OS authentication."""
        return self._peer_id

    @property
    def next_send_sequence(self) -> int:
        with self._send_lock:
            return self._send_sequence

    @property
    def next_receive_sequence(self) -> int:
        with self._receive_lock:
            return self._receive_sequence

    def encode(self, message: dict) -> bytes:
        """Authenticate and frame one strict protocol message."""
        try:
            inner = encode_frame(message)
        except FrameRejected as exc:
            raise AuthenticatedFrameRejected("INNER_FRAME_REJECTED") from exc
        if len(inner) > _MAX_INNER_FRAME:
            raise AuthenticatedFrameRejected("INNER_FRAME_TOO_LARGE")
        sender = self._local_id.encode("ascii")
        recipient = self._peer_id.encode("ascii")
        with self._send_lock:
            sequence = self._send_sequence
            if sequence > 0xFFFFFFFFFFFFFFFF:
                raise AuthenticatedFrameRejected("SEND_SEQUENCE_EXHAUSTED")
            prefix = _HEADER.pack(
                _MAGIC, _VERSION, 0, sequence, self._session_id, len(sender)
            )
            length = _LENGTH.pack(len(inner))
            # Bind the intended recipient into the MAC context. The recipient
            # is configured out-of-band on both endpoints, so a frame created
            # for one peer cannot be redirected to another peer that happens
            # to share the same key and session ID.
            authenticated = (
                _DOMAIN + prefix + sender + bytes((len(recipient),))
                + recipient + length + inner
            )
            tag = hmac.new(self._key, authenticated, hashlib.sha256).digest()
            frame = prefix + sender + tag + length + inner
            self._send_sequence += 1
            return frame

    def decode(self, frame: bytes):
        """Verify peer, session, order and MAC before parsing inner content."""
        if type(frame) is not bytes:
            raise AuthenticatedFrameRejected("FRAME_MUST_BE_BYTES")
        if len(frame) > _MAX_AUTHENTICATED_FRAME:
            raise AuthenticatedFrameRejected("FRAME_TOO_LARGE")
        minimum = _HEADER.size + 1 + _TAG_BYTES + _LENGTH.size
        if len(frame) < minimum:
            raise AuthenticatedFrameRejected("FRAME_TRUNCATED")
        try:
            magic, version, flags, sequence, session_id, sender_length = (
                _HEADER.unpack(frame[:_HEADER.size])
            )
        except struct.error:
            raise AuthenticatedFrameRejected("FRAME_HEADER_INVALID") from None
        if magic != _MAGIC:
            raise AuthenticatedFrameRejected("BAD_MAGIC")
        if version != _VERSION:
            raise AuthenticatedFrameRejected("UNSUPPORTED_VERSION")
        if flags != 0:
            raise AuthenticatedFrameRejected("UNSUPPORTED_FLAGS")
        if not 1 <= sender_length <= 64:
            raise AuthenticatedFrameRejected("INVALID_SENDER_LENGTH")
        offset = _HEADER.size
        sender_bytes = frame[offset:offset + sender_length]
        offset += sender_length
        tag = frame[offset:offset + _TAG_BYTES]
        offset += _TAG_BYTES
        if len(frame) < offset + _LENGTH.size:
            raise AuthenticatedFrameRejected("FRAME_TRUNCATED")
        inner_length = _LENGTH.unpack(frame[offset:offset + _LENGTH.size])[0]
        length_bytes = frame[offset:offset + _LENGTH.size]
        offset += _LENGTH.size
        if inner_length > _MAX_INNER_FRAME:
            raise AuthenticatedFrameRejected("INNER_FRAME_TOO_LARGE")
        if len(frame) != offset + inner_length:
            raise AuthenticatedFrameRejected("FRAME_LENGTH_MISMATCH")
        try:
            sender = sender_bytes.decode("ascii", "strict")
        except UnicodeDecodeError:
            raise AuthenticatedFrameRejected("INVALID_SENDER") from None
        if not _IDENTITY.fullmatch(sender) or sender != self._peer_id:
            raise AuthenticatedFrameRejected("UNEXPECTED_PEER")
        if session_id != self._session_id:
            raise AuthenticatedFrameRejected("SESSION_MISMATCH")

        inner = frame[offset:]
        prefix = frame[:_HEADER.size]
        recipient = self._local_id.encode("ascii")
        authenticated = (
            _DOMAIN + prefix + sender_bytes + bytes((len(recipient),))
            + recipient + length_bytes + inner
        )
        expected = hmac.new(self._key, authenticated, hashlib.sha256).digest()
        with self._receive_lock:
            if sequence != self._receive_sequence:
                raise AuthenticatedFrameRejected("SEQUENCE_MISMATCH")
            if not hmac.compare_digest(tag, expected):
                raise AuthenticatedFrameRejected("AUTHENTICATION_FAILED")
            try:
                message = decode_frame(inner)
            except FrameRejected as exc:
                raise AuthenticatedFrameRejected("INNER_FRAME_REJECTED") from exc
            self._receive_sequence += 1
            return message
