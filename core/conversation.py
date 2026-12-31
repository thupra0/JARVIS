"""Bounded, provider-neutral text conversation handling for Core.

The provider port returns plain text only. This module deliberately exposes no
tool-call, action-authorization, Guardian, Executor, persistence, or network
surface. Providers and their privacy/budget policies remain separate decisions.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
from typing import Literal, Protocol


Role = Literal["user", "assistant"]

_DEFAULT_MAX_CONTEXT_MESSAGES = 21
_DEFAULT_MAX_CONTEXT_CHARS = 32_000
_DEFAULT_MAX_USER_CHARS = 8_000
_DEFAULT_MAX_RESPONSE_CHARS = 8_000
_MAX_CONTEXT_MESSAGES = 101
_MAX_CONTEXT_CHARS = 64_000
_MAX_USER_CHARS = 16_000
_MAX_RESPONSE_CHARS = 16_000


class ConversationInputRejected(ValueError):
    """The submitted turn is malformed or exceeds the configured limits."""


class ProviderCallFailed(RuntimeError):
    """The provider failed; conversation state was left unchanged."""


class ProviderResponseRejected(RuntimeError):
    """The provider returned output outside the plain-text response contract."""


def _is_encodable(text: str) -> bool:
    try:
        text.encode("utf-8", "strict")
    except UnicodeEncodeError:
        return False
    return True


@dataclass(frozen=True, slots=True)
class ConversationMessage:
    """One immutable user or assistant text message.

    System instructions are intentionally not part of transcript state. A
    concrete provider adapter may apply a separately reviewed system prompt.
    """

    role: Role
    content: str

    def __post_init__(self) -> None:
        if type(self.role) is not str:
            raise TypeError("role must be an exact string")
        if self.role not in ("user", "assistant"):
            raise ValueError("role must be 'user' or 'assistant'")
        if type(self.content) is not str:
            raise TypeError("content must be an exact string")
        if not self.content.strip():
            raise ValueError("content must not be blank")


class TextProvider(Protocol):
    """Synchronous text-only provider port; no tool execution is supported."""

    def complete(
        self,
        messages: tuple[ConversationMessage, ...],
        *,
        max_response_chars: int,
    ) -> str:
        """Return one plain-text assistant response for the supplied context."""


class ConversationEngine:
    """Serialize bounded turns and keep only volatile user/assistant context.

    Each provider call receives an immutable tuple containing at most the
    configured maximum messages and characters. Failed calls do not commit the
    pending user turn. Concurrent turns run in order, and history changes only
    after a valid response is returned.
    """

    def __init__(
        self,
        provider: TextProvider,
        *,
        max_context_messages: int = _DEFAULT_MAX_CONTEXT_MESSAGES,
        max_context_chars: int = _DEFAULT_MAX_CONTEXT_CHARS,
        max_user_chars: int = _DEFAULT_MAX_USER_CHARS,
        max_response_chars: int = _DEFAULT_MAX_RESPONSE_CHARS,
    ) -> None:
        if not callable(getattr(provider, "complete", None)):
            raise TypeError("provider must expose a callable complete method")
        self._require_limit("max_context_messages", max_context_messages, minimum=3)
        self._require_limit("max_context_chars", max_context_chars, minimum=2)
        self._require_limit("max_user_chars", max_user_chars, minimum=1)
        self._require_limit("max_response_chars", max_response_chars, minimum=1)
        if max_context_messages > _MAX_CONTEXT_MESSAGES:
            raise ValueError("max_context_messages exceeds the hard ceiling")
        if max_context_chars > _MAX_CONTEXT_CHARS:
            raise ValueError("max_context_chars exceeds the hard ceiling")
        if max_user_chars > _MAX_USER_CHARS:
            raise ValueError("max_user_chars exceeds the hard ceiling")
        if max_response_chars > _MAX_RESPONSE_CHARS:
            raise ValueError("max_response_chars exceeds the hard ceiling")
        if max_context_messages % 2 != 1:
            raise ValueError("max_context_messages must be odd")
        if max_user_chars + max_response_chars > max_context_chars:
            raise ValueError(
                "max_context_chars must fit one maximum-sized user/assistant turn"
            )

        self._provider = provider
        self._max_context_messages = max_context_messages
        self._max_context_chars = max_context_chars
        self._max_user_chars = max_user_chars
        self._max_response_chars = max_response_chars
        self._history: tuple[ConversationMessage, ...] = ()
        self._state_lock = threading.Lock()
        self._turn_lock = threading.Lock()

    @staticmethod
    def _require_limit(name: str, value: int, *, minimum: int) -> None:
        if type(value) is not int:
            raise TypeError(f"{name} must be an exact integer")
        if value < minimum:
            raise ValueError(f"{name} is below its minimum")

    @property
    def messages(self) -> tuple[ConversationMessage, ...]:
        """Return an immutable snapshot of committed in-memory history."""
        with self._state_lock:
            return self._history

    def clear_history(self) -> None:
        """Clear local in-memory transcript state after any active turn finishes.

        Clearing local history cannot retract content already sent to a
        provider by an adapter.
        """
        with self._turn_lock:
            with self._state_lock:
                self._history = ()

    def respond(self, user_text: str) -> str:
        """Ask the configured provider for one bounded plain-text response."""
        if type(user_text) is not str:
            raise TypeError("user_text must be an exact string")
        if not user_text.strip():
            raise ConversationInputRejected("user_text must not be blank")
        if len(user_text) > self._max_user_chars:
            raise ConversationInputRejected("user_text exceeds the configured limit")
        if not _is_encodable(user_text):
            raise ConversationInputRejected("user_text is not valid Unicode text")

        user_message = ConversationMessage("user", user_text)
        with self._turn_lock:
            with self._state_lock:
                history = self._history
            context = self._fit_context(history + (user_message,))

            try:
                response = self._provider.complete(
                    context,
                    max_response_chars=self._max_response_chars,
                )
            except Exception:
                # Provider errors may contain request data or credentials.
                # Do not copy provider exception text into Core errors/logs.
                raise ProviderCallFailed("text provider call failed") from None

            self._validate_response(response)
            assistant_message = ConversationMessage("assistant", response)
            committed = self._fit_committed_context(
                context + (assistant_message,)
            )
            with self._state_lock:
                self._history = committed
            return response

    def _fit_context(
        self, messages: tuple[ConversationMessage, ...]
    ) -> tuple[ConversationMessage, ...]:
        context = list(messages)
        while (
            len(context) > self._max_context_messages
            or self._character_count(context) > self._max_context_chars
        ):
            if len(context) <= 1:
                raise ConversationInputRejected(
                    "turn cannot fit in the configured provider context"
                )
            # Stored history is complete user/assistant pairs followed by the
            # pending user message. Drop only complete oldest pairs.
            if (
                len(context) < 3
                or context[0].role != "user"
                or context[1].role != "assistant"
            ):
                raise RuntimeError("conversation history invariant was violated")
            del context[:2]
        return tuple(context)

    def _fit_committed_context(
        self, messages: tuple[ConversationMessage, ...]
    ) -> tuple[ConversationMessage, ...]:
        history = list(messages)
        max_history_messages = self._max_context_messages - 1
        while (
            len(history) > max_history_messages
            or self._character_count(history) > self._max_context_chars
        ):
            if (
                len(history) < 4
                or history[0].role != "user"
                or history[1].role != "assistant"
            ):
                raise RuntimeError("conversation history invariant was violated")
            del history[:2]
        return tuple(history)

    def _validate_response(self, response: object) -> None:
        if type(response) is not str:
            raise ProviderResponseRejected(
                "provider response must be an exact string"
            )
        if not response.strip():
            raise ProviderResponseRejected("provider response must not be blank")
        if len(response) > self._max_response_chars:
            raise ProviderResponseRejected(
                "provider response exceeds the configured limit"
            )
        if not _is_encodable(response):
            # A lone surrogate (valid in a JSON escape) cannot be UTF-8 encoded.
            # Committing it would break every later provider call.
            raise ProviderResponseRejected(
                "provider response is not valid Unicode text"
            )

    @staticmethod
    def _character_count(messages: list[ConversationMessage]) -> int:
        return sum(len(message.content) for message in messages)
