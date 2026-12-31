from __future__ import annotations

import threading
import unittest

from core.conversation import (
    ConversationEngine,
    ConversationInputRejected,
    ConversationMessage,
    ProviderCallFailed,
    ProviderResponseRejected,
)


class FakeProvider:
    def __init__(self, responses=None):
        self.responses = list(responses or [])
        self.calls = []

    def complete(self, messages, *, max_response_chars):
        self.calls.append((messages, max_response_chars))
        if not self.responses:
            return "reply"
        result = self.responses.pop(0)
        if isinstance(result, BaseException):
            raise result
        return result


class CoreConversationTests(unittest.TestCase):
    def test_valid_turn_uses_plain_user_assistant_context(self):
        provider = FakeProvider(
            ["a1", "a2", "a3", "a4", "a5"]
        )
        engine = ConversationEngine(provider)

        self.assertEqual(engine.respond("q1"), "a1")
        self.assertEqual(engine.respond("q2"), "a2")

        messages, output_limit = provider.calls[1]
        self.assertIs(type(messages), tuple)
        self.assertEqual(
            [(message.role, message.content) for message in messages],
            [
                ("user", "q1"),
                ("assistant", "a1"),
                ("user", "q2"),
            ],
        )
        self.assertEqual(output_limit, 8_000)
        self.assertEqual(
            [(message.role, message.content) for message in engine.messages],
            [
                ("user", "q1"),
                ("assistant", "a1"),
                ("user", "q2"),
                ("assistant", "a2"),
            ],
        )

    def test_provider_messages_are_immutable_and_have_no_system_or_tool_role(self):
        provider = FakeProvider(["ok"])
        engine = ConversationEngine(provider)

        engine.respond("hello")

        context, _ = provider.calls[0]
        self.assertIs(type(context[0]), ConversationMessage)
        with self.assertRaises(AttributeError):
            context[0].content = "changed"
        with self.assertRaises(ValueError):
            ConversationMessage("system", "not a user transcript role")
        with self.assertRaises(ValueError):
            ConversationMessage("tool", "not a user transcript role")

    def test_user_input_is_strict_and_rejected_before_provider_call(self):
        provider = FakeProvider()
        engine = ConversationEngine(provider, max_user_chars=4)

        for bad in (None, 4, ["hello"]):
            with self.subTest(value=bad), self.assertRaises(TypeError):
                engine.respond(bad)
        for bad in ("", " \t "):
            with self.subTest(value=bad), self.assertRaises(ConversationInputRejected):
                engine.respond(bad)
        with self.assertRaisesRegex(ConversationInputRejected, "configured limit"):
            engine.respond("12345")

        self.assertEqual(provider.calls, [])
        self.assertEqual(engine.messages, ())

    def test_provider_exception_is_sanitized_and_existing_history_is_preserved(self):
        provider = FakeProvider(["first answer", RuntimeError("secret=do-not-copy")])
        engine = ConversationEngine(provider)
        engine.respond("first question")
        previous_history = engine.messages

        with self.assertRaises(ProviderCallFailed) as raised:
            engine.respond("private prompt")
        self.assertNotIn("do-not-copy", str(raised.exception))
        self.assertEqual(engine.messages, previous_history)

    def test_malformed_or_oversized_provider_output_does_not_commit(self):
        for result in (None, 7, "", "  ", "12345"):
            with self.subTest(result=result):
                provider = FakeProvider(["good", result])
                engine = ConversationEngine(provider, max_response_chars=4)
                engine.respond("first question")
                previous_history = engine.messages

                with self.assertRaises(ProviderResponseRejected):
                    engine.respond("second question")
                self.assertEqual(engine.messages, previous_history)

    def test_history_is_trimmed_by_complete_turns_to_message_limit(self):
        provider = FakeProvider(["a1", "a2", "a3", "a4", "a5"])
        engine = ConversationEngine(provider, max_context_messages=5)

        for question in ("q1", "q2", "q3", "q4", "q5"):
            engine.respond(question)

        self.assertEqual(
            [(message.role, message.content) for message in engine.messages],
            [
                ("user", "q4"),
                ("assistant", "a4"),
                ("user", "q5"),
                ("assistant", "a5"),
            ],
        )
        next_context, _ = provider.calls[-1]
        self.assertEqual(
            [(message.role, message.content) for message in next_context],
            [
                ("user", "q3"),
                ("assistant", "a3"),
                ("user", "q4"),
                ("assistant", "a4"),
                ("user", "q5"),
            ],
        )

    def test_history_is_trimmed_by_character_limit(self):
        provider = FakeProvider(["AAAA", "BBBB", "CCCC"])
        engine = ConversationEngine(
            provider,
            max_context_messages=7,
            max_context_chars=12,
            max_user_chars=4,
            max_response_chars=4,
        )

        engine.respond("1111")
        engine.respond("2222")
        engine.respond("3333")

        self.assertEqual(
            [(message.role, message.content) for message in engine.messages],
            [("user", "3333"), ("assistant", "CCCC")],
        )
        next_context, _ = provider.calls[-1]
        self.assertEqual(
            [(message.role, message.content) for message in next_context],
            [
                ("user", "2222"),
                ("assistant", "BBBB"),
                ("user", "3333"),
            ],
        )

    def test_clear_history_removes_only_local_volatile_transcript(self):
        provider = FakeProvider(["answer", "next"])
        engine = ConversationEngine(provider)

        engine.respond("first")
        engine.clear_history()
        self.assertEqual(engine.messages, ())

        engine.respond("second")
        self.assertEqual(
            [(message.role, message.content) for message in provider.calls[1][0]],
            [("user", "second")],
        )

    def test_configuration_rejects_bool_even_context_and_unfit_turn_limits(self):
        provider = FakeProvider()
        with self.assertRaises(TypeError):
            ConversationEngine(provider, max_user_chars=True)
        with self.assertRaises(ValueError):
            ConversationEngine(provider, max_context_messages=4)
        with self.assertRaises(ValueError):
            ConversationEngine(
                provider,
                max_context_chars=15,
                max_user_chars=8,
                max_response_chars=8,
            )
        with self.assertRaises(TypeError):
            ConversationEngine(object())

    def test_configuration_rejects_limits_above_absolute_ceilings(self):
        provider = FakeProvider()
        with self.assertRaisesRegex(ValueError, "hard ceiling"):
            ConversationEngine(provider, max_context_messages=103)
        with self.assertRaisesRegex(ValueError, "hard ceiling"):
            ConversationEngine(provider, max_context_chars=64_001)
        with self.assertRaisesRegex(ValueError, "hard ceiling"):
            ConversationEngine(provider, max_user_chars=16_001)
        with self.assertRaisesRegex(ValueError, "hard ceiling"):
            ConversationEngine(provider, max_response_chars=16_001)

    def test_concurrent_turns_are_serialized_and_keep_ordered_context(self):
        first_started = threading.Event()
        second_started = threading.Event()
        release_first = threading.Event()
        state_lock = threading.Lock()
        calls = []
        active = 0
        maximum_active = 0

        class BlockingProvider:
            def complete(self, messages, *, max_response_chars):
                nonlocal active, maximum_active
                with state_lock:
                    index = len(calls)
                    calls.append(messages)
                    active += 1
                    maximum_active = max(maximum_active, active)
                if index == 0:
                    first_started.set()
                    if not release_first.wait(3):
                        raise TimeoutError("test did not release first provider call")
                else:
                    second_started.set()
                with state_lock:
                    active -= 1
                return f"answer-{index}"

        engine = ConversationEngine(BlockingProvider())
        results = []
        errors = []

        def ask(text):
            try:
                results.append(engine.respond(text))
            except BaseException as error:
                errors.append(error)

        first = threading.Thread(target=ask, args=("first",))
        second = threading.Thread(target=ask, args=("second",))
        first.start()
        self.assertTrue(first_started.wait(1))
        second.start()
        self.assertFalse(second_started.wait(0.1))
        release_first.set()
        first.join(2)
        second.join(2)

        self.assertFalse(first.is_alive())
        self.assertFalse(second.is_alive())
        self.assertEqual(errors, [])
        self.assertEqual(results, ["answer-0", "answer-1"])
        self.assertEqual(maximum_active, 1)
        self.assertEqual(
            [(message.role, message.content) for message in calls[1]],
            [
                ("user", "first"),
                ("assistant", "answer-0"),
                ("user", "second"),
            ],
        )



class CoreConversationUnicodeTests(unittest.TestCase):
    def test_unencodable_response_is_rejected_and_not_committed(self):
        provider = FakeProvider(["bad \ud800", "good"])
        engine = ConversationEngine(provider)

        with self.assertRaises(ProviderResponseRejected):
            engine.respond("first")
        self.assertEqual(engine.messages, ())

        self.assertEqual(engine.respond("second"), "good")
        for message in engine.messages:
            message.content.encode("utf-8", "strict")

    def test_unencodable_user_text_never_reaches_the_provider(self):
        provider = FakeProvider()
        engine = ConversationEngine(provider)

        with self.assertRaises(ConversationInputRejected):
            engine.respond("bad \udfff")
        self.assertEqual(provider.calls, [])
        self.assertEqual(engine.messages, ())


if __name__ == "__main__":
    unittest.main()
