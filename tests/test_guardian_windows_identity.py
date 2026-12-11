from __future__ import annotations

import os
import unittest
import uuid
from unittest.mock import patch

from guardian.windows_identity import (
    WindowsPeerIdentityError,
    WindowsPipePeerExpectation,
    WindowsPipePeerIdentity,
    inspect_named_pipe_client,
    verify_named_pipe_client,
    build_guardian_pipe_sddl,
    create_guardian_named_pipe,
    close_guardian_named_pipe,
    connect_guardian_named_pipe,
    read_guardian_pipe_message,
    receive_guardian_hello_and_verify,
    PIPE_HELLO,
)


class WindowsPeerIdentityContractTests(unittest.TestCase):
    def setUp(self):
        self.expected = WindowsPipePeerExpectation(
            user_sid="S-1-5-21-111-222-333-1001",
            appcontainer_sid="S-1-15-2-123456789",
        )
        self.identity = WindowsPipePeerIdentity(
            user_sid=self.expected.user_sid,
            appcontainer_sid=self.expected.appcontainer_sid,
            integrity_rid=0x1000,
            is_appcontainer=True,
        )

    def test_expectation_rejects_unbounded_or_non_sid_values(self):
        for value in ("", "user", "S-1-" + "1" * 200):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    WindowsPipePeerExpectation(value, self.expected.appcontainer_sid)

    def test_pipe_handle_must_be_a_positive_exact_integer(self):
        for value in (0, -1, True, "123", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    inspect_named_pipe_client(value)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_accepts_exact_provisioned_low_integrity_appcontainer(self, inspect):
        inspect.return_value = self.identity
        self.assertEqual(verify_named_pipe_client(123, self.expected), self.identity)
        inspect.assert_called_once_with(123)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_rejects_wrong_user_even_when_package_sid_matches(self, inspect):
        inspect.return_value = WindowsPipePeerIdentity(
            "S-1-5-21-999-999-999-1001",
            self.expected.appcontainer_sid, 0x1000, True,
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_USER_SID"):
            verify_named_pipe_client(123, self.expected)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_rejects_wrong_role_appcontainer(self, inspect):
        inspect.return_value = WindowsPipePeerIdentity(
            self.expected.user_sid, "S-1-15-2-999", 0x1000, True,
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_APPCONTAINER_SID"):
            verify_named_pipe_client(123, self.expected)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_rejects_non_low_integrity_peer(self, inspect):
        inspect.return_value = WindowsPipePeerIdentity(
            self.expected.user_sid, self.expected.appcontainer_sid, 0x2000, True,
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_INTEGRITY_LEVEL"):
            verify_named_pipe_client(123, self.expected)


    def test_pipe_dacl_is_protected_and_grants_only_system_service_and_role(self):
        sddl = build_guardian_pipe_sddl(
            "S-1-5-80-111-222-333-444-555",
            self.expected.appcontainer_sid,
        )
        self.assertTrue(sddl.startswith("D:P"))
        self.assertIn("(A;;GA;;;SY)", sddl)
        self.assertIn("(A;;GA;;;S-1-5-80-111-222-333-444-555)", sddl)
        self.assertIn(f"(A;;0x00100003;;;{self.expected.appcontainer_sid})", sddl)
        self.assertNotIn("GRGW", sddl)
        self.assertNotIn(self.expected.user_sid, sddl)
        self.assertNotIn("WD", sddl)
        self.assertNotIn("AU", sddl)

    def test_pipe_dacl_rejects_shared_service_and_client_identity(self):
        with self.assertRaises(ValueError):
            build_guardian_pipe_sddl(self.expected.appcontainer_sid, self.expected.appcontainer_sid)

    def test_pipe_creation_rejects_unreserved_names_before_windows_api(self):
        for name in (
            r"\\.\pipe\JARVIS.Guardian",
            r"\\.\pipe\Other.Service",
            r"\\attacker\pipe\JARVIS.Guardian.v1",
            r"JARVIS.Guardian.v1",
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    create_guardian_named_pipe(
                        name,
                        service_sid="S-1-5-80-111-222-333-444-555",
                        client_appcontainer_sid=self.expected.appcontainer_sid,
                    )

    def test_pipe_creation_rejects_unbounded_buffers(self):
        with self.assertRaises(ValueError):
            create_guardian_named_pipe(
                r"\\.\pipe\JARVIS.Guardian.v1",
                service_sid="S-1-5-80-111-222-333-444-555",
                client_appcontainer_sid=self.expected.appcontainer_sid,
                input_buffer_bytes=2 * 1024 * 1024,
            )


    @unittest.skipUnless(os.name == "nt", "native named-pipe creation requires Windows")
    def test_windows_creates_explicit_local_pipe_and_rejects_second_instance(self):
        pipe_name = rf"\\.\pipe\JARVIS.Guardian.test-{uuid.uuid4().hex}"
        service_sid = "S-1-5-80-111-222-333-444-555"
        handle = create_guardian_named_pipe(
            pipe_name,
            service_sid=service_sid,
            client_appcontainer_sid=self.expected.appcontainer_sid,
        )
        self.assertGreater(handle, 0)
        try:
            with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_CONNECT_TIMEOUT"):
                connect_guardian_named_pipe(handle, timeout_ms=50)
            with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_CREATE_FAILED"):
                create_guardian_named_pipe(
                    pipe_name,
                    service_sid=service_sid,
                    client_appcontainer_sid=self.expected.appcontainer_sid,
                )
        finally:
            close_guardian_named_pipe(handle)


    def test_pipe_connect_timeout_is_bounded_and_exact(self):
        for timeout in (0, 120001, True, "10"):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    connect_guardian_named_pipe(1, timeout_ms=timeout)


    def test_pipe_read_arguments_are_strict_and_bounded(self):
        for handle in (0, -1, True, "12", None):
            with self.subTest(handle=handle):
                with self.assertRaises(ValueError):
                    read_guardian_pipe_message(handle)
        for size in (0, 1024 * 1024 + 1, True):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    read_guardian_pipe_message(1, max_bytes=size)
        for timeout in (0, 120001, True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    read_guardian_pipe_message(1, timeout_ms=timeout)

    @patch("guardian.windows_identity.verify_named_pipe_client")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_fixed_hello_is_read_before_peer_token_verification(self, read_message, verify):
        read_message.return_value = PIPE_HELLO
        verify.return_value = self.identity
        result = receive_guardian_hello_and_verify(123, self.expected, timeout_ms=250)
        self.assertEqual(result, self.identity)
        read_message.assert_called_once_with(123, max_bytes=len(PIPE_HELLO), timeout_ms=250)
        verify.assert_called_once_with(123, self.expected)

    @patch("guardian.windows_identity._disconnect_after_protocol_error")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_wrong_hello_disconnects_before_peer_verification(self, read_message, disconnect):
        read_message.return_value = b"not-the-hello"
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_PIPE_HELLO"):
            receive_guardian_hello_and_verify(123, self.expected)
        disconnect.assert_called_once_with(123, "UNEXPECTED_PIPE_HELLO")

    def test_expectation_type_is_not_duck_typed(self):
        with self.assertRaises(TypeError):
            verify_named_pipe_client(123, object())


if __name__ == "__main__":
    unittest.main()
