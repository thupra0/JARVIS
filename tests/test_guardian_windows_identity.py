from __future__ import annotations

import unittest
from unittest.mock import patch

from guardian.windows_identity import (
    WindowsPeerIdentityError,
    WindowsPipePeerExpectation,
    WindowsPipePeerIdentity,
    inspect_named_pipe_client,
    verify_named_pipe_client,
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

    def test_expectation_type_is_not_duck_typed(self):
        with self.assertRaises(TypeError):
            verify_named_pipe_client(123, object())


if __name__ == "__main__":
    unittest.main()
