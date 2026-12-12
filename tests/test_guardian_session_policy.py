"""Fail-closed session policy for the AppContainer desktop-worker launcher."""
import unittest

from guardian.session_policy import (
    require_interactive_session_id,
    require_same_session,
)


class InteractiveSessionPolicyTests(unittest.TestCase):
    def test_session_zero_is_rejected_for_desktop_worker_launch(self):
        with self.assertRaisesRegex(RuntimeError, "INTERACTIVE_SESSION_REQUIRED"):
            require_interactive_session_id(0)

    def test_nonzero_interactive_session_is_accepted(self):
        self.assertEqual(require_interactive_session_id(1), 1)
        self.assertEqual(require_interactive_session_id(42), 42)

    def test_invalid_session_values_are_rejected(self):
        for value in (-1, 0x1_0000_0000, True, False, "1", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    require_interactive_session_id(value)

    def test_child_must_remain_in_exact_expected_session(self):
        require_same_session(3, 3)

    def test_child_session_zero_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "INTERACTIVE_SESSION_REQUIRED"):
            require_same_session(0, 0)

    def test_child_session_mismatch_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, "WORKER_SESSION_MISMATCH"):
            require_same_session(3, 4)

    def test_invalid_child_session_is_rejected(self):
        for value in (-1, 0x1_0000_0000, True, "3", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    require_same_session(3, value)


if __name__ == "__main__":
    unittest.main()
