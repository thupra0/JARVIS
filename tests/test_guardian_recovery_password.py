from __future__ import annotations

import threading
import unittest
from unittest.mock import Mock

from guardian.contracts import AuthorizationDecision, GuardianSnapshot
from guardian.recovery_password import (
    CompositeHumanAuthorizationVerifier,
    ScryptMasterRecoveryVerifier,
    ScryptRecoveryPassword,
)
from guardian.state import GuardianState


PASSWORD = "JARVIS-master-recovery-test-secret"


class MemoryCredentialStore:
    def __init__(self, record: str):
        self.record = record
        self.calls = 0

    def load_recovery_credential(self) -> str:
        self.calls += 1
        return self.record


class MemoryAttemptGuard:
    """Test double only; production requires a durable atomic implementation."""

    def __init__(self, *, allowed: bool = True, fail_success: bool = False):
        self.allowed = allowed
        self.fail_success = fail_success
        self.begin_calls = 0
        self.success_calls = 0

    def begin_attempt(self) -> bool:
        self.begin_calls += 1
        return self.allowed

    def record_success(self) -> None:
        self.success_calls += 1
        if self.fail_success:
            raise OSError("simulated durable lockout reset failure")


def snapshot(state: GuardianState = GuardianState.DISENGAGED) -> GuardianSnapshot:
    return GuardianSnapshot(
        state=state,
        epoch=9,
        revision=14,
        runtime_id="recovery-test-runtime",
        action_gate_open=False,
        startup_recovery_required=True,
        interrupted_shutdown=False,
        queued_request_ids=(),
    )


class ScryptRecoveryPasswordTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = ScryptRecoveryPassword.create_record(PASSWORD)

    def test_record_is_versioned_salted_and_verifies(self):
        self.assertTrue(self.record.startswith("scrypt-v1$"))
        self.assertLessEqual(len(self.record), 256)
        self.assertTrue(ScryptRecoveryPassword.verify(PASSWORD, self.record))
        self.assertFalse(ScryptRecoveryPassword.verify(PASSWORD + "-wrong", self.record))

    def test_invalid_password_inputs_fail_closed(self):
        for value in (None, 1, b"secret", "", "short", "x" * 1025):
            with self.subTest(value_type=type(value).__name__):
                self.assertFalse(ScryptRecoveryPassword.verify(value, self.record))
        for value in (None, 1, "short", "x" * 1025):
            with self.subTest(create_value_type=type(value).__name__):
                with self.assertRaises(ValueError):
                    ScryptRecoveryPassword.create_record(value)

    def test_malformed_or_non_string_records_fail_closed(self):
        for value in (None, 1, "", "scrypt-v0$bad$bad", "scrypt-v1$" + "A" * 22 + "$" + "B" * 43, "x" * 257):
            with self.subTest(record=value if isinstance(value, str) else type(value).__name__):
                self.assertFalse(ScryptRecoveryPassword.verify(PASSWORD, value))


class ScryptMasterRecoveryVerifierTests(unittest.TestCase):
    def setUp(self):
        self.store = MemoryCredentialStore(ScryptRecoveryPassword.create_record(PASSWORD))
        self.guard = MemoryAttemptGuard()
        self.verifier = ScryptMasterRecoveryVerifier(
            credential_store=self.store,
            attempt_guard=self.guard,
        )

    def test_success_requires_disengaged_snapshot_and_records_success(self):
        decision = self.verifier.verify_disengaged_recovery(
            snapshot(), master_password=PASSWORD
        )
        self.assertIs(decision, AuthorizationDecision.APPROVED)
        self.assertEqual(self.guard.begin_calls, 1)
        self.assertEqual(self.guard.success_calls, 1)
        self.assertEqual(self.store.calls, 1)

    def test_non_disengaged_or_invalid_snapshot_never_starts_attempt(self):
        self.assertIs(
            self.verifier.verify_disengaged_recovery(
                snapshot(GuardianState.FROZEN), master_password=PASSWORD
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertIs(
            self.verifier.verify_disengaged_recovery(
                object(), master_password=PASSWORD
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(self.guard.begin_calls, 0)
        self.assertEqual(self.store.calls, 0)

    def test_wrong_password_is_denied_without_resetting_attempt_guard(self):
        decision = self.verifier.verify_disengaged_recovery(
            snapshot(), master_password=PASSWORD + "-wrong"
        )
        self.assertIs(decision, AuthorizationDecision.DENIED)
        self.assertEqual(self.guard.begin_calls, 1)
        self.assertEqual(self.guard.success_calls, 0)

    def test_locked_attempt_does_not_read_credential(self):
        self.guard.allowed = False
        decision = self.verifier.verify_disengaged_recovery(
            snapshot(), master_password=PASSWORD
        )
        self.assertIs(decision, AuthorizationDecision.DENIED)
        self.assertEqual(self.guard.begin_calls, 1)
        self.assertEqual(self.store.calls, 0)

    def test_storage_and_attempt_guard_errors_fail_closed(self):
        self.store.load_recovery_credential = Mock(side_effect=OSError("store unavailable"))
        self.assertIs(
            self.verifier.verify_disengaged_recovery(
                snapshot(), master_password=PASSWORD
            ),
            AuthorizationDecision.DENIED,
        )

        failing_guard = Mock()
        failing_guard.begin_attempt.side_effect = OSError("guard unavailable")
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=self.store,
            attempt_guard=failing_guard,
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(
                snapshot(), master_password=PASSWORD
            ),
            AuthorizationDecision.DENIED,
        )

    def test_failure_to_persist_successful_attempt_reset_denies_recovery(self):
        self.guard.fail_success = True
        self.assertIs(
            self.verifier.verify_disengaged_recovery(
                snapshot(), master_password=PASSWORD
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(self.guard.success_calls, 1)

    def test_only_one_memory_hard_verification_runs_at_a_time(self):
        entered = threading.Event()
        release = threading.Event()
        original = ScryptRecoveryPassword.verify

        def blocked_verify(password, record):
            entered.set()
            if not release.wait(timeout=3):
                return False
            return original(password, record)

        decisions = []
        verifier = self.verifier
        worker = threading.Thread(
            target=lambda: decisions.append(
                verifier.verify_disengaged_recovery(
                    snapshot(), master_password=PASSWORD
                )
            )
        )
        with unittest.mock.patch.object(
            ScryptRecoveryPassword, "verify", side_effect=blocked_verify
        ):
            worker.start()
            self.assertTrue(entered.wait(timeout=3))
            second = verifier.verify_disengaged_recovery(
                snapshot(), master_password=PASSWORD
            )
            release.set()
            worker.join(timeout=5)

        self.assertFalse(worker.is_alive())
        self.assertIs(second, AuthorizationDecision.DENIED)
        self.assertEqual(decisions, [AuthorizationDecision.APPROVED])
        self.assertEqual(self.guard.begin_calls, 1)

    def test_composite_verifier_delegates_normal_auth_and_recovery(self):
        normal = Mock()
        normal.verify_resume.return_value = AuthorizationDecision.APPROVED
        normal.confirm_disengage.return_value = AuthorizationDecision.DENIED
        composite = CompositeHumanAuthorizationVerifier(
            normal_authorization=normal,
            recovery_authorization=self.verifier,
        )
        current = snapshot()
        self.assertIs(
            composite.verify_resume(current, recovery_required=True),
            AuthorizationDecision.APPROVED,
        )
        self.assertIs(
            composite.confirm_disengage(current, request_id="disengage-1"),
            AuthorizationDecision.DENIED,
        )
        self.assertIs(
            composite.verify_disengaged_recovery(
                current, master_password=PASSWORD
            ),
            AuthorizationDecision.APPROVED,
        )
        normal.verify_resume.assert_called_once_with(
            current, recovery_required=True
        )
        normal.confirm_disengage.assert_called_once_with(
            current, request_id="disengage-1"
        )


if __name__ == "__main__":
    unittest.main()
