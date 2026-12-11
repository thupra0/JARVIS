import threading
import unittest
from unittest.mock import patch

from guardian.contracts import AuthorizationDecision, GuardianSnapshot
from guardian.recovery_password import (
    CompositeHumanAuthorizationVerifier,
    ScryptMasterRecoveryVerifier,
    ScryptRecoveryPassword,
)
from guardian.state import GuardianState


class MemoryCredentialStore:
    def __init__(self, record):
        self.record = record
        self.fail = False

    def load_recovery_credential(self):
        if self.fail:
            raise OSError("credential store unavailable")
        return self.record


class MemoryAttemptGuard:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.started = 0
        self.successes = 0
        self.fail = False

    def begin_attempt(self):
        self.started += 1
        if self.fail:
            raise OSError("attempt guard unavailable")
        return self.allowed

    def record_success(self):
        if self.fail:
            raise OSError("attempt guard unavailable")
        self.successes += 1


def snapshot(state=GuardianState.DISENGAGED):
    return GuardianSnapshot(
        state=state,
        epoch=50,
        revision=20,
        runtime_id="runtime-recovery-test",
        action_gate_open=False,
        startup_recovery_required=True,
        interrupted_shutdown=False,
        queued_request_ids=(),
    )


class NormalAuthorization:
    def __init__(self):
        self.resume_calls = 0
        self.disengage_calls = 0

    def verify_resume(self, snapshot, *, recovery_required):
        self.resume_calls += 1
        return AuthorizationDecision.APPROVED

    def confirm_disengage(self, snapshot, *, request_id):
        self.disengage_calls += 1
        return AuthorizationDecision.APPROVED


class ScryptRecoveryPasswordTests(unittest.TestCase):
    def test_record_is_salted_and_verifies(self):
        first = ScryptRecoveryPassword.create_record("correct horse battery staple")
        second = ScryptRecoveryPassword.create_record("correct horse battery staple")
        self.assertNotEqual(first, second)
        self.assertTrue(ScryptRecoveryPassword.verify("correct horse battery staple", first))
        self.assertFalse(ScryptRecoveryPassword.verify("wrong password material", first))

    def test_malformed_or_truncated_record_fails_closed(self):
        for record in ("", "plaintext", "scrypt-v1$abc$def", "scrypt-v1$" + "A" * 22 + "$" + "B" * 43):
            self.assertFalse(ScryptRecoveryPassword.verify("correct horse battery staple", record))

    def test_short_or_non_string_password_rejected_during_enrollment(self):
        for password in ("short", None, 123):
            with self.assertRaises(ValueError):
                ScryptRecoveryPassword.create_record(password)

    def test_verifier_uses_durable_attempt_guard_and_resets_on_success(self):
        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        store = MemoryCredentialStore(record)
        guard = MemoryAttemptGuard()
        verifier = ScryptMasterRecoveryVerifier(credential_store=store, attempt_guard=guard)
        self.assertIs(
            verifier.verify_disengaged_recovery(snapshot(), master_password="correct horse battery staple"),
            AuthorizationDecision.APPROVED,
        )
        self.assertEqual(guard.started, 1)
        self.assertEqual(guard.successes, 1)

    def test_wrong_password_consumes_attempt_without_success_reset(self):
        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        guard = MemoryAttemptGuard()
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore(record), attempt_guard=guard
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(snapshot(), master_password="incorrect password material"),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.started, 1)
        self.assertEqual(guard.successes, 0)

    def test_locked_out_guard_prevents_credential_store_read(self):
        store = MemoryCredentialStore("unused")
        guard = MemoryAttemptGuard(allowed=False)
        verifier = ScryptMasterRecoveryVerifier(credential_store=store, attempt_guard=guard)
        self.assertIs(
            verifier.verify_disengaged_recovery(snapshot(), master_password="correct horse battery staple"),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.started, 1)

    def test_storage_and_attempt_guard_errors_fail_closed(self):
        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        store = MemoryCredentialStore(record)
        store.fail = True
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=store, attempt_guard=MemoryAttemptGuard()
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(snapshot(), master_password="correct horse battery staple"),
            AuthorizationDecision.DENIED,
        )
        # An exceptional store failure must not strand the process-wide KDF gate.
        store.fail = False
        self.assertIs(
            verifier.verify_disengaged_recovery(
                snapshot(), master_password="correct horse battery staple"
            ),
            AuthorizationDecision.APPROVED,
        )

    def test_composite_keeps_normal_and_master_authorization_separate(self):
        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        guard = MemoryAttemptGuard()
        recovery = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore(record), attempt_guard=guard
        )
        normal = NormalAuthorization()
        verifier = CompositeHumanAuthorizationVerifier(
            normal_authorization=normal, recovery_authorization=recovery
        )
        self.assertIs(
            verifier.verify_resume(snapshot(GuardianState.FROZEN), recovery_required=True),
            AuthorizationDecision.APPROVED,
        )
        self.assertIs(
            verifier.confirm_disengage(snapshot(GuardianState.RUNNING), request_id="shutdown"),
            AuthorizationDecision.APPROVED,
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(
                snapshot(), master_password="correct horse battery staple"
            ),
            AuthorizationDecision.APPROVED,
        )
        self.assertEqual(normal.resume_calls, 1)
        self.assertEqual(normal.disengage_calls, 1)
        self.assertEqual(guard.started, 1)

    def test_attempt_guard_requires_exact_true(self):
        class TruthyGuard(MemoryAttemptGuard):
            def begin_attempt(self):
                self.started += 1
                return 1

        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore(record),
            attempt_guard=TruthyGuard(),
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(
                snapshot(), master_password="correct horse battery staple"
            ),
            AuthorizationDecision.DENIED,
        )

    def test_success_reset_failure_fails_closed(self):
        class BrokenSuccessGuard(MemoryAttemptGuard):
            def record_success(self):
                raise OSError("durable lockout reset failed")

        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore(record),
            attempt_guard=BrokenSuccessGuard(),
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(
                snapshot(), master_password="correct horse battery staple"
            ),
            AuthorizationDecision.DENIED,
        )

    def test_memory_hard_verification_is_serialized_process_wide(self):
        guard = MemoryAttemptGuard()
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore("test-record"),
            attempt_guard=guard,
        )
        second_guard = MemoryAttemptGuard()
        second_verifier = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore("test-record"),
            attempt_guard=second_guard,
        )
        entered = threading.Event()
        release = threading.Event()
        first_result = []

        def slow_verify(_password, _record):
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test release was not signalled")
            return True

        with patch.object(ScryptRecoveryPassword, "verify", side_effect=slow_verify):
            worker = threading.Thread(
                target=lambda: first_result.append(
                    verifier.verify_disengaged_recovery(
                        snapshot(), master_password="correct horse battery staple"
                    )
                )
            )
            worker.start()
            self.assertTrue(entered.wait(5))
            try:
                second_result = second_verifier.verify_disengaged_recovery(
                    snapshot(), master_password="another correct password material"
                )
                self.assertIs(second_result, AuthorizationDecision.DENIED)
                self.assertEqual(guard.started, 1)
                self.assertEqual(second_guard.started, 0)
            finally:
                release.set()
            worker.join(5)
            self.assertFalse(worker.is_alive())

        self.assertEqual(first_result, [AuthorizationDecision.APPROVED])
        self.assertEqual(guard.started, 1)
        self.assertEqual(guard.successes, 1)

    def test_verifier_refuses_non_disengaged_state(self):
        record = ScryptRecoveryPassword.create_record("correct horse battery staple")
        guard = MemoryAttemptGuard()
        verifier = ScryptMasterRecoveryVerifier(
            credential_store=MemoryCredentialStore(record), attempt_guard=guard
        )
        self.assertIs(
            verifier.verify_disengaged_recovery(
                snapshot(GuardianState.FROZEN), master_password="correct horse battery staple"
            ),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.started, 0)


if __name__ == "__main__":
    unittest.main()
