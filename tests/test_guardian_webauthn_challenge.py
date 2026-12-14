from __future__ import annotations

import threading
import unittest

from guardian.contracts import GuardianSnapshot
from guardian.state import GuardianState
from guardian.webauthn_challenge import (
    GuardianWebAuthnChallengeLedger,
    WebAuthnChallengeError,
    WebAuthnPurpose,
    WebAuthnRateLimitedError,
)


class FakeClock:
    def __init__(self, value=100.0):
        self.value = value

    def __call__(self):
        return self.value

    def advance(self, seconds):
        self.value += seconds


class FakeVerifier:
    def __init__(self, result=True, *, on_verify=None):
        self.result = result
        self.on_verify = on_verify
        self.calls = []

    def verify(
        self,
        assertion,
        *,
        challenge,
        rp_id,
        allowed_origins,
        require_user_verification,
    ):
        self.calls.append(
            {
                "assertion": assertion,
                "challenge": challenge,
                "rp_id": rp_id,
                "allowed_origins": allowed_origins,
                "require_user_verification": require_user_verification,
            }
        )
        if self.on_verify is not None:
            self.on_verify()
        return self.result


def make_snapshot(
    state=GuardianState.FROZEN,
    *,
    runtime_id="guardian-runtime-test",
    epoch=7,
    revision=12,
    action_gate_open=False,
    interrupted_shutdown=False,
):
    return GuardianSnapshot(
        state=state,
        epoch=epoch,
        revision=revision,
        runtime_id=runtime_id,
        action_gate_open=action_gate_open,
        startup_recovery_required=state is GuardianState.FROZEN,
        interrupted_shutdown=interrupted_shutdown,
        queued_request_ids=(),
    )


def make_ledger(clock=None):
    return GuardianWebAuthnChallengeLedger(
        rp_id="jarvis.example.invalid",
        allowed_origins=("https://jarvis.example.invalid",),
        clock=clock or FakeClock(),
    )


class GuardianWebAuthnChallengeTests(unittest.TestCase):
    def test_resume_challenge_binds_snapshot_and_is_consumed_once(self):
        clock = FakeClock()
        ledger = make_ledger(clock)
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume JARVIS automation from FROZEN",
        )
        verifier = FakeVerifier()
        approval = ledger.verify_and_consume(
            request.challenge,
            b"synthetic assertion",
            snapshot_provider=lambda: snapshot,
            verifier=verifier,
        )
        self.assertIsNotNone(approval)
        self.assertEqual(approval.purpose, WebAuthnPurpose.RESUME)
        self.assertEqual(approval.runtime_id, snapshot.runtime_id)
        self.assertEqual(approval.epoch, snapshot.epoch)
        self.assertEqual(approval.revision, snapshot.revision)
        self.assertEqual(approval.confirmation_digest, request.confirmation_digest)
        self.assertEqual(ledger.outstanding_count, 0)
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"synthetic assertion",
                snapshot_provider=lambda: snapshot,
                verifier=verifier,
            )
        )
        self.assertEqual(len(verifier.calls), 1)
        self.assertTrue(verifier.calls[0]["require_user_verification"])
        self.assertEqual(verifier.calls[0]["rp_id"], "jarvis.example.invalid")
        self.assertEqual(
            verifier.calls[0]["allowed_origins"],
            ("https://jarvis.example.invalid",),
        )

    def test_disengage_challenge_requires_running_open_gate_and_request_id(self):
        ledger = make_ledger()
        running = make_snapshot(
            GuardianState.RUNNING, action_gate_open=True, epoch=9, revision=22
        )
        request = ledger.issue(
            running,
            purpose=WebAuthnPurpose.DISENGAGE,
            request_id="shutdown-001",
            confirmation_summary="Disengage JARVIS and terminate supervised work",
        )
        approval = ledger.verify_and_consume(
            request.challenge,
            b"assertion",
            snapshot_provider=lambda: running,
            verifier=FakeVerifier(),
        )
        self.assertIsNotNone(approval)
        self.assertEqual(approval.purpose, WebAuthnPurpose.DISENGAGE)
        self.assertEqual(approval.request_id, "shutdown-001")

    def test_disengage_cannot_be_issued_from_frozen_or_closed_gate(self):
        ledger = make_ledger()
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                make_snapshot(),
                purpose=WebAuthnPurpose.DISENGAGE,
                request_id="shutdown-001",
                confirmation_summary="Disengage",
            )
        closed_running = make_snapshot(
            GuardianState.RUNNING, action_gate_open=False
        )
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                closed_running,
                purpose=WebAuthnPurpose.DISENGAGE,
                request_id="shutdown-001",
                confirmation_summary="Disengage",
            )

    def test_resume_cannot_be_issued_from_running_or_open_gate(self):
        ledger = make_ledger()
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                make_snapshot(GuardianState.RUNNING, action_gate_open=True),
                purpose=WebAuthnPurpose.RESUME,
                confirmation_summary="Resume",
            )

    def test_interrupted_shutdown_never_issues_resume_or_disengage_challenge(self):
        ledger = make_ledger()
        interrupted_frozen = make_snapshot(interrupted_shutdown=True)
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                interrupted_frozen,
                purpose=WebAuthnPurpose.RESUME,
                confirmation_summary="Resume",
            )
        interrupted_running = make_snapshot(
            GuardianState.RUNNING,
            action_gate_open=True,
            interrupted_shutdown=True,
        )
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                interrupted_running,
                purpose=WebAuthnPurpose.DISENGAGE,
                request_id="shutdown-001",
                confirmation_summary="Disengage",
            )

    def test_only_one_outstanding_challenge_per_purpose(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                snapshot,
                purpose=WebAuthnPurpose.RESUME,
                confirmation_summary="Resume again",
            )

    def test_expired_challenge_is_removed_without_verifier_call(self):
        clock = FakeClock()
        ledger = make_ledger(clock)
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        clock.advance(60)
        verifier = FakeVerifier()
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"assertion",
                snapshot_provider=lambda: snapshot,
                verifier=verifier,
            )
        )
        self.assertEqual(verifier.calls, [])
        self.assertEqual(ledger.outstanding_count, 0)
        self.assertFalse(ledger.is_rate_limited)

    def test_challenge_expiring_during_verification_is_not_accepted(self):
        clock = FakeClock()
        ledger = make_ledger(clock)
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        verifier = FakeVerifier(on_verify=lambda: clock.advance(61))
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"assertion",
                snapshot_provider=lambda: snapshot,
                verifier=verifier,
            )
        )
        self.assertEqual(ledger.outstanding_count, 0)
        self.assertFalse(ledger.is_rate_limited)

    def test_runtime_epoch_revision_or_state_change_invalidates_challenge(self):
        for changed in (
            make_snapshot(runtime_id="different-runtime"),
            make_snapshot(epoch=8),
            make_snapshot(revision=13),
            make_snapshot(GuardianState.RUNNING, action_gate_open=True),
        ):
            with self.subTest(snapshot=changed):
                ledger = make_ledger()
                issued = make_snapshot()
                request = ledger.issue(
                    issued,
                    purpose=WebAuthnPurpose.RESUME,
                    confirmation_summary="Resume",
                )
                verifier = FakeVerifier()
                result = ledger.verify_and_consume(
                    request.challenge,
                    b"assertion",
                    snapshot_provider=lambda changed=changed: changed,
                    verifier=verifier,
                )
                self.assertIsNone(result)
                self.assertEqual(verifier.calls, [])
                self.assertEqual(ledger.outstanding_count, 0)

    def test_state_change_during_assertion_verification_invalidates_result(self):
        ledger = make_ledger()
        before = make_snapshot()
        after = make_snapshot(epoch=before.epoch + 1)
        snapshots = iter((before, after))
        request = ledger.issue(
            before,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"assertion",
                snapshot_provider=lambda: next(snapshots),
                verifier=FakeVerifier(),
            )
        )
        self.assertEqual(ledger.outstanding_count, 0)
        self.assertFalse(ledger.is_rate_limited)

    def test_invalid_assertion_consumes_challenge_and_cannot_be_replayed(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        verifier = FakeVerifier(False)
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"invalid assertion",
                snapshot_provider=lambda: snapshot,
                verifier=verifier,
            )
        )
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"invalid assertion",
                snapshot_provider=lambda: snapshot,
                verifier=verifier,
            )
        )
        self.assertEqual(len(verifier.calls), 1)
        self.assertEqual(ledger.outstanding_count, 0)

    def test_only_exact_true_from_verifier_is_accepted(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"assertion",
                snapshot_provider=lambda: snapshot,
                verifier=FakeVerifier(1),
            )
        )

    def test_verifier_exception_fails_closed_without_counting_invalid_attempt(self):
        class BrokenVerifier:
            def verify(self, *args, **kwargs):
                raise OSError("native WebAuthn API unavailable")

        ledger = make_ledger()
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"assertion",
                snapshot_provider=lambda: snapshot,
                verifier=BrokenVerifier(),
            )
        )
        self.assertEqual(ledger.outstanding_count, 0)
        self.assertFalse(ledger.is_rate_limited)

    def test_five_invalid_assertions_trigger_sixty_second_cooldown(self):
        clock = FakeClock()
        ledger = make_ledger(clock)
        snapshot = make_snapshot()
        verifier = FakeVerifier(False)
        for index in range(5):
            request = ledger.issue(
                snapshot,
                purpose=WebAuthnPurpose.RESUME,
                confirmation_summary=f"Resume attempt {index}",
            )
            self.assertIsNone(
                ledger.verify_and_consume(
                    request.challenge,
                    b"invalid assertion",
                    snapshot_provider=lambda: snapshot,
                    verifier=verifier,
                )
            )
        self.assertTrue(ledger.is_rate_limited)
        with self.assertRaises(WebAuthnRateLimitedError):
            ledger.issue(
                snapshot,
                purpose=WebAuthnPurpose.RESUME,
                confirmation_summary="Resume while cooling down",
            )
        clock.advance(60)
        self.assertFalse(ledger.is_rate_limited)
        ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume after cooldown",
        )

    def test_cancel_and_runtime_invalidation_revoke_pending_challenges(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        first = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        self.assertTrue(ledger.cancel(first.challenge))
        self.assertFalse(ledger.cancel(first.challenge))
        second = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume again",
        )
        ledger.invalidate_all()
        self.assertEqual(ledger.outstanding_count, 0)
        self.assertIsNone(
            ledger.verify_and_consume(
                second.challenge,
                b"assertion",
                snapshot_provider=lambda: snapshot,
                verifier=FakeVerifier(),
            )
        )

    def test_verification_in_progress_cannot_be_consumed_concurrently(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        entered = threading.Event()
        release = threading.Event()
        result = []

        def block():
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test release was not signalled")

        verifier = FakeVerifier(on_verify=block)
        worker = threading.Thread(
            target=lambda: result.append(
                ledger.verify_and_consume(
                    request.challenge,
                    b"assertion",
                    snapshot_provider=lambda: snapshot,
                    verifier=verifier,
                )
            )
        )
        worker.start()
        self.assertTrue(entered.wait(5))
        try:
            self.assertIsNone(
                ledger.verify_and_consume(
                    request.challenge,
                    b"assertion",
                    snapshot_provider=lambda: snapshot,
                    verifier=FakeVerifier(),
                )
            )
        finally:
            release.set()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(len(result), 1)
        self.assertIsNotNone(result[0])

    def test_concurrent_verification_cannot_clear_a_new_cooldown(self):
        clock = FakeClock()
        ledger = make_ledger(clock)
        frozen = make_snapshot()
        running = make_snapshot(
            GuardianState.RUNNING, action_gate_open=True, epoch=8, revision=20
        )
        resume = ledger.issue(
            frozen,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        entered = threading.Event()
        release = threading.Event()
        result = []

        def block_successful_verifier():
            entered.set()
            if not release.wait(5):
                raise TimeoutError("test release was not signalled")

        worker = threading.Thread(
            target=lambda: result.append(
                ledger.verify_and_consume(
                    resume.challenge,
                    b"valid assertion",
                    snapshot_provider=lambda: frozen,
                    verifier=FakeVerifier(on_verify=block_successful_verifier),
                )
            )
        )
        worker.start()
        self.assertTrue(entered.wait(5))
        try:
            invalid = FakeVerifier(False)
            for index in range(5):
                challenge = ledger.issue(
                    running,
                    purpose=WebAuthnPurpose.DISENGAGE,
                    request_id=f"shutdown-{index}",
                    confirmation_summary=f"Disengage attempt {index}",
                )
                self.assertIsNone(
                    ledger.verify_and_consume(
                        challenge.challenge,
                        b"invalid assertion",
                        snapshot_provider=lambda: running,
                        verifier=invalid,
                    )
                )
            self.assertTrue(ledger.is_rate_limited)
        finally:
            release.set()
        worker.join(5)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result, [None])
        self.assertTrue(ledger.is_rate_limited)

    def test_confirmation_summary_digest_is_bound_to_exact_display_text(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        first = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume JARVIS automation",
        )
        ledger.cancel(first.challenge)
        second = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Disengage JARVIS automation",
        )
        self.assertNotEqual(first.confirmation_digest, second.confirmation_digest)

    def test_rejects_control_format_and_non_nfc_confirmation_text(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        for summary in ("Resume\nJARVIS", "Resume\u202eJARVIS", "Cafe\u0301"):
            with self.subTest(summary=summary):
                with self.assertRaises(ValueError):
                    ledger.issue(
                        snapshot,
                        purpose=WebAuthnPurpose.RESUME,
                        confirmation_summary=summary,
                    )

    def test_rejects_malformed_assertion_and_request_identifiers(self):
        ledger = make_ledger()
        snapshot = make_snapshot()
        request = ledger.issue(
            snapshot,
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        self.assertIsNone(
            ledger.verify_and_consume(
                request.challenge,
                b"x" * (64 * 1024 + 1),
                snapshot_provider=lambda: snapshot,
                verifier=FakeVerifier(),
            )
        )
        running = make_snapshot(GuardianState.RUNNING, action_gate_open=True)
        for request_id in ("", "bad request id", "x" * 129, None):
            with self.subTest(request_id=request_id):
                with self.assertRaises(ValueError):
                    ledger.issue(
                        running,
                        purpose=WebAuthnPurpose.DISENGAGE,
                        request_id=request_id,
                        confirmation_summary="Disengage",
                    )

    def test_monotonic_clock_rollback_fails_closed(self):
        clock = FakeClock()
        ledger = make_ledger(clock)
        ledger.issue(
            make_snapshot(),
            purpose=WebAuthnPurpose.RESUME,
            confirmation_summary="Resume",
        )
        clock.value -= 1
        with self.assertRaises(WebAuthnChallengeError):
            ledger.issue(
                make_snapshot(),
                purpose=WebAuthnPurpose.RESUME,
                confirmation_summary="Resume again",
            )


if __name__ == "__main__":
    unittest.main()
