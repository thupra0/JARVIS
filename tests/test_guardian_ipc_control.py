"""Tests for the transport-neutral Guardian emergency-control contract."""
import unittest

from guardian.ipc_control import (
    GuardianControlMessage,
    GuardianControlRejected,
    GuardianControlType,
    make_freeze_message,
    make_guardian_control_ack,
    make_resume_message,
    make_shutdown_message,
    parse_guardian_control_message,
    validate_guardian_control_ack,
)


class GuardianIpcControlContractTests(unittest.TestCase):
    def test_freeze_round_trip_is_strict_and_runtime_epoch_bound(self):
        request = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=7
        )
        parsed = parse_guardian_control_message(request.to_wire())
        self.assertEqual(parsed, request)
        self.assertEqual(parsed.message_type, GuardianControlType.FREEZE)
        self.assertEqual(parsed.epoch, 7)

    def test_resume_requires_immediately_preceding_frozen_epoch(self):
        request = make_resume_message(
            request_id="resume-1",
            runtime_id="runtime-1",
            epoch=8,
            prior_frozen_epoch=7,
        )
        self.assertEqual(request.body["prior_frozen_epoch"], 7)
        with self.assertRaisesRegex(GuardianControlRejected, "RESUME_EPOCH_MISMATCH"):
            make_resume_message(
                request_id="resume-2",
                runtime_id="runtime-1",
                epoch=9,
                prior_frozen_epoch=7,
            )

    def test_shutdown_ack_is_correlated_but_not_termination_evidence(self):
        request = make_shutdown_message(
            request_id="shutdown-1", runtime_id="runtime-1", epoch=9
        )
        ack = make_guardian_control_ack(
            request, accepted=True, reason_code="ACKNOWLEDGED"
        )
        validate_guardian_control_ack(request, ack)
        self.assertEqual(ack.message_type, GuardianControlType.SHUTDOWN_ACK)
        # The contract intentionally carries no claim that processes stopped.

    def test_rejects_unknown_or_extra_envelope_fields(self):
        request = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=1
        )
        wire = request.to_wire()
        wire["extra"] = True
        with self.assertRaisesRegex(GuardianControlRejected, "ENVELOPE_SCHEMA_MISMATCH"):
            parse_guardian_control_message(wire)

    def test_rejects_unknown_message_type(self):
        wire = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=1
        ).to_wire()
        wire["message_type"] = "CONTROL_FORCE_RUN"
        with self.assertRaisesRegex(GuardianControlRejected, "UNKNOWN_MESSAGE_TYPE"):
            parse_guardian_control_message(wire)

    def test_rejects_missing_runtime_binding(self):
        wire = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=1
        ).to_wire()
        del wire["body"]["runtime_id"]
        with self.assertRaisesRegex(GuardianControlRejected, "CONTROL_BINDING_MISSING"):
            parse_guardian_control_message(wire)

    def test_rejects_boolean_epoch_and_boolean_ack_values(self):
        with self.assertRaisesRegex(GuardianControlRejected, "INVALID_EPOCH"):
            make_freeze_message(
                request_id="freeze-1", runtime_id="runtime-1", epoch=True
            )
        request = make_freeze_message(
            request_id="freeze-2", runtime_id="runtime-1", epoch=1
        )
        with self.assertRaisesRegex(GuardianControlRejected, "ACK_ACCEPTED_MUST_BE_BOOL"):
            make_guardian_control_ack(
                request, accepted=1, reason_code="ACKNOWLEDGED"
            )

    def test_rejects_ack_for_another_request_or_epoch(self):
        request = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=3
        )
        wrong = GuardianControlMessage(
            GuardianControlType.FREEZE_ACK,
            "freeze-2",
            "runtime-1",
            3,
            {"accepted": True, "reason_code": "ACKNOWLEDGED"},
        )
        with self.assertRaisesRegex(GuardianControlRejected, "ACK_CORRELATION_MISMATCH"):
            validate_guardian_control_ack(request, wrong)

    def test_rejects_wrong_ack_type(self):
        request = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=3
        )
        wrong = GuardianControlMessage(
            GuardianControlType.RESUME_ACK,
            "freeze-1",
            "runtime-1",
            3,
            {"accepted": True, "reason_code": "ACKNOWLEDGED"},
        )
        with self.assertRaisesRegex(GuardianControlRejected, "ACK_TYPE_MISMATCH"):
            validate_guardian_control_ack(request, wrong)

    def test_rejected_peer_ack_fails_closed(self):
        request = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=3
        )
        denied = make_guardian_control_ack(
            request, accepted=False, reason_code="PEER_GATE_FAILED"
        )
        with self.assertRaisesRegex(GuardianControlRejected, "PEER_GATE_FAILED"):
            validate_guardian_control_ack(request, denied)

    def test_control_messages_are_immutable_after_construction(self):
        body = {}
        request = GuardianControlMessage(
            GuardianControlType.FREEZE, "freeze-1", "runtime-1", 1, body
        )
        body["unexpected"] = True
        self.assertEqual(dict(request.body), {})
        wire = request.to_wire()
        wire["body"]["epoch"] = 99
        self.assertEqual(request.epoch, 1)

    def test_ack_reason_cannot_contradict_acceptance(self):
        request = make_freeze_message(
            request_id="freeze-1", runtime_id="runtime-1", epoch=1
        )
        with self.assertRaisesRegex(GuardianControlRejected, "ACK_REASON_CONTRADICTION"):
            make_guardian_control_ack(
                request, accepted=True, reason_code="PEER_GATE_FAILED"
            )


if __name__ == "__main__":
    unittest.main()
