import unittest

from guardian.state import GuardianState
from guardian.transitions import ALLOWED_TRANSITIONS, is_transition_allowed


class GuardianTransitionTests(unittest.TestCase):
    def test_running_to_frozen_is_immediate(self):
        self.assertTrue(
            is_transition_allowed(GuardianState.RUNNING, GuardianState.FROZEN)
        )

    def test_frozen_resume_requires_human_authorization(self):
        self.assertFalse(
            is_transition_allowed(GuardianState.FROZEN, GuardianState.RUNNING)
        )
        self.assertTrue(
            is_transition_allowed(
                GuardianState.FROZEN,
                GuardianState.RUNNING,
                human_authorized=True,
            )
        )

    def test_disengage_requires_confirmation_from_running_or_frozen(self):
        for source in (GuardianState.RUNNING, GuardianState.FROZEN):
            with self.subTest(source=source):
                self.assertFalse(
                    is_transition_allowed(source, GuardianState.DISENGAGING)
                )
                self.assertTrue(
                    is_transition_allowed(
                        source,
                        GuardianState.DISENGAGING,
                        disengage_confirmed=True,
                    )
                )

    def test_disengaging_cannot_recover_or_return_to_frozen(self):
        self.assertFalse(
            is_transition_allowed(
                GuardianState.DISENGAGING,
                GuardianState.RUNNING,
                human_authorized=True,
            )
        )
        self.assertFalse(
            is_transition_allowed(GuardianState.DISENGAGING, GuardianState.FROZEN)
        )

    def test_disengaged_requires_verified_shutdown(self):
        self.assertFalse(
            is_transition_allowed(
                GuardianState.DISENGAGING, GuardianState.DISENGAGED
            )
        )
        self.assertTrue(
            is_transition_allowed(
                GuardianState.DISENGAGING,
                GuardianState.DISENGAGED,
                shutdown_verified=True,
            )
        )

    def test_disengaged_is_terminal(self):
        for target in GuardianState:
            with self.subTest(target=target):
                self.assertFalse(
                    is_transition_allowed(GuardianState.DISENGAGED, target)
                )

    def test_default_guarded_transition_matrix(self):
        expected_default_allowed = {
            (GuardianState.RUNNING, GuardianState.FROZEN),
        }
        for current in GuardianState:
            for next_state in GuardianState:
                with self.subTest(current=current, next_state=next_state):
                    self.assertEqual(
                        is_transition_allowed(current, next_state),
                        (current, next_state) in expected_default_allowed,
                    )

    def test_transition_table_is_immutable(self):
        with self.assertRaises(TypeError):
            ALLOWED_TRANSITIONS[GuardianState.DISENGAGED] = frozenset(
                {GuardianState.RUNNING}
            )
        with self.assertRaises(AttributeError):
            ALLOWED_TRANSITIONS[GuardianState.RUNNING].add(GuardianState.DISENGAGED)

    def test_invalid_state_types_raise_type_error(self):
        invalid_values = ("RUNNING", None, 1, [], {})
        for value in invalid_values:
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    is_transition_allowed(value, GuardianState.FROZEN)
                with self.assertRaises(TypeError):
                    is_transition_allowed(GuardianState.RUNNING, value)

    def test_guard_arguments_require_exact_booleans(self):
        invalid_values = (1, 0, "yes", "no", [], {}, None, object())
        guard_names = (
            "human_authorized",
            "disengage_confirmed",
            "shutdown_verified",
        )
        for guard_name in guard_names:
            for value in invalid_values:
                with self.subTest(guard=guard_name, value=value):
                    with self.assertRaises(TypeError):
                        is_transition_allowed(
                            GuardianState.RUNNING,
                            GuardianState.FROZEN,
                            **{guard_name: value},
                        )

    def test_guards_cannot_substitute_for_each_other(self):
        # A valid-looking value for a different guard must not authorize
        # the transition whose own condition has not been established.
        self.assertFalse(
            is_transition_allowed(
                GuardianState.FROZEN,
                GuardianState.RUNNING,
                disengage_confirmed=True,
                shutdown_verified=True,
            )
        )
        self.assertFalse(
            is_transition_allowed(
                GuardianState.RUNNING,
                GuardianState.DISENGAGING,
                human_authorized=True,
                shutdown_verified=True,
            )
        )
        self.assertFalse(
            is_transition_allowed(
                GuardianState.DISENGAGING,
                GuardianState.DISENGAGED,
                human_authorized=True,
                disengage_confirmed=True,
            )
        )

    def test_illegal_transitions_remain_denied_with_all_guards_true(self):
        for current in GuardianState:
            for target in GuardianState:
                if target in ALLOWED_TRANSITIONS[current]:
                    continue
                with self.subTest(current=current, target=target):
                    self.assertFalse(
                        is_transition_allowed(
                            current,
                            target,
                            human_authorized=True,
                            disengage_confirmed=True,
                            shutdown_verified=True,
                        )
                    )

    def test_exhaustive_guard_combinations_match_transition_policy(self):
        # Exercise every state pair against all eight combinations of the
        # three Boolean guards. The expected policy is explicit and does not
        # derive its answer from ALLOWED_TRANSITIONS.
        always_allowed = {
            (GuardianState.RUNNING, GuardianState.FROZEN),
        }
        required_guard = {
            (GuardianState.RUNNING, GuardianState.DISENGAGING): "disengage_confirmed",
            (GuardianState.FROZEN, GuardianState.RUNNING): "human_authorized",
            (GuardianState.FROZEN, GuardianState.DISENGAGING): "disengage_confirmed",
            (GuardianState.DISENGAGING, GuardianState.DISENGAGED): "shutdown_verified",
        }
        guard_names = (
            "human_authorized",
            "disengage_confirmed",
            "shutdown_verified",
        )

        for current in GuardianState:
            for target in GuardianState:
                pair = (current, target)
                for mask in range(8):
                    guards = {
                        name: bool(mask & (1 << index))
                        for index, name in enumerate(guard_names)
                    }
                    with self.subTest(
                        current=current, target=target, guards=guards
                    ):
                        if pair in always_allowed:
                            expected = True
                        elif pair in required_guard:
                            expected = guards[required_guard[pair]]
                        else:
                            expected = False

                        self.assertEqual(
                            is_transition_allowed(current, target, **guards),
                            expected,
                        )

    def test_removed_recovery_guard_is_not_accepted(self):
        with self.assertRaises(TypeError):
            is_transition_allowed(
                GuardianState.DISENGAGING,
                GuardianState.RUNNING,
                recovery_authorized=True,
            )

    def test_enum_values_are_explicit_and_order_independent(self):
        self.assertEqual(GuardianState.RUNNING.value, "RUNNING")
        self.assertEqual(GuardianState.FROZEN.value, "FROZEN")
        self.assertEqual(GuardianState.DISENGAGING.value, "DISENGAGING")
        self.assertEqual(GuardianState.DISENGAGED.value, "DISENGAGED")


    def test_transition_table_covers_every_state_and_only_state_targets(self):
        self.assertEqual(set(ALLOWED_TRANSITIONS), set(GuardianState))
        for source, targets in ALLOWED_TRANSITIONS.items():
            with self.subTest(source=source):
                self.assertIsInstance(source, GuardianState)
                self.assertIsInstance(targets, frozenset)
                self.assertTrue(
                    all(isinstance(target, GuardianState) for target in targets)
                )

    def test_invalid_guards_are_rejected_even_for_disallowed_transitions(self):
        # Input validation must not be skipped just because the state edge
        # would ultimately be denied.
        invalid_values = (0, 1, "true", None, [], {}, object())
        for guard_name in (
            "human_authorized",
            "disengage_confirmed",
            "shutdown_verified",
        ):
            for value in invalid_values:
                with self.subTest(guard=guard_name, value=value):
                    with self.assertRaises(TypeError):
                        is_transition_allowed(
                            GuardianState.DISENGAGED,
                            GuardianState.RUNNING,
                            **{guard_name: value},
                        )


if __name__ == "__main__":
    unittest.main()
