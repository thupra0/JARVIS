"""U+2028 and U+2029 start a new line, so plain-text filters must reject them."""
from __future__ import annotations

import unittest

from core.task_graph import TaskGraph, TaskGraphValidationError, TaskNode, validate_task_graph
from guardian.action_canonical import GuardianCanonicalizationRejected, guardian_action_digest
from guardian.windows_path_policy import validate_windows_path_syntax
from tests import test_guardian_action_canonical as canonical_fixtures


SEPARATORS = ("\u2028", "\u2029")


class LineSeparatorRejectionTests(unittest.TestCase):
    def test_task_purpose(self):
        for separator in SEPARATORS:
            graph = TaskGraph("task", (TaskNode(
                "a", "file.read", f"Read{separator}APPROVED", (), 1000, 10
            ),))
            with self.assertRaises(TaskGraphValidationError):
                validate_task_graph(graph, registered_operation_ids=("file.read",))

    def test_guardian_action_string_parameter(self):
        for separator in SEPARATORS:
            description = canonical_fixtures.guardian_description(
                parameters=(("label", f"a{separator}b"), ("count", 3), ("enabled", True))
            )
            with self.assertRaises(GuardianCanonicalizationRejected):
                guardian_action_digest(description)

    def test_executor_string_parameter(self):
        for separator in SEPARATORS:
            proposal = canonical_fixtures.OperationProposal(
                "fixture.inspect", 2,
                {"label": f"a{separator}b", "count": 3, "enabled": True},
                1000, 512,
            )
            with self.assertRaises(ValueError):
                canonical_fixtures.registry().validate(proposal)

    def test_windows_path(self):
        for separator in SEPARATORS:
            with self.assertRaises(ValueError):
                validate_windows_path_syntax(
                    f"C:\\JARVIS\\a{separator}b.exe", purpose="executable"
                )


if __name__ == "__main__":
    unittest.main()
