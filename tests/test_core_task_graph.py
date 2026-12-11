from __future__ import annotations

import unittest

from core.task_graph import (
    DEFAULT_LIMITS,
    TaskGraph,
    TaskGraphLimits,
    TaskGraphValidationError,
    TaskNode,
    validate_task_graph,
)


REGISTERED = frozenset({"file.read", "file.create", "process.inspect", "browser.navigate"})


def node(node_id: str, *, operation: str = "file.read", depends: tuple[str, ...] = (),
         timeout: int = 30_000, output: int = 1024, purpose: str = "Read a test fixture") -> TaskNode:
    return TaskNode(node_id, operation, purpose, depends, timeout, output)


class TaskGraphValidationTests(unittest.TestCase):
    def assert_code(self, code: str, graph, **kwargs) -> None:
        registry = kwargs.pop("registered_operation_ids", REGISTERED)
        with self.assertRaises(TaskGraphValidationError) as caught:
            validate_task_graph(graph, registered_operation_ids=registry, **kwargs)
        self.assertEqual(caught.exception.code, code)

    def test_valid_single_node(self):
        result = validate_task_graph(
            TaskGraph("task-1", (node("read-1"),)),
            registered_operation_ids=REGISTERED,
        )
        self.assertEqual(result.topological_order, ("read-1",))
        self.assertEqual(result.total_output_budget, 1024)

    def test_valid_dependency_graph_returns_stable_topological_order(self):
        graph = TaskGraph(
            "task-2",
            (
                node("final", depends=("middle",)),
                node("independent"),
                node("middle", depends=("first",)),
                node("first"),
            ),
        )
        result = validate_task_graph(graph, registered_operation_ids=REGISTERED)
        self.assertEqual(result.topological_order, ("independent", "first", "middle", "final"))

    def test_empty_registry_denies_every_operation(self):
        self.assert_code(
            "OPERATION_NOT_REGISTERED",
            TaskGraph("task", (node("a"),)),
            registered_operation_ids=frozenset(),
        )

    def test_unknown_operation_rejected(self):
        self.assert_code(
            "OPERATION_NOT_REGISTERED",
            TaskGraph("task", (node("a", operation="shell.execute"),)),
        )

    def test_invalid_operation_registry_rejected(self):
        self.assert_code(
            "INVALID_OPERATION_REGISTRY",
            TaskGraph("task", (node("a"),)),
            registered_operation_ids=("not an operation",),
        )

    def test_invalid_graph_type_rejected(self):
        self.assert_code("INVALID_GRAPH_TYPE", object())

    def test_empty_graph_rejected(self):
        self.assert_code("EMPTY_OR_INVALID_NODE_LIST", TaskGraph("task", ()))

    def test_mutable_node_collection_rejected(self):
        self.assert_code(
            "EMPTY_OR_INVALID_NODE_LIST",
            TaskGraph("task", [node("a")]),
        )

    def test_node_count_limit_enforced(self):
        limits = TaskGraphLimits(max_nodes=1)
        self.assert_code(
            "NODE_LIMIT_EXCEEDED",
            TaskGraph("task", (node("a"), node("b"))),
            limits=limits,
        )

    def test_duplicate_node_id_rejected(self):
        self.assert_code(
            "DUPLICATE_NODE_ID",
            TaskGraph("task", (node("same"), node("same"))),
        )

    def test_invalid_task_and_node_ids_rejected(self):
        self.assert_code("INVALID_TASK_ID", TaskGraph("../bad", (node("a"),)))
        self.assert_code("INVALID_NODE_ID", TaskGraph("task", (node("../bad"),)))

    def test_unknown_dependency_rejected(self):
        self.assert_code(
            "UNKNOWN_DEPENDENCY",
            TaskGraph("task", (node("a", depends=("missing",)),)),
        )

    def test_self_dependency_rejected(self):
        self.assert_code(
            "SELF_DEPENDENCY",
            TaskGraph("task", (node("a", depends=("a",)),)),
        )

    def test_duplicate_dependency_rejected(self):
        self.assert_code(
            "DUPLICATE_DEPENDENCY",
            TaskGraph("task", (node("a"), node("b", depends=("a", "a")))),
        )

    def test_cycle_rejected(self):
        self.assert_code(
            "DEPENDENCY_CYCLE",
            TaskGraph("task", (node("a", depends=("b",)), node("b", depends=("a",)))),
        )

    def test_dependency_count_and_edge_limits_enforced(self):
        limits = TaskGraphLimits(max_dependencies_per_node=1, max_edges=1)
        graph = TaskGraph(
            "task",
            (node("a"), node("b"), node("c", depends=("a", "b"))),
        )
        self.assert_code("DEPENDENCY_LIMIT_EXCEEDED", graph, limits=limits)

        limits = TaskGraphLimits(max_dependencies_per_node=2, max_edges=1)
        self.assert_code("EDGE_LIMIT_EXCEEDED", graph, limits=limits)

    def test_invalid_dependency_collection_rejected(self):
        graph = TaskGraph("task", (TaskNode("a", "file.read", "Read", ["b"]), node("b")))
        self.assert_code("INVALID_DEPENDENCY_LIST", graph)

    def test_invalid_purpose_rejected(self):
        for purpose in (
            "", "   ", "line\nbreak", "\x7f", "\u202e", "\ud800", "x" * 257
        ):
            with self.subTest(purpose=purpose[:20]):
                self.assert_code(
                    "INVALID_PURPOSE",
                    TaskGraph("task", (node("a", purpose=purpose),)),
                )

    def test_timeout_must_be_exact_bounded_integer(self):
        for timeout in (0, -1, True, 600_001, 1.5):
            with self.subTest(timeout=timeout):
                self.assert_code(
                    "TIMEOUT_OUT_OF_RANGE",
                    TaskGraph("task", (node("a", timeout=timeout),)),
                )

    def test_output_must_be_exact_bounded_integer(self):
        for output in (-1, True, 4_194_305, 1.5):
            with self.subTest(output=output):
                self.assert_code(
                    "OUTPUT_LIMIT_OUT_OF_RANGE",
                    TaskGraph("task", (node("a", output=output),)),
                )

    def test_total_output_budget_enforced(self):
        limits = TaskGraphLimits(max_total_output_bytes=100)
        graph = TaskGraph("task", (node("a", output=60), node("b", output=41)))
        self.assert_code("TOTAL_OUTPUT_LIMIT_EXCEEDED", graph, limits=limits)

    def test_boolean_limits_rejected(self):
        limits = TaskGraphLimits(max_nodes=True)
        self.assert_code(
            "INVALID_MAX_NODES",
            TaskGraph("task", (node("a"),)),
            limits=limits,
        )

    def test_invalid_node_type_rejected(self):
        self.assert_code("INVALID_NODE_TYPE", TaskGraph("task", (object(),)))

    def test_limits_type_rejected(self):
        self.assert_code(
            "INVALID_LIMITS_TYPE",
            TaskGraph("task", (node("a"),)),
            limits=object(),
        )

    def test_hostile_dataclass_subclasses_are_rejected_before_field_access(self):
        class HostileGraph(TaskGraph):
            def __getattribute__(self, name):
                if name == "task_id":
                    raise AssertionError("hostile graph attribute access executed")
                return super().__getattribute__(name)

        class HostileNode(TaskNode):
            def __getattribute__(self, name):
                if name == "node_id":
                    raise AssertionError("hostile node attribute access executed")
                return super().__getattribute__(name)

        class HostileLimits(TaskGraphLimits):
            def __getattribute__(self, name):
                if name == "max_nodes":
                    raise AssertionError("hostile limits attribute access executed")
                return super().__getattribute__(name)

        hostile_graph = HostileGraph("task", (node("a"),))
        self.assert_code("INVALID_GRAPH_TYPE", hostile_graph)
        hostile_node_graph = TaskGraph(
            "task", (HostileNode("a", "file.read", "Read"),)
        )
        self.assert_code("INVALID_NODE_TYPE", hostile_node_graph)
        self.assert_code(
            "INVALID_LIMITS_TYPE",
            TaskGraph("task", (node("a"),)),
            limits=HostileLimits(),
        )

    def test_registry_requires_immutable_builtin_snapshot(self):
        graph = TaskGraph("task", (node("a"),))
        for registry in (["file.read"], {"file.read"}):
            with self.subTest(registry_type=type(registry).__name__):
                self.assert_code(
                    "INVALID_OPERATION_REGISTRY",
                    graph,
                    registered_operation_ids=registry,
                )

    def test_registry_rejects_custom_iterators_without_executing_them(self):
        class HostileRegistry:
            def __iter__(self):
                raise AssertionError("caller-defined registry iterator executed")

        self.assert_code(
            "INVALID_OPERATION_REGISTRY",
            TaskGraph("task", (node("a"),)),
            registered_operation_ids=HostileRegistry(),
        )

    def test_registry_and_text_fields_require_exact_strings(self):
        class HostileString(str):
            def strip(self):
                raise AssertionError("caller-defined string method executed")

        graph = TaskGraph(
            "task",
            (node("a", purpose=HostileString("Read a test fixture")),),
        )
        self.assert_code("INVALID_PURPOSE", graph)
        self.assert_code(
            "INVALID_OPERATION_REGISTRY",
            TaskGraph("task", (node("a"),)),
            registered_operation_ids=(HostileString("file.read"),),
        )

    def test_graph_validation_does_not_execute_or_mutate(self):
        graph = TaskGraph("task", (node("a"), node("b", depends=("a",))))
        original = graph.nodes
        result = validate_task_graph(graph, registered_operation_ids=REGISTERED)
        self.assertIs(graph.nodes, original)
        self.assertEqual(result.nodes, (original[0], original[1]))
        self.assertFalse(hasattr(result, "execute"))

    def test_total_output_budget_at_limit_is_accepted(self):
        limits = TaskGraphLimits(max_total_output_bytes=100)
        result = validate_task_graph(
            TaskGraph("task", (node("a", output=60), node("b", output=40))),
            registered_operation_ids=REGISTERED,
            limits=limits,
        )
        self.assertEqual(result.total_output_budget, 100)


if __name__ == "__main__":
    unittest.main()
