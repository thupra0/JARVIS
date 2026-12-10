"""Pure Core task-graph validation.

This module validates planner output only. It has no IPC, Guardian authority,
filesystem, process, browser or execution capability. Guardian must independently
validate every operation before authorizing an Executor side effect.
"""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
import re
from typing import Iterable


_NODE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$")
_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")


class TaskGraphValidationError(ValueError):
    """Stable, non-sensitive validation failure for untrusted planner output."""

    def __init__(self, code: str) -> None:
        if not isinstance(code, str) or not re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", code):
            raise ValueError("invalid validation error code")
        self.code = code
        super().__init__(code)


@dataclass(frozen=True, slots=True)
class TaskNode:
    """One proposed operation; it is metadata, never an executable command."""

    node_id: str
    operation_id: str
    purpose: str
    depends_on: tuple[str, ...] = ()
    timeout_ms: int = 30_000
    max_output_bytes: int = 65_536


@dataclass(frozen=True, slots=True)
class TaskGraph:
    """A bounded directed acyclic graph proposed by Core or an AI planner."""

    task_id: str
    nodes: tuple[TaskNode, ...]


@dataclass(frozen=True, slots=True)
class TaskGraphLimits:
    max_nodes: int = 32
    max_edges: int = 128
    max_dependencies_per_node: int = 8
    max_timeout_ms: int = 600_000
    max_output_bytes: int = 4_194_304
    max_total_output_bytes: int = 8_388_608


@dataclass(frozen=True, slots=True)
class ValidatedTaskGraph:
    """Structural validation result; not Guardian approval or execution authority."""

    task_id: str
    nodes: tuple[TaskNode, ...]
    topological_order: tuple[str, ...]
    total_output_budget: int


DEFAULT_LIMITS = TaskGraphLimits()


def _require_exact_int(value: object, minimum: int, maximum: int, code: str) -> None:
    if type(value) is not int or not minimum <= value <= maximum:
        raise TaskGraphValidationError(code)


def validate_task_graph(
    graph: TaskGraph,
    *,
    registered_operation_ids: Iterable[str],
    limits: TaskGraphLimits = DEFAULT_LIMITS,
) -> ValidatedTaskGraph:
    """Validate shape, registry membership, budgets and acyclic dependencies.

    The registry is an explicit caller-supplied snapshot. An empty registry
    denies every operation. This check is for Core planner hygiene only:
    Guardian must apply its own authoritative registry and policy.
    """
    if not isinstance(graph, TaskGraph):
        raise TaskGraphValidationError("INVALID_GRAPH_TYPE")
    if not isinstance(limits, TaskGraphLimits):
        raise TaskGraphValidationError("INVALID_LIMITS_TYPE")

    for field, minimum, maximum, code in (
        (limits.max_nodes, 1, 256, "INVALID_MAX_NODES"),
        (limits.max_edges, 0, 2048, "INVALID_MAX_EDGES"),
        (limits.max_dependencies_per_node, 0, 32, "INVALID_MAX_DEPENDENCIES"),
        (limits.max_timeout_ms, 1, 3_600_000, "INVALID_MAX_TIMEOUT"),
        (limits.max_output_bytes, 0, 67_108_864, "INVALID_MAX_OUTPUT"),
        (limits.max_total_output_bytes, 0, 134_217_728, "INVALID_TOTAL_OUTPUT"),
    ):
        _require_exact_int(field, minimum, maximum, code)

    if not isinstance(graph.task_id, str) or not _NODE_ID.fullmatch(graph.task_id):
        raise TaskGraphValidationError("INVALID_TASK_ID")
    if type(graph.nodes) is not tuple or not graph.nodes:
        raise TaskGraphValidationError("EMPTY_OR_INVALID_NODE_LIST")
    if len(graph.nodes) > limits.max_nodes:
        raise TaskGraphValidationError("NODE_LIMIT_EXCEEDED")

    if isinstance(registered_operation_ids, (str, bytes)):
        raise TaskGraphValidationError("INVALID_OPERATION_REGISTRY")
    try:
        registered = frozenset(registered_operation_ids)
    except TypeError as exc:
        raise TaskGraphValidationError("INVALID_OPERATION_REGISTRY") from exc
    if any(
        not isinstance(item, str) or not _OPERATION_ID.fullmatch(item)
        for item in registered
    ):
        raise TaskGraphValidationError("INVALID_OPERATION_REGISTRY")

    by_id: dict[str, TaskNode] = {}
    original_order: list[str] = []
    edge_count = 0
    total_output = 0

    for node in graph.nodes:
        if not isinstance(node, TaskNode):
            raise TaskGraphValidationError("INVALID_NODE_TYPE")
        if not isinstance(node.node_id, str) or not _NODE_ID.fullmatch(node.node_id):
            raise TaskGraphValidationError("INVALID_NODE_ID")
        if node.node_id in by_id:
            raise TaskGraphValidationError("DUPLICATE_NODE_ID")
        if (
            not isinstance(node.operation_id, str)
            or not _OPERATION_ID.fullmatch(node.operation_id)
        ):
            raise TaskGraphValidationError("INVALID_OPERATION_ID")
        if node.operation_id not in registered:
            raise TaskGraphValidationError("OPERATION_NOT_REGISTERED")
        if (
            not isinstance(node.purpose, str)
            or not node.purpose.strip()
            or len(node.purpose) > 256
            or any(ord(char) < 32 and char not in "\t" for char in node.purpose)
        ):
            raise TaskGraphValidationError("INVALID_PURPOSE")
        if type(node.depends_on) is not tuple:
            raise TaskGraphValidationError("INVALID_DEPENDENCY_LIST")
        if len(node.depends_on) > limits.max_dependencies_per_node:
            raise TaskGraphValidationError("DEPENDENCY_LIMIT_EXCEEDED")
        if any(not isinstance(dep, str) or not _NODE_ID.fullmatch(dep) for dep in node.depends_on):
            raise TaskGraphValidationError("INVALID_DEPENDENCY_ID")
        if len(set(node.depends_on)) != len(node.depends_on):
            raise TaskGraphValidationError("DUPLICATE_DEPENDENCY")
        if node.node_id in node.depends_on:
            raise TaskGraphValidationError("SELF_DEPENDENCY")
        _require_exact_int(node.timeout_ms, 1, limits.max_timeout_ms, "TIMEOUT_OUT_OF_RANGE")
        _require_exact_int(
            node.max_output_bytes, 0, limits.max_output_bytes, "OUTPUT_LIMIT_OUT_OF_RANGE"
        )
        total_output += node.max_output_bytes
        if total_output > limits.max_total_output_bytes:
            raise TaskGraphValidationError("TOTAL_OUTPUT_LIMIT_EXCEEDED")
        edge_count += len(node.depends_on)
        by_id[node.node_id] = node
        original_order.append(node.node_id)

    if edge_count > limits.max_edges:
        raise TaskGraphValidationError("EDGE_LIMIT_EXCEEDED")

    for node in graph.nodes:
        if any(dep not in by_id for dep in node.depends_on):
            raise TaskGraphValidationError("UNKNOWN_DEPENDENCY")

    # Stable Kahn topological sort. The original node order breaks ties so
    # identical planner output always produces the same validated ordering.
    indegree = {node_id: len(by_id[node_id].depends_on) for node_id in original_order}
    dependents: dict[str, list[str]] = {node_id: [] for node_id in original_order}
    for node_id in original_order:
        for dependency in by_id[node_id].depends_on:
            dependents[dependency].append(node_id)

    ready = deque(node_id for node_id in original_order if indegree[node_id] == 0)
    ordered: list[str] = []
    while ready:
        current = ready.popleft()
        ordered.append(current)
        for dependent in dependents[current]:
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                ready.append(dependent)

    if len(ordered) != len(original_order):
        raise TaskGraphValidationError("DEPENDENCY_CYCLE")

    return ValidatedTaskGraph(
        task_id=graph.task_id,
        nodes=tuple(by_id[node_id] for node_id in ordered),
        topological_order=tuple(ordered),
        total_output_budget=total_output,
    )
