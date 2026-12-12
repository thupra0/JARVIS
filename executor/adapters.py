"""Static operation-to-handler bindings for the Executor reference dispatcher.

No dynamic imports, process creation, I/O or side effects occur here. This is
wiring validation, not a sandbox, Guardian authorization or OS isolation.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from types import MappingProxyType
from typing import TYPE_CHECKING, Callable, Mapping

from .registry import DEFAULT_OPERATION_REGISTRY, OperationRegistry

if TYPE_CHECKING:
    from .dispatcher import ExecutionContext


_OPERATION_ID = re.compile(r"^[a-z][a-z0-9_.:-]{0,63}$")
AdapterHandler = Callable[["ExecutionContext", Mapping[str, str | int | bool]], bytes]


@dataclass(frozen=True, slots=True)
class OperationAdapter:
    """One fixed trusted handler bound to one operation schema version."""

    operation_id: str
    schema_version: int
    handler: AdapterHandler

    def __post_init__(self) -> None:
        if type(self.operation_id) is not str or not _OPERATION_ID.fullmatch(self.operation_id):
            raise ValueError("invalid adapter operation_id")
        if type(self.schema_version) is not int or not 1 <= self.schema_version <= 65_535:
            raise ValueError("adapter schema_version must be between 1 and 65535")
        if not callable(self.handler):
            raise TypeError("adapter handler must be callable")


class OperationAdapterRegistry:
    """Complete immutable binding between one operation registry and handlers.

    Each registered operation must have exactly one adapter with the same
    schema version. Extra, duplicate and missing bindings are rejected.
    """

    def __init__(
        self,
        operation_registry: OperationRegistry,
        adapters: tuple[OperationAdapter, ...] = (),
    ) -> None:
        if type(operation_registry) is not OperationRegistry:
            raise TypeError("operation_registry must be an exact OperationRegistry")
        if type(adapters) is not tuple:
            raise TypeError("adapters must be an exact tuple")
        if any(type(adapter) is not OperationAdapter for adapter in adapters):
            raise TypeError("adapters must contain exact OperationAdapter values")

        handlers: dict[str, AdapterHandler] = {}
        for adapter in adapters:
            if adapter.operation_id in handlers:
                raise ValueError("duplicate adapter operation_id")
            spec = operation_registry.get_spec(adapter.operation_id)
            if spec is None:
                raise ValueError("adapter operation is not registered")
            if adapter.schema_version != spec.schema_version:
                raise ValueError("adapter schema_version does not match operation spec")
            handlers[adapter.operation_id] = adapter.handler

        if operation_registry.operation_ids != frozenset(handlers):
            raise ValueError("every registered operation requires exactly one adapter")

        self._operation_registry = operation_registry
        self._handlers = MappingProxyType(handlers)

    @property
    def operation_ids(self) -> frozenset[str]:
        return frozenset(self._handlers)

    def handlers_for(self, operation_registry: OperationRegistry) -> dict[str, AdapterHandler]:
        """Return a fresh exact dict for InProcessDispatcher construction."""
        if operation_registry is not self._operation_registry:
            raise ValueError("adapter bindings belong to a different operation registry")
        return dict(self._handlers)


DEFAULT_ADAPTER_REGISTRY = OperationAdapterRegistry(
    operation_registry=DEFAULT_OPERATION_REGISTRY,
    adapters=(),
)
