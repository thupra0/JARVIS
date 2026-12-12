"""Executor reference contracts and bounded protocol primitives.

This package contains proposal validation, deterministic action digest
construction, strict transport-neutral frame parsing, bounded output capture,
redacted metadata-only execution receipts, per-dispatcher admission control,
and a cooperative in-process dispatcher for explicitly trusted test handlers.
It includes static operation-to-handler binding contracts, but does not provide
an OS isolation boundary, authenticated Guardian IPC, process launcher, or
production adapters. The default operation registry
remains empty.
"""
