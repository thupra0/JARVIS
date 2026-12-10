"""Executor reference contracts and guarded in-process test dispatcher.

This package contains proposal validation, bounded output capture, and a
cooperative in-process dispatcher for explicitly trusted test handlers. It
does not provide an OS isolation boundary, authenticated Guardian IPC, a
production authorization bridge, process launcher, or production adapters.
The default operation registry remains empty.
"""
