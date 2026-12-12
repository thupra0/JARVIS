from __future__ import annotations

import unittest

from guardian.capabilities import ActionCapabilityLedger
from guardian.contracts import AuthenticatedExecutorConnection


class CapabilityRevokeConnectionTests(unittest.TestCase):
    def test_revoke_connection_removes_only_its_unconsumed_grants(self):
        class Snapshot:
            def snapshot(self):
                raise RuntimeError("not called")

        connection = AuthenticatedExecutorConnection("executor", "connection-001")
        # Exercise the ledger's connection-specific revocation through a small
        # controlled ledger with issued in-memory entries.
        ledger = object.__new__(ActionCapabilityLedger)
        import threading
        ledger._lock = threading.RLock()
        ledger._active = {
            "hash-a": type("Grant", (), {
                "executor_principal_id": "executor",
                "executor_connection_id": "connection-001",
            })(),
            "hash-b": type("Grant", (), {
                "executor_principal_id": "executor",
                "executor_connection_id": "connection-002",
            })(),
        }
        self.assertEqual(ledger.revoke_connection(connection), 1)
        self.assertEqual(set(ledger._active), {"hash-b"})


if __name__ == "__main__":
    unittest.main()
