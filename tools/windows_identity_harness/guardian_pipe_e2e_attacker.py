"""Same-package AppContainer attacker used to test exact process binding."""
from __future__ import annotations

import json
import sys
import traceback
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 3:
        raise SystemExit("expected pipe name and result path")
    pipe_name = sys.argv[1]
    result_path = Path(sys.argv[2])
    handle = None
    try:
        from guardian.windows_identity import (
            close_guardian_named_pipe,
            open_guardian_named_pipe_client,
            read_guardian_pipe_message,
            set_guardian_pipe_message_mode,
            write_guardian_pipe_message,
            WindowsPeerIdentityError,
        )
        from guardian.windows_ipc import PIPE_HELLO

        handle = open_guardian_named_pipe_client(pipe_name, timeout_ms=10000)
        set_guardian_pipe_message_mode(handle)
        write_guardian_pipe_message(handle, PIPE_HELLO, timeout_ms=10000)
        try:
            unexpected = read_guardian_pipe_message(handle, timeout_ms=3000)
            result_path.write_text(
                json.dumps(
                    {
                        "hello_sent": True,
                        "server_rejected": False,
                        "unexpected_bootstrap_bytes": len(unexpected),
                    },
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            return 2
        except (OSError, TimeoutError, WindowsPeerIdentityError) as exc:
            result_path.write_text(
                json.dumps(
                    {
                        "hello_sent": True,
                        "server_rejected": True,
                        "bootstrap_received": False,
                        "disconnect_reason": type(exc).__name__,
                    },
                    sort_keys=True,
                ),
                encoding="utf-8",
            )
            return 0
    except Exception as exc:
        result_path.write_text(
            json.dumps(
                {
                    "error": type(exc).__name__,
                    "detail": str(exc),
                    "traceback": traceback.format_exc(),
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
        return 3
    finally:
        if handle is not None:
            try:
                from guardian.windows_identity import close_guardian_named_pipe
                close_guardian_named_pipe(handle)
            except Exception:
                pass


if __name__ == "__main__":
    raise SystemExit(main())
