"""Read-only Windows host inventory for JARVIS acceptance-test evidence.

This script does not create processes, services, AppContainer profiles, pipes,
Job Objects, files, registry values, or security-policy changes. It reports
only OS/runtime metadata needed to classify a test result correctly.

Run from the repository root:
    python -m tools.windows_identity_harness.windows_environment_report
"""
from __future__ import annotations

import json
import ntpath
import os
import platform
import struct
import sys
from typing import Any

def _registry_values() -> dict[str, Any]:
    import winreg

    path = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    names = (
        "ProductName",
        "EditionID",
        "InstallationType",
        "DisplayVersion",
        "CurrentBuild",
        "CurrentBuildNumber",
        "UBR",
        "BuildLabEx",
    )
    result: dict[str, Any] = {}
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
        for name in names:
            try:
                result[name] = winreg.QueryValueEx(key, name)[0]
            except FileNotFoundError:
                result[name] = None
    return result


def _session_id() -> int | None:
    import ctypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    process_id = kernel32.GetCurrentProcessId()
    session_id = ctypes.c_ulong()
    if not kernel32.ProcessIdToSessionId(
        process_id, ctypes.byref(session_id)
    ):
        raise ctypes.WinError(ctypes.get_last_error(), "ProcessIdToSessionId")
    return int(session_id.value)


def classify_windows_product(product_name: str, installation_type: str) -> str:
    """Classify by the product identity, never by a build-number guess."""
    product = product_name.strip().casefold()
    install_type = installation_type.strip().casefold()
    if "windows 11" in product and "server" not in product:
        return "windows-11"
    if "server" in product or install_type == "server":
        return "windows-server"
    return "other-windows-or-unclassified"


def _safe_executable_name(path: str) -> str:
    """Return only the executable basename; never expose user-profile paths."""
    return ntpath.basename(path)


def build_report() -> dict[str, Any]:
    if os.name != "nt":
        raise OSError("Windows only: this inventory reads the Windows registry.")
    registry = _registry_values()
    product = str(registry.get("ProductName") or "")
    installation_type = str(registry.get("InstallationType") or "")
    classification = classify_windows_product(product, installation_type)

    runner_keys = ("GITHUB_ACTIONS", "RUNNER_OS", "ImageOS", "ImageVersion")
    runner = {key: os.environ[key] for key in runner_keys if key in os.environ}

    return {
        "schema": "jarvis.windows-environment-report.v1",
        "classification": classification,
        "os": {
            "product_name": registry.get("ProductName"),
            "edition_id": registry.get("EditionID"),
            "installation_type": registry.get("InstallationType"),
            "display_version": registry.get("DisplayVersion"),
            "build": registry.get("CurrentBuildNumber") or registry.get("CurrentBuild"),
            "ubr": registry.get("UBR"),
            "build_lab": registry.get("BuildLabEx"),
            "platform_release": platform.release(),
            "platform_version": platform.version(),
            "platform_machine": platform.machine(),
        },
        "runtime": {
            "python_version": sys.version,
            "python_executable_name": _safe_executable_name(sys.executable),
            "python_bits": struct.calcsize("P") * 8,
            "process_session_id": _session_id(),
        },
        "github_runner": runner,
        "side_effects": "none; read-only registry and process-session inspection",
    }


def main() -> int:
    print(json.dumps(build_report(), indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
