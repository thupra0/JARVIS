from __future__ import annotations

import ast
from pathlib import Path
import unittest

from guardian.state import GuardianState
from guardian.unavailable import create_disabled_guardian_controller


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
GUARDIAN_ROOT = REPOSITORY_ROOT / "guardian"
CORE_ROOT = REPOSITORY_ROOT / "core"

FORBIDDEN_IMPORT_ROOTS = {
    "subprocess", "socket", "multiprocessing", "pickle", "marshal",
    "pty", "telnetlib", "ftplib", "requests", "urllib", "http",
    "webbrowser", "win32api", "win32process", "win32pipe",
    "win32security", "pywinauto", "pyautogui",
}
FORBIDDEN_CALL_NAMES = {
    "eval", "exec", "compile", "__import__", "Popen", "run", "call",
    "check_call", "check_output", "system", "popen", "startfile",
    "spawn", "fork", "CreateProcess", "CreateProcessW", "WinExec",
    "ShellExecute", "LoadLibrary", "WinExec",
}
FORBIDDEN_OS_ATTRIBUTES = {
    "system", "popen", "startfile", "fork", "execv", "execve",
    "execl", "execlp", "execle", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve",
    "spawnvp", "spawnvpe",
}
AUTHORITY_MODULES = (
    "guardian/state.py",
    "guardian/transitions.py",
    "guardian/contracts.py",
    "guardian/controller.py",
    "guardian/runtime.py",
    "guardian/capabilities.py",
    "guardian/action_canonical.py",
    "guardian/action_policy.py",
    "guardian/sqlite_repository.py",
    "guardian/sqlite_backup.py",
    "guardian/authenticated_sqlite_repository.py",
    "guardian/unavailable.py",
    "core/task_graph.py",
)


def _scan_forbidden_operations(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    findings: list[str] = []
    os_aliases: set[str] = set()
    dangerous_imported_names: set[str] = set()

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".", 1)[0]
                if root in FORBIDDEN_IMPORT_ROOTS or root == "ctypes":
                    findings.append(f"{path.name}:{node.lineno}: import {alias.name}")
                if root == "os":
                    os_aliases.add(alias.asname or "os")
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".", 1)[0]
            if module in FORBIDDEN_IMPORT_ROOTS or module == "ctypes":
                findings.append(f"{path.name}:{node.lineno}: from {module} import")
            if module == "os":
                for alias in node.names:
                    if alias.name in FORBIDDEN_OS_ATTRIBUTES:
                        dangerous_imported_names.add(alias.asname or alias.name)
            if module == "builtins":
                for alias in node.names:
                    if alias.name in FORBIDDEN_CALL_NAMES:
                        dangerous_imported_names.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if isinstance(func, ast.Name):
            if func.id in FORBIDDEN_CALL_NAMES or func.id in dangerous_imported_names:
                findings.append(f"{path.name}:{node.lineno}: call {func.id}")
        elif isinstance(func, ast.Attribute):
            if func.attr in (FORBIDDEN_CALL_NAMES - {"compile"}):
                findings.append(f"{path.name}:{node.lineno}: call attribute {func.attr}")
            if (
                isinstance(func.value, ast.Name)
                and func.value.id in os_aliases
                and func.attr in FORBIDDEN_OS_ATTRIBUTES
            ):
                findings.append(f"{path.name}:{node.lineno}: os.{func.attr}")
    return findings


class GuardianStaticBoundaryTests(unittest.TestCase):
    """Keep authority/policy modules free of process and network side effects."""

    def test_guardian_and_core_authority_modules_have_no_process_or_network_imports(self):
        findings = []
        for relative_path in AUTHORITY_MODULES:
            path = REPOSITORY_ROOT / relative_path
            self.assertTrue(path.is_file(), f"required authority module missing: {relative_path}")
            findings.extend(_scan_forbidden_operations(path))
        self.assertEqual(findings, [], "\\n".join(findings))

    def test_only_dedicated_windows_adapters_may_import_ctypes(self):
        findings = []
        for path in sorted(GUARDIAN_ROOT.glob("*.py")):
            if path.name in {"windows_job.py", "windows_identity.py", "windows_registry_anchor.py"}:
                continue
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import) and any(
                    alias.name.split(".", 1)[0] == "ctypes" for alias in node.names
                ):
                    findings.append(f"{path.name}:{node.lineno}: ctypes import")
                elif isinstance(node, ast.ImportFrom) and (
                    node.module or ""
                ).split(".", 1)[0] == "ctypes":
                    findings.append(f"{path.name}:{node.lineno}: ctypes import")
        self.assertEqual(findings, [], "\\n".join(findings))


    def test_registry_anchor_adapter_only_opens_preprovisioned_hklm_key(self):
        source = (GUARDIAN_ROOT / "windows_registry_anchor.py").read_text(encoding="utf-8")
        self.assertIn("winreg.OpenKey", source)
        self.assertIn("RegGetKeySecurity", source)
        self.assertIn("GetKernelObjectSecurity", source)
        self.assertIn("OpenMutexW", source)
        self.assertIn("MUTEX_ACCESS_REQUIRED = 0x00120001", source)
        self.assertIn("ERROR_ACCESS_DENIED", source)
        self.assertIn("RegFlushKey", source)
        self.assertNotIn("RegCreateKeyEx", source)
        self.assertNotIn("RegSetKeySecurity", source)
        self.assertNotIn("RegDeleteKey", source)
        self.assertIn("ANCHOR_MUTEX_NAME_INVALID", source)
        self.assertIn("WAIT_ABANDONED", source)

    def test_windows_identity_adapter_uses_pipe_token_and_pins_exact_process_instance(self):
        source = (GUARDIAN_ROOT / "windows_identity.py").read_text(encoding="utf-8")
        self.assertIn("ImpersonateNamedPipeClient", source)
        self.assertIn("OpenThreadToken", source)
        self.assertIn("RevertToSelf", source)
        self.assertIn("TOKEN_APPCONTAINER_SID_CLASS", source)
        self.assertIn("TOKEN_INTEGRITY_LEVEL_CLASS", source)
        # Neither endpoint trusts a PID supplied in an IPC message. The
        # server obtains the client PID from the connected pipe handle and
        # compares its creation FILETIME with the supervisor's retained handle.
        self.assertIn("GetNamedPipeClientProcessId", source)
        self.assertIn("GetNamedPipeClientSessionId", source)
        self.assertIn("GetNamedPipeServerProcessId", source)
        self.assertIn("GetProcessTimes", source)
        self.assertIn("verify_named_pipe_client_process", source)
        self.assertLess(
            source.index("process_identity = verify_named_pipe_client_process"),
            source.index("_receive_fixed_pipe_hello", source.index("def receive_guardian_hello_and_verify")),
        )
        self.assertIn("PROCESS_EXITED_DURING_SESSION_QUERY", source)
        self.assertIn("UNEXPECTED_PIPE_CLIENT_SESSION", source)
        self.assertIn("process_creation_time_100ns", source)
        self.assertIn("UNEXPECTED_PIPE_CLIENT_PROCESS_ID", source)
        self.assertIn("UNEXPECTED_PIPE_CLIENT_PROCESS_INSTANCE", source)
        self.assertEqual(source.count("kernel32.OpenProcess("), 3)
        self.assertIn(
            "PROCESS_QUERY_LIMITED_INFORMATION, False, client_pid.value", source
        )
        self.assertIn(
            "PROCESS_QUERY_LIMITED_INFORMATION, False, server_pid.value", source
        )
        self.assertIn("appcontainer_peer_expectation", source if False else (
            GUARDIAN_ROOT / "windows_job.py"
        ).read_text(encoding="utf-8"))
        self.assertIn("SERVICE_WIN32_OWN_PROCESS", source)
        self.assertIn("GUARDIAN_MUST_USE_VIRTUAL_SERVICE_ACCOUNT", source)
        self.assertIn("UNEXPECTED_APPCONTAINER_SID", source)
        self.assertIn("UNEXPECTED_USER_SID", source)
        self.assertIn("UNEXPECTED_INTEGRITY_LEVEL", source)
        self.assertIn("PIPE_REJECT_REMOTE_CLIENTS", source)
        self.assertIn("FILE_FLAG_FIRST_PIPE_INSTANCE", source)
        self.assertIn("ConvertStringSecurityDescriptorToSecurityDescriptorW", source)
        self.assertIn("build_guardian_pipe_sddl", source)
        self.assertIn("D:P(A;;GA;;;SY)", source)
        self.assertIn("PIPE_CLIENT_ACCESS = 0x0012019B", source)
        self.assertNotIn("GRGW", source)
        self.assertIn("FILE_FLAG_OVERLAPPED", source)
        self.assertIn("ConnectNamedPipe", source)
        self.assertIn("CancelIoEx", source)
        self.assertIn("GetOverlappedResult", source)
        self.assertIn("PIPE_CONNECT_TIMEOUT", source)
        self.assertIn("ReadFile", source)
        self.assertIn("MAX_PIPE_MESSAGE_BYTES", source)
        self.assertIn("PIPE_MESSAGE_TOO_LARGE", source)
        self.assertIn("PIPE_HELLO", source)
        self.assertIn("receive_guardian_hello_and_verify", source)
        self.assertIn("TOKEN_RESTRICTED_SIDS_CLASS", source)
        self.assertIn("SERVICE_SID_NOT_RESTRICTED", source)
        self.assertIn("verify_named_pipe_service_client", source)
        self.assertIn("receive_guardian_service_hello_and_verify", source)
        self.assertIn("SECURITY_IDENTIFICATION", source)
        self.assertIn("open_guardian_named_pipe_client", source)
        self.assertIn("write_guardian_pipe_message", source)
        self.assertIn("PIPE_CLIENT_ACCESS", source)
        self.assertIn("LookupAccountNameW", source)
        self.assertIn("lookup_nt_service_sid", source)
        self.assertIn("SERVICE_SID_TYPE_RESTRICTED", source)
        self.assertIn("configure_jarvis_service_sid_restricted", source)
        self.assertIn("SERVICE_MUST_BE_STOPPED_FOR_SID_CHANGE", source)

    def test_guardian_gateway_has_no_executor_handler_or_dispatch_surface(self):
        gateway_path = GUARDIAN_ROOT / "action_gateway.py"
        source = gateway_path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(gateway_path))

        imported_roots = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported_roots.update(alias.name.split(".", 1)[0] for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_roots.add(node.module.split(".", 1)[0])
        self.assertNotIn("executor", imported_roots)
        self.assertNotIn("InProcessDispatcher", source)
        self.assertNotIn("self._handlers", source)
        self.assertNotIn("GuardianActionExecutionContext", source)

        gateway_class = next(
            node for node in tree.body
            if isinstance(node, ast.ClassDef) and node.name == "GuardianActionGateway"
        )
        constructor = next(
            node for node in gateway_class.body
            if isinstance(node, ast.FunctionDef) and node.name == "__init__"
        )
        constructor_parameters = {
            argument.arg
            for argument in (*constructor.args.args, *constructor.args.kwonlyargs)
        }
        self.assertNotIn("handlers", constructor_parameters)
        self.assertEqual(
            constructor_parameters,
            {"self", "controller", "operation_registry", "max_pending_actions", "clock"},
        )
        attributes = {
            node.attr for node in ast.walk(gateway_class)
            if isinstance(node, ast.Attribute)
        }
        self.assertNotIn("_handlers", attributes)

    def test_guardian_and_executor_default_operation_registries_are_empty(self):
        from executor.registry import DEFAULT_OPERATION_REGISTRY
        from guardian.action_policy import GuardianOperationRegistry

        self.assertEqual(DEFAULT_OPERATION_REGISTRY.operation_ids, frozenset())
        self.assertEqual(GuardianOperationRegistry().operation_ids, frozenset())

    def test_default_guardian_assembly_remains_non_operational(self):
        controller = create_disabled_guardian_controller()
        snapshot = controller.snapshot()
        self.assertIs(snapshot.state, GuardianState.FROZEN)
        self.assertFalse(snapshot.action_gate_open)
        self.assertEqual(snapshot.queued_request_ids, ())


if __name__ == "__main__":
    unittest.main()
