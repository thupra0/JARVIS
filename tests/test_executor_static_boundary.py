from __future__ import annotations

import ast
from pathlib import Path
import unittest

from executor.registry import DEFAULT_OPERATION_REGISTRY


ROOT = Path(__file__).resolve().parents[1] / "executor"
FORBIDDEN_IMPORT_ROOTS = {
    "subprocess", "socket", "ctypes", "winreg", "multiprocessing",
    "pickle", "marshal", "pty", "telnetlib", "ftplib", "requests",
    "urllib", "http", "webbrowser", "win32api", "win32process",
    "win32pipe", "win32security", "pywinauto", "pyautogui",
}
FORBIDDEN_CALL_NAMES = {
    "eval", "exec", "compile", "__import__", "open",
    "Popen", "run", "call", "check_call", "check_output",
    "system", "popen", "startfile", "spawn", "fork",
    "CreateProcess", "CreateProcessW", "WinExec", "ShellExecute",
}
FORBIDDEN_OS_ATTRIBUTES = {
    "system", "popen", "startfile", "fork", "execv", "execve",
    "execl", "execlp", "execle", "execvp", "execvpe",
    "spawnl", "spawnle", "spawnlp", "spawnlpe", "spawnv", "spawnve",
    "spawnvp", "spawnvpe",
}


class ExecutorStaticBoundaryTests(unittest.TestCase):
    def test_default_registry_has_no_operations(self):
        self.assertEqual(DEFAULT_OPERATION_REGISTRY.operation_ids, frozenset())

    def test_executor_package_has_no_process_network_or_dynamic_code_imports(self):
        findings = []
        for path in sorted(ROOT.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            module_aliases = set()
            imported_dangerous_names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        root = alias.name.split(".", 1)[0]
                        if root in FORBIDDEN_IMPORT_ROOTS:
                            findings.append(f"{path.name}:{node.lineno}: import {alias.name}")
                        if root == "os":
                            module_aliases.add(alias.asname or "os")
                elif isinstance(node, ast.ImportFrom):
                    module = (node.module or "").split(".", 1)[0]
                    if module in FORBIDDEN_IMPORT_ROOTS:
                        findings.append(f"{path.name}:{node.lineno}: from {module} import")
                    if module == "os":
                        for alias in node.names:
                            if alias.name in FORBIDDEN_OS_ATTRIBUTES:
                                imported_dangerous_names.add(alias.asname or alias.name)
                    if module == "builtins":
                        for alias in node.names:
                            if alias.name in FORBIDDEN_CALL_NAMES:
                                imported_dangerous_names.add(alias.asname or alias.name)

            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    func = node.func
                    if isinstance(func, ast.Name) and (
                        func.id in FORBIDDEN_CALL_NAMES
                        or func.id in imported_dangerous_names
                    ):
                        findings.append(f"{path.name}:{node.lineno}: call {func.id}")
                    elif isinstance(func, ast.Attribute):
                        if func.attr in (FORBIDDEN_CALL_NAMES - {"compile"}):
                            findings.append(f"{path.name}:{node.lineno}: call attribute {func.attr}")
                        if (
                            isinstance(func.value, ast.Name)
                            and func.value.id == "builtins"
                            and func.attr in FORBIDDEN_CALL_NAMES
                        ):
                            findings.append(f"{path.name}:{node.lineno}: builtins.{func.attr}")
                        if (
                            isinstance(func.value, ast.Name)
                            and func.value.id in module_aliases
                            and func.attr in FORBIDDEN_OS_ATTRIBUTES
                        ):
                            findings.append(f"{path.name}:{node.lineno}: os.{func.attr}")
        self.assertEqual(findings, [], "\\n".join(findings))

    def test_no_shell_or_arbitrary_code_operation_is_registered(self):
        self.assertFalse(any(
            token in operation_id.lower()
            for operation_id in DEFAULT_OPERATION_REGISTRY.operation_ids
            for token in ("shell", "python", "script", "command", "exec")
        ))


if __name__ == "__main__":
    unittest.main()
