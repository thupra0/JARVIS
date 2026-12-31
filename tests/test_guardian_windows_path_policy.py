from __future__ import annotations

import unittest
from pathlib import PureWindowsPath
from types import SimpleNamespace
from unittest.mock import patch

from guardian.windows_path_policy import (
    reject_windows_reparse_points,
    validate_windows_path_syntax,
)


class WindowsPathPolicyTests(unittest.TestCase):
    def test_accepts_absolute_local_drive_paths(self):
        value = r"C:\Program Files\JARVIS\worker.exe"
        self.assertEqual(
            validate_windows_path_syntax(value, purpose="executable"), value
        )
        self.assertEqual(
            validate_windows_path_syntax(
                "D:/JARVIS/runtime", purpose="working_directory"
            ),
            r"D:\JARVIS\runtime",
        )

    def test_accepts_pathlike_values(self):
        value = PureWindowsPath(r"C:\JARVIS\worker.exe")
        self.assertEqual(
            validate_windows_path_syntax(value, purpose="executable"),
            str(value),
        )

    def test_rejects_unc_and_device_namespaces(self):
        for value in (
            r"\\server\share\worker.exe",
            r"\\?\C:\worker.exe",
            r"\\.\C:\worker.exe",
            r"\??\C:\worker.exe",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_windows_path_syntax(value, purpose="executable")

    def test_rejects_alternate_data_streams(self):
        with self.assertRaisesRegex(ValueError, "reserved Win32"):
            validate_windows_path_syntax(
                r"C:\JARVIS\worker.exe:payload", purpose="executable"
            )

    def test_rejects_relative_and_drive_relative_paths(self):
        for value in ("worker.exe", r"C:worker.exe", r"\worker.exe"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_windows_path_syntax(value, purpose="executable")

    def test_rejects_traversal_and_win32_alias_components(self):
        for value in (
            r"C:\JARVIS\..\worker.exe",
            r"C:\JARVIS\folder.\worker.exe",
            r"C:\JARVIS\folder \worker.exe",
            r"C:\JARVIS\CON.txt",
            r"C:\JARVIS\LPT1\worker.exe",
            r"C:\JARVIS\bad?.exe",
            r"C:\JARVIS\COM¹.txt",
            r"C:\JARVIS\LPT³\worker.exe",
        ):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_windows_path_syntax(value, purpose="executable")


    def test_rejects_non_ascii_drive_letter_confusables(self):
        for value in (r"K:\JARVIS\worker.exe", r"é:\JARVIS\worker.exe"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                validate_windows_path_syntax(value, purpose="executable")

    def test_rejects_unicode_format_and_surrogate_characters(self):
        for character in (chr(0x202E), chr(0x200B), chr(0xD800)):
            value = r"C:\JARVIS\bad" + character + ".exe"
            with self.subTest(codepoint=ord(character)), self.assertRaises(ValueError):
                validate_windows_path_syntax(value, purpose="executable")

    def test_accepts_ordinary_unicode_path_components(self):
        value = r"C:\JARVIS\工具\worker.exe"
        self.assertEqual(
            validate_windows_path_syntax(value, purpose="executable"), value
        )

    def test_reparse_point_preflight_checks_every_path_component(self):
        seen = []

        def fake_lstat(value):
            seen.append(value)
            return SimpleNamespace(st_file_attributes=0)

        with patch("guardian.windows_path_policy.os.lstat", side_effect=fake_lstat):
            reject_windows_reparse_points(
                r"C:\JARVIS\bin\worker.exe", purpose="executable"
            )
        self.assertEqual(
            seen,
            [r"C:\JARVIS", r"C:\JARVIS\bin", r"C:\JARVIS\bin\worker.exe"],
        )

    def test_reparse_point_in_parent_is_rejected(self):
        def fake_lstat(value):
            attributes = 0x400 if value == r"C:\JARVIS" else 0
            return SimpleNamespace(st_file_attributes=attributes)

        with patch("guardian.windows_path_policy.os.lstat", side_effect=fake_lstat):
            with self.assertRaisesRegex(ValueError, "reparse-point"):
                reject_windows_reparse_points(
                    r"C:\JARVIS\bin\worker.exe", purpose="executable"
                )

    def test_reparse_point_at_target_is_rejected(self):
        def fake_lstat(value):
            attributes = 0x400 if value.endswith("worker.exe") else 0
            return SimpleNamespace(st_file_attributes=attributes)

        with patch("guardian.windows_path_policy.os.lstat", side_effect=fake_lstat):
            with self.assertRaisesRegex(ValueError, "reparse-point"):
                reject_windows_reparse_points(
                    r"C:\JARVIS\worker.exe", purpose="executable"
                )

    def test_missing_path_component_fails_closed(self):
        with patch(
            "guardian.windows_path_policy.os.lstat",
            side_effect=FileNotFoundError("missing component"),
        ):
            with self.assertRaises(FileNotFoundError):
                reject_windows_reparse_points(
                    r"C:\JARVIS\worker.exe", purpose="executable"
                )

    def test_rejects_control_characters_and_invalid_purpose(self):
        with self.assertRaises(ValueError):
            validate_windows_path_syntax(
                "C:\\JARVIS\\bad" + "\x00" + ".exe", purpose="executable"
            )
        with self.assertRaises(ValueError):
            validate_windows_path_syntax(
                r"C:\JARVIS\worker.exe", purpose="process"
            )



class ZeroNumberedDeviceNameTests(unittest.TestCase):
    def test_com0_and_lpt0_are_reserved_like_the_other_ports(self):
        for name in ("COM0", "com0.exe", "LPT0", "LPT0.txt"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    validate_windows_path_syntax(
                        "C:\\JARVIS\\" + name, purpose="executable"
                    )


if __name__ == "__main__":
    unittest.main()
