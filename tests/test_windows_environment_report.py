"""Pure tests for the Windows environment inventory classifier."""
import unittest

from tools.windows_identity_harness.windows_environment_report import (
    classify_windows_product,
)


class WindowsEnvironmentClassificationTests(unittest.TestCase):
    def test_windows_11_product_is_classified_as_windows_11(self):
        self.assertEqual(
            classify_windows_product("Windows 11 Home Single Language", "Client"),
            "windows-11",
        )

    def test_windows_server_product_is_not_mislabeled_as_windows_11(self):
        self.assertEqual(
            classify_windows_product("Windows Server 2025", "Server"),
            "windows-server",
        )

    def test_server_installation_type_wins_when_product_name_is_ambiguous(self):
        self.assertEqual(
            classify_windows_product("Windows", "Server"),
            "windows-server",
        )

    def test_unknown_product_is_not_assumed_to_be_windows_11(self):
        self.assertEqual(
            classify_windows_product("Windows 10 Pro", "Client"),
            "other-windows-or-unclassified",
        )

    def test_matching_is_case_sensitive_to_explicit_product_name(self):
        self.assertEqual(
            classify_windows_product("windows 11 pro", "Client"),
            "other-windows-or-unclassified",
        )


if __name__ == "__main__":
    unittest.main()
