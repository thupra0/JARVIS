import ast
import unittest
from pathlib import Path

from guardian.storage_capabilities import (
    CapabilityObservation,
    CapabilityStatus,
    GuardianStorageCapabilityInventory,
    StorageReadinessDisposition,
    evaluate_storage_capability_inventory,
    REQUIRED_CAPABILITY_OBSERVATIONS,
)


def _inventory(**overrides):
    values = {
        "inventory_id": "read-only-device-inventory-001",
        "collection_mode": "read_only",
        "mutating_operations_performed": False,
        "windows_build": 26300,
        "windows_product_name": "Windows 11",
        "service_account": r"NT SERVICE\JARVISGuardian",
        "service_sid": "S-1-5-80-111-222-333-444-555",
        "cng_provider_name": "Microsoft Platform Crypto Provider",
        "tpm_specification": "2.0",
    }
    for name in REQUIRED_CAPABILITY_OBSERVATIONS:
        values[name] = CapabilityObservation(
            CapabilityStatus.VERIFIED,
            evidence_ref=f"evidence/{name}",
        )
    values.update(overrides)
    return GuardianStorageCapabilityInventory(**values)


class GuardianStorageCapabilityContractTests(unittest.TestCase):
    def test_complete_inventory_is_only_a_candidate_for_independent_review(self):
        result = evaluate_storage_capability_inventory(_inventory())

        self.assertEqual(result.disposition, StorageReadinessDisposition.REVIEW_REQUIRED)
        self.assertEqual(result.blockers, ())
        self.assertFalse(result.production_enablement_allowed)

    def test_unverified_inventory_is_blocked_by_default(self):
        values = {
            "inventory_id": "unverified",
            "collection_mode": "read_only",
            "mutating_operations_performed": False,
            "windows_build": None,
            "windows_product_name": "Windows 11",
            "service_account": r"NT SERVICE\JARVISGuardian",
            "service_sid": "S-1-5-80-1-2-3-4-5",
            "cng_provider_name": "Microsoft Platform Crypto Provider",
            "tpm_specification": "2.0",
        }
        for name in REQUIRED_CAPABILITY_OBSERVATIONS:
            values[name] = CapabilityObservation(CapabilityStatus.NOT_TESTED)
        result = evaluate_storage_capability_inventory(
            GuardianStorageCapabilityInventory(**values)
        )

        self.assertEqual(result.disposition, StorageReadinessDisposition.BLOCKED)
        self.assertIn("WINDOWS_11_TARGET_NOT_VERIFIED", result.blockers)
        self.assertEqual(len(result.blockers), len(REQUIRED_CAPABILITY_OBSERVATIONS) + 1)
        self.assertFalse(result.production_enablement_allowed)

    def test_full_inventory_includes_machine_key_and_random_nv_auth_requirements(self):
        inventory = _inventory()
        result = evaluate_storage_capability_inventory(inventory)
        self.assertNotIn("CNG_PERSISTENT_MACHINE_KEY_SUPPORTED_NOT_TESTED", result.blockers)
        self.assertNotIn(
            "TPM_NV_RANDOM_256_BIT_PER_INDEX_AUTHORIZATION_VERIFIED_NOT_TESTED",
            result.blockers,
        )
        self.assertIn("cng_persistent_machine_key_supported", REQUIRED_CAPABILITY_OBSERVATIONS)
        self.assertIn(
            "tpm_nv_random_256_bit_per_index_authorization_verified",
            REQUIRED_CAPABILITY_OBSERVATIONS,
        )

    def test_each_capability_must_be_verified_with_a_retained_evidence_reference(self):
        for name in REQUIRED_CAPABILITY_OBSERVATIONS:
            with self.subTest(capability=name):
                inventory = _inventory(
                    **{name: CapabilityObservation(CapabilityStatus.NOT_TESTED)}
                )
                result = evaluate_storage_capability_inventory(inventory)
                self.assertEqual(result.disposition, StorageReadinessDisposition.BLOCKED)
                self.assertIn(f"{name.upper()}_NOT_TESTED", result.blockers)

    def test_unsupported_and_failed_capabilities_remain_blockers(self):
        for status in (CapabilityStatus.UNSUPPORTED, CapabilityStatus.FAILED):
            with self.subTest(status=status):
                inventory = _inventory(
                    cng_hardware_backed=CapabilityObservation(
                        status, evidence_ref=f"evidence/{status.value}"
                    )
                )
                result = evaluate_storage_capability_inventory(inventory)
                self.assertEqual(result.disposition, StorageReadinessDisposition.BLOCKED)
                self.assertIn(f"CNG_HARDWARE_BACKED_{status.value.upper()}", result.blockers)

    def test_wrong_platform_provider_and_tpm_version_are_blockers(self):
        inventory = _inventory(
            cng_provider_name="Microsoft Software Key Storage Provider",
            tpm_specification="1.2",
        )
        result = evaluate_storage_capability_inventory(inventory)
        self.assertIn("TPM_CNG_PLATFORM_PROVIDER_NOT_VERIFIED", result.blockers)
        self.assertIn("TPM_2_0_NOT_VERIFIED", result.blockers)

    def test_windows_11_edition_product_name_is_accepted(self):
        result = evaluate_storage_capability_inventory(
            _inventory(windows_product_name="Windows 11 Home Single Language")
        )
        self.assertNotIn("WINDOWS_11_TARGET_NOT_VERIFIED", result.blockers)

    def test_windows_server_is_not_misclassified_as_windows_11_by_build_number(self):
        result = evaluate_storage_capability_inventory(
            _inventory(windows_product_name="Windows Server 2025")
        )
        self.assertIn("WINDOWS_11_TARGET_NOT_VERIFIED", result.blockers)

    def test_service_sid_resolution_must_be_verified(self):
        inventory = _inventory(
            guardian_service_sid_resolution_verified=CapabilityObservation(
                CapabilityStatus.NOT_TESTED
            )
        )
        result = evaluate_storage_capability_inventory(inventory)
        self.assertIn(
            "GUARDIAN_SERVICE_SID_RESOLUTION_VERIFIED_NOT_TESTED",
            result.blockers,
        )

    def test_non_windows_11_target_is_a_blocker(self):
        result = evaluate_storage_capability_inventory(_inventory(windows_build=19045))
        self.assertIn("WINDOWS_11_TARGET_NOT_VERIFIED", result.blockers)

    def test_wrong_guardian_account_or_malformed_service_sid_is_a_blocker(self):
        inventory = _inventory(
            service_account=r"NT AUTHORITY\LOCAL SERVICE",
            service_sid="S-1-5-80-not-a-service-sid",
        )
        result = evaluate_storage_capability_inventory(inventory)
        self.assertIn("GUARDIAN_SERVICE_ACCOUNT_MISMATCH", result.blockers)
        self.assertIn("GUARDIAN_SERVICE_SID_INVALID", result.blockers)

    def test_custom_equality_object_cannot_impersonate_read_only_mode(self):
        class EqualToReadOnly:
            def __eq__(self, other):
                return other == "read_only"

        with self.assertRaisesRegex(TypeError, "collection_mode must be str"):
            _inventory(collection_mode=EqualToReadOnly())

    def test_service_sid_subauthority_must_fit_windows_sid_range(self):
        inventory = _inventory(
            service_sid="S-1-5-80-4294967296-2-3-4-5"
        )
        result = evaluate_storage_capability_inventory(inventory)
        self.assertIn("GUARDIAN_SERVICE_SID_INVALID", result.blockers)

    def test_reported_mutating_operation_blocks_inventory(self):
        result = evaluate_storage_capability_inventory(
            _inventory(mutating_operations_performed=True)
        )
        self.assertEqual(result.disposition, StorageReadinessDisposition.BLOCKED)
        self.assertIn("INVENTORY_MUTATING_OPERATION_REPORTED", result.blockers)

    def test_wrong_inventory_type_is_rejected(self):
        with self.assertRaisesRegex(TypeError, "exact GuardianStorageCapabilityInventory"):
            evaluate_storage_capability_inventory(object())

    def test_observation_requires_exact_enum_and_evidence_for_verified(self):
        with self.assertRaisesRegex(TypeError, "exact CapabilityStatus"):
            CapabilityObservation("verified", evidence_ref="evidence/1")
        with self.assertRaisesRegex(ValueError, "retained evidence reference"):
            CapabilityObservation(CapabilityStatus.VERIFIED)

    def test_evidence_reference_is_bounded_and_rejects_control_characters(self):
        with self.assertRaisesRegex(ValueError, "bounded printable"):
            CapabilityObservation(CapabilityStatus.NOT_TESTED, evidence_ref="bad\nref")
        with self.assertRaisesRegex(ValueError, "bounded printable"):
            CapabilityObservation(CapabilityStatus.NOT_TESTED, evidence_ref="x" * 257)

    def test_failed_or_unsupported_observations_require_evidence(self):
        for status in (CapabilityStatus.UNSUPPORTED, CapabilityStatus.FAILED):
            with self.subTest(status=status):
                with self.assertRaisesRegex(ValueError, "tested observations require"):
                    CapabilityObservation(status)

    def test_evidence_reference_rejects_free_form_secret_like_text(self):
        with self.assertRaisesRegex(ValueError, "bounded printable"):
            CapabilityObservation(
                CapabilityStatus.NOT_TESTED,
                evidence_ref="api_key=not-a-real-key",
            )

    def test_inventory_rejects_non_observation_and_non_boolean_mutation_fields(self):
        with self.assertRaisesRegex(TypeError, "exact CapabilityObservation"):
            _inventory(cng_hardware_backed=object())
        with self.assertRaisesRegex(TypeError, "must be bool"):
            _inventory(mutating_operations_performed=1)

    def test_inventory_module_has_no_native_or_machine_mutation_imports(self):
        source_path = Path(__file__).parents[1] / "guardian" / "storage_capabilities.py"
        tree = ast.parse(source_path.read_text(encoding="utf-8"))
        forbidden = {
            "ctypes",
            "subprocess",
            "winreg",
            "sqlite3",
            "os",
            "pathlib",
            "guardian.windows_identity",
            "guardian.authenticated_sqlite",
        }
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported.add(node.module)
        self.assertFalse(forbidden.intersection(imported))

    def test_assessment_cannot_claim_production_enablement(self):
        with self.assertRaisesRegex(ValueError, "never authorize"):
            from guardian.storage_capabilities import StorageCapabilityAssessment
            StorageCapabilityAssessment(
                StorageReadinessDisposition.REVIEW_REQUIRED,
                (),
                production_enablement_allowed=True,
            )


if __name__ == "__main__":
    unittest.main()
