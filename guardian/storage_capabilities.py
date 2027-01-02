"""Pure, fail-closed evidence contract for Guardian storage capability inventory.

This module does not call Windows, CNG, DPAPI, TBS or TPM APIs. It evaluates a
read-only inventory collected by a separately reviewed adapter. A complete
report is only a candidate for independent review; it never enables production
storage or protected actions.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


_SERVICE_ACCOUNT = r"NT SERVICE\JARVISGuardian"
_SERVICE_SID = re.compile(r"^S-1-5-80-(?:[0-9]{1,10}-){4}[0-9]{1,10}$")
_MAX_EVIDENCE_REF = 256
_EVIDENCE_REF = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/#-]{0,255}$")


class CapabilityStatus(str, Enum):
    VERIFIED = "verified"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"
    NOT_TESTED = "not_tested"


class StorageReadinessDisposition(str, Enum):
    BLOCKED = "blocked"
    REVIEW_REQUIRED = "review_required"


@dataclass(frozen=True, slots=True)
class CapabilityObservation:
    """One capability result and a non-secret reference to retained evidence."""

    status: CapabilityStatus
    evidence_ref: str | None = None

    def __post_init__(self) -> None:
        if type(self.status) is not CapabilityStatus:
            raise TypeError("status must be an exact CapabilityStatus")
        if self.evidence_ref is not None:
            if (
                type(self.evidence_ref) is not str
                or not self.evidence_ref
                or len(self.evidence_ref) > _MAX_EVIDENCE_REF
                or _EVIDENCE_REF.fullmatch(self.evidence_ref) is None
            ):
                raise ValueError("evidence_ref must be a bounded printable reference")
        if (
            self.status is not CapabilityStatus.NOT_TESTED
            and self.evidence_ref is None
        ):
            raise ValueError("tested observations require a retained evidence reference")


@dataclass(frozen=True, slots=True)
class GuardianStorageCapabilityInventory:
    """Read-only target-device evidence; all capability observations are explicit."""

    inventory_id: str
    collection_mode: str
    mutating_operations_performed: bool
    windows_build: int | None
    windows_product_name: str
    service_account: str
    service_sid: str
    cng_provider_name: str
    tpm_specification: str
    guardian_service_sid_resolution_verified: CapabilityObservation
    tpm_present_and_ready: CapabilityObservation
    cng_hardware_backed: CapabilityObservation
    cng_persistent_machine_key_supported: CapabilityObservation
    cng_private_key_non_exportable: CapabilityObservation
    cng_key_security_descriptors_supported: CapabilityObservation
    cng_service_sid_key_acl_verified: CapabilityObservation
    cng_silent_unwrap_verified: CapabilityObservation
    tpm_nv_counter_supported: CapabilityObservation
    tpm_nv_no_da_supported: CapabilityObservation
    tpm_nv_non_orderly_semantics_verified: CapabilityObservation
    tpm_nv_random_256_bit_per_index_authorization_verified: CapabilityObservation
    tpm_nv_read_increment_readback_verified: CapabilityObservation
    tpm_nv_service_identity_access_verified: CapabilityObservation
    tpm_nv_same_user_unauthorized_increment_denied: CapabilityObservation
    tpm_nv_endurance_reviewed: CapabilityObservation
    tbs_transport_and_tpm_response_checked: CapabilityObservation
    read_only_collection_procedure_verified: CapabilityObservation

    def __post_init__(self) -> None:
        if type(self.inventory_id) is not str or not self.inventory_id or len(self.inventory_id) > 128:
            raise ValueError("inventory_id must be a bounded non-empty string")
        if type(self.collection_mode) is not str:
            raise TypeError("collection_mode must be str")
        if self.collection_mode != "read_only":
            raise ValueError("collection_mode must be read_only")
        if type(self.mutating_operations_performed) is not bool:
            raise TypeError("mutating_operations_performed must be bool")
        if type(self.windows_build) is not int and self.windows_build is not None:
            raise TypeError("windows_build must be int or None")
        if type(self.windows_product_name) is not str or len(self.windows_product_name) > 64:
            raise TypeError("windows_product_name must be a bounded str")
        if type(self.service_account) is not str or len(self.service_account) > 128:
            raise TypeError("service_account must be a bounded str")
        if type(self.service_sid) is not str or len(self.service_sid) > 184:
            raise TypeError("service_sid must be a bounded str")
        if type(self.cng_provider_name) is not str or len(self.cng_provider_name) > 128:
            raise TypeError("cng_provider_name must be a bounded str")
        if type(self.tpm_specification) is not str or len(self.tpm_specification) > 16:
            raise TypeError("tpm_specification must be a bounded str")
        for name in REQUIRED_CAPABILITY_OBSERVATIONS:
            if type(getattr(self, name)) is not CapabilityObservation:
                raise TypeError(f"{name} must be an exact CapabilityObservation")


@dataclass(frozen=True, slots=True)
class StorageCapabilityAssessment:
    disposition: StorageReadinessDisposition
    blockers: tuple[str, ...]
    production_enablement_allowed: bool = False

    def __post_init__(self) -> None:
        if type(self.disposition) is not StorageReadinessDisposition:
            raise TypeError("disposition must be an exact StorageReadinessDisposition")
        if type(self.blockers) is not tuple or any(type(item) is not str for item in self.blockers):
            raise TypeError("blockers must be a tuple of reason-code strings")
        if self.production_enablement_allowed is not False:
            raise ValueError("storage inventory can never authorize production enablement")


REQUIRED_CAPABILITY_OBSERVATIONS = (
    "read_only_collection_procedure_verified",
    "guardian_service_sid_resolution_verified",
    "tpm_present_and_ready",
    "cng_hardware_backed",
    "cng_persistent_machine_key_supported",
    "cng_private_key_non_exportable",
    "cng_key_security_descriptors_supported",
    "cng_service_sid_key_acl_verified",
    "cng_silent_unwrap_verified",
    "tpm_nv_counter_supported",
    "tpm_nv_no_da_supported",
    "tpm_nv_non_orderly_semantics_verified",
    "tpm_nv_random_256_bit_per_index_authorization_verified",
    "tpm_nv_read_increment_readback_verified",
    "tpm_nv_service_identity_access_verified",
    "tpm_nv_same_user_unauthorized_increment_denied",
    "tpm_nv_endurance_reviewed",
    "tbs_transport_and_tpm_response_checked",
)


def evaluate_storage_capability_inventory(
    inventory: GuardianStorageCapabilityInventory,
) -> StorageCapabilityAssessment:
    """Evaluate evidence completeness without performing or authorizing any action.

    Even a fully verified inventory returns REVIEW_REQUIRED. Provisioning,
    owner approval, crash-consistency acceptance and independent security review
    are separate gates and are intentionally outside this evaluator.
    """
    if type(inventory) is not GuardianStorageCapabilityInventory:
        raise TypeError("inventory must be an exact GuardianStorageCapabilityInventory")

    blockers: list[str] = []
    if inventory.mutating_operations_performed is not False:
        blockers.append("INVENTORY_MUTATING_OPERATION_REPORTED")
    is_windows_11_product = (
        inventory.windows_product_name == "Windows 11"
        or inventory.windows_product_name.startswith("Windows 11 ")
    )
    if not is_windows_11_product or inventory.windows_build is None or inventory.windows_build < 22000:
        blockers.append("WINDOWS_11_TARGET_NOT_VERIFIED")
    if inventory.service_account != _SERVICE_ACCOUNT:
        blockers.append("GUARDIAN_SERVICE_ACCOUNT_MISMATCH")
    sid_match = _SERVICE_SID.fullmatch(inventory.service_sid)
    if sid_match is None or any(
        int(part) > 0xFFFFFFFF for part in inventory.service_sid.split("-")[3:]
    ):
        blockers.append("GUARDIAN_SERVICE_SID_INVALID")
    if inventory.cng_provider_name != "Microsoft Platform Crypto Provider":
        blockers.append("TPM_CNG_PLATFORM_PROVIDER_NOT_VERIFIED")
    if inventory.tpm_specification != "2.0":
        blockers.append("TPM_2_0_NOT_VERIFIED")

    for name in REQUIRED_CAPABILITY_OBSERVATIONS:
        observation = getattr(inventory, name)
        if observation.status is not CapabilityStatus.VERIFIED:
            blockers.append(f"{name.upper()}_{observation.status.value.upper()}")

    if blockers:
        disposition = StorageReadinessDisposition.BLOCKED
    else:
        disposition = StorageReadinessDisposition.REVIEW_REQUIRED

    return StorageCapabilityAssessment(
        disposition=disposition,
        blockers=tuple(blockers),
        production_enablement_allowed=False,
    )
