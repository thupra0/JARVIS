import unittest

from guardian.windows_cng import (
    CngEcdsaP256Signer,
    CngKeyPolicyError,
    validate_guardian_key_acl,
)


SERVICE_SID = "S-1-5-80-1-2-3-4-5"
MAINTENANCE_SID = "S-1-5-80-9-8-7-6-5"
OTHER_SID = "S-1-5-21-10-20-30-1002"
SYSTEM_SID = "S-1-5-18"


class GuardianCngKeyAclPolicyTests(unittest.TestCase):
    def validate(self, **overrides):
        values = {
            "owner_sid": SERVICE_SID,
            "allowed_sids": (MAINTENANCE_SID, SERVICE_SID),
            "dacl_protected": True,
            "ace_count": 2,
            "guardian_service_sid": SERVICE_SID,
            "maintenance_sid": MAINTENANCE_SID,
        }
        values.update(overrides)
        return validate_guardian_key_acl(**values)

    def test_exact_guardian_and_maintenance_principals_are_accepted(self):
        self.validate()

    def test_maintenance_identity_may_own_key(self):
        self.validate(owner_sid=MAINTENANCE_SID)

    def test_system_is_not_implicitly_trusted(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(
                owner_sid=SYSTEM_SID,
                allowed_sids=(SYSTEM_SID, SERVICE_SID),
            )
        self.assertEqual(caught.exception.code, "CNG_KEY_OWNER_UNTRUSTED")

    def test_extra_or_missing_principal_is_rejected(self):
        for allowed in (
            (SERVICE_SID, OTHER_SID),
            (SERVICE_SID,),
            (SERVICE_SID, MAINTENANCE_SID, OTHER_SID),
        ):
            with self.subTest(allowed=allowed):
                with self.assertRaises(CngKeyPolicyError) as caught:
                    self.validate(allowed_sids=allowed)
                self.assertEqual(
                    caught.exception.code, "CNG_KEY_DACL_PRINCIPALS_UNEXPECTED"
                )

    def test_unprotected_dacl_is_rejected(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(dacl_protected=False)
        self.assertEqual(caught.exception.code, "CNG_KEY_DACL_NOT_PROTECTED")

    def test_wrong_ace_count_is_rejected(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(ace_count=3)
        self.assertEqual(caught.exception.code, "CNG_KEY_DACL_ACE_COUNT_INVALID")

    def test_invalid_service_sid_is_rejected(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(guardian_service_sid=OTHER_SID)
        self.assertEqual(caught.exception.code, "CNG_GUARDIAN_SERVICE_SID_INVALID")

    def test_interactive_user_sid_cannot_be_maintenance_identity(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(maintenance_sid=OTHER_SID)
        self.assertEqual(
            caught.exception.code, "CNG_MAINTENANCE_SID_INVALID"
        )

    def test_invalid_maintenance_sid_is_rejected(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(maintenance_sid="not-a-sid")
        self.assertEqual(caught.exception.code, "CNG_MAINTENANCE_SID_INVALID")

    def test_service_and_maintenance_sids_must_be_distinct(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(maintenance_sid=SERVICE_SID)
        self.assertEqual(
            caught.exception.code, "CNG_MAINTENANCE_SID_MUST_BE_DISTINCT"
        )

    def test_signer_rejects_interactive_user_sid_as_maintenance_identity(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            CngEcdsaP256Signer(
                "Microsoft Platform Crypto Provider",
                "synthetic-key-name",
                guardian_service_sid=SERVICE_SID,
                maintenance_sid=OTHER_SID,
            )
        self.assertEqual(
            caught.exception.code, "CNG_MAINTENANCE_SID_REQUIRED"
        )

    def test_owner_must_be_one_of_the_two_explicit_principals(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(owner_sid=OTHER_SID)
        self.assertEqual(caught.exception.code, "CNG_KEY_OWNER_UNTRUSTED")

    def test_allowed_principals_must_be_exact_strings(self):
        with self.assertRaises(CngKeyPolicyError) as caught:
            self.validate(allowed_sids=(SERVICE_SID, None))
        self.assertEqual(
            caught.exception.code, "CNG_KEY_DACL_PRINCIPALS_UNEXPECTED"
        )


if __name__ == "__main__":
    unittest.main()
