import ctypes
import hashlib
import json
import os
import struct
import unittest
from ctypes import wintypes

from guardian.contracts import AuthorizationDecision, GuardianSnapshot
from guardian.state import GuardianState
from guardian.windows_hello import (
    BoundedWindowsHelloChallengeStore,
    WindowsCngRsaPssSha256Verifier,
    WindowsHelloAssertion,
    WindowsHelloChallenge,
    WindowsHelloCredential,
    WindowsHelloHumanAuthorizationProvider,
    WindowsHelloPurpose,
    validate_windows_hello_rsa_public_blob,
)


def make_snapshot(state=GuardianState.FROZEN, *, interrupted=False, recovery_required=False):
    return GuardianSnapshot(
        state=state,
        epoch=19,
        revision=7,
        runtime_id="hello-runtime-19",
        action_gate_open=False,
        startup_recovery_required=recovery_required,
        interrupted_shutdown=interrupted,
        queued_request_ids=(),
    )


class MemoryCredentialStore:
    def __init__(self):
        self.credential = WindowsHelloCredential(
            credential_id="owner-hello-key-1",
            public_key_blob=b"test-public-key-blob",
        )
        self.calls = 0
        self.fail = False

    def load_active_credential(self):
        self.calls += 1
        if self.fail:
            raise OSError("protected credential store unavailable")
        return self.credential


class MemoryAttemptGuard:
    def __init__(self, allowed=True):
        self.allowed = allowed
        self.started = 0
        self.successes = 0
        self.fail = False

    def begin_attempt(self):
        self.started += 1
        if self.fail:
            raise OSError("durable rate limiter unavailable")
        return self.allowed

    def record_success(self):
        if self.fail:
            raise OSError("durable rate limiter success write failed")
        self.successes += 1


class FakeSignatureVerifier:
    def __init__(self, valid=True):
        self.valid = valid
        self.calls = []

    def verify(self, public_key_blob, message, signature):
        self.calls.append((public_key_blob, message, signature))
        return self.valid


class FakeAssertionBroker:
    def __init__(self, *, signature=b"S" * 256, challenge_id=None, credential_id=None, clock=None, expire=False):
        self.signature = signature
        self.challenge_id = challenge_id
        self.credential_id = credential_id
        self.clock = clock
        self.expire = expire
        self.calls = []
        self.fail = False

    def request_signature(self, challenge, *, signing_payload, required_phrase, deadline_monotonic_ns):
        self.calls.append((challenge, signing_payload, required_phrase, deadline_monotonic_ns))
        if self.fail:
            raise OSError("interactive Windows Hello broker unavailable")
        if self.expire and self.clock is not None:
            self.clock[0] = deadline_monotonic_ns
        return WindowsHelloAssertion(
            challenge_id=self.challenge_id or challenge.challenge_id,
            credential_id=self.credential_id or "owner-hello-key-1",
            signature=self.signature,
        )


class WindowsHelloProviderTests(unittest.TestCase):
    def make_provider(self, *, allowed=True, valid=True, clock=None, broker=None):
        if clock is None:
            clock = [1_000_000]
        store = MemoryCredentialStore()
        guard = MemoryAttemptGuard(allowed=allowed)
        verifier = FakeSignatureVerifier(valid=valid)
        challenge_store = BoundedWindowsHelloChallengeStore(clock_ns=lambda: clock[0])
        broker = broker or FakeAssertionBroker(clock=clock)
        provider = WindowsHelloHumanAuthorizationProvider(
            credential_store=store,
            assertion_broker=broker,
            attempt_guard=guard,
            signature_verifier=verifier,
            challenge_store=challenge_store,
            clock_ns=lambda: clock[0],
            random_bytes=lambda size: b"N" * size,
        )
        return provider, store, guard, verifier, broker, clock, challenge_store

    def test_resume_uses_fresh_nonce_and_binds_runtime_epoch_and_recovery(self):
        provider, store, guard, verifier, broker, clock, _ = self.make_provider()
        result = provider.verify_resume(make_snapshot(recovery_required=True), recovery_required=True)
        self.assertIs(result, AuthorizationDecision.APPROVED)
        self.assertEqual(guard.started, 1)
        self.assertEqual(guard.successes, 1)
        self.assertEqual(store.calls, 1)
        challenge, payload, phrase, deadline = broker.calls[0]
        self.assertIs(challenge.purpose, WindowsHelloPurpose.RESUME)
        self.assertEqual(challenge.runtime_id, "hello-runtime-19")
        self.assertEqual(challenge.state_epoch, 19)
        self.assertTrue(challenge.recovery_required)
        self.assertEqual(challenge.nonce, b"N" * 32)
        self.assertIsNone(phrase)
        self.assertEqual(deadline, challenge.expires_at_monotonic_ns)
        self.assertTrue(payload.startswith(b"JARVIS-WINDOWS-HELLO-AUTH\x00v1\x00"))
        document = json.loads(payload.split(b"\x00", 2)[2])
        self.assertEqual(document["purpose"], "RESUME")
        self.assertEqual(document["runtime_id"], "hello-runtime-19")
        self.assertEqual(document["state_epoch"], 19)
        self.assertTrue(document["recovery_required"])
        self.assertEqual(len(verifier.calls), 1)

    def test_disengage_requires_exact_typed_phrase_in_signed_challenge(self):
        provider, _, guard, verifier, broker, _, _ = self.make_provider()
        result = provider.confirm_disengage(
            make_snapshot(GuardianState.RUNNING), request_id="shutdown-request-1"
        )
        self.assertIs(result, AuthorizationDecision.APPROVED)
        challenge, payload, phrase, _ = broker.calls[0]
        self.assertIs(challenge.purpose, WindowsHelloPurpose.DISENGAGE)
        self.assertEqual(challenge.request_id, "shutdown-request-1")
        self.assertEqual(phrase, "DISENGAGE JARVIS")
        self.assertEqual(challenge.required_phrase, phrase)
        self.assertIn(b"DISENGAGE JARVIS", payload)
        self.assertEqual(guard.successes, 1)
        self.assertEqual(len(verifier.calls), 1)

    def test_invalid_state_or_interrupted_shutdown_never_prompts(self):
        for snap, recovery in (
            (make_snapshot(GuardianState.RUNNING), False),
            (make_snapshot(GuardianState.FROZEN, interrupted=True), False),
        ):
            provider, store, guard, verifier, broker, _, _ = self.make_provider()
            self.assertIs(
                provider.verify_resume(snap, recovery_required=recovery),
                AuthorizationDecision.DENIED,
            )
            self.assertEqual(store.calls, 0)
            self.assertEqual(guard.started, 0)
            self.assertEqual(broker.calls, [])
            self.assertEqual(verifier.calls, [])

    def test_resume_recovery_flag_must_match_exact_guardian_snapshot(self):
        provider, store, guard, _, broker, _, _ = self.make_provider()
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=True),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.started, 0)
        self.assertEqual(store.calls, 0)
        self.assertEqual(broker.calls, [])

    def test_disengage_rejects_invalid_state_and_request_id(self):
        for snap, request_id in (
            (make_snapshot(GuardianState.DISENGAGING), "shutdown-1"),
            (make_snapshot(GuardianState.RUNNING), "../bad"),
        ):
            provider, store, guard, _, broker, _, _ = self.make_provider()
            self.assertIs(
                provider.confirm_disengage(snap, request_id=request_id),
                AuthorizationDecision.DENIED,
            )
            self.assertEqual(store.calls, 0)
            self.assertEqual(guard.started, 0)
            self.assertEqual(broker.calls, [])

    def test_rate_limiter_must_return_exact_true_before_store_or_prompt(self):
        provider, store, guard, verifier, broker, _, _ = self.make_provider(allowed=False)
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.started, 1)
        self.assertEqual(store.calls, 0)
        self.assertEqual(broker.calls, [])
        self.assertEqual(verifier.calls, [])

        class TruthyGuard(MemoryAttemptGuard):
            def begin_attempt(self):
                self.started += 1
                return 1

        store = MemoryCredentialStore()
        broker = FakeAssertionBroker()
        provider = WindowsHelloHumanAuthorizationProvider(
            credential_store=store,
            assertion_broker=broker,
            attempt_guard=TruthyGuard(),
            signature_verifier=FakeSignatureVerifier(),
        )
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(store.calls, 0)

    def test_bad_signature_denies_and_does_not_reset_attempt_window(self):
        provider, _, guard, _, _, _, _ = self.make_provider(valid=False)
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.started, 1)
        self.assertEqual(guard.successes, 0)

    def test_wrong_credential_or_challenge_id_denies(self):
        for broker in (
            FakeAssertionBroker(credential_id="attacker-key"),
            FakeAssertionBroker(challenge_id="0" * 32),
        ):
            provider, _, guard, verifier, _, _, _ = self.make_provider(broker=broker)
            self.assertIs(
                provider.verify_resume(make_snapshot(), recovery_required=False),
                AuthorizationDecision.DENIED,
            )
            self.assertEqual(guard.successes, 0)
            self.assertEqual(verifier.calls, [])

    def test_expired_assertion_is_rejected_after_broker_returns(self):
        clock = [1_000_000]
        broker = FakeAssertionBroker(clock=clock, expire=True)
        provider, _, guard, verifier, _, _, _ = self.make_provider(clock=clock, broker=broker)
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.successes, 0)
        self.assertEqual(verifier.calls, [])

    def test_broker_store_and_rate_limiter_errors_fail_closed(self):
        provider, store, guard, verifier, broker, _, _ = self.make_provider()
        broker.fail = True
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(guard.successes, 0)
        self.assertEqual(verifier.calls, [])

        provider, store, guard, _, broker, _, _ = self.make_provider()
        store.fail = True
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(broker.calls, [])
        self.assertEqual(guard.successes, 0)

        provider, store, guard, _, broker, _, _ = self.make_provider()
        guard.fail = True
        self.assertIs(
            provider.verify_resume(make_snapshot(), recovery_required=False),
            AuthorizationDecision.DENIED,
        )
        self.assertEqual(store.calls, 0)
        self.assertEqual(broker.calls, [])

    def test_challenge_store_is_one_use_and_expires(self):
        clock = [10]
        store = BoundedWindowsHelloChallengeStore(clock_ns=lambda: clock[0])
        challenge = WindowsHelloChallenge(
            challenge_id="a" * 32,
            purpose=WindowsHelloPurpose.RESUME,
            runtime_id="runtime-a",
            state_epoch=1,
            issued_at_monotonic_ns=10,
            expires_at_monotonic_ns=100,
            nonce=b"n" * 32,
        )
        self.assertTrue(store.issue(challenge))
        self.assertEqual(store.consume(challenge.challenge_id), challenge)
        self.assertIsNone(store.consume(challenge.challenge_id))
        self.assertTrue(store.issue(challenge))
        clock[0] = 100
        self.assertIsNone(store.consume(challenge.challenge_id))

    def test_challenge_rejects_invalid_binding_and_ttl(self):
        base = dict(
            challenge_id="b" * 32,
            purpose=WindowsHelloPurpose.RESUME,
            runtime_id="runtime-b",
            state_epoch=1,
            issued_at_monotonic_ns=10,
            expires_at_monotonic_ns=20,
            nonce=b"x" * 32,
        )
        for override in (
            {"nonce": b"short"},
            {"expires_at_monotonic_ns": 10},
            {"expires_at_monotonic_ns": 10 + 60_000_000_001},
            {"request_id": "shutdown-1"},
            {"recovery_required": 1},
        ):
            values = dict(base)
            values.update(override)
            with self.assertRaises((TypeError, ValueError)):
                WindowsHelloChallenge(**values)

        with self.assertRaises(ValueError):
            WindowsHelloChallenge(
                challenge_id="c" * 32,
                purpose=WindowsHelloPurpose.DISENGAGE,
                runtime_id="runtime-b",
                state_epoch=1,
                issued_at_monotonic_ns=10,
                expires_at_monotonic_ns=20,
                nonce=b"x" * 32,
                request_id="shutdown-1",
                required_phrase="wrong phrase",
            )


def make_cng_rsa_key_and_signature(message):
    """Generate a disposable RSA-PSS key/signature using Windows CNG."""
    bcrypt = ctypes.WinDLL("bcrypt.dll", use_last_error=True)
    bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(ctypes.c_void_p), wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.ULONG
    ]
    bcrypt.BCryptOpenAlgorithmProvider.restype = ctypes.c_long
    bcrypt.BCryptGenerateKeyPair.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p), wintypes.ULONG, wintypes.ULONG
    ]
    bcrypt.BCryptGenerateKeyPair.restype = ctypes.c_long
    bcrypt.BCryptFinalizeKeyPair.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    bcrypt.BCryptFinalizeKeyPair.restype = ctypes.c_long
    bcrypt.BCryptExportKey.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, wintypes.LPCWSTR, ctypes.c_void_p,
        wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), wintypes.ULONG
    ]
    bcrypt.BCryptExportKey.restype = ctypes.c_long
    bcrypt.BCryptSignHash.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG,
        ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG), wintypes.ULONG
    ]
    bcrypt.BCryptSignHash.restype = ctypes.c_long
    bcrypt.BCryptDestroyKey.argtypes = [ctypes.c_void_p]
    bcrypt.BCryptDestroyKey.restype = ctypes.c_long
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [ctypes.c_void_p, wintypes.ULONG]
    bcrypt.BCryptCloseAlgorithmProvider.restype = ctypes.c_long

    algorithm = ctypes.c_void_p()
    key = ctypes.c_void_p()
    status = bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(algorithm), "RSA", None, 0)
    if status != 0:
        raise OSError(f"BCryptOpenAlgorithmProvider failed: 0x{status & 0xffffffff:08x}")
    try:
        status = bcrypt.BCryptGenerateKeyPair(algorithm, ctypes.byref(key), 2048, 0)
        if status != 0:
            raise OSError(f"BCryptGenerateKeyPair failed: 0x{status & 0xffffffff:08x}")
        status = bcrypt.BCryptFinalizeKeyPair(key, 0)
        if status != 0:
            raise OSError(f"BCryptFinalizeKeyPair failed: 0x{status & 0xffffffff:08x}")

        needed = wintypes.ULONG()
        status = bcrypt.BCryptExportKey(
            key, None, "RSAPUBLICBLOB", None, 0, ctypes.byref(needed), 0
        )
        if needed.value == 0:
            raise OSError(f"BCryptExportKey size query failed: 0x{status & 0xffffffff:08x}")
        blob_buffer = ctypes.create_string_buffer(needed.value)
        status = bcrypt.BCryptExportKey(
            key, None, "RSAPUBLICBLOB", blob_buffer, needed.value, ctypes.byref(needed), 0
        )
        if status != 0:
            raise OSError(f"BCryptExportKey failed: 0x{status & 0xffffffff:08x}")
        public_blob = blob_buffer.raw[:needed.value]

        digest = hashlib.sha256(message).digest()
        digest_buffer = ctypes.create_string_buffer(digest)
        padding = type("PSS_PADDING_INFO", (ctypes.Structure,), {
            "_fields_": [("pszAlgId", wintypes.LPCWSTR), ("cbSalt", wintypes.ULONG)]
        })("SHA256", 32)
        signature_size = wintypes.ULONG()
        status = bcrypt.BCryptSignHash(
            key, ctypes.byref(padding), digest_buffer, len(digest),
            None, 0, ctypes.byref(signature_size), 0x00000008
        )
        if signature_size.value == 0:
            raise OSError(f"BCryptSignHash size query failed: 0x{status & 0xffffffff:08x}")
        signature_buffer = ctypes.create_string_buffer(signature_size.value)
        status = bcrypt.BCryptSignHash(
            key, ctypes.byref(padding), digest_buffer, len(digest),
            signature_buffer, signature_size.value, ctypes.byref(signature_size), 0x00000008
        )
        if status != 0:
            raise OSError(f"BCryptSignHash failed: 0x{status & 0xffffffff:08x}")
        return public_blob, signature_buffer.raw[:signature_size.value]
    finally:
        if key:
            bcrypt.BCryptDestroyKey(key)
        bcrypt.BCryptCloseAlgorithmProvider(algorithm, 0)


class WindowsCngVerifierTests(unittest.TestCase):
    def make_public_blob(self):
        modulus = b"\x80" + b"\x11" * 254 + b"\x01"
        return struct.pack("<6I", 0x31415352, 2048, 3, 256, 0, 0) + b"\x01\x00\x01" + modulus

    def test_public_blob_shape_is_strict(self):
        valid = self.make_public_blob()
        validate_windows_hello_rsa_public_blob(valid)
        invalid = (
            b"",
            valid[:-1],
            b"BAD!" + valid[4:],
            struct.pack("<6I", 0x31415352, 1024, 3, 256, 0, 0) + valid[24:],
            valid[:24] + b"\x01\x00\x03" + valid[27:],
        )
        for blob in invalid:
            with self.subTest(blob_length=len(blob)):
                with self.assertRaises(ValueError):
                    validate_windows_hello_rsa_public_blob(blob)

    @unittest.skipUnless(os.name == "nt", "Windows CNG is only available on Windows")
    def test_real_cng_rsa_pss_signature_verifies_and_tampering_fails(self):
        message = b"JARVIS Windows Hello CNG integration test"
        public_blob, signature = make_cng_rsa_key_and_signature(message)
        validate_windows_hello_rsa_public_blob(public_blob)
        verifier = WindowsCngRsaPssSha256Verifier()
        self.assertTrue(
            verifier.verify(public_blob, message, signature),
            verifier.last_error_code,
        )
        self.assertFalse(verifier.verify(public_blob, message + b"!", signature))
        changed = bytes([signature[0] ^ 1]) + signature[1:]
        self.assertFalse(verifier.verify(public_blob, message, changed))


if __name__ == "__main__":
    unittest.main()
