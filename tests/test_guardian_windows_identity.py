from __future__ import annotations

import ctypes
from dataclasses import replace
import os
import subprocess
import threading
import sys
import unittest
import uuid
from unittest.mock import Mock, patch

from guardian.windows_identity import (
    WindowsPeerIdentityError,
    WindowsPipePeerExpectation,
    WindowsPipePeerIdentity,
    WindowsServicePeerExpectation,
    WindowsServicePeerIdentity,
    WindowsPipeServerIdentity,
    PROCESS_QUERY_LIMITED_INFORMATION,
    verify_named_pipe_service_server,
    inspect_named_pipe_service_server,
    _token_buffer,
    TOKEN_USER_CLASS,
    open_verified_guardian_named_pipe_client,
    lookup_nt_service_sid,
    query_service_sid_type,
    configure_jarvis_service_sid_restricted,
    SERVICE_QUERY_CONFIG,
    SC_MANAGER_CONNECT,
    _windows_api,
    _query_service_configuration,
    SERVICE_QUERY_STATUS,
    SERVICE_CHANGE_CONFIG,
    SERVICE_WIN32_OWN_PROCESS,
    _validate_guardian_service_configuration,
    lock_jarvis_service_control_dacl,
    verify_named_pipe_service_client,
    receive_guardian_service_hello_and_verify,
    open_guardian_named_pipe_client,
    write_guardian_pipe_message,
    inspect_named_pipe_client,
    verify_named_pipe_client,
    build_guardian_pipe_sddl,
    create_guardian_named_pipe,
    close_guardian_named_pipe,
    connect_guardian_named_pipe,
    get_process_session_id,
    _bind_appcontainer_object_path_to_session,
    read_guardian_pipe_message,
    receive_guardian_hello_and_verify,
    PIPE_HELLO,
    PIPE_CLIENT_ACCESS,
    _TOKEN_GROUPS,
    _token_group_sid_strings,
    _package_family_name_from_token,
    MAX_PACKAGE_FAMILY_NAME_CHARS,
    APPMODEL_ERROR_NO_PACKAGE,
)




def _create_native_test_pipe(pipe_name: str) -> int:
    """Create an ephemeral pipe using the test process default DACL.

    Native identity/handshake tests need the current CI user to connect. They
    intentionally do not exercise the production AppContainer-only pipe ACL;
    that ACL is covered separately by SDDL contract tests.
    """
    kernel32, _ = _windows_api()
    handle = kernel32.CreateNamedPipeW(
        pipe_name,
        0x00000003 | 0x00080000 | 0x40000000,  # duplex, first instance, overlapped
        0x00000004 | 0x00000002 | 0x00000008,  # message, message read mode, reject remote
        1,
        65536,
        65536,
        0,
        None,  # default DACL: test runner only, never used by production code
    )
    invalid = ctypes.c_void_p(-1).value
    if not handle or handle == invalid:
        raise OSError(ctypes.get_last_error(), "CreateNamedPipeW test pipe failed")
    return int(handle)


class WindowsPeerIdentityContractTests(unittest.TestCase):
    def setUp(self):
        self.expected = WindowsPipePeerExpectation(
            user_sid="S-1-5-21-111-222-333-1001",
            appcontainer_sid="S-1-15-2-123456789",
        )
        self.identity = WindowsPipePeerIdentity(
            user_sid=self.expected.user_sid,
            appcontainer_sid=self.expected.appcontainer_sid,
            integrity_rid=0x1000,
            is_appcontainer=True,
        )

    @patch("guardian.windows_identity.inspect_current_process_service_identity")
    def test_current_process_service_identity_checks_expected_restricted_sid(self, inspect):
        from guardian.windows_identity import verify_current_process_service_identity

        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        identity = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset({expected.service_sid}),
        )
        inspect.return_value = identity
        self.assertEqual(verify_current_process_service_identity(expected), identity)
        inspect.assert_called_once_with()

    @patch("guardian.windows_identity.inspect_current_process_service_identity")
    def test_current_process_service_identity_rejects_nonrestricted_service(self, inspect):
        from guardian.windows_identity import verify_current_process_service_identity

        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        inspect.return_value = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset(),
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "SERVICE_SID_NOT_RESTRICTED"):
            verify_current_process_service_identity(expected)

    def test_pipe_expectation_rejects_invalid_session_ids(self):
        for value in (-1, 0x1_0000_0000, True, "1"):
            with self.subTest(session_id=value):
                with self.assertRaises(ValueError):
                    WindowsPipePeerExpectation(
                        self.expected.user_sid,
                        self.expected.appcontainer_sid,
                        session_id=value,
                    )

    def test_appcontainer_object_path_is_rebound_to_target_session(self):
        self.assertEqual(
            _bind_appcontainer_object_path_to_session(
                r"\Sessions\0\AppContainerNamedObjects\S-1-15-2-123",
                7,
            ),
            r"Sessions\7\AppContainerNamedObjects\S-1-15-2-123",
        )
        self.assertEqual(
            _bind_appcontainer_object_path_to_session(
                r"AppContainerNamedObjects\S-1-15-2-123",
                0,
            ),
            r"Sessions\0\AppContainerNamedObjects\S-1-15-2-123",
        )
        with self.assertRaises(WindowsPeerIdentityError):
            _bind_appcontainer_object_path_to_session(r"Sessions\0\Other\Name", 1)

    def test_get_process_session_id_uses_session_of_held_process_handle(self):
        class Kernel:
            def WaitForSingleObject(self, handle, timeout):
                if handle.value != 1234 or timeout != 0:
                    raise AssertionError("unexpected retained process wait")
                return 258  # WAIT_TIMEOUT: the original process is still alive

            def GetProcessId(self, handle):
                if handle.value != 1234:
                    raise AssertionError("unexpected retained process handle")
                return 4321

            def ProcessIdToSessionId(self, process_id, output):
                if process_id != 4321:
                    raise AssertionError("unexpected process ID derived from handle")
                ctypes.cast(
                    output, ctypes.POINTER(ctypes.c_uint32)
                ).contents.value = 9
                return True

        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(Kernel(), None),
        ):
            self.assertEqual(get_process_session_id(1234), 9)

    def test_get_process_session_id_rejects_exited_handle_before_pid_lookup(self):
        class Kernel:
            def WaitForSingleObject(self, _handle, _timeout):
                return 0  # WAIT_OBJECT_0: process already exited

            def GetProcessId(self, _handle):
                raise AssertionError("must not query a PID after process exit")

        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(Kernel(), None),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PROCESS_EXITED_BEFORE_SESSION_QUERY"
            ):
                get_process_session_id(1234)

    def test_get_process_session_id_rejects_exit_during_pid_lookup(self):
        class Kernel:
            def __init__(self):
                self.wait_results = iter((258, 0))

            def WaitForSingleObject(self, _handle, _timeout):
                return next(self.wait_results)

            def GetProcessId(self, _handle):
                return 4321

            def ProcessIdToSessionId(self, _process_id, output):
                ctypes.cast(
                    output, ctypes.POINTER(ctypes.c_uint32)
                ).contents.value = 9
                return True

        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(Kernel(), None),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PROCESS_EXITED_DURING_SESSION_QUERY"
            ):
                get_process_session_id(1234)

    def test_pipe_expectation_requires_process_id_and_creation_time_together(self):
        with self.assertRaises(ValueError):
            WindowsPipePeerExpectation(
                self.expected.user_sid,
                self.expected.appcontainer_sid,
                process_id=123,
            )
        with self.assertRaises(ValueError):
            WindowsPipePeerExpectation(
                self.expected.user_sid,
                self.expected.appcontainer_sid,
                process_creation_time_100ns=123,
            )
        with self.assertRaises(ValueError):
            WindowsPipePeerExpectation(
                self.expected.user_sid,
                self.expected.appcontainer_sid,
                process_id=0,
                process_creation_time_100ns=123,
            )

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_verify_named_pipe_client_rejects_wrong_windows_session(self, inspect):
        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            session_id=7,
        )
        inspect.return_value = replace(self.identity, session_id=8)
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_PIPE_CLIENT_SESSION"
        ):
            verify_named_pipe_client(456, expected)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_verify_named_pipe_client_rejects_same_role_different_pid(self, inspect):
        inspect.return_value = replace(
            self.identity,
            process_id=999,
            process_creation_time_100ns=987654321,
        )
        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            process_id=123,
            process_creation_time_100ns=987654321,
        )
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_PIPE_CLIENT_PROCESS_ID"
        ):
            verify_named_pipe_client(456, expected)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_verify_named_pipe_client_rejects_pid_reuse_creation_time_mismatch(self, inspect):
        inspect.return_value = replace(
            self.identity,
            process_id=123,
            process_creation_time_100ns=222,
        )
        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            process_id=123,
            process_creation_time_100ns=111,
        )
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_PIPE_CLIENT_PROCESS_INSTANCE"
        ):
            verify_named_pipe_client(456, expected)

    def test_expectation_rejects_unbounded_or_non_sid_values(self):
        for value in ("", "user", "S-1-" + "1" * 200):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    WindowsPipePeerExpectation(value, self.expected.appcontainer_sid)
        for value in ("S-1-5-18", "S-1-15-2-" + "1" * 200):
            with self.subTest(appcontainer_sid=value):
                with self.assertRaises(ValueError):
                    WindowsPipePeerExpectation(
                        self.expected.user_sid, value
                    )

    def test_pipe_handle_must_be_a_positive_exact_integer(self):
        for value in (0, -1, True, "123", None):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    inspect_named_pipe_client(value)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_accepts_exact_provisioned_low_integrity_appcontainer(self, inspect):
        inspect.return_value = self.identity
        self.assertEqual(verify_named_pipe_client(123, self.expected), self.identity)
        inspect.assert_called_once_with(123)

    @patch("guardian.windows_identity.inspect_named_pipe_client")

    def test_package_family_name_is_bounded_and_validated(self):
        valid = "Jarvis.WindowsHello_1234567890123"
        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            package_family_name=valid,
        )
        self.assertEqual(expected.package_family_name, valid)
        for invalid in ("", "not-a-package-family", "Jarvis.App_123", "A" * (MAX_PACKAGE_FAMILY_NAME_CHARS + 1)):
            with self.subTest(invalid=invalid):
                with self.assertRaises(ValueError):
                    WindowsPipePeerExpectation(
                        self.expected.user_sid,
                        self.expected.appcontainer_sid,
                        package_family_name=invalid,
                    )
        with self.assertRaises(ValueError):
            WindowsPipePeerIdentity(
                self.expected.user_sid,
                self.expected.appcontainer_sid,
                0x1000,
                True,
                package_family_name="not-a-package-family",
            )

    def test_package_family_name_is_read_from_token_not_caller_data(self):
        package_family_name = "Jarvis.WindowsHello_1234567890123"

        class Kernel:
            def __init__(self):
                self.calls = 0
                self.GetPackageFamilyNameFromToken = Mock(side_effect=self.query)

            def query(self, token, length_ptr, output):
                if token.value != 456:
                    raise AssertionError("unexpected token handle")
                length = ctypes.cast(
                    length_ptr, ctypes.POINTER(ctypes.c_uint32)
                )
                self.calls += 1
                if output is None:
                    length.contents.value = len(package_family_name) + 1
                    return 122
                source = ctypes.create_unicode_buffer(package_family_name)
                ctypes.memmove(
                    output,
                    source,
                    (len(package_family_name) + 1) * ctypes.sizeof(ctypes.c_wchar),
                )
                return 0

        kernel = Kernel()
        self.assertEqual(
            _package_family_name_from_token(kernel, ctypes.c_void_p(456)),
            package_family_name,
        )
        self.assertEqual(kernel.calls, 2)

    def test_unpackaged_token_has_no_package_family_name(self):
        kernel = type("Kernel", (), {})()
        kernel.GetPackageFamilyNameFromToken = Mock(
            return_value=APPMODEL_ERROR_NO_PACKAGE
        )
        self.assertIsNone(
            _package_family_name_from_token(kernel, ctypes.c_void_p(456))
        )
        kernel.GetPackageFamilyNameFromToken.assert_called_once()

    def test_package_family_query_errors_fail_closed(self):
        kernel = type("Kernel", (), {})()
        kernel.GetPackageFamilyNameFromToken = Mock(return_value=5)
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "PACKAGE_FAMILY_QUERY_FAILED"
        ):
            _package_family_name_from_token(kernel, ctypes.c_void_p(456))

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_package_peer_verification_requires_exact_package_family(self, inspect):
        package_family_name = "Jarvis.WindowsHello_1234567890123"
        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            package_family_name=package_family_name,
        )
        inspect.return_value = replace(
            self.identity, package_family_name=package_family_name
        )
        self.assertEqual(
            verify_named_pipe_client(123, expected).package_family_name,
            package_family_name,
        )
        inspect.return_value = self.identity
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_PACKAGE_FAMILY_NAME"
        ):
            verify_named_pipe_client(123, expected)
        inspect.return_value = replace(
            self.identity, package_family_name="Other.Broker_1234567890123"
        )
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_PACKAGE_FAMILY_NAME"
        ):
            verify_named_pipe_client(123, expected)

    @patch("guardian.windows_identity.inspect_process_appcontainer_identity")
    def test_process_appcontainer_verification_requires_package_family(self, inspect):
        from guardian.windows_identity import verify_process_appcontainer_identity

        package_family_name = "Jarvis.WindowsHello_1234567890123"
        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            package_family_name=package_family_name,
        )
        inspect.return_value = replace(
            self.identity, package_family_name=package_family_name
        )
        self.assertEqual(
            verify_process_appcontainer_identity(123, expected).package_family_name,
            package_family_name,
        )
        inspect.return_value = self.identity
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_PROCESS_PACKAGE_FAMILY_NAME"
        ):
            verify_process_appcontainer_identity(123, expected)

    def test_rejects_wrong_user_even_when_package_sid_matches(self, inspect):
        inspect.return_value = WindowsPipePeerIdentity(
            "S-1-5-21-999-999-999-1001",
            self.expected.appcontainer_sid, 0x1000, True,
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_USER_SID"):
            verify_named_pipe_client(123, self.expected)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_rejects_wrong_role_appcontainer(self, inspect):
        inspect.return_value = WindowsPipePeerIdentity(
            self.expected.user_sid, "S-1-15-2-999", 0x1000, True,
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_APPCONTAINER_SID"):
            verify_named_pipe_client(123, self.expected)

    @patch("guardian.windows_identity.inspect_named_pipe_client")
    def test_rejects_non_low_integrity_peer(self, inspect):
        inspect.return_value = WindowsPipePeerIdentity(
            self.expected.user_sid, self.expected.appcontainer_sid, 0x2000, True,
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_INTEGRITY_LEVEL"):
            verify_named_pipe_client(123, self.expected)





    def test_service_mutation_helpers_only_target_owner_approved_guardian(self):
        helpers = (
            configure_jarvis_service_sid_restricted,
            lock_jarvis_service_control_dacl,
        )
        for helper in helpers:
            for name in (
                "EventLog", "JARVIS", "JARVIS Guardian", "JARVIS\\Core",
                "JARVISCore", "JARVISExecutor",
            ):
                with self.subTest(helper=helper.__name__, name=name):
                    with patch("guardian.windows_identity._windows_api") as windows_api:
                        with self.assertRaises(ValueError):
                            helper(name)
                        windows_api.assert_not_called()

        # Guardian SID configuration may reach the mocked SCM boundary.
        with patch(
            "guardian.windows_identity._windows_api",
            side_effect=RuntimeError("WINDOWS_API_REACHED"),
        ) as windows_api:
            with self.assertRaisesRegex(RuntimeError, "WINDOWS_API_REACHED"):
                configure_jarvis_service_sid_restricted("JARVISGuardian")
            windows_api.assert_called_once_with()

        # DACL mutation must remain disabled until a narrow maintenance
        # principal is selected; it must not even open the SCM.
        with patch("guardian.windows_identity._windows_api") as windows_api:
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "MAINTENANCE_PRINCIPAL_NOT_CONFIGURED"
            ):
                lock_jarvis_service_control_dacl("JARVISGuardian")
            windows_api.assert_not_called()

    def test_guardian_service_must_be_own_process_under_virtual_account(self):
        _validate_guardian_service_configuration(
            SERVICE_WIN32_OWN_PROCESS, r"NT SERVICE\JARVISGuardian"
        )
        for service_type in (0, 0x20, 0x110, True, "16"):
            with self.subTest(service_type=service_type):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "GUARDIAN_MUST_RUN_AS_OWN_PROCESS"
                ):
                    _validate_guardian_service_configuration(
                        service_type, r"NT SERVICE\JARVISGuardian"
                    )
        for account in (
            "LocalSystem", r"NT AUTHORITY\LocalService",
            r"NT SERVICE\JARVISCore", "", None,
        ):
            with self.subTest(account=account):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "GUARDIAN_MUST_USE_VIRTUAL_SERVICE_ACCOUNT"
                ):
                    _validate_guardian_service_configuration(
                        SERVICE_WIN32_OWN_PROCESS, account
                    )

    def test_guardian_sid_configuration_refuses_shared_process_before_mutation(self):
        for service_type, start_name, expected_code in (
            (0x20, r"NT SERVICE\JARVISGuardian", "GUARDIAN_MUST_RUN_AS_OWN_PROCESS"),
            (SERVICE_WIN32_OWN_PROCESS, "LocalSystem", "GUARDIAN_MUST_USE_VIRTUAL_SERVICE_ACCOUNT"),
        ):
            with self.subTest(service_type=service_type, start_name=start_name):
                with patch("guardian.windows_identity._windows_api") as windows_api, patch(
                    "guardian.windows_identity._query_service_configuration",
                    return_value=(service_type, start_name),
                ):
                    kernel32 = Mock()
                    advapi32 = Mock()
                    windows_api.return_value = (kernel32, advapi32)
                    advapi32.OpenSCManagerW.return_value = 100
                    advapi32.OpenServiceW.return_value = 200
                    with self.assertRaisesRegex(
                        WindowsPeerIdentityError, expected_code
                    ):
                        configure_jarvis_service_sid_restricted("JARVISGuardian")
                    advapi32.ChangeServiceConfig2W.assert_not_called()
                    advapi32.QueryServiceStatus.assert_not_called()
                    self.assertEqual(advapi32.CloseServiceHandle.call_count, 2)

    def test_guardian_sid_configuration_requests_status_query_access(self):
        with patch("guardian.windows_identity._windows_api") as windows_api, patch(
            "guardian.windows_identity._query_service_configuration",
            return_value=(SERVICE_WIN32_OWN_PROCESS, r"NT SERVICE\JARVISGuardian"),
        ):
            kernel32 = Mock()
            advapi32 = Mock()
            windows_api.return_value = (kernel32, advapi32)
            advapi32.OpenSCManagerW.return_value = 100
            advapi32.OpenServiceW.return_value = 200
            # Stop immediately after OpenServiceW. The test is about the
            # requested access mask, not changing any real service.
            advapi32.QueryServiceStatus.side_effect = RuntimeError("STOP_AFTER_ACCESS_CHECK")
            with self.assertRaisesRegex(RuntimeError, "STOP_AFTER_ACCESS_CHECK"):
                configure_jarvis_service_sid_restricted("JARVISGuardian")
            requested = advapi32.OpenServiceW.call_args.args[2]
            self.assertEqual(
                requested,
                SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG,
            )
            advapi32.ChangeServiceConfig2W.assert_not_called()
            self.assertEqual(advapi32.CloseServiceHandle.call_count, 2)

    @unittest.skipUnless(os.name == "nt", "service configuration query requires Windows")
    def test_service_sid_type_query_reads_builtin_service_without_modifying_it(self):
        sid_type = query_service_sid_type("EventLog")
        self.assertIn(sid_type, (0, 1, 3))

    def test_service_sid_lookup_rejects_invalid_service_names(self):
        for name in ("", "NT SERVICE\\JARVISCore", "..", "a" * 81, "JARVIS/Core"):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    lookup_nt_service_sid(name)

    @unittest.skipUnless(os.name == "nt", "service configuration query requires Windows")
    def test_native_query_service_configuration_reads_builtin_service(self):
        _, advapi32 = _windows_api()
        scm = advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
        self.assertTrue(scm)
        service = None
        try:
            service = advapi32.OpenServiceW(
                scm, "EventLog", SERVICE_QUERY_CONFIG
            )
            self.assertTrue(service)
            service_type, start_name = _query_service_configuration(
                advapi32, service
            )
            self.assertIn(service_type, (0x10, 0x20))
            self.assertIsInstance(start_name, str)
            self.assertTrue(start_name)
        finally:
            if service:
                advapi32.CloseServiceHandle(service)
            advapi32.CloseServiceHandle(scm)

    @unittest.skipUnless(os.name == "nt", "service SID lookup requires Windows")
    def test_service_sid_lookup_resolves_builtin_windows_service(self):
        sid = lookup_nt_service_sid("EventLog")
        self.assertRegex(sid, r"^S-1-5-80-(?:[0-9]+-){4}[0-9]+$")

    def test_client_verifies_pipe_server_process_token_as_guardian_service(self):
        service_sid = "S-1-5-80-111-222-333-444-555"
        expected = WindowsServicePeerExpectation(service_sid)
        service_identity = WindowsServicePeerIdentity(
            user_sid=service_sid,
            group_sids=frozenset({service_sid}),
            restricted_sids=frozenset({service_sid}),
        )

        with patch("guardian.windows_identity._windows_api") as windows_api, patch(
            "guardian.windows_identity._inspect_service_token",
            return_value=service_identity,
        ) as inspect_token:
            kernel32 = Mock()
            advapi32 = Mock()
            windows_api.return_value = (kernel32, advapi32)

            def set_server_pid(pipe, pid_out):
                ctypes.cast(
                    pid_out, ctypes.POINTER(ctypes.c_uint32)
                ).contents.value = 4321
                return True

            def open_process_token(process, access, token_out):
                ctypes.cast(
                    token_out, ctypes.POINTER(ctypes.c_void_p)
                ).contents.value = 0x5678
                return True

            kernel32.GetNamedPipeServerProcessId.side_effect = set_server_pid
            kernel32.OpenProcess.return_value = 0x1234
            advapi32.OpenProcessToken.side_effect = open_process_token

            result = verify_named_pipe_service_server(99, expected)

            self.assertEqual(result, WindowsPipeServerIdentity(4321, service_identity))
            kernel32.OpenProcess.assert_called_once_with(
                PROCESS_QUERY_LIMITED_INFORMATION, False, 4321
            )
            advapi32.OpenProcessToken.assert_called_once()
            inspect_token.assert_called_once_with(advapi32, unittest.mock.ANY)
            self.assertEqual(kernel32.CloseHandle.call_count, 2)

    def test_verified_client_opener_returns_only_after_server_authentication(self):
        expected = WindowsServicePeerExpectation(
            "S-1-5-80-111-222-333-444-555"
        )
        server = WindowsPipeServerIdentity(
            4321,
            WindowsServicePeerIdentity(
                user_sid=expected.service_sid,
                group_sids=frozenset({expected.service_sid}),
                restricted_sids=frozenset({expected.service_sid}),
            ),
        )
        with patch(
            "guardian.windows_identity.open_guardian_named_pipe_client",
            return_value=77,
        ) as open_pipe, patch(
            "guardian.windows_identity.verify_named_pipe_service_server",
            return_value=server,
        ) as verify_server:
            handle, verified = open_verified_guardian_named_pipe_client(
                r"\\.\pipe\LOCAL\JARVIS.Guardian.test",
                expected_server=expected,
                timeout_ms=1234,
            )
        self.assertEqual((handle, verified), (77, server))
        open_pipe.assert_called_once_with(
            r"\\.\pipe\LOCAL\JARVIS.Guardian.test",
            timeout_ms=1234, stop_event=None,
        )
        verify_server.assert_called_once_with(77, expected)

    def test_verified_client_opener_closes_pipe_on_server_authentication_failure(self):
        expected = WindowsServicePeerExpectation(
            "S-1-5-80-111-222-333-444-555"
        )
        with patch(
            "guardian.windows_identity.open_guardian_named_pipe_client",
            return_value=77,
        ), patch(
            "guardian.windows_identity.verify_named_pipe_service_server",
            side_effect=WindowsPeerIdentityError("UNEXPECTED_SERVICE_USER_SID"),
        ), patch(
            "guardian.windows_identity.close_guardian_named_pipe"
        ) as close_pipe:
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "UNEXPECTED_SERVICE_USER_SID"
            ):
                open_verified_guardian_named_pipe_client(
                    r"\\.\pipe\LOCAL\JARVIS.Guardian.test",
                    expected_server=expected,
                )
        close_pipe.assert_called_once_with(77)

    def test_client_rejects_pipe_server_with_wrong_service_identity(self):
        expected = WindowsServicePeerExpectation(
            "S-1-5-80-111-222-333-444-555"
        )
        wrong_identity = WindowsServicePeerIdentity(
            user_sid="S-1-5-80-999-888-777-666-555",
            group_sids=frozenset(),
            restricted_sids=frozenset(),
        )
        with patch(
            "guardian.windows_identity.inspect_named_pipe_service_server",
            return_value=WindowsPipeServerIdentity(1234, wrong_identity),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "UNEXPECTED_SERVICE_USER_SID"
            ):
                verify_named_pipe_service_server(99, expected)

    def test_server_identity_inspection_rejects_invalid_pipe_handle(self):
        for handle in (0, -1, True, "99", None):
            with self.subTest(handle=handle), self.assertRaises(ValueError):
                inspect_named_pipe_service_server(handle)

    def test_service_peer_expectation_rejects_unbounded_sid(self):
        oversized = "S-1-5-80-" + "-".join(["1"] * 100)
        with self.assertRaises(ValueError):
            WindowsServicePeerExpectation(oversized)

    def test_token_info_size_validation_is_bounded(self):
        from guardian.windows_identity import _validate_token_info_size

        self.assertEqual(_validate_token_info_size(1024 * 1024), 1024 * 1024)
        for size in (0, -1, True, "1024"):
            with self.subTest(size=size), self.assertRaises(
                WindowsPeerIdentityError
            ):
                _validate_token_info_size(size)
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "TOKEN_INFO_SIZE_EXCEEDED"
        ):
            _validate_token_info_size(1024 * 1024 + 1)

    def test_service_peer_expectation_requires_virtual_service_sid(self):
        for sid in ("S-1-5-21-1-2-3-1001", "S-1-5-80-1-2", "S-1-5-80-1-2-3-4-5-extra"):
            with self.subTest(sid=sid):
                with self.assertRaises(ValueError):
                    WindowsServicePeerExpectation(sid)

    @patch("guardian.windows_identity._sid_string")
    @patch("guardian.windows_identity._token_buffer")
    def test_disabled_or_deny_only_service_group_does_not_count_as_enabled(
        self, token_buffer, sid_string
    ):
        group = _TOKEN_GROUPS()
        group.GroupCount = 1
        group.Groups[0].Sid = ctypes.c_void_p(0x1234)
        group.Groups[0].Attributes = 0x10  # SE_GROUP_USE_FOR_DENY_ONLY
        token_buffer.return_value = ctypes.create_string_buffer(
            ctypes.string_at(ctypes.addressof(group), ctypes.sizeof(group))
        )
        sid_string.return_value = "S-1-5-80-111-222-333-444-555"
        self.assertEqual(
            _token_group_sid_strings(None, 1, 2, enabled_only=True),
            frozenset(),
        )

    @patch("guardian.windows_identity._sid_string")
    @patch("guardian.windows_identity._token_buffer")
    def test_enabled_service_group_is_retained_for_access_check(
        self, token_buffer, sid_string
    ):
        group = _TOKEN_GROUPS()
        group.GroupCount = 1
        group.Groups[0].Sid = ctypes.c_void_p(0x1234)
        group.Groups[0].Attributes = 0x04  # SE_GROUP_ENABLED
        token_buffer.return_value = ctypes.create_string_buffer(
            ctypes.string_at(ctypes.addressof(group), ctypes.sizeof(group))
        )
        sid_string.return_value = "S-1-5-80-111-222-333-444-555"
        self.assertEqual(
            _token_group_sid_strings(None, 1, 2, enabled_only=True),
            frozenset({"S-1-5-80-111-222-333-444-555"}),
        )

    @patch("guardian.windows_identity.inspect_named_pipe_service_client")
    def test_accepts_expected_restricted_service_identity(self, inspect):
        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        identity = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset({expected.service_sid, "S-1-5-33"}),
        )
        inspect.return_value = identity
        self.assertEqual(verify_named_pipe_service_client(456, expected), identity)

    @patch("guardian.windows_identity.inspect_named_pipe_service_client")
    def test_rejects_service_sid_missing_from_restricted_list(self, inspect):
        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        inspect.return_value = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset({"S-1-5-33"}),
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "SERVICE_SID_NOT_RESTRICTED"):
            verify_named_pipe_service_client(456, expected)

    @patch("guardian.windows_identity.inspect_named_pipe_service_client")
    def test_rejects_same_user_or_other_role_service(self, inspect):
        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        inspect.return_value = WindowsServicePeerIdentity(
            user_sid="S-1-5-21-111-222-333-1001",
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset({expected.service_sid}),
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_SERVICE_USER_SID"):
            verify_named_pipe_service_client(456, expected)

    @patch("guardian.windows_identity.inspect_named_pipe_service_client")
    def test_rejects_service_sid_not_enabled_in_normal_groups(self, inspect):
        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        inspect.return_value = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset(),
            restricted_sids=frozenset({expected.service_sid}),
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "SERVICE_SID_NOT_ENABLED"):
            verify_named_pipe_service_client(456, expected)

    def test_pipe_dacl_requires_both_user_and_package_principals_and_low_label(self):
        service_sid = "S-1-5-80-111-222-333-444-555"
        sddl = build_guardian_pipe_sddl(
            service_sid,
            self.expected.user_sid,
            self.expected.appcontainer_sid,
        )
        self.assertTrue(sddl.startswith("D:P"))
        self.assertEqual(PIPE_CLIENT_ACCESS, 0x0012019B)
        # FILE_APPEND_DATA (0x4) aliases FILE_CREATE_PIPE_INSTANCE. The client
        # must not receive it, nor rights to change the pipe DACL or owner.
        self.assertEqual(PIPE_CLIENT_ACCESS & 0x00000004, 0)
        self.assertEqual(PIPE_CLIENT_ACCESS & 0x00040000, 0)  # WRITE_DAC
        self.assertEqual(PIPE_CLIENT_ACCESS & 0x00080000, 0)  # WRITE_OWNER
        self.assertIn("(A;;GA;;;SY)", sddl)
        self.assertIn(f"(A;;GA;;;{service_sid})", sddl)
        self.assertIn(f"(A;;0x0012019B;;;{self.expected.user_sid})", sddl)
        self.assertIn(f"(A;;0x0012019B;;;{self.expected.appcontainer_sid})", sddl)
        self.assertTrue(sddl.endswith("S:(ML;;NW;;;LW)"))
        self.assertNotIn("GRGW", sddl)
        self.assertNotIn("WD", sddl)
        self.assertNotIn("AU", sddl)

    def test_pipe_dacl_rejects_wrong_sid_authorities_and_unbounded_values(self):
        service_sid = "S-1-5-80-111-222-333-444-555"
        with self.assertRaisesRegex(ValueError, "NT SERVICE SID"):
            build_guardian_pipe_sddl(
                self.expected.appcontainer_sid,
                self.expected.user_sid,
                self.expected.appcontainer_sid,
            )
        with self.assertRaisesRegex(ValueError, "user SID"):
            build_guardian_pipe_sddl(
                service_sid,
                self.expected.appcontainer_sid,
                self.expected.appcontainer_sid,
            )
        with self.assertRaisesRegex(ValueError, "AppContainer SID"):
            build_guardian_pipe_sddl(
                service_sid,
                self.expected.user_sid,
                self.expected.user_sid,
            )
        with self.assertRaisesRegex(ValueError, "NT SERVICE SID"):
            build_guardian_pipe_sddl(
                "S-1-5-18", self.expected.user_sid, self.expected.appcontainer_sid
            )
        with self.assertRaisesRegex(ValueError, "AppContainer SID"):
            build_guardian_pipe_sddl(service_sid, self.expected.user_sid, "S-1-15-2")
        with self.assertRaises(ValueError):
            build_guardian_pipe_sddl(
                service_sid,
                "S-1-15-2-" + "1" * 200,
                self.expected.appcontainer_sid,
            )

    def test_pipe_dacl_does_not_confuse_user_and_package_principals(self):
        service_sid = "S-1-5-80-111-222-333-444-555"
        with self.assertRaises(ValueError):
            build_guardian_pipe_sddl(
                service_sid,
                self.expected.appcontainer_sid,
                self.expected.appcontainer_sid,
            )

    def test_appcontainer_pipe_server_path_is_resolved_to_package_namespace(self):
        from guardian.windows_identity import _qualify_appcontainer_local_pipe_name

        with patch("guardian.windows_identity._windows_api") as windows_api, patch(
            "guardian.windows_identity.ctypes.WinDLL"
        ) as win_dll:
            class Kernel:
                pass

            class Advapi:
                pass

            kernel = Kernel()
            advapi = Advapi()

            def convert_sid(sid, output):
                ctypes.cast(
                    output, ctypes.POINTER(ctypes.c_void_p)
                ).contents.value = 0x1234
                return True

            advapi.ConvertStringSidToSidW = Mock(side_effect=convert_sid)
            kernel.LocalFree = Mock(side_effect=lambda pointer: pointer)
            object_path_calls = []

            def get_object_path(token, sid, capacity, buffer, required):
                object_path_calls.append((token, sid, capacity))
                if buffer is None:
                    ctypes.cast(
                        required, ctypes.POINTER(ctypes.c_uint32)
                    ).contents.value = 64
                    return False
                buffer.value = (
                    r"\Sessions\1\AppContainerNamedObjects\S-1-15-2-123"
                )
                ctypes.cast(
                    required, ctypes.POINTER(ctypes.c_uint32)
                ).contents.value = 64
                return True

            kernel.GetAppContainerNamedObjectPath = Mock(side_effect=get_object_path)
            windows_api.return_value = (kernel, advapi)
            win_dll.return_value = advapi

            resolved = _qualify_appcontainer_local_pipe_name(
                r"\\.\pipe\LOCAL\JARVIS.Guardian.Executor",
                "S-1-15-2-123",
                session_id=1,
            )

        self.assertEqual(
            resolved,
            r"\\.\pipe\Sessions\1\AppContainerNamedObjects\S-1-15-2-123\JARVIS.Guardian.Executor",
        )
        self.assertEqual(len(object_path_calls), 2)
        self.assertEqual(kernel.GetAppContainerNamedObjectPath.call_count, 2)


    def test_pipe_creation_rejects_unreserved_names_before_windows_api(self):
        for name in (
            r"\\.\pipe\JARVIS.Guardian",
            r"\\.\pipe\Other.Service",
            r"\\attacker\pipe\JARVIS.Guardian.v1",
            r"JARVIS.Guardian.v1",
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    create_guardian_named_pipe(
                        name,
                        service_sid="S-1-5-80-111-222-333-444-555",
                        client_user_sid=self.expected.user_sid,
                        client_role_sid=self.expected.appcontainer_sid,
                    )

    def test_pipe_creation_rejects_unbounded_buffers(self):
        with self.assertRaises(ValueError):
            create_guardian_named_pipe(
                r"\\.\pipe\LOCAL\JARVIS.Guardian.v1",
                service_sid="S-1-5-80-111-222-333-444-555",
                client_user_sid=self.expected.user_sid,
                client_role_sid=self.expected.appcontainer_sid,
                input_buffer_bytes=2 * 1024 * 1024,
            )


    @unittest.skipUnless(os.name == "nt", "native named-pipe creation requires Windows")
    def test_windows_creates_explicit_local_pipe_and_rejects_second_instance(self):
        from tools.windows_identity_harness import appcontainer_probe as profile_api
        from guardian.windows_identity import inspect_current_process_user_sid

        profile_name = "JARVIS.Guardian.PipeNativeTest-" + uuid.uuid4().hex
        package_sid_pointer = profile_api._profile_sid(profile_name)
        package_sid = profile_api._sid_text(package_sid_pointer)
        profile_api.advapi32.FreeSid(package_sid_pointer)
        user_sid = inspect_current_process_user_sid()
        pipe_name = rf"\\.\pipe\LOCAL\JARVIS.Guardian.test-{uuid.uuid4().hex}"
        service_sid = "S-1-5-80-111-222-333-444-555"
        userenv = ctypes.WinDLL("userenv", use_last_error=True)
        userenv.DeleteAppContainerProfile.argtypes = [ctypes.c_wchar_p]
        userenv.DeleteAppContainerProfile.restype = ctypes.c_long

        handle = None
        try:
            handle = create_guardian_named_pipe(
                pipe_name,
                service_sid=service_sid,
                client_user_sid=user_sid,
                client_role_sid=package_sid,
            )
            self.assertGreater(handle, 0)
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CONNECT_TIMEOUT"
            ):
                connect_guardian_named_pipe(handle, timeout_ms=50)
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CREATE_FAILED"
            ):
                create_guardian_named_pipe(
                    pipe_name,
                    service_sid=service_sid,
                    client_user_sid=user_sid,
                    client_role_sid=package_sid,
                )
        finally:
            if handle is not None:
                close_guardian_named_pipe(handle)
            delete_hr = userenv.DeleteAppContainerProfile(profile_name)
            if delete_hr < 0:
                raise OSError(
                    f"DeleteAppContainerProfile failed with HRESULT 0x{delete_hr & 0xFFFFFFFF:08X}"
                )



    @unittest.skipUnless(os.name == "nt", "native pipe server identity inspection requires Windows")
    def test_native_pipe_server_identity_comes_from_connected_pipe_handle(self):
        pipe_name = rf"\\.\pipe\LOCAL\JARVIS.Guardian.server-token-{uuid.uuid4().hex}"
        server_handle = _create_native_test_pipe(pipe_name)
        client_handle = None
        try:
            client_handle = open_guardian_named_pipe_client(
                pipe_name, timeout_ms=1000
            )
            connect_guardian_named_pipe(server_handle, timeout_ms=1000)
            server = inspect_named_pipe_service_server(client_handle)
            self.assertEqual(server.process_id, os.getpid())
            self.assertRegex(server.service_identity.user_sid, r"^S-1-(?:[0-9]+-)*[0-9]+$")
        finally:
            if client_handle is not None:
                close_guardian_named_pipe(client_handle)
            close_guardian_named_pipe(server_handle)


    @unittest.skipUnless(os.name == "nt", "native pipe handshake requires Windows")
    def test_native_pipe_hello_reads_and_rejects_wrong_service_identity(self):
        pipe_name = rf"\\.\pipe\LOCAL\JARVIS.Guardian.handshake-{uuid.uuid4().hex}"
        server_handle = _create_native_test_pipe(pipe_name)
        client_handle = None
        try:
            client_handle = open_guardian_named_pipe_client(pipe_name, timeout_ms=1000)
            connect_guardian_named_pipe(server_handle, timeout_ms=1000)
            write_guardian_pipe_message(client_handle, PIPE_HELLO, timeout_ms=1000)
            expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
            with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_SERVICE_USER_SID"):
                receive_guardian_service_hello_and_verify(
                    server_handle, expected, timeout_ms=1000
                )
        finally:
            if client_handle is not None:
                close_guardian_named_pipe(client_handle)
            close_guardian_named_pipe(server_handle)

    @unittest.skipUnless(os.name == "nt", "native process exit validation requires Windows")
    def test_fail_stop_terminates_subprocess_with_status_unsuccessful(self):
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "from guardian.windows_identity import _fail_stop_after_revert_failure; "
                "_fail_stop_after_revert_failure()",
            ],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode & 0xFFFFFFFF, 0xC0000001)

    def test_client_peer_inspection_fail_stops_if_revert_to_self_fails(self):
        class StopNow(BaseException):
            pass

        class FakeKernel:
            def GetCurrentThread(self):
                return 1

            def CloseHandle(self, _handle):
                return 1

        class FakeAdvapi:
            def ImpersonateNamedPipeClient(self, _handle):
                return 1

            def OpenThreadToken(self, _thread, _access, _open_as_self, _token_out):
                return 1

            def RevertToSelf(self):
                return 0

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), FakeAdvapi())):
            with patch("guardian.windows_identity._inspect_token", return_value=self.identity):
                with patch("guardian.windows_identity.os._exit", side_effect=StopNow) as terminate:
                    with self.assertRaises(StopNow):
                        inspect_named_pipe_client(123)
        terminate.assert_called_once_with(-1073741823)

    def test_service_peer_inspection_fail_stops_if_revert_to_self_fails(self):
        class StopNow(BaseException):
            pass

        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        identity = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset({expected.service_sid}),
        )

        class FakeKernel:
            def GetCurrentThread(self):
                return 1

            def CloseHandle(self, _handle):
                return 1

        class FakeAdvapi:
            def ImpersonateNamedPipeClient(self, _handle):
                return 1

            def OpenThreadToken(self, _thread, _access, _open_as_self, _token_out):
                return 1

            def RevertToSelf(self):
                return 0

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), FakeAdvapi())):
            with patch("guardian.windows_identity._inspect_service_token", return_value=identity):
                with patch("guardian.windows_identity.os._exit", side_effect=StopNow) as terminate:
                    with self.assertRaises(StopNow):
                        from guardian.windows_identity import inspect_named_pipe_service_client
                        inspect_named_pipe_service_client(456)
        terminate.assert_called_once_with(-1073741823)

    def test_immediate_pipe_write_failure_disconnects_channel(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def WriteFile(self, *_args):
                calls.append("write")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                return_value=5, create=True,
            ):
                with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_WRITE_FAILED:WIN32_5"):
                    write_guardian_pipe_message(123, b"message")

        self.assertEqual(calls, ["create_event", "write", "disconnect", "close_event"])

    def test_cancelled_pipe_write_timeout_disconnects_ambiguous_channel(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def WriteFile(self, *_args):
                calls.append("write")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 258  # WAIT_TIMEOUT

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("bounded_drain")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ):
                with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_WRITE_TIMEOUT"):
                    write_guardian_pipe_message(123, b"message", timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "write", "wait", "cancel", "bounded_drain", "disconnect", "close_event"],
        )

    def test_short_pipe_write_disconnects_ambiguous_message_channel(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def WriteFile(self, _handle, _buffer, _length, transferred, _operation):
                calls.append("write")
                transferred._obj.value = 1
                return 1

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_WRITE_SHORT"):
                write_guardian_pipe_message(123, b"long-message")

        self.assertEqual(calls, ["create_event", "write", "disconnect", "close_event"])

    def test_oversized_pipe_message_disconnects_immediately(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch("guardian.windows_identity.ctypes.get_last_error", return_value=234, create=True):
                with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_MESSAGE_TOO_LARGE"):
                    read_guardian_pipe_message(123, max_bytes=8)

        self.assertEqual(calls, ["create_event", "read", "disconnect", "close_event"])

    def test_oversized_pipe_message_after_cancel_disconnects(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 258

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("bounded_drain")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 234], create=True,
            ):
                with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_MESSAGE_TOO_LARGE"):
                    read_guardian_pipe_message(123, max_bytes=8, timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "read", "wait", "cancel", "bounded_drain", "disconnect", "close_event"],
        )

    def test_empty_pipe_message_disconnects_protocol_peer(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 1

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_EMPTY_MESSAGE"):
                read_guardian_pipe_message(123, max_bytes=128)

        self.assertEqual(calls, ["create_event", "read", "disconnect", "close_event"])

    def test_pipe_cancel_drain_timeout_fail_stops_before_returning(self):
        calls = []

        class StopNow(BaseException):
            pass

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 258  # WAIT_TIMEOUT

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, _handle, _operation, _transferred, timeout, alertable):
                calls.append(("bounded_drain", timeout, alertable))
                return 0

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 258], create=True,
            ):
                with patch("guardian.windows_identity.os._exit", side_effect=StopNow) as terminate:
                    with self.assertRaises(StopNow):
                        read_guardian_pipe_message(123, max_bytes=128, timeout_ms=50)

        terminate.assert_called_once_with(-1073741823)
        self.assertEqual(
            calls,
            ["create_event", "read", "wait", "cancel", ("bounded_drain", 5000, False), "close_event"],
        )

    def test_pipe_connect_wait_failure_cancels_and_drains_before_event_close(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ConnectNamedPipe(self, *_args):
                calls.append("connect")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 0xFFFFFFFF  # WAIT_FAILED

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 0

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_CONNECT_WAIT_FAILED"
                ):
                    connect_guardian_named_pipe(123, timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "connect", "wait", "cancel", "drain", "close_event"],
        )

    def test_pipe_connect_completion_error_disconnects_channel(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ConnectNamedPipe(self, *_args):
                calls.append("connect")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 0

            def GetOverlappedResult(self, *_args):
                calls.append("completion")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 109], create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_CONNECT_COMPLETION_FAILED:WIN32_109"
                ):
                    connect_guardian_named_pipe(123, timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "connect", "wait", "completion", "disconnect", "close_event"],
        )

    def test_pipe_connect_wait_failure_disconnects_if_accept_completed(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ConnectNamedPipe(self, *_args):
                calls.append("connect")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 0xFFFFFFFF  # WAIT_FAILED

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain_completed")
                return 1  # Client connected in the cancellation race.

            def DisconnectNamedPipe(self, *_args):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                return_value=997, create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_CONNECT_WAIT_FAILED"
                ):
                    connect_guardian_named_pipe(123, timeout_ms=50)

        self.assertEqual(
            calls,
            [
                "create_event", "connect", "wait", "cancel",
                "drain_completed", "disconnect", "close_event",
            ],
        )

    def test_pipe_connect_cancel_not_found_race_drains_before_event_close(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ConnectNamedPipe(self, *_args):
                calls.append("connect")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 0xFFFFFFFF

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 0

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 1

            def DisconnectNamedPipe(self, *_args):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 1168], create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_CONNECT_WAIT_FAILED"
                ):
                    connect_guardian_named_pipe(123, timeout_ms=50)

        self.assertEqual(
            calls,
            [
                "create_event", "connect", "wait", "cancel",
                "drain", "disconnect", "close_event",
            ],
        )

    def test_immediate_pipe_read_failure_disconnects_channel(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                return_value=5, create=True,
            ):
                with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_READ_FAILED:WIN32_5"):
                    read_guardian_pipe_message(123, max_bytes=128)

        self.assertEqual(calls, ["create_event", "read", "disconnect", "close_event"])

    def test_cancelled_pipe_read_timeout_disconnects_session(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 258  # WAIT_TIMEOUT

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("bounded_drain")
                return 0

            def DisconnectNamedPipe(self, _handle):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, _handle):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ):
                with self.assertRaisesRegex(WindowsPeerIdentityError, "PIPE_READ_TIMEOUT"):
                    read_guardian_pipe_message(123, max_bytes=128, timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "read", "wait", "cancel", "bounded_drain", "disconnect", "close_event"],
        )

    def test_pipe_read_wait_failure_disconnects_after_draining_operation(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 0xFFFFFFFF

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 1

            def DisconnectNamedPipe(self, *_args):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                return_value=997, create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_READ_WAIT_FAILED"
                ):
                    read_guardian_pipe_message(123, max_bytes=128, timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "read", "wait", "cancel", "drain", "disconnect", "close_event"],
        )

    def test_pipe_write_wait_failure_disconnects_after_draining_operation(self):
        calls = []

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def WriteFile(self, *_args):
                calls.append("write")
                return 0

            def WaitForSingleObject(self, *_args):
                calls.append("wait")
                return 0xFFFFFFFF

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 1

            def DisconnectNamedPipe(self, *_args):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch("guardian.windows_identity._windows_api", return_value=(FakeKernel(), None)):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                return_value=997, create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_WRITE_WAIT_FAILED"
                ):
                    write_guardian_pipe_message(123, b"test", timeout_ms=50)

        self.assertEqual(
            calls,
            ["create_event", "write", "wait", "cancel", "drain", "disconnect", "close_event"],
        )

    def test_pipe_connect_timeout_is_bounded_and_exact(self):
        for timeout in (0, 120001, True, "10"):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    connect_guardian_named_pipe(1, timeout_ms=timeout)


    def test_pipe_read_arguments_are_strict_and_bounded(self):
        for handle in (0, -1, True, "12", None):
            with self.subTest(handle=handle):
                with self.assertRaises(ValueError):
                    read_guardian_pipe_message(handle)
        for size in (0, 1024 * 1024 + 1, True):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    read_guardian_pipe_message(1, max_bytes=size)
        for timeout in (0, 120001, True):
            with self.subTest(timeout=timeout):
                with self.assertRaises(ValueError):
                    read_guardian_pipe_message(1, timeout_ms=timeout)

    @patch("guardian.windows_identity.verify_named_pipe_client_process")
    @patch("guardian.windows_identity.verify_named_pipe_client")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_process_identity_is_checked_before_hello_and_impersonation_after(
        self, read_message, verify, preflight
    ):
        read_message.return_value = PIPE_HELLO
        preflight.return_value = self.identity
        verify.return_value = self.identity
        result = receive_guardian_hello_and_verify(123, self.expected, timeout_ms=250)
        self.assertEqual(result, self.identity)
        preflight.assert_called_once_with(123, self.expected)
        read_message.assert_called_once_with(123, max_bytes=len(PIPE_HELLO), timeout_ms=250)
        verify.assert_called_once_with(123, self.expected)

    @patch("guardian.windows_identity.verify_named_pipe_service_client")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_service_hello_is_read_before_restricted_service_token_check(self, read_message, verify):
        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        identity = WindowsServicePeerIdentity(
            user_sid=expected.service_sid,
            group_sids=frozenset({expected.service_sid}),
            restricted_sids=frozenset({expected.service_sid}),
        )
        read_message.return_value = PIPE_HELLO
        verify.return_value = identity
        result = receive_guardian_service_hello_and_verify(789, expected, timeout_ms=400)
        self.assertEqual(result, identity)
        read_message.assert_called_once_with(789, max_bytes=len(PIPE_HELLO), timeout_ms=400)
        verify.assert_called_once_with(789, expected)

    @patch("guardian.windows_identity.get_process_creation_time_100ns", return_value=111)
    @patch("guardian.windows_identity.inspect_process_appcontainer_identity")
    def test_process_attempt_throttle_rejects_before_token_inspection(self, inspect, creation):
        from guardian.windows_identity import verify_named_pipe_client_process

        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            process_id=4321,
            process_creation_time_100ns=111,
            session_id=9,
        )

        class Kernel:
            def GetNamedPipeClientProcessId(self, _pipe, output):
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 4321
                return True
            def OpenProcess(self, rights, inherit, pid):
                if rights != PROCESS_QUERY_LIMITED_INFORMATION or inherit or pid != 4321:
                    raise AssertionError("unexpected client process open")
                return 1234
            def GetProcessId(self, handle):
                return 4321 if handle.value == 1234 else 0
            def GetNamedPipeClientSessionId(self, _pipe, output):
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 9
                return True
            def CloseHandle(self, _handle):
                return True

        admission = Mock(return_value=False)
        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(Kernel(), None),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CLIENT_RATE_LIMITED"
            ):
                verify_named_pipe_client_process(
                    88, expected, preflight_admission=admission
                )
        admission.assert_called_once_with(4321, 111, 9)
        inspect.assert_not_called()
        creation.assert_called_once_with(1234)

    def test_preflight_throttle_counts_peer_when_pipe_session_query_fails(self):
        from guardian.windows_identity import verify_named_pipe_client_process

        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            process_id=4321,
            process_creation_time_100ns=111,
            session_id=9,
        )

        class Kernel:
            def GetNamedPipeClientProcessId(self, _pipe, output):
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 4321
                return True
            def GetNamedPipeClientSessionId(self, _pipe, _output):
                return False
            def OpenProcess(self, *_args):
                raise AssertionError("session failure must be handled before process open")

        admission = Mock(return_value=True)
        with (
            patch("guardian.windows_identity._windows_api", return_value=(Kernel(), None)),
            patch(
                "guardian.windows_identity._last_error",
                side_effect=WindowsPeerIdentityError("PIPE_CLIENT_SESSION_ID_QUERY_FAILED"),
            ),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CLIENT_SESSION_ID_QUERY_FAILED"
            ):
                verify_named_pipe_client_process(
                    88, expected, preflight_admission=admission
                )
        admission.assert_called_once_with(4321, 0, 0)

    def test_preflight_throttle_counts_peer_that_exits_before_process_open(self):
        from guardian.windows_identity import verify_named_pipe_client_process

        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            process_id=4321,
            process_creation_time_100ns=111,
            session_id=9,
        )

        class Kernel:
            def GetNamedPipeClientProcessId(self, _pipe, output):
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 4321
                return True
            def GetNamedPipeClientSessionId(self, _pipe, output):
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 9
                return True
            def OpenProcess(self, rights, inherit, pid):
                if rights != PROCESS_QUERY_LIMITED_INFORMATION or inherit or pid != 4321:
                    raise AssertionError("unexpected client process open")
                return 0

        admission = Mock(return_value=True)
        with (
            patch("guardian.windows_identity._windows_api", return_value=(Kernel(), None)),
            patch(
                "guardian.windows_identity._last_error",
                side_effect=WindowsPeerIdentityError("PIPE_CLIENT_PROCESS_OPEN_FAILED"),
            ),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CLIENT_PROCESS_OPEN_FAILED"
            ):
                verify_named_pipe_client_process(
                    88, expected, preflight_admission=admission
                )
        # Creation time 0 means the peer exited before OpenProcess; the PID,
        # pipe session and global untrusted budget still account for the try.
        admission.assert_called_once_with(4321, 0, 9)

    @patch("guardian.windows_identity._disconnect_after_protocol_error")
    @patch("guardian.windows_identity.verify_named_pipe_client_process")
    @patch("guardian.windows_identity.verify_named_pipe_client")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_failed_appcontainer_peer_verification_disconnects(
        self, read_message, verify, preflight, disconnect
    ):
        read_message.return_value = PIPE_HELLO
        preflight.return_value = self.identity
        verify.side_effect = WindowsPeerIdentityError("UNEXPECTED_APPCONTAINER_SID")
        disconnect.side_effect = WindowsPeerIdentityError(
            "PIPE_PEER_AUTHENTICATION_FAILED"
        )
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "UNEXPECTED_APPCONTAINER_SID"
        ):
            receive_guardian_hello_and_verify(123, self.expected)
        verify.assert_called_once_with(123, self.expected)
        disconnect.assert_called_once_with(
            123, "PIPE_PEER_AUTHENTICATION_FAILED"
        )

    @patch("guardian.windows_identity._disconnect_after_protocol_error")
    @patch("guardian.windows_identity.verify_named_pipe_service_client")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_failed_service_peer_verification_disconnects(
        self, read_message, verify, disconnect
    ):
        expected = WindowsServicePeerExpectation("S-1-5-80-111-222-333-444-555")
        read_message.return_value = PIPE_HELLO
        verify.side_effect = WindowsPeerIdentityError("SERVICE_SID_NOT_RESTRICTED")
        disconnect.side_effect = WindowsPeerIdentityError(
            "PIPE_PEER_AUTHENTICATION_FAILED"
        )
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "SERVICE_SID_NOT_RESTRICTED"
        ):
            receive_guardian_service_hello_and_verify(789, expected)
        verify.assert_called_once_with(789, expected)
        disconnect.assert_called_once_with(
            789, "PIPE_PEER_AUTHENTICATION_FAILED"
        )

    @patch("guardian.windows_identity._disconnect_after_protocol_error")
    @patch("guardian.windows_identity.verify_named_pipe_client_process")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_wrong_hello_disconnects_before_impersonation_verification(
        self, read_message, preflight, disconnect
    ):
        preflight.return_value = self.identity
        read_message.return_value = b"not-the-hello"
        with self.assertRaisesRegex(WindowsPeerIdentityError, "UNEXPECTED_PIPE_HELLO"):
            receive_guardian_hello_and_verify(123, self.expected)
        disconnect.assert_called_once_with(123, "UNEXPECTED_PIPE_HELLO")

    @patch("guardian.windows_identity._inspect_token")
    @patch("guardian.windows_identity._windows_api")
    def test_inspect_process_appcontainer_identity_uses_held_process_handle(
        self, windows_api, inspect_token
    ):
        from guardian.windows_identity import inspect_process_appcontainer_identity

        class Kernel:
            def CloseHandle(self, handle):
                return True

        class Advapi:
            def OpenProcessToken(self, process, access, token_out):
                self.asserted = (
                    process.value if hasattr(process, "value") else process,
                    access,
                )
                ctypes.cast(
                    token_out, ctypes.POINTER(ctypes.c_void_p)
                ).contents.value = 456
                return True

        advapi = Advapi()
        windows_api.return_value = (Kernel(), advapi)
        inspect_token.return_value = self.identity
        self.assertEqual(inspect_process_appcontainer_identity(123), self.identity)
        self.assertEqual(advapi.asserted, (123, 0x0008))
        self.assertIs(inspect_token.call_args.args[0], advapi)
        self.assertEqual(inspect_token.call_args.args[1].value, 456)
        inspect_token.assert_called_once()

    @patch("guardian.windows_identity._token_buffer")
    @patch("guardian.windows_identity._windows_api")
    def test_inspect_current_process_user_sid_uses_token_user(
        self, windows_api, token_buffer
    ):
        from guardian.windows_identity import (
            _SID_AND_ATTRIBUTES,
            inspect_current_process_user_sid,
        )
        from unittest.mock import Mock

        kernel = Mock()
        kernel.GetCurrentProcess.return_value = 0xFFFFFFFF
        kernel.CloseHandle.return_value = True

        class Advapi:
            def OpenProcessToken(self, process, access, token_out):
                ctypes.cast(
                    token_out, ctypes.POINTER(ctypes.c_void_p)
                ).contents.value = 789
                return True

        token_memory = ctypes.create_string_buffer(ctypes.sizeof(_SID_AND_ATTRIBUTES))
        token_view = ctypes.cast(
            token_memory, ctypes.POINTER(_SID_AND_ATTRIBUTES)
        ).contents
        token_view.Sid = ctypes.c_void_p(0x1234)
        token_buffer.return_value = token_memory
        windows_api.return_value = (kernel, Advapi())
        with patch(
            "guardian.windows_identity._sid_string",
            return_value=self.expected.user_sid,
        ) as sid_string:
            self.assertEqual(inspect_current_process_user_sid(), self.expected.user_sid)
        sid_string.assert_called_once()
        token_buffer.assert_called_once()


    @patch("guardian.windows_identity.get_process_creation_time_100ns", return_value=111)
    @patch("guardian.windows_identity.inspect_process_appcontainer_identity")
    def test_pipe_process_preflight_binds_token_pid_creation_and_session(
        self, inspect, creation
    ):
        from guardian.windows_identity import verify_named_pipe_client_process

        expected = WindowsPipePeerExpectation(
            self.expected.user_sid,
            self.expected.appcontainer_sid,
            process_id=4321,
            process_creation_time_100ns=111,
            session_id=9,
        )
        inspect.return_value = self.identity
        class Kernel:
            def __init__(self):
                self.pid_calls = 0
            def GetNamedPipeClientProcessId(self, _pipe, output):
                self.pid_calls += 1
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 4321
                return True
            def OpenProcess(self, rights, inherit, pid):
                if rights != PROCESS_QUERY_LIMITED_INFORMATION or inherit or pid != 4321:
                    raise AssertionError("unexpected client process open")
                return 1234
            def GetProcessId(self, handle):
                if handle.value != 1234:
                    raise AssertionError("wrong retained client process handle")
                return 4321
            def GetNamedPipeClientSessionId(self, _pipe, output):
                ctypes.cast(output, ctypes.POINTER(ctypes.c_uint32)).contents.value = 9
                return True
            def CloseHandle(self, handle):
                return True

        admission = Mock(return_value=True)
        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(Kernel(), None),
        ):
            identity = verify_named_pipe_client_process(
                88, expected, preflight_admission=admission
            )
        admission.assert_called_once_with(4321, 111, 9)
        self.assertEqual(identity.process_id, 4321)
        self.assertEqual(identity.process_creation_time_100ns, 111)
        self.assertEqual(identity.session_id, 9)
        inspect.assert_called_once_with(1234)
        creation.assert_called_once_with(1234)

    @patch("guardian.windows_identity._disconnect_after_protocol_error")
    @patch("guardian.windows_identity.verify_named_pipe_client_process")
    @patch("guardian.windows_identity.read_guardian_pipe_message")
    def test_unauthorized_process_is_disconnected_before_hello_read(
        self, read_message, preflight, disconnect
    ):
        preflight.side_effect = WindowsPeerIdentityError("TOKEN_SID_MISSING")
        disconnect.side_effect = WindowsPeerIdentityError(
            "PIPE_PEER_PROCESS_AUTHENTICATION_FAILED"
        )
        with self.assertRaisesRegex(WindowsPeerIdentityError, "TOKEN_SID_MISSING"):
            receive_guardian_hello_and_verify(123, self.expected, timeout_ms=100)
        read_message.assert_not_called()
        disconnect.assert_called_once_with(
            123, "PIPE_PEER_PROCESS_AUTHENTICATION_FAILED"
        )

    def test_expectation_type_is_not_duck_typed(self):
        with self.assertRaises(TypeError):
            verify_named_pipe_client(123, object())


    def test_pipe_connect_wait_is_interruptible_by_service_stop(self):
        calls = []
        stop_event = threading.Event()

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ConnectNamedPipe(self, *_args):
                calls.append("connect")
                return 0

            def WaitForSingleObject(self, _event, timeout_ms):
                calls.append(("wait", timeout_ms))
                stop_event.set()
                return 0x00000102  # WAIT_TIMEOUT slice

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 0

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(FakeKernel(), None),
        ):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
                ):
                    connect_guardian_named_pipe(
                        123, timeout_ms=5000, stop_event=stop_event
                    )

        self.assertTrue(stop_event.is_set())
        self.assertEqual(calls[0:2], ["create_event", "connect"])
        self.assertEqual(calls[-3:], ["cancel", "drain", "close_event"])
        self.assertLessEqual(calls[2][1], 50)

    def test_pipe_read_wait_is_interruptible_by_service_stop(self):
        calls = []
        stop_event = threading.Event()

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def ReadFile(self, *_args):
                calls.append("read")
                return 0

            def WaitForSingleObject(self, _event, timeout_ms):
                calls.append(("wait", timeout_ms))
                stop_event.set()
                return 0x00000102  # WAIT_TIMEOUT slice

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 0

            def DisconnectNamedPipe(self, *_args):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(FakeKernel(), None),
        ):
            with patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ):
                with self.assertRaisesRegex(
                    WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
                ):
                    read_guardian_pipe_message(
                        123, max_bytes=128, timeout_ms=5000,
                        stop_event=stop_event,
                    )

        self.assertTrue(stop_event.is_set())
        self.assertEqual(calls[0:2], ["create_event", "read"])
        self.assertEqual(calls[-4:], ["cancel", "drain", "disconnect", "close_event"])
        self.assertLessEqual(calls[2][1], 50)

    def test_pipe_wait_rejects_pre_set_stop_before_starting_native_io(self):
        stop_event = threading.Event()
        stop_event.set()
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
        ):
            connect_guardian_named_pipe(123, stop_event=stop_event)
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
        ):
            read_guardian_pipe_message(123, stop_event=stop_event)

    def test_pipe_write_wait_is_interruptible_by_service_stop(self):
        calls = []
        stop_event = threading.Event()

        class FakeKernel:
            def CreateEventW(self, *_args):
                calls.append("create_event")
                return 77

            def WriteFile(self, *_args):
                calls.append("write")
                return 0

            def WaitForSingleObject(self, _event, timeout_ms):
                calls.append(("wait", timeout_ms))
                stop_event.set()
                return 0x00000102  # WAIT_TIMEOUT slice

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 0

            def DisconnectNamedPipe(self, *_args):
                calls.append("disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with (
            patch(
                "guardian.windows_identity._windows_api",
                return_value=(FakeKernel(), None),
            ),
            patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
            ):
                write_guardian_pipe_message(
                    123, b"test-frame", timeout_ms=5000,
                    stop_event=stop_event,
                )

        self.assertTrue(stop_event.is_set())
        self.assertEqual(calls[0:2], ["create_event", "write"])
        self.assertEqual(calls[-4:], ["cancel", "drain", "disconnect", "close_event"])
        self.assertLessEqual(calls[2][1], 50)

    def test_client_pipe_write_stop_does_not_disconnect_server_endpoint(self):
        calls = []
        stop_event = threading.Event()

        class FakeKernel:
            def CreateEventW(self, *_args):
                return 77

            def WriteFile(self, *_args):
                return 0

            def WaitForSingleObject(self, _event, timeout_ms):
                calls.append(("wait", timeout_ms))
                stop_event.set()
                return 258

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 0

            def DisconnectNamedPipe(self, *_args):
                calls.append("unexpected_disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with (
            patch(
                "guardian.windows_identity._windows_api",
                return_value=(FakeKernel(), None),
            ),
            patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
            ):
                write_guardian_pipe_message(
                    123, b"client-frame", timeout_ms=5000,
                    stop_event=stop_event, disconnect_on_error=False,
                )

        self.assertNotIn("unexpected_disconnect", calls)
        self.assertEqual(calls[-3:], ["cancel", "drain", "close_event"])

    def test_client_pipe_read_stop_does_not_disconnect_server_endpoint(self):
        calls = []
        stop_event = threading.Event()

        class FakeKernel:
            def CreateEventW(self, *_args):
                return 77

            def ReadFile(self, *_args):
                return 0

            def WaitForSingleObject(self, _event, timeout_ms):
                calls.append(("wait", timeout_ms))
                stop_event.set()
                return 258

            def CancelIoEx(self, *_args):
                calls.append("cancel")
                return 1

            def GetOverlappedResultEx(self, *_args):
                calls.append("drain")
                return 0

            def DisconnectNamedPipe(self, *_args):
                calls.append("unexpected_disconnect")
                return 1

            def CloseHandle(self, *_args):
                calls.append("close_event")
                return 1

        with (
            patch(
                "guardian.windows_identity._windows_api",
                return_value=(FakeKernel(), None),
            ),
            patch(
                "guardian.windows_identity.ctypes.get_last_error",
                side_effect=[997, 995], create=True,
            ),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
            ):
                read_guardian_pipe_message(
                    123, timeout_ms=5000, stop_event=stop_event,
                    disconnect_on_error=False,
                )

        self.assertNotIn("unexpected_disconnect", calls)
        self.assertEqual(calls[-3:], ["cancel", "drain", "close_event"])

    def test_client_pipe_wait_is_interruptible(self):
        stop_event = threading.Event()
        calls = []

        class FakeKernel:
            def WaitNamedPipeW(self, _name, timeout_ms):
                calls.append(timeout_ms)
                stop_event.set()
                return 0

            def CreateFileW(self, *_args):
                raise AssertionError("CreateFileW must not run after stop")

        with (
            patch(
                "guardian.windows_identity._windows_api",
                return_value=(FakeKernel(), None),
            ),
            patch(
                "guardian.windows_identity.ctypes.get_last_error",
                return_value=121, create=True,
            ),
        ):
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
            ):
                open_guardian_named_pipe_client(
                    r"\\.\pipe\LOCAL\JARVIS.Guardian.test",
                    timeout_ms=5000, stop_event=stop_event,
                )

        self.assertEqual(len(calls), 1)
        self.assertLessEqual(calls[0], 50)

    def test_pipe_write_rejects_pre_set_stop_before_starting_native_io(self):
        stop_event = threading.Event()
        stop_event.set()
        with self.assertRaisesRegex(
            WindowsPeerIdentityError, "PIPE_SERVICE_STOP_REQUESTED"
        ):
            write_guardian_pipe_message(123, b"test-frame", stop_event=stop_event)


    def test_pipe_pid_query_failure_consumes_unidentified_attempt_budget(self):
        admission = Mock(return_value=True)

        class FakeKernel:
            def GetNamedPipeClientProcessId(self, *_args):
                return 0

        with (
            patch(
                "guardian.windows_identity._windows_api",
                return_value=(FakeKernel(), None),
            ),
            patch(
                "guardian.windows_identity._last_error",
                side_effect=WindowsPeerIdentityError("PIPE_CLIENT_PID_QUERY_FAILED"),
            ),
        ):
            from guardian.windows_identity import verify_named_pipe_client_process
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CLIENT_PID_QUERY_FAILED"
            ):
                verify_named_pipe_client_process(
                    123, self.expected, preflight_admission=admission
                )

        admission.assert_called_once_with(0, 0, 0)

    def test_pipe_pid_query_failure_is_rejected_when_anonymous_budget_is_exhausted(self):
        admission = Mock(return_value=False)

        class FakeKernel:
            def GetNamedPipeClientProcessId(self, *_args):
                return 0

        with patch(
            "guardian.windows_identity._windows_api",
            return_value=(FakeKernel(), None),
        ):
            from guardian.windows_identity import verify_named_pipe_client_process
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PIPE_CLIENT_RATE_LIMITED"
            ):
                verify_named_pipe_client_process(
                    123, self.expected, preflight_admission=admission
                )

        admission.assert_called_once_with(0, 0, 0)


    def test_process_creation_time_query_failure_consumes_partial_identity_budget(self):
        admission = Mock(return_value=True)
        expected_pid = 4321
        expected_session = 9

        class FakeKernel:
            def GetNamedPipeClientProcessId(self, _handle, pointer):
                ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ulong)).contents.value = expected_pid
                return 1

            def GetNamedPipeClientSessionId(self, _handle, pointer):
                ctypes.cast(pointer, ctypes.POINTER(ctypes.c_ulong)).contents.value = expected_session
                return 1

            def OpenProcess(self, *_args):
                return 99

            def GetProcessId(self, _handle):
                return expected_pid

            def CloseHandle(self, *_args):
                return 1

        with (
            patch(
                "guardian.windows_identity._windows_api",
                return_value=(FakeKernel(), None),
            ),
            patch(
                "guardian.windows_identity.get_process_creation_time_100ns",
                side_effect=WindowsPeerIdentityError("PROCESS_CREATION_TIME_QUERY_FAILED"),
            ),
        ):
            from guardian.windows_identity import verify_named_pipe_client_process
            with self.assertRaisesRegex(
                WindowsPeerIdentityError, "PROCESS_CREATION_TIME_QUERY_FAILED"
            ):
                verify_named_pipe_client_process(
                    123, self.expected, preflight_admission=admission
                )

        admission.assert_called_once_with(expected_pid, 0, expected_session)


if __name__ == "__main__":
    unittest.main()
