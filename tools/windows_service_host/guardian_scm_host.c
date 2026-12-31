/*
 * JARVIS native SCM service-host boundary prototype.
 *
 * This is an isolated service-shell probe, not the Guardian production host.
 * It deliberately has no Guardian composition root, persistence, IPC, process
 * supervision, action registry, installer, or service-configuration code.
 *
 * The HandlerEx callback performs only interlocked latch updates, SetEvent,
 * and SetServiceStatus. Durable Guardian work must remain on a worker thread
 * in a future separately reviewed composition.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <wtsapi32.h>
#include <stdio.h>

#define JARVIS_SERVICE_NAME L"JARVISGuardianHostPrototype"
#define JARVIS_WAIT_HINT_MS 30000UL

static PVOID volatile g_status_handle = NULL;
static HANDLE g_worker_event = NULL;
static HANDLE g_worker_thread = NULL;

static volatile LONG g_current_state = SERVICE_STOPPED;
static volatile LONG g_checkpoint = 0;
static volatile LONG g_wait_hint_ms = 0;
static volatile LONG g_active_handlers = 0;
static volatile LONG g_finalizing = 0;
static volatile LONG g_freeze_requested = 0;
static volatile LONG g_stop_requested = 0;
static volatile LONG g_shutdown_requested = 0;
static volatile LONG g_freeze_signal_observed = 0;
static volatile LONG g_status_error = NO_ERROR;
static volatile LONG g_signal_error = NO_ERROR;

#ifdef JARVIS_SCM_HOST_SELF_TEST
static volatile LONG g_force_status_failure = 0;
#endif

static BOOL ReportStatus(
    DWORD state,
    DWORD win32_exit_code,
    DWORD controls_accepted,
    DWORD checkpoint,
    DWORD wait_hint_ms
) {
    SERVICE_STATUS status;

    ZeroMemory(&status, sizeof(status));
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = controls_accepted;
    status.dwWin32ExitCode = win32_exit_code;
    status.dwServiceSpecificExitCode = 0;
    status.dwCheckPoint = checkpoint;
    status.dwWaitHint = wait_hint_ms;

    InterlockedExchange(&g_current_state, (LONG)state);
    InterlockedExchange(&g_checkpoint, (LONG)checkpoint);
    InterlockedExchange(&g_wait_hint_ms, (LONG)wait_hint_ms);

#ifdef JARVIS_SCM_HOST_SELF_TEST
    if (InterlockedCompareExchange(&g_force_status_failure, 0, 0) != 0) {
        SetLastError(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    return TRUE;
#else
    SERVICE_STATUS_HANDLE status_handle =
        (SERVICE_STATUS_HANDLE)InterlockedCompareExchangePointer(
            &g_status_handle,
            NULL,
            NULL
        );
    if (status_handle == NULL) {
        SetLastError(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    return SetServiceStatus(status_handle, &status);
#endif
}

static BOOL ReportCurrentStatus(void) {
#ifndef JARVIS_SCM_HOST_SELF_TEST
    /* INTERROGATE can race the tiny registration-to-handle-publication window. */
    if (InterlockedCompareExchangePointer(&g_status_handle, NULL, NULL) == NULL) {
        return TRUE;
    }
#endif
    LONG state = InterlockedCompareExchange(&g_current_state, 0, 0);
    LONG checkpoint = InterlockedCompareExchange(&g_checkpoint, 0, 0);
    LONG wait_hint = InterlockedCompareExchange(&g_wait_hint_ms, 0, 0);
    DWORD accepted = 0;

    if (state == SERVICE_STOPPED) {
        return TRUE;
    }
    if (state == SERVICE_RUNNING) {
        accepted = SERVICE_ACCEPT_STOP |
            SERVICE_ACCEPT_SHUTDOWN |
            SERVICE_ACCEPT_POWEREVENT |
            SERVICE_ACCEPT_SESSIONCHANGE;
    }

    return ReportStatus(
        (DWORD)state,
        NO_ERROR,
        accepted,
        (DWORD)checkpoint,
        (DWORD)wait_hint
    );
}

static DWORD SignalFreezeWorker(void) {
    DWORD error;

    InterlockedExchange(&g_freeze_requested, 1);
    if (g_worker_event == NULL) {
        return ERROR_INVALID_HANDLE;
    }
    if (!SetEvent(g_worker_event)) {
        error = GetLastError();
        return error != NO_ERROR ? error : ERROR_GEN_FAILURE;
    }
    return NO_ERROR;
}

static DWORD SignalStopWorker(BOOL is_shutdown) {
    DWORD signal_error;

    InterlockedExchange(&g_stop_requested, 1);
    if (is_shutdown) {
        InterlockedExchange(&g_shutdown_requested, 1);
    }

    signal_error = SignalFreezeWorker();
    if (signal_error != NO_ERROR) {
        InterlockedExchange(&g_signal_error, (LONG)signal_error);
    }

    /*
     * Windows requires an accepted STOP/SHUTDOWN to report STOP_PENDING
     * before HandlerEx returns, and the handler contract requires NO_ERROR
     * for an accepted STOP/SHUTDOWN. Internal failures are retained for the
     * worker/final exit status; they never reopen the stop/FREEZE latches.
     */
    if (!ReportStatus(
            SERVICE_STOP_PENDING,
            NO_ERROR,
            0,
            1,
            JARVIS_WAIT_HINT_MS
        )) {
        DWORD status_error = GetLastError();
        InterlockedExchange(&g_status_error, (LONG)status_error);
    }

    return NO_ERROR;
}

static DWORD WINAPI GuardianServiceHandlerEx(
    DWORD control,
    DWORD event_type,
    LPVOID event_data,
    LPVOID context
) {
    DWORD result = NO_ERROR;
    LONG state;

    (void)event_data;
    (void)context;
    InterlockedIncrement(&g_active_handlers);
    if (InterlockedCompareExchange(&g_finalizing, 0, 0) != 0) {
        /* ServiceMain has begun final status reporting; never publish stale status. */
        InterlockedDecrement(&g_active_handlers);
        return NO_ERROR;
    }

    state = InterlockedCompareExchange(&g_current_state, 0, 0);

    switch (control) {
    case SERVICE_CONTROL_STOP:
        if (state != SERVICE_RUNNING && state != SERVICE_STOP_PENDING) {
            result = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
            break;
        }
        result = SignalStopWorker(FALSE);
        break;

    case SERVICE_CONTROL_SHUTDOWN:
        if (state != SERVICE_RUNNING && state != SERVICE_STOP_PENDING) {
            result = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
            break;
        }
        result = SignalStopWorker(TRUE);
        break;

    case SERVICE_CONTROL_POWEREVENT:
        if (state != SERVICE_RUNNING) {
            result = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
            break;
        }
        if (event_type == PBT_APMSUSPEND ||
            event_type == PBT_APMRESUMEAUTOMATIC ||
            event_type == PBT_APMRESUMESUSPEND) {
            result = SignalFreezeWorker();
        } else {
            result = ERROR_CALL_NOT_IMPLEMENTED;
        }
        break;

    case SERVICE_CONTROL_SESSIONCHANGE:
        if (state != SERVICE_RUNNING) {
            result = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
            break;
        }
        if (event_type == WTS_SESSION_LOCK ||
            event_type == WTS_SESSION_LOGOFF ||
            event_type == WTS_CONSOLE_DISCONNECT ||
            event_type == WTS_REMOTE_DISCONNECT ||
            event_type == WTS_SESSION_UNLOCK ||
            event_type == WTS_SESSION_LOGON) {
            /* Unlock/logon reassert FREEZE; they never authorize RESUME. */
            result = SignalFreezeWorker();
        } else {
            result = ERROR_CALL_NOT_IMPLEMENTED;
        }
        break;

    case SERVICE_CONTROL_INTERROGATE:
        if (!ReportCurrentStatus()) {
            DWORD status_error = GetLastError();
            InterlockedExchange(&g_status_error, (LONG)status_error);
        }
        /* INTERROGATE is always acknowledged, even if status refresh fails. */
        result = NO_ERROR;
        break;

    default:
        /* PRESHUTDOWN is intentionally not advertised or accepted. */
        result = ERROR_CALL_NOT_IMPLEMENTED;
        break;
    }

    InterlockedDecrement(&g_active_handlers);
    return result;
}

static DWORD WINAPI WorkerMain(LPVOID parameter) {
    DWORD wait_result;
    (void)parameter;

    for (;;) {
        wait_result = WaitForSingleObject(g_worker_event, INFINITE);
        if (wait_result != WAIT_OBJECT_0) {
            DWORD error = GetLastError();
            return error != NO_ERROR ? error : ERROR_GEN_FAILURE;
        }

        if (InterlockedCompareExchange(&g_freeze_requested, 0, 0) != 0) {
            /*
             * This shell only records that the native event reached its
             * worker. It does NOT persist Guardian FROZEN or notify Executor.
             */
            InterlockedExchange(&g_freeze_signal_observed, 1);
        }

        if (InterlockedCompareExchange(&g_stop_requested, 0, 0) != 0) {
            return NO_ERROR;
        }
    }
}

#ifndef JARVIS_SCM_HOST_SELF_TEST

static void WINAPI GuardianServiceMain(DWORD argc, LPWSTR *argv) {
    DWORD error = NO_ERROR;
    DWORD wait_result;
    DWORD worker_exit_code = ERROR_GEN_FAILURE;
    SERVICE_STATUS_HANDLE status_handle;

    (void)argc;
    (void)argv;

    InterlockedExchange(&g_current_state, SERVICE_START_PENDING);
    InterlockedExchange(&g_checkpoint, 1);
    InterlockedExchange(&g_wait_hint_ms, (LONG)JARVIS_WAIT_HINT_MS);

    status_handle = RegisterServiceCtrlHandlerExW(
        JARVIS_SERVICE_NAME,
        GuardianServiceHandlerEx,
        NULL
    );
    if (status_handle == NULL) {
        return;
    }
    InterlockedExchangePointer(&g_status_handle, (PVOID)status_handle);

    if (!ReportStatus(
            SERVICE_START_PENDING,
            NO_ERROR,
            0,
            1,
            JARVIS_WAIT_HINT_MS
        )) {
        error = GetLastError();
        (void)ReportStatus(SERVICE_STOPPED, error, 0, 0, 0);
        return;
    }

    g_worker_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (g_worker_event == NULL) {
        error = GetLastError();
        (void)ReportStatus(SERVICE_STOPPED, error, 0, 0, 0);
        return;
    }

    g_worker_thread = CreateThread(NULL, 0, WorkerMain, NULL, 0, NULL);
    if (g_worker_thread == NULL) {
        error = GetLastError();
        CloseHandle(g_worker_event);
        g_worker_event = NULL;
        (void)ReportStatus(SERVICE_STOPPED, error, 0, 0, 0);
        return;
    }

    if (!ReportStatus(
            SERVICE_RUNNING,
            NO_ERROR,
            SERVICE_ACCEPT_STOP |
                SERVICE_ACCEPT_SHUTDOWN |
                SERVICE_ACCEPT_POWEREVENT |
                SERVICE_ACCEPT_SESSIONCHANGE,
            0,
            0
        )) {
        error = GetLastError();
        InterlockedExchange(&g_stop_requested, 1);
        InterlockedExchange(&g_freeze_requested, 1);
        (void)SetEvent(g_worker_event);
    }

    wait_result = WaitForSingleObject(g_worker_thread, INFINITE);
    if (wait_result != WAIT_OBJECT_0) {
        error = GetLastError();
        if (error == NO_ERROR) {
            error = ERROR_GEN_FAILURE;
        }
        /*
         * A failed wait does not prove worker termination. Keep the service
         * in STOP_PENDING and retain its handles; never report STOPPED.
         */
        InterlockedExchange(&g_status_error, (LONG)error);
        (void)ReportStatus(
            SERVICE_STOP_PENDING,
            NO_ERROR,
            0,
            1,
            JARVIS_WAIT_HINT_MS
        );
        for (;;) {
            Sleep(30000);
        }
    } else if (!GetExitCodeThread(g_worker_thread, &worker_exit_code)) {
        error = GetLastError();
    } else if (worker_exit_code != NO_ERROR && error == NO_ERROR) {
        error = worker_exit_code;
    }

    /*
     * The worker has exited. Drain callbacks already in flight before
     * releasing the event/status resources. No new operational controls are
     * accepted after STOP_PENDING.
     */
    InterlockedExchange(&g_finalizing, 1);
    while (InterlockedCompareExchange(&g_active_handlers, 0, 0) != 0) {
        Sleep(1);
    }

    if (InterlockedCompareExchange(&g_signal_error, 0, 0) != NO_ERROR &&
        error == NO_ERROR) {
        error = (DWORD)InterlockedCompareExchange(&g_signal_error, 0, 0);
    }
    if (InterlockedCompareExchange(&g_status_error, 0, 0) != NO_ERROR &&
        error == NO_ERROR) {
        error = (DWORD)InterlockedCompareExchange(&g_status_error, 0, 0);
    }

    if (g_worker_thread != NULL) {
        CloseHandle(g_worker_thread);
        g_worker_thread = NULL;
    }
    if (g_worker_event != NULL) {
        CloseHandle(g_worker_event);
        g_worker_event = NULL;
    }

    (void)ReportStatus(SERVICE_STOPPED, error, 0, 0, 0);
}

int wmain(void) {
    SERVICE_TABLE_ENTRYW service_table[] = {
        { (LPWSTR)JARVIS_SERVICE_NAME, GuardianServiceMain },
        { NULL, NULL }
    };

    if (!StartServiceCtrlDispatcherW(service_table)) {
        DWORD error = GetLastError();
        fwprintf(stderr, L"StartServiceCtrlDispatcherW failed: %lu\n", error);
        return (int)error;
    }
    return 0;
}

#else

static void ResetSelfTestState(DWORD state) {
    if (g_worker_event != NULL) {
        CloseHandle(g_worker_event);
    }
    g_worker_event = CreateEventW(NULL, FALSE, FALSE, NULL);
    InterlockedExchange(&g_current_state, (LONG)state);
    InterlockedExchange(&g_checkpoint, 0);
    InterlockedExchange(&g_wait_hint_ms, 0);
    InterlockedExchange(&g_active_handlers, 0);
    InterlockedExchange(&g_finalizing, 0);
    InterlockedExchange(&g_freeze_requested, 0);
    InterlockedExchange(&g_stop_requested, 0);
    InterlockedExchange(&g_shutdown_requested, 0);
    InterlockedExchange(&g_freeze_signal_observed, 0);
    InterlockedExchange(&g_status_error, NO_ERROR);
    InterlockedExchange(&g_signal_error, NO_ERROR);
    InterlockedExchange(&g_finalizing, 0);
    InterlockedExchange(&g_force_status_failure, 0);
}

static int CheckSelfTest(BOOL condition, const char *description) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", description);
        return 1;
    }
    printf("PASS: %s\n", description);
    return 0;
}

int wmain(void) {
    int failures = 0;
    DWORD result;

    ResetSelfTestState(SERVICE_RUNNING);
    failures += CheckSelfTest(g_worker_event != NULL, "worker event created");
    if (g_worker_event == NULL) {
        return 1;
    }

    result = GuardianServiceHandlerEx(SERVICE_CONTROL_STOP, 0, NULL, NULL);
    failures += CheckSelfTest(result == NO_ERROR, "STOP callback returns success");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_stop_requested, 0, 0) == 1,
        "STOP sets one-way stop latch"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "STOP sets FREEZE latch before worker processing"
    );
    failures += CheckSelfTest(
        WaitForSingleObject(g_worker_event, 0) == WAIT_OBJECT_0,
        "STOP wakes worker with native event"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_current_state, 0, 0) == SERVICE_STOP_PENDING,
        "STOP reports STOP_PENDING"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    g_worker_thread = CreateThread(NULL, 0, WorkerMain, NULL, 0, NULL);
    failures += CheckSelfTest(g_worker_thread != NULL, "native worker thread created");
    if (g_worker_thread == NULL) {
        CloseHandle(g_worker_event);
        return 1;
    }
    result = GuardianServiceHandlerEx(
        SERVICE_CONTROL_POWEREVENT,
        PBT_APMSUSPEND,
        NULL,
        NULL
    );
    failures += CheckSelfTest(result == NO_ERROR, "worker receives power FREEZE signal");
    {
        DWORD attempts;
        for (attempts = 0; attempts < 1000 &&
             InterlockedCompareExchange(&g_freeze_signal_observed, 0, 0) == 0;
             ++attempts) {
            Sleep(1);
        }
    }
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_freeze_signal_observed, 0, 0) == 1,
        "worker observes FREEZE signal without callback-side work"
    );
    result = GuardianServiceHandlerEx(SERVICE_CONTROL_STOP, 0, NULL, NULL);
    failures += CheckSelfTest(result == NO_ERROR, "worker receives STOP signal");
    failures += CheckSelfTest(
        WaitForSingleObject(g_worker_thread, 1000) == WAIT_OBJECT_0,
        "worker exits after STOP signal"
    );
    CloseHandle(g_worker_thread);
    g_worker_thread = NULL;

    ResetSelfTestState(SERVICE_RUNNING);
    result = GuardianServiceHandlerEx(SERVICE_CONTROL_SHUTDOWN, 0, NULL, NULL);
    failures += CheckSelfTest(result == NO_ERROR, "SHUTDOWN callback returns success");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_shutdown_requested, 0, 0) == 1,
        "SHUTDOWN sets shutdown latch"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_stop_requested, 0, 0) == 1 &&
            InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "SHUTDOWN sets one-way stop and FREEZE latches"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_current_state, 0, 0) == SERVICE_STOP_PENDING,
        "SHUTDOWN reports STOP_PENDING"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    result = GuardianServiceHandlerEx(
        SERVICE_CONTROL_POWEREVENT,
        PBT_APMSUSPEND,
        NULL,
        NULL
    );
    failures += CheckSelfTest(result == NO_ERROR, "power suspend callback accepted");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "power suspend sets FREEZE latch"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_stop_requested, 0, 0) == 0,
        "power suspend does not set service-stop latch"
    );
    failures += CheckSelfTest(
        WaitForSingleObject(g_worker_event, 0) == WAIT_OBJECT_0,
        "power suspend wakes worker"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    result = GuardianServiceHandlerEx(
        SERVICE_CONTROL_SESSIONCHANGE,
        WTS_CONSOLE_DISCONNECT,
        NULL,
        NULL
    );
    failures += CheckSelfTest(result == NO_ERROR, "console disconnect callback accepted");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "console disconnect sets FREEZE latch"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    result = GuardianServiceHandlerEx(
        SERVICE_CONTROL_SESSIONCHANGE,
        WTS_REMOTE_DISCONNECT,
        NULL,
        NULL
    );
    failures += CheckSelfTest(result == NO_ERROR, "remote disconnect callback accepted");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "remote disconnect sets FREEZE latch"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    result = GuardianServiceHandlerEx(
        SERVICE_CONTROL_SESSIONCHANGE,
        WTS_SESSION_UNLOCK,
        NULL,
        NULL
    );
    failures += CheckSelfTest(result == NO_ERROR, "session unlock callback accepted");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "session unlock reasserts FREEZE"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_stop_requested, 0, 0) == 0,
        "session unlock never authorizes or requests RESUME"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    result = GuardianServiceHandlerEx(
        SERVICE_CONTROL_INTERROGATE,
        0,
        NULL,
        NULL
    );
    failures += CheckSelfTest(result == NO_ERROR, "INTERROGATE is read-only");
    failures += CheckSelfTest(
        WaitForSingleObject(g_worker_event, 0) == WAIT_TIMEOUT,
        "INTERROGATE does not wake worker"
    );

    result = GuardianServiceHandlerEx(SERVICE_CONTROL_PRESHUTDOWN, 0, NULL, NULL);
    failures += CheckSelfTest(
        result == ERROR_CALL_NOT_IMPLEMENTED,
        "PRESHUTDOWN is not accepted"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    InterlockedExchange(&g_force_status_failure, 1);
    result = GuardianServiceHandlerEx(SERVICE_CONTROL_STOP, 0, NULL, NULL);
    failures += CheckSelfTest(
        result == NO_ERROR,
        "accepted STOP returns NO_ERROR when status reporting fails"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_status_error, 0, 0) == ERROR_ACCESS_DENIED,
        "STOP retains status-report failure for final service exit status"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_stop_requested, 0, 0) == 1 &&
            InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "status-report failure does not reopen the stop/FREEZE latches"
    );
    failures += CheckSelfTest(
        WaitForSingleObject(g_worker_event, 0) == WAIT_OBJECT_0,
        "worker is still signalled when status reporting fails"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    if (g_worker_event != NULL) {
        CloseHandle(g_worker_event);
        g_worker_event = NULL;
    }
    result = GuardianServiceHandlerEx(SERVICE_CONTROL_STOP, 0, NULL, NULL);
    failures += CheckSelfTest(result == NO_ERROR, "STOP callback returns NO_ERROR without a worker event");
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_stop_requested, 0, 0) == 1 &&
            InterlockedCompareExchange(&g_freeze_requested, 0, 0) == 1,
        "missing worker event does not reopen stop/FREEZE latches"
    );
    failures += CheckSelfTest(
        InterlockedCompareExchange(&g_signal_error, 0, 0) == ERROR_INVALID_HANDLE,
        "missing worker event is retained as a signal failure"
    );

    ResetSelfTestState(SERVICE_RUNNING);
    InterlockedExchange(&g_finalizing, 1);
    result = GuardianServiceHandlerEx(SERVICE_CONTROL_INTERROGATE, 0, NULL, NULL);
    failures += CheckSelfTest(
        result == NO_ERROR &&
            InterlockedCompareExchange(&g_current_state, 0, 0) == SERVICE_RUNNING,
        "late callback cannot overwrite status after finalization begins"
    );

    if (g_worker_event != NULL) {
        CloseHandle(g_worker_event);
        g_worker_event = NULL;
    }

    if (failures != 0) {
        fprintf(stderr, "%d native SCM callback self-test(s) failed\n", failures);
        return 1;
    }
    printf("All native SCM callback self-tests passed.\n");
    return 0;
}
#endif
