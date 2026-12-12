#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

int wmain(int argc, wchar_t **argv) {
    if (argc != 2 || argv[1] == NULL) {
        return 2;
    }

    const wchar_t *pipe_name = argv[1];
    HANDLE pipe = INVALID_HANDLE_VALUE;
    DWORD last_error = ERROR_SUCCESS;
    /* Exit before the Python-side 5 s accept timeout so it can report our
       exact Win32 failure code instead of merely seeing a still-running child. */
    ULONGLONG deadline = GetTickCount64() + 3500;

    /*
     * WaitNamedPipe only waits for an instance with a pending
     * ConnectNamedPipe. The Guardian creates its instance before it starts
     * the overlapped accept, so the client must tolerate this short startup
     * race. Access-denied is never retried or interpreted as a timeout.
     */
    while (GetTickCount64() < deadline) {
        pipe = CreateFileW(
            pipe_name,
            0x00100003, /* SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA */
            0,
            NULL,
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            NULL
        );
        if (pipe != INVALID_HANDLE_VALUE) {
            break;
        }

        last_error = GetLastError();
        if (last_error != ERROR_PIPE_BUSY &&
            last_error != ERROR_FILE_NOT_FOUND &&
            last_error != ERROR_SEM_TIMEOUT) {
            return 0x20000 + (int)last_error;
        }

        if (!WaitNamedPipeW(pipe_name, 100)) {
            last_error = GetLastError();
            if (last_error != ERROR_PIPE_BUSY &&
                last_error != ERROR_FILE_NOT_FOUND &&
                last_error != ERROR_SEM_TIMEOUT) {
                return 0x30000 + (int)last_error;
            }
        }
        Sleep(10);
    }

    if (pipe == INVALID_HANDLE_VALUE) {
        return 0x10000 + (int)last_error;
    }

    static const char hello[] = "JARVIS-GUARDIAN-HELLO/1";
    DWORD written = 0;
    if (!WriteFile(
        pipe, hello, (DWORD)(sizeof(hello) - 1), &written, NULL
    )) {
        DWORD error = GetLastError();
        CloseHandle(pipe);
        return 0x40000 + (int)error;
    }
    if (written != (DWORD)(sizeof(hello) - 1)) {
        CloseHandle(pipe);
        return 31;
    }

    char acknowledgement[2] = {0, 0};
    DWORD received = 0;
    if (!ReadFile(pipe, acknowledgement, sizeof(acknowledgement), &received, NULL)) {
        DWORD error = GetLastError();
        CloseHandle(pipe);
        return 0x50000 + (int)error;
    }
    CloseHandle(pipe);
    if (received != 2 || acknowledgement[0] != 'O' || acknowledgement[1] != 'K') {
        return 41;
    }
    return 0;
}
