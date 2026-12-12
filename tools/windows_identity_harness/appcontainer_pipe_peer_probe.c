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
    ULONGLONG deadline = GetTickCount64() + 10000;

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
            return 120 + (int)(last_error % 100);
        }

        if (!WaitNamedPipeW(pipe_name, 100)) {
            last_error = GetLastError();
            if (last_error != ERROR_PIPE_BUSY &&
                last_error != ERROR_FILE_NOT_FOUND &&
                last_error != ERROR_SEM_TIMEOUT) {
                return 100 + (int)(last_error % 100);
            }
        }
        Sleep(10);
    }

    if (pipe == INVALID_HANDLE_VALUE) {
        return 110 + (int)(last_error % 100);
    }

    static const char hello[] = "JARVIS-GUARDIAN-HELLO/1";
    DWORD written = 0;
    if (!WriteFile(
        pipe, hello, (DWORD)(sizeof(hello) - 1), &written, NULL
    )) {
        DWORD error = GetLastError();
        CloseHandle(pipe);
        return 140 + (int)(error % 100);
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
        return 160 + (int)(error % 100);
    }
    CloseHandle(pipe);
    if (received != 2 || acknowledgement[0] != 'O' || acknowledgement[1] != 'K') {
        return 41;
    }
    return 0;
}
