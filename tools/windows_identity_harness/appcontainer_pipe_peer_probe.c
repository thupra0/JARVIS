#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wchar.h>

int wmain(int argc, wchar_t **argv) {
    if (argc != 2 || argv[1] == NULL) {
        return 2;
    }

    const wchar_t *pipe_name = argv[1];
    if (!WaitNamedPipeW(pipe_name, 2000)) {
        return 100 + (int)(GetLastError() % 100);
    }

    HANDLE pipe = CreateFileW(
        pipe_name,
        0x00100003, /* SYNCHRONIZE | FILE_READ_DATA | FILE_WRITE_DATA */
        0,
        NULL,
        OPEN_EXISTING,
        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
        NULL
    );
    if (pipe == INVALID_HANDLE_VALUE) {
        return 120 + (int)(GetLastError() % 100);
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
