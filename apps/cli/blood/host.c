// Runtime operations that must happen before any child processes or threads.
// No secrets pass through argv, stdout, or formatting APIs.
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <openssl/crypto.h>
#ifndef OPENSSL_THREADS
#error "Vaultly requires OpenSSL with thread support"
#endif
#ifdef _WIN32
#include <windows.h>
#include <werapi.h>
#include "windows_security.h"
#include <io.h>
#include <fcntl.h>
#else
#include <sys/resource.h>
#include <sys/statvfs.h>
#include <poll.h>
#include <signal.h>
#include <termios.h>
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/prctl.h>
#endif
#endif

/* The SDK's Stat covers files but does not expose a filesystem space query. */
uint64_t vaultly_disk_space(const unsigned char *path, size_t length) {
#ifdef _WIN32
    (void)path;
    (void)length;
    /* Match the non-Unix handover limit in vaultly-core. The Unix broker
     * remains unavailable on Windows. */
    return UINT64_MAX;
#else
    if (!length || length == SIZE_MAX || memchr(path, 0, length)) return 0;
    char *name = malloc(length + 1);
    if (!name) return 0;
    memcpy(name, path, length);
    name[length] = 0;
    struct statvfs info;
    int rc = statvfs(name, &info);
    free(name);
    if (rc || !info.f_frsize) return 0;
    if (info.f_bavail > UINT64_MAX / info.f_frsize) return UINT64_MAX;
    return (uint64_t)info.f_bavail * info.f_frsize;
#endif
}

/* The SDK can compile C at -O3 while its IR is built with -O0. Only the
 * builder that sees the LLVM flags can attest to the benchmark's profile. */
int vaultly_optimized(void) {
#ifdef VAULTLY_BENCH_OPT
    return VAULTLY_BENCH_OPT;
#else
    return -1;
#endif
}

int vaultly_protect(void) {
#ifdef _WIN32
    SetErrorMode(SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
    return SUCCEEDED(WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP)) && limit_access(GetCurrentProcess(), 1, 0);
#else
    struct rlimit limit = {0, 0};
    int ok = setrlimit(RLIMIT_CORE, &limit) == 0;
#ifdef __linux__
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) ok = 0;
#endif
    return ok;
#endif
}

#define MASTER "VAULTLY_MASTER_PASSWORD"

static int inherited_empty;
int vaultly_empty_env(void) { return inherited_empty; }

int vaultly_is_terminal(int fd) {
    if (fd < 0 || fd > 2) return 0;
#ifdef _WIN32
    DWORD mode;
    HANDLE handle = (HANDLE)_get_osfhandle(fd);
    return handle != INVALID_HANDLE_VALUE && GetConsoleMode(handle, &mode);
#else
    return isatty(fd) == 1;
#endif
}

// First query reserves the exact buffer. Erase the inherited environment
// storage in place and unpublish the variable before any other service starts.
static int64_t capture_known_env(unsigned char *out, size_t size, int platform) {
    const char *key = platform ? "VAULTLY_PLATFORM_TOKEN" : MASTER;
#ifdef _WIN32
    const wchar_t *name = platform ? L"VAULTLY_PLATFORM_TOKEN" : L"VAULTLY_MASTER_PASSWORD";
    DWORD len = GetEnvironmentVariableW(name, NULL, 0);
    if (len < 2) {
        if (!platform) inherited_empty = len == 1;
        SetEnvironmentVariableW(name, NULL);
        _putenv_s(key, "");
        return 0;
    }
    if (!size) return (int64_t)len * 4;
    wchar_t *buf = (wchar_t *)calloc(len, sizeof(wchar_t));
    if (!buf) return -1;
    DWORD n = GetEnvironmentVariableW(name, buf, len);
    if (n && n < len) {
        wchar_t *mask = (wchar_t *)calloc(len, sizeof(wchar_t));
        if (mask) { wmemset(mask, L'0', n); SetEnvironmentVariableW(name, mask); free(mask); }
    }
    SetEnvironmentVariableW(name, NULL);
    _putenv_s(key, "");
    int count = n && n < len && size <= INT_MAX
        ? WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, buf, (int)n,
                              (char *)out, (int)size, NULL, NULL) : 0;
    SecureZeroMemory(buf, len * sizeof(wchar_t));
    free(buf);
    return count ? count : -1;
#else
    char *p = getenv(key);
    if (!p) return 0;
    size_t n = strlen(p);
    if (!platform) inherited_empty = n == 0;
    if (!size && n) return (int64_t)n;
    if (n && n <= size) memcpy(out, p, n);
    OPENSSL_cleanse(p, n);
    if (unsetenv(key) || n > size) return -1;
    return (int64_t)n;
#endif
}

int64_t vaultly_master_env(unsigned char *out, size_t size) {
    return capture_known_env(out, size, 0);
}

int64_t vaultly_platform_env(unsigned char *out, size_t size) {
    return capture_known_env(out, size, 1);
}

#ifdef _WIN32
static volatile LONG stopping;
static BOOL WINAPI stop_signal(DWORD reason) {
    (void)reason;
    InterlockedExchange(&stopping, 1);
    return TRUE;
}
#else
static volatile sig_atomic_t stopping;
static void stop_signal(int reason) {
    (void)reason;
    stopping = 1;
    // Calls already in flight have up to five seconds to finish.
    alarm(5);
}
#endif

int vaultly_signals(void) {
#ifdef _WIN32
    _setmode(0, _O_BINARY);
    _setmode(1, _O_BINARY);
    return SetConsoleCtrlHandler(stop_signal, TRUE) != 0;
#else
    struct sigaction sa = {0};
    sa.sa_handler = stop_signal;
    sigemptyset(&sa.sa_mask);
    signal(SIGPIPE, SIG_IGN);
    return sigaction(SIGINT, &sa, NULL) == 0 && sigaction(SIGTERM, &sa, NULL) == 0;
#endif
}

int vaultly_stopping(void) { return stopping != 0; }

int64_t vaultly_input(unsigned char *out, size_t size) {
#ifdef _WIN32
    if (stopping) return -2;
    return _read(0, out, (unsigned)size);
#else
    while (!stopping) {
        struct pollfd fd = { .fd = 0, .events = POLLIN };
        int ret = poll(&fd, 1, 200);
        if (ret < 0 && errno != EINTR) return -1;
        if (ret <= 0) continue;
        ssize_t n = read(0, out, size);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
    return -2;
#endif
}

int vaultly_has_terminal(void) {
#ifdef _WIN32
    HANDLE handle = CreateFileW(L"CONIN$", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                 NULL, OPEN_EXISTING, 0, NULL);
    if (handle == INVALID_HANDLE_VALUE) return 0;
    CloseHandle(handle);
    return 1;
#else
    int fd = open("/dev/tty", O_RDONLY | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return 0;
    int ok = isatty(fd);
    close(fd);
    return ok;
#endif
}

#ifndef _WIN32
static volatile sig_atomic_t prompt_signal;
static void end_prompt(int number) { prompt_signal = number; }
#endif

int64_t vaultly_terminal_input(unsigned char *out, size_t cap, int hide) {
#ifdef _WIN32
    HANDLE fd = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, 0, NULL);
    if (fd == INVALID_HANDLE_VALUE) return -1;
    DWORD old, n = 0;
    if (!GetConsoleMode(fd, &old)) { CloseHandle(fd); return -1; }
    wchar_t *s = (wchar_t *)calloc(cap, sizeof(wchar_t));
    int64_t result = -1;
    if (s && SetConsoleMode(fd, hide ? old & ~ENABLE_ECHO_INPUT : old) &&
        ReadConsoleW(fd, s, (DWORD)cap, &n, NULL) && n && s[n - 1] == L'\n') {
        n--;
        if (n && s[n - 1] == L'\r') n--;
        int len = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s, n, (char *)out, (int)cap, NULL, NULL);
        if (!n || len) result = len;
    }
    if (s) { SecureZeroMemory(s, cap * sizeof(wchar_t)); free(s); }
    SetConsoleMode(fd, old);
    CloseHandle(fd);
    return result;
#else
    int fd = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
    if (fd < 0) return -1;
    struct termios old, mode;
    if (tcgetattr(fd, &old) != 0) { close(fd); return -1; }
    mode = old;
    if (hide) mode.c_lflag &= ~(ECHO | ECHONL);
    /* A signal must not end or stop the process while echo is off. Hold the
     * signals back except inside pselect, restore the terminal, then deliver. */
    static const int ending[] = {SIGINT, SIGTERM, SIGHUP, SIGQUIT};
    enum { ENDING = sizeof ending / sizeof *ending };
    struct sigaction handler = {0}, saved[ENDING];
    sigset_t held, before, waiting;
    handler.sa_handler = end_prompt;
    sigemptyset(&handler.sa_mask);
    sigemptyset(&held);
    sigaddset(&held, SIGTSTP);
    for (size_t i = 0; i < ENDING; ++i) sigaddset(&held, ending[i]);
    if (fd >= FD_SETSIZE || sigprocmask(SIG_BLOCK, &held, &before) != 0) { close(fd); return -1; }
    waiting = before;
    sigaddset(&waiting, SIGTSTP);
    prompt_signal = 0;
    for (size_t i = 0; i < ENDING; ++i) {
        sigaction(ending[i], NULL, &saved[i]);
        if (saved[i].sa_handler != SIG_IGN) sigaction(ending[i], &handler, NULL);
    }
    int ready = tcsetattr(fd, TCSAFLUSH, &mode) == 0;
    size_t n = 0;
    int64_t result = -1;
    unsigned char c;
    while (ready && !prompt_signal) {
        fd_set input;
        FD_ZERO(&input);
        FD_SET(fd, &input);
        if (pselect(fd + 1, &input, NULL, NULL, NULL, &waiting) < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (read(fd, &c, 1) != 1) break;
        if (c == '\n') { result = (int64_t)n; break; }
        if (n == cap) break;
        out[n++] = c;
    }
    OPENSSL_cleanse(&c, 1);
    if (tcsetattr(fd, TCSANOW, &old) != 0) result = -1;
    if (hide) { ssize_t ignored = write(fd, "\n", 1); (void)ignored; }
    close(fd);
    for (size_t i = 0; i < ENDING; ++i) sigaction(ending[i], &saved[i], NULL);
    if (prompt_signal) { OPENSSL_cleanse(out, n); raise(prompt_signal); result = -1; }
    sigprocmask(SIG_SETMASK, &before, NULL);
    return result;
#endif
}
