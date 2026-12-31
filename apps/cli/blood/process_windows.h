// Win32 process, path and pipe primitives for process.c.
#include "windows_security.h"
#include <shlobj.h>
#include <wctype.h>

static WCHAR *wide(const char *value) {
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value, -1, NULL, 0);
    WCHAR *w = n > 0 ? calloc((size_t)n, sizeof *w) : NULL;
    if (w && !MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value, -1, w, n)) {
        free(w);
        return NULL;
    }
    return w;
}

static int utf8(const WCHAR *w, unsigned char *out, size_t cap) {
    if (!w || cap > INT_MAX) return -1;
    int rc = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w, -1, (char *)out, (int)cap, NULL, NULL);
    return rc > 1 ? rc - 1 : -1;
}

static void drop_handle(HANDLE *handle) {
    if (*handle && *handle != INVALID_HANDLE_VALUE) CloseHandle(*handle);
    *handle = NULL;
}

static WCHAR *full_name(HANDLE file) {
    DWORD cap = GetFinalPathNameByHandleW(file, NULL, 0, FILE_NAME_NORMALIZED);
    if (!cap || cap >= 65535) return NULL;
    WCHAR *buf = calloc(cap + 1, sizeof *buf);
    if (!buf) return NULL;
    DWORD n = GetFinalPathNameByHandleW(file, buf, cap + 1, FILE_NAME_NORMALIZED);
    if (!n || n > cap) { free(buf); return NULL; }
    if (!wcsncmp(buf, L"\\\\?\\UNC\\", 8)) {
        buf[6] = L'\\';
        memmove(buf, buf + 6, (n - 5) * sizeof *buf);
    } else if (!wcsncmp(buf, L"\\\\?\\", 4) && n > 6 && buf[5] == L':') {
        memmove(buf, buf + 4, (n - 3) * sizeof *buf);
    }
    return buf;
}

static HANDLE open_path(const unsigned char *raw, size_t len, DWORD access) {
    char *name = copy_string(raw, len);
    WCHAR *path = name ? wide(name) : NULL;
    free(name);
    if (!path) return INVALID_HANDLE_VALUE;
    HANDLE file = CreateFileW(path, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    free(path);
    return file;
}

int32_t vaultly_windows_program(const unsigned char *raw, size_t len, unsigned char *out, size_t cap,
                                int32_t *script) {
    HANDLE file = open_path(raw, len, GENERIC_READ | READ_CONTROL);
    if (file == INVALID_HANDLE_VALUE) return -1;
    int result = -1;
    WCHAR *path = full_name(file);
    BY_HANDLE_FILE_INFORMATION info;
    if (!path || !GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ||
        GetFileType(file) != FILE_TYPE_DISK || !exclusive_access(file, 0)) goto done;
    WCHAR *slash = wcsrchr(path, L'\\');
    if (!slash || slash == path) goto done;
    int n = utf8(slash + 1, out, cap);
    if (n <= 0) goto done;
    if (slash == path + 2 && path[1] == L':') slash++;
    *slash = L'\0';
    HANDLE dir = CreateFileW(path, READ_CONTROL, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
    if (dir == INVALID_HANDLE_VALUE) goto done;
    int ok = exclusive_access(dir, 0);
    CloseHandle(dir);
    if (ok) {
        char head[2];
        DWORD got;
        *script = ReadFile(file, head, 2, &got, NULL) && got == 2 && !memcmp(head, "#!", 2);
        result = n;
    }
done:
    free(path);
    CloseHandle(file);
    return result;
}

int32_t vaultly_system_path(int32_t action, const unsigned char *raw, size_t len,
                            unsigned char *out, size_t cap) {
    if (action == 8) {
        WCHAR path[32768];
        DWORD n = GetModuleFileNameW(NULL, path, 32768);
        return n > 0 && n < 32768 ? utf8(path, out, cap) : -1;
    }
    if (action == 4 || action == 5) {
        WCHAR path[32768];
        UINT n = action == 4 ? GetSystemDirectoryW(path, 32768) : GetSystemWindowsDirectoryW(path, 32768);
        return n > 0 && n < 32768 ? utf8(path, out, cap) : -1;
    }
    if (action != 0) {
        if (action != 1 && action != 3 && action != 6 && action != 7) return -1;
        const KNOWNFOLDERID *id = action == 1 ? &FOLDERID_Profile : action == 3 ? &FOLDERID_ProgramFiles :
                                  action == 6 ? &FOLDERID_RoamingAppData : &FOLDERID_LocalAppData;
        PWSTR path = NULL;
        int result = SUCCEEDED(SHGetKnownFolderPath(id, 0, NULL, &path)) ? utf8(path, out, cap) : -1;
        CoTaskMemFree(path);
        return result;
    }
    HANDLE file = open_path(raw, len, FILE_READ_ATTRIBUTES);
    if (file == INVALID_HANDLE_VALUE) return -1;
    WCHAR *canonical = full_name(file);
    int result = utf8(canonical, out, cap);
    free(canonical);
    CloseHandle(file);
    return result;
}

// Encode each element for CommandLineToArgvW/MSVCRT quoting rules.
static WCHAR *command_line(char **argv, size_t size) {
    if (!argv || size > 1024 * 1024) return NULL;
    WCHAR *line = calloc(3 * size + 1, sizeof *line);
    if (!line) return NULL;
    size_t used = 0;
    for (size_t i = 0; argv[i]; i++) {
        WCHAR *s = wide(argv[i]);
        if (!s) { free(line); return NULL; }
        if (i) line[used++] = L' ';
        line[used++] = L'"';
        size_t backslashes = 0;
        for (size_t j = 0;; j++) {
            if (s[j] == L'\\') { backslashes++; continue; }
            if (s[j] == L'"' || !s[j]) backslashes *= 2;
            if (s[j] == L'"') backslashes++;
            while (backslashes) { line[used++] = L'\\'; backslashes--; }
            if (!s[j]) break;
            line[used++] = s[j];
        }
        line[used++] = L'"';
        SecureZeroMemory(s, wcslen(s) * sizeof *s);
        free(s);
    }
    return line;
}

static int env_order(const void *a, const void *b) {
    return _stricmp(*(const char *const *)a, *(const char *const *)b);
}

static WCHAR *environment_block(char **values, size_t size) {
    if (!values || size > INT_MAX) return NULL;
    size_t count = 0;
    while (values[count]) count++;
    qsort(values, count, sizeof(char *), env_order);
    WCHAR *block = calloc(size + 2, sizeof *block);
    if (!block) return NULL;
    int used = 0;
    for (size_t i = 0; i < count; i++) {
        int got = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, values[i], -1,
                                      block + used, (int)size - used);
        if (!got) {
            SecureZeroMemory(block, (size + 2) * sizeof *block);
            free(block);
            return NULL;
        }
        used += got;
    }
    return block;
}

typedef struct {
    HANDLE pipe;
    unsigned char *bytes;
    size_t size;
    uint64_t used, flags;
    int write;
} Transfer;

static DWORD WINAPI transfer(void *context) {
    Transfer *t = context;
    unsigned char discard[8192];
    for (;;) {
        size_t remaining = t->size - (size_t)t->used;
        DWORD chunk = (DWORD)(remaining > sizeof discard ? sizeof discard : remaining);
        DWORD n = 0;
        if (t->write) {
            if (!remaining || !WriteFile(t->pipe, t->bytes + t->used, chunk, &n, NULL) || !n) break;
        } else {
            if (!ReadFile(t->pipe, remaining ? t->bytes + t->used : discard,
                          remaining ? chunk : sizeof discard, &n, NULL) || !n) break;
            if (!remaining) {
                t->flags |= 1;
                SecureZeroMemory(discard, n);
                continue;
            }
        }
        t->used += n;
    }
    drop_handle(&t->pipe);
    return 0;
}

static int windows_pipe(Transfer *t, HANDLE *child) {
    SECURITY_ATTRIBUTES security = { sizeof security, NULL, TRUE };
    BOOL ok = t->write ? CreatePipe(child, &t->pipe, &security, 0) : CreatePipe(&t->pipe, child, &security, 0);
    return ok && SetHandleInformation(t->pipe, HANDLE_FLAG_INHERIT, 0);
}

int32_t vaultly_launch(const unsigned char *args, size_t alen,
                       const unsigned char *env, size_t elen,
                       const unsigned char *cwd, size_t clen,
                       const unsigned char *input, size_t ilen, uint64_t timeout,
                       unsigned char *out, size_t olen, unsigned char *err, size_t errlen,
                       uint64_t *stats, size_t count) {
    if (count != 5) return -EINVAL;
    memset(stats, 0, count * sizeof *stats);
    char **argv = unpack(args, alen), **envp = unpack(env, elen);
    char *dir = copy_string(cwd, clen);
    WCHAR *working = dir ? wide(dir) : NULL;
    WCHAR *application = argv && argv[0] ? wide(argv[0]) : NULL;
    WCHAR *line = command_line(argv, alen);
    WCHAR *environment = environment_block(envp, elen);
    HANDLE job = NULL, stdio[3] = {NULL}, threads[3] = {NULL};
    Transfer io[3] = {{NULL, (unsigned char *)input, ilen, 0, 0, 1},
                      {NULL, out, olen, 0, 0, 0}, {NULL, err, errlen, 0, 0, 0}};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    PROCESS_INFORMATION pi = {0};
    STARTUPINFOEXW si = {0};
    SIZE_T needed = 0;
    int initialized = 0, result = -EINVAL;
    if (!application || !line || !environment || (clen && !working)) goto done;
    if (working && (working[0] == L'\\' || working[0] == L'/')) goto done;
    job = CreateJobObjectW(NULL, NULL);
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!job || !SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof limits)) goto done;
    for (int i = 0; i < 3; i++) if (!windows_pipe(&io[i], &stdio[i])) goto done;
    si.StartupInfo.cb = sizeof si;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = stdio[0];
    si.StartupInfo.hStdOutput = stdio[1];
    si.StartupInfo.hStdError = stdio[2];
    InitializeProcThreadAttributeList(NULL, 1, 0, &needed);
    if (!needed || !(si.lpAttributeList = malloc(needed))) goto done;
    if (!InitializeProcThreadAttributeList(si.lpAttributeList, 1, 0, &needed)) goto done;
    initialized = 1;
    if (!UpdateProcThreadAttribute(si.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                   stdio, sizeof stdio, NULL, NULL)) goto done;
    if (!CreateProcessW(application, line, NULL, NULL, TRUE, CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, environment, working, &si.StartupInfo, &pi)) {
        result = -(int)GetLastError();
        goto done;
    }
    // The child cannot create a descendant outside this job in the gap
    // between process creation and assignment.
    if (!AssignProcessToJobObject(job, pi.hProcess)) goto done;
    for (int i = 0; i < 3; i++) {
        drop_handle(&stdio[i]);
        threads[i] = CreateThread(NULL, 0, transfer, io + i, 0, NULL);
        if (!threads[i]) goto done;
    }
    if (ResumeThread(pi.hThread) == (DWORD)-1) goto done;
    ULONGLONG start = GetTickCount64();
    for (;;) {
        DWORD state = WaitForSingleObject(pi.hProcess, 15);
        if (state == WAIT_OBJECT_0) {
            DWORD code = 1;
            if (GetExitCodeProcess(pi.hProcess, &code)) result = code <= INT_MAX ? (int)code : 1;
            break;
        }
        if (state == WAIT_FAILED) break;
        if (vaultly_stopping() || GetTickCount64() - start >= timeout) {
            stats[4] = 1;
            result = 124;
            break;
        }
    }
done:
    if (pi.hProcess && result < 0) TerminateProcess(pi.hProcess, 1);
    drop_handle(&job);
    drop_handle(&pi.hThread);
    drop_handle(&pi.hProcess);
    for (int i = 0; i < 3; i++) {
        drop_handle(&stdio[i]);
        if (threads[i]) {
            if (WaitForSingleObject(threads[i], 1000) != WAIT_OBJECT_0) {
                CancelSynchronousIo(threads[i]);
                WaitForSingleObject(threads[i], INFINITE);
                io[i].flags |= 2;
            }
            drop_handle(&threads[i]);
        }
        drop_handle(&io[i].pipe);
    }
    if (result >= 0 && !stats[4] && io[0].used < ilen) result = -EPIPE;
    stats[0] = io[1].used;
    stats[1] = io[2].used;
    stats[2] = io[1].flags;
    stats[3] = io[2].flags;
    if (initialized) DeleteProcThreadAttributeList(si.lpAttributeList);
    free(si.lpAttributeList);
    if (line) SecureZeroMemory(line, (3 * alen + 1) * sizeof *line);
    if (environment) SecureZeroMemory(environment, (elen + 2) * sizeof *environment);
    free(working);
    free(application);
    free(line);
    free(environment);
    free(argv);
    free(envp);
    free(dir);
    return result;
}
