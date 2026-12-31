/* Creation-time access lists for Blood's Windows file system layer. */
#ifdef _WIN32
#include "windows_security.h"
#include <stdint.h>
#include <string.h>

#define SHARED (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
#define CHECK_ACCESS (READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
#define REPAIR_ACCESS (CHECK_ACCESS | WRITE_OWNER | WRITE_DAC)
#define NO_LINK (FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)

static WCHAR *native_path(const unsigned char *data, size_t len) {
    if (!len || len > INT_MAX || memchr(data, 0, len)) return NULL;
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (LPCCH)data, (int)len, NULL, 0);
    if (n <= 0 || n >= 32767) return NULL;
    WCHAR *input = calloc((size_t)n + 1, sizeof *input);
    if (!input) return NULL;
    DWORD count = 0;
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, (LPCCH)data, (int)len, input, n) == n)
        count = GetFullPathNameW(input, 0, NULL, NULL);
    if (!count || count > 32760) { free(input); return NULL; }
    WCHAR *path = calloc((size_t)count + 8, sizeof *path);
    if (!path) { free(input); return NULL; }
    WCHAR *full = path + 8;
    DWORD used = GetFullPathNameW(input, count, full, NULL);
    free(input);
    if (!used || used >= count || !wcsncmp(full, L"\\\\.\\", 4)) goto bad;
    if (!wcsncmp(full, L"\\\\?\\", 4)) {
        if (wcsncmp(full + 4, L"UNC\\", 4) && (used < 7 || full[5] != L':' || full[6] != L'\\')) goto bad;
        memmove(path, full, (used + 1) * sizeof *path);
    } else if (!wcsncmp(full, L"\\\\", 2)) {
        memmove(path + 8, full + 2, (used - 1) * sizeof *path);
        memcpy(path, L"\\\\?\\UNC\\", 8 * sizeof *path);
    } else if (used >= 3 && full[1] == L':' && full[2] == L'\\') {
        memcpy(path, L"\\\\?\\", 4 * sizeof *path);
        memmove(path + 4, full, (used + 1) * sizeof *path);
    } else goto bad;
    if (!wcscmp(path, L"\\\\?\\") || wcschr(path + 6, L':')) goto bad;
    return path;
bad:
    free(path);
    return NULL;
}

/* Refuse all reparse points and aliased files before changing any rights. */
static int properties(HANDLE file, BY_HANDLE_FILE_INFORMATION *info) {
    return file && file != INVALID_HANDLE_VALUE && GetFileType(file) == FILE_TYPE_DISK &&
        GetFileInformationByHandle(file, info) && !(info->dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
        ((info->dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || info->nNumberOfLinks == 1);
}

static int identical(const BY_HANDLE_FILE_INFORMATION *a, const BY_HANDLE_FILE_INFORMATION *b) {
    return a->dwVolumeSerialNumber == b->dwVolumeSerialNumber && a->nFileIndexHigh == b->nFileIndexHigh &&
        a->nFileIndexLow == b->nFileIndexLow && !((a->dwFileAttributes ^ b->dwFileAttributes) & FILE_ATTRIBUTE_DIRECTORY);
}

int vaultly_private_directory(const unsigned char *data, size_t length) {
    WCHAR *name = native_path(data, length);
    if (!name) return -1;
    PSECURITY_DESCRIPTOR descriptor = protected_descriptor(0, 1);
    SECURITY_ATTRIBUTES attributes = {sizeof attributes, descriptor, FALSE};
    int status = -1;
    if (descriptor && CreateDirectoryW(name, &attributes)) {
        HANDLE file = CreateFileW(name, CHECK_ACCESS, SHARED, NULL, OPEN_EXISTING, NO_LINK, NULL);
        BY_HANDLE_FILE_INFORMATION info;
        if (properties(file, &info) && (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                exclusive_access(file, 1)) status = 1;
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    } else if (descriptor && GetLastError() == ERROR_ALREADY_EXISTS) status = 0;
    LocalFree(descriptor);
    free(name);
    return status;
}

/* Zero means already private. One means exposed (check) or repaired (fix).
 * A negative result means we could not establish the requested guarantee. */
int vaultly_private_inspect(const unsigned char *data, size_t length, int fix) {
    WCHAR *name = native_path(data, length);
    if (!name) return -1;
    HANDLE file = CreateFileW(name, CHECK_ACCESS, SHARED, NULL, OPEN_EXISTING, NO_LINK, NULL);
    BY_HANDLE_FILE_INFORMATION info, other;
    int status = -1;
    if (!properties(file, &info)) goto done;
    int directory = !!(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY);
    if (fix == 2 && !directory) goto done;
    if (fix == -1) status = exclusive_access(file, 0) ? 0 : 1;
    else if (exclusive_access(file, 1)) status = 0;
    else if (!fix) status = 1;
    else {
        HANDLE writable = CreateFileW(name, REPAIR_ACCESS, SHARED, NULL, OPEN_EXISTING, NO_LINK, NULL);
        if (properties(writable, &other) && identical(&info, &other) &&
                limit_access(writable, 0, directory) && exclusive_access(writable, 1)) status = 1;
        if (writable != INVALID_HANDLE_VALUE) CloseHandle(writable);
    }
done:
    if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
    free(name);
    return status;
}

uint64_t vaultly_private_open(const unsigned char *data, size_t length, int exclusive) {
    WCHAR *name = native_path(data, length);
    if (!name) return 0;
    PSECURITY_DESCRIPTOR descriptor = protected_descriptor(0, 0);
    SECURITY_ATTRIBUTES attributes = {sizeof attributes, descriptor, FALSE};
    HANDLE file = INVALID_HANDLE_VALUE;
    if (descriptor) file = CreateFileW(name, CHECK_ACCESS | (exclusive ? DELETE : 0), SHARED,
        &attributes, exclusive ? CREATE_NEW : OPEN_ALWAYS, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    DWORD error = GetLastError();
    free(name);
    LocalFree(descriptor);
    if (file == INVALID_HANDLE_VALUE)
        return (exclusive && (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS)) ? UINT64_MAX : 0;
    BY_HANDLE_FILE_INFORMATION info;
    if (!properties(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) goto bad;
    if (!exclusive_access(file, 1)) {
        if (exclusive || error != ERROR_ALREADY_EXISTS) goto bad;
        HANDLE writable = ReOpenFile(file, REPAIR_ACCESS, SHARED, FILE_FLAG_OPEN_REPARSE_POINT);
        if (writable == INVALID_HANDLE_VALUE) goto bad;
        int changed = limit_access(writable, 0, 0);
        CloseHandle(writable);
        if (!changed || !exclusive_access(file, 1)) goto bad;
    }
    return (uint64_t)(uintptr_t)file;
bad:
    CloseHandle(file);
    return 0;
}

int vaultly_private_same(uint64_t first, uint64_t second) {
    HANDLE file = (HANDLE)(uintptr_t)second;
    BY_HANDLE_FILE_INFORMATION a, b;
    return properties((HANDLE)(uintptr_t)first, &a) && properties(file, &b) &&
        !(a.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && identical(&a, &b) && exclusive_access(file, 1);
}

void vaultly_private_close(uint64_t raw, int discard) {
    HANDLE file = (HANDLE)(uintptr_t)raw;
    if (discard) {
        FILE_DISPOSITION_INFO disposition = {TRUE};
        SetFileInformationByHandle(file, FileDispositionInfo, &disposition, sizeof disposition);
    }
    CloseHandle(file);
}

/* A project config rewrite preserves its previous ACL, like chmod on Unix. */
int vaultly_copy_permissions(const unsigned char *data, size_t length, uint64_t raw) {
    WCHAR *name = native_path(data, length);
    if (!name) return 0;
    HANDLE orig = CreateFileW(name, CHECK_ACCESS, SHARED, NULL, OPEN_EXISTING, NO_LINK, NULL);
    free(name);
    HANDLE staged = ReOpenFile((HANDLE)(uintptr_t)raw, WRITE_DAC | CHECK_ACCESS, SHARED, FILE_FLAG_OPEN_REPARSE_POINT);
    BY_HANDLE_FILE_INFORMATION before, after;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    int ok = properties(orig, &before) && properties(staged, &after) &&
        !((before.dwFileAttributes | after.dwFileAttributes) & FILE_ATTRIBUTE_DIRECTORY) &&
        GetSecurityInfo(orig, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL, NULL, NULL, NULL, &descriptor) == ERROR_SUCCESS &&
        SetKernelObjectSecurity(staged, DACL_SECURITY_INFORMATION, descriptor);
    LocalFree(descriptor);
    if (staged != INVALID_HANDLE_VALUE) CloseHandle(staged);
    if (orig != INVALID_HANDLE_VALUE) CloseHandle(orig);
    return ok;
}
#endif
