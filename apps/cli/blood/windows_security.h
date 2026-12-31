#ifndef VAULTLY_WINDOWS_SECURITY_H
#define VAULTLY_WINDOWS_SECURITY_H

#include <windows.h>
#include <sddl.h>
#include <aclapi.h>
#include <wchar.h>
#include <stdlib.h>

static inline LPWSTR current_sid(void) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return NULL;
    DWORD size = 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &size);
    TOKEN_USER *data = size ? malloc(size) : NULL;
    LPWSTR result = NULL;
    if (data && GetTokenInformation(token, TokenUser, data, size, &size))
        ConvertSidToStringSidW(data->User.Sid, &result);
    free(data);
    CloseHandle(token);
    return result;
}

static inline int trusted_sid(PSID sid, const WCHAR *user, int owner_rights) {
    LPWSTR value = NULL;
    if (!sid || !ConvertSidToStringSidW(sid, &value)) return 0;
    int trusted = !wcscmp(value, user) || !wcscmp(value, L"S-1-5-18") ||
        !wcscmp(value, L"S-1-5-32-544") || (owner_rights && !wcscmp(value, L"S-1-3-4")) ||
        (owner_rights == 2 && !wcscmp(value, L"S-1-3-0")) ||
        !wcscmp(value, L"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
    LocalFree(value);
    return trusted;
}

// Check both ownership and every allow entry. Unknown ACE forms and missing
// access lists are rejected for programs that receive a credential.
static inline int exclusive_access(HANDLE file, int private_file) {
    PSID owner = NULL;
    PACL list = NULL;
    PSECURITY_DESCRIPTOR descriptor = NULL;
    LPWSTR user = current_sid();
    int ok = 0;
    if (!user || GetSecurityInfo(file, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                 &owner, NULL, &list, NULL, &descriptor) != ERROR_SUCCESS ||
        !list || !trusted_sid(owner, user, 0)) goto done;
    const DWORD change = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES |
        FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;
    for (DWORD i = 0; i < list->AceCount; i++) {
        void *ptr;
        if (!GetAce(list, i, &ptr)) goto done;
        const ACCESS_ALLOWED_ACE *ace = ptr;
        if (ace->Header.AceType == ACCESS_DENIED_ACE_TYPE) continue;
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) goto done;
        if (!private_file && (ace->Header.AceFlags & INHERIT_ONLY_ACE)) continue;
        int inherited_only = (ace->Header.AceFlags & INHERIT_ONLY_ACE) != 0;
        if ((private_file ? ace->Mask : (ace->Mask & change)) &&
            !trusted_sid((PSID)&ace->SidStart, user, inherited_only ? 2 : 1)) goto done;
    }
    ok = 1;
done:
    LocalFree(user);
    LocalFree(descriptor);
    return ok;
}

static inline PSECURITY_DESCRIPTOR protected_descriptor(int process, int directory) {
    LPWSTR sid = current_sid();
    if (!sid) return NULL;
    WCHAR sddl[640];
    int n = process
        ? swprintf(sddl, 640, L"D:P(A;;GA;;;SY)(A;;0x121001;;;OW)(A;;0x121001;;;%ls)", sid)
        : swprintf(sddl, 640, L"O:%lsD:P(A;%ls;FA;;;%ls)", sid, directory ? L"OICI" : L"", sid);
    LocalFree(sid);
    PSECURITY_DESCRIPTOR descriptor = NULL;
    if (n < 1 || n >= 640 || !ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, SDDL_REVISION_1, &descriptor, NULL)) return NULL;
    return descriptor;
}

static inline int limit_access(HANDLE handle, int process, int directory) {
    PSECURITY_DESCRIPTOR descriptor = protected_descriptor(process, directory);
    if (!descriptor) return 0;
    // SetKernelObjectSecurity applies only to this handle. In particular,
    // repairing one directory must leave its existing children alone.
    int ok = SetKernelObjectSecurity(handle,
        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION |
        (process ? 0 : OWNER_SECURITY_INFORMATION), descriptor);
    LocalFree(descriptor);
    return ok;
}
#endif
