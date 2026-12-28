// Narrow OS bridge. The Blood side enforces store selection, opt-in, and
// caller authorization. No entry name or service comes from a tool argument.
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <openssl/crypto.h>

enum action { AVAILABLE, PRESENT, READ_ENTRY, WRITE_ENTRY, DELETE_ENTRY };
enum status { NOT_FOUND = -1, UNAVAILABLE = -2, LOCKED = -3, MULTIPLE = -4, FAILED = -5 };
static const char *const services[] = {
    "vaultly-master-key", "vaultly-platform-token", "vaultly-human-approval"
};
#ifndef _WIN32
static const char *const accounts[] = { "vaultly", "default", "default" };
#endif
#ifdef __linux__
static const char *const labels[] = {
    "Vaultly master password", "Vaultly Platform token", "Vaultly human approval"
};
#endif

#if defined(__linux__)
// Link lazily so that a headless Linux install does not require a desktop
// service. Use the library's own prototypes, never an interactive lookup.
#include <dlfcn.h>
#include "secret_abi.h"
#define RESOLVE(name) __typeof__(&name) fn_##name = (__typeof__(&name))dlsym(lib, #name); \
                      if (!fn_##name) return UNAVAILABLE

static int64_t os_entry(int action, int slot, const char *scope, int legacy,
                        const unsigned char *input, size_t len, unsigned char *out, size_t cap) {
    static void *lib;
    if (!lib) lib = dlopen("libsecret-1.so.0", RTLD_LOCAL | RTLD_NOW);
    if (!lib) return UNAVAILABLE;
    RESOLVE(secret_service_get_sync);
    RESOLVE(secret_service_store_sync);
    RESOLVE(secret_service_search_sync);
    RESOLVE(secret_item_get_locked);
    RESOLVE(secret_item_get_attributes);
    RESOLVE(secret_item_load_secret_sync);
    RESOLVE(secret_item_get_secret);
    RESOLVE(secret_item_delete_sync);
    RESOLVE(secret_value_get);
    RESOLVE(secret_value_new);
    RESOLVE(secret_value_unref);
    RESOLVE(g_hash_table_new);
    RESOLVE(g_hash_table_insert);
    RESOLVE(g_hash_table_contains);
    RESOLVE(g_hash_table_unref);
    RESOLVE(g_list_free);
    RESOLVE(g_object_unref);
    RESOLVE(g_error_free);
    RESOLVE(g_str_hash);
    RESOLVE(g_str_equal);
    GError *error = NULL;
    GList *items = NULL;
    int64_t answer = UNAVAILABLE;
    GHashTable *attrs = fn_g_hash_table_new(fn_g_str_hash, fn_g_str_equal);
    fn_g_hash_table_insert(attrs, "service", (gpointer)services[slot]);
    fn_g_hash_table_insert(attrs, "account", (gpointer)accounts[slot]);
    if (!legacy) fn_g_hash_table_insert(attrs, "vaultly-store", (gpointer)scope);
    SecretService *service = fn_secret_service_get_sync(SECRET_SERVICE_OPEN_SESSION, NULL, &error);
    if (!service) goto end;
    if (action == AVAILABLE) { answer = 1; goto end; }
    answer = FAILED;
    if (action == WRITE_ENTRY) {
        SecretValue *value = fn_secret_value_new((const char *)input, (ptrdiff_t)len, "text/plain");
        if (!value) goto end;
        if (fn_secret_service_store_sync(service, NULL, attrs, SECRET_COLLECTION_DEFAULT,
                                         labels[slot], value, NULL, &error)) answer = 1;
        fn_secret_value_unref(value);
        goto end;
    }
    items = fn_secret_service_search_sync(service, NULL, attrs, SECRET_SEARCH_ALL, NULL, &error);
    if (error) goto end;
    SecretItem *first = NULL;
    for (GList *node = items; node; node = node->next) {
        SecretItem *item = node->data;
        if (legacy) {
            GHashTable *a = fn_secret_item_get_attributes(item);
            if (!a) goto end;
            int scoped = fn_g_hash_table_contains(a, "vaultly-store");
            fn_g_hash_table_unref(a);
            if (scoped) {
                fn_g_object_unref(item);
                node->data = NULL;
                continue;
            }
        }
        if (action == PRESENT) { answer = 1; goto end; }
        if (fn_secret_item_get_locked(item)) { answer = LOCKED; goto end; }
        if (first && action == READ_ENTRY) { answer = MULTIPLE; goto end; }
        first = item;
    }
    if (!first) { answer = NOT_FOUND; goto end; }
    if (action == DELETE_ENTRY) {
        for (GList *node = items; node; node = node->next)
            if (node->data && !fn_secret_item_delete_sync(node->data, NULL, &error)) goto end;
        answer = 1;
    } else if (action == READ_ENTRY && fn_secret_item_load_secret_sync(first, NULL, &error)) {
        SecretValue *value = fn_secret_item_get_secret(first);
        if (value) {
            size_t n = 0;
            const char *bytes = fn_secret_value_get(value, &n);
            if (bytes && n > 0 && n <= INT64_MAX) {
                if (n <= cap) memcpy(out, bytes, n);
                answer = (int64_t)n;
            } else answer = NOT_FOUND;
            fn_secret_value_unref(value);
        }
    }
end:
    if (error) fn_g_error_free(error);
    for (GList *node = items; node; node = node->next)
        if (node->data) fn_g_object_unref(node->data);
    fn_g_list_free(items);
    if (service) fn_g_object_unref(service);
    fn_g_hash_table_unref(attrs);
    return answer;
}

#elif defined(__APPLE__)
#include <Security/Security.h>

static int64_t os_entry(int action, int slot, const char *scope, int legacy,
                        const unsigned char *input, size_t len, unsigned char *out, size_t cap) {
    if (action == AVAILABLE) return 1;
    char account[100];
    int n = snprintf(account, sizeof account, "%s%s%s", accounts[slot], legacy ? "" : "-", legacy ? "" : scope);
    const char *name = services[slot];
    SecKeychainItemRef item = NULL;
    UInt32 size = 0;
    void *bytes = NULL;
    OSStatus rc = SecKeychainFindGenericPassword(NULL, (UInt32)strlen(name), name, n, account,
                          action == READ_ENTRY ? &size : NULL, action == READ_ENTRY ? &bytes : NULL, &item);
    if (rc == errSecItemNotFound && action == WRITE_ENTRY)
        return SecKeychainAddGenericPassword(NULL, (UInt32)strlen(name), name, n, account, (UInt32)len,
                                             input, NULL) == errSecSuccess ? 1 : FAILED;
    if (rc == errSecItemNotFound) return NOT_FOUND;
    if (rc != errSecSuccess) return FAILED;
    int64_t result = 1;
    if (action == READ_ENTRY) {
        if (size && size <= cap) memcpy(out, bytes, size);
        result = size ? (int64_t)size : NOT_FOUND;
        if (bytes) SecKeychainItemFreeContent(NULL, bytes);
    } else if (action == WRITE_ENTRY) {
        if (SecKeychainItemModifyAttributesAndData(item, NULL, (UInt32)len, input)) result = FAILED;
    } else if (action == DELETE_ENTRY && SecKeychainItemDelete(item)) result = FAILED;
    if (item) CFRelease(item);
    return result;
}

#elif defined(_WIN32)
#include <windows.h>
#include <wincred.h>

static int64_t os_entry(int action, int slot, const char *scope, int legacy,
                        const unsigned char *input, size_t len, unsigned char *out, size_t cap) {
    if (legacy) return NOT_FOUND;
    if (action == AVAILABLE) return 1;
    wchar_t name[120];
    swprintf(name, 120, L"%hs/%hs", services[slot], scope);
    if (action == WRITE_ENTRY) {
        if (len > CRED_MAX_CREDENTIAL_BLOB_SIZE) return FAILED;
        CREDENTIALW c = {0};
        c.Type = CRED_TYPE_GENERIC;
        c.TargetName = name;
        c.UserName = L"vaultly";
        c.Persist = CRED_PERSIST_LOCAL_MACHINE;
        c.CredentialBlobSize = (DWORD)len;
        c.CredentialBlob = (LPBYTE)input;
        return CredWriteW(&c, 0) ? 1 : FAILED;
    }
    if (action == DELETE_ENTRY) {
        if (CredDeleteW(name, CRED_TYPE_GENERIC, 0)) return 1;
        return GetLastError() == ERROR_NOT_FOUND ? NOT_FOUND : FAILED;
    }
    PCREDENTIALW item = NULL;
    if (!CredReadW(name, CRED_TYPE_GENERIC, 0, &item))
        return GetLastError() == ERROR_NOT_FOUND ? NOT_FOUND : FAILED;
    DWORD n = item->CredentialBlobSize;
    if (action == READ_ENTRY && n && n <= cap) memcpy(out, item->CredentialBlob, n);
    if (n) SecureZeroMemory(item->CredentialBlob, n);
    CredFree(item);
    return action == PRESENT ? 1 : (n ? (int64_t)n : NOT_FOUND);
}
#endif

int64_t vaultly_os_entry(int action, int slot, const unsigned char *hash, size_t size, int legacy,
                        const unsigned char *input, size_t len, unsigned char *out, size_t cap) {
    if (action < AVAILABLE || action > DELETE_ENTRY || slot < 0 || slot > 2 ||
        (legacy && action == WRITE_ENTRY) || size != 64 || len > INT_MAX) return FAILED;
    char scope[65];
    for (size_t i = 0; i < 64; ++i) {
        if (!((hash[i] >= '0' && hash[i] <= '9') || (hash[i] >= 'a' && hash[i] <= 'f'))) return FAILED;
        scope[i] = (char)hash[i];
    }
    scope[64] = 0;
#if defined(__linux__) || defined(__APPLE__) || defined(_WIN32)
    return os_entry(action, slot, scope, legacy, input, len, out, cap);
#else
    return UNAVAILABLE;
#endif
}
