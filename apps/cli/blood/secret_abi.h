// The subset of the stable libsecret-1 / glib-2 ABI used by keyring.c.
// Headless builds need no desktop headers or link-time libsecret dependency.
// Check every declaration against the vendor headers with
// cc -DVAULTLY_CHECK_LIBSECRET $(pkg-config --cflags libsecret-1) -fsyntax-only keyring.c
#ifndef VAULTLY_SECRET_ABI_H
#define VAULTLY_SECRET_ABI_H
#include <stddef.h>
#ifdef VAULTLY_CHECK_LIBSECRET
#include <libsecret/secret.h>
_Static_assert(SECRET_SEARCH_ALL == 2 && SECRET_SERVICE_OPEN_SESSION == 2, "unexpected libsecret flags");
#else
typedef struct _GHashTable GHashTable;
typedef struct _GError GError;
typedef struct _GCancellable GCancellable;
typedef struct _SecretService SecretService;
typedef struct _SecretSchema SecretSchema;
typedef struct _SecretValue SecretValue;
typedef struct _SecretItem SecretItem;
typedef void *gpointer;
typedef unsigned int (*GHashFunc)(const void *);
typedef int (*GEqualFunc)(const void *, const void *);
typedef struct _GList { void *data; struct _GList *next, *prev; } GList;
typedef unsigned int SecretServiceFlags, SecretSearchFlags;
#define SECRET_SEARCH_ALL 2
#define SECRET_SERVICE_OPEN_SESSION 2
#define SECRET_COLLECTION_DEFAULT "default"
#endif

GHashTable *g_hash_table_new(GHashFunc, GEqualFunc);
int g_hash_table_insert(GHashTable *, void *, void *);
int g_hash_table_contains(GHashTable *, const void *);
void g_hash_table_unref(GHashTable *);
void g_list_free(GList *);
void g_object_unref(void *);
void g_error_free(GError *);
unsigned int g_str_hash(const void *);
int (g_str_equal)(const void *, const void *);

SecretService *secret_service_get_sync(SecretServiceFlags, GCancellable *, GError **);
GList *secret_service_search_sync(SecretService *, const SecretSchema *, GHashTable *,
                                  SecretSearchFlags, GCancellable *, GError **);
int secret_service_store_sync(SecretService *, const SecretSchema *, GHashTable *, const char *,
                              const char *, SecretValue *, GCancellable *, GError **);
int secret_item_get_locked(SecretItem *);
GHashTable *secret_item_get_attributes(SecretItem *);
int secret_item_load_secret_sync(SecretItem *, GCancellable *, GError **);
SecretValue *secret_item_get_secret(SecretItem *);
int secret_item_delete_sync(SecretItem *, GCancellable *, GError **);
const char *secret_value_get(SecretValue *, size_t *);
SecretValue *secret_value_new(const char *, ptrdiff_t, const char *);
void secret_value_unref(void *);
#endif
