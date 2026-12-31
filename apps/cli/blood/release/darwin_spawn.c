/* Intel macOS 10.12 through 10.14 lack the chdir spawn action. Both
 * Vaultly and the SDK prepare, use and destroy one action set synchronously.
 * Keep any legacy directory on its creating thread. Never change the
 * working directory of the parent process. */
#include <errno.h>
#include <pthread.h>
#include "darwin_spawn.h"
#include <stdlib.h>
#include <string.h>

/* Older SDKs omit declarations for one or both symbols. Use the public
 * spawn action when present and fail closed if neither is available. */
extern int native_chdir_action(posix_spawn_file_actions_t *, const char *)
    __asm__("_posix_spawn_file_actions_addchdir_np") __attribute__((weak_import));
extern int pthread_chdir_np(const char *) __attribute__((weak_import));

static _Thread_local posix_spawn_file_actions_t *owner;
static _Thread_local char *directory;

int vaultly_spawn_chdir(posix_spawn_file_actions_t *actions, const char *path) {
#ifndef VAULTLY_TEST_OLD_SPAWN
    if (native_chdir_action) return native_chdir_action(actions, path);
#endif
    if (!pthread_chdir_np) return ENOTSUP;
    if (owner) return EBUSY;
    if (!actions || !path || !*path) return EINVAL;
    directory = strdup(path);
    if (!directory) return ENOMEM;
    owner = actions;
    return 0;
}

int vaultly_spawn_destroy(posix_spawn_file_actions_t *actions) {
    if (actions == owner) {
        free(directory);
        directory = NULL;
        owner = NULL;
    }
    return posix_spawn_file_actions_destroy(actions);
}

typedef int (*Spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *,
                     const posix_spawnattr_t *, char *const *, char *const *);

typedef struct {
    Spawn spawn;
    pid_t *pid;
    const char *path;
    const posix_spawn_file_actions_t *actions;
    const posix_spawnattr_t *attrs;
    char *const *argv;
    char *const *envp;
    const char *dir;
    int result;
} Launch;

static void *spawn_in_directory(void *data) {
    Launch *call = data;
    int rc = pthread_chdir_np(call->dir);
    call->result = rc ? (rc == -1 ? errno : rc)
        : call->spawn(call->pid, call->path, call->actions, call->attrs, call->argv, call->envp);
    return NULL;
}

static int launch(Spawn spawn, pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                  const posix_spawnattr_t *attrs, char *const *argv, char *const *envp) {
    if (!owner || owner != actions) return spawn(pid, path, actions, attrs, argv, envp);
    /* A fresh thread owns the temporary directory until it exits. Joining
     * before returning preserves the caller's borrowed vectors and actions. */
    Launch call = {spawn, pid, path, actions, attrs, argv, envp, directory, 0};
    pthread_t thread;
    int previous, rc = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous);
    if (rc) return rc;
    rc = pthread_create(&thread, NULL, spawn_in_directory, &call);
    if (!rc) {
        if (pthread_join(thread, NULL)) abort();
        rc = call.result;
    }
    pthread_setcancelstate(previous, NULL);
    return rc;
}

int vaultly_spawn(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                  const posix_spawnattr_t *attrs, char *const *argv, char *const *envp) {
    return launch(posix_spawn, pid, path, actions, attrs, argv, envp);
}

int vaultly_spawnp(pid_t *pid, const char *path, const posix_spawn_file_actions_t *actions,
                   const posix_spawnattr_t *attrs, char *const *argv, char *const *envp) {
    return launch(posix_spawnp, pid, path, actions, attrs, argv, envp);
}
