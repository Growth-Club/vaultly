/* The Intel launcher uses this interface for both the application and the
 * SDK. Keep the actual system calls inside darwin_spawn.c. */
#ifndef VAULTLY_DARWIN_SPAWN_H
#define VAULTLY_DARWIN_SPAWN_H
#include <spawn.h>

int vaultly_spawn_chdir(posix_spawn_file_actions_t *, const char *);
int vaultly_spawn_destroy(posix_spawn_file_actions_t *);
int vaultly_spawn(pid_t *, const char *, const posix_spawn_file_actions_t *,
                  const posix_spawnattr_t *, char *const *, char *const *);
int vaultly_spawnp(pid_t *, const char *, const posix_spawn_file_actions_t *,
                   const posix_spawnattr_t *, char *const *, char *const *);
#endif
