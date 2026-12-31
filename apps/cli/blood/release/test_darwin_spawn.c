/* Exercise the older Intel path even on a recent macOS runner. No CLI
 * entry point, inherited environment or shell participates in this test. */
#include "darwin_spawn.h"
#include <assert.h>
#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static void check_dir(const char *path, int search) {
    posix_spawn_file_actions_t actions;
    int pipe_fd[2];
    assert(!pipe(pipe_fd));
    assert(!posix_spawn_file_actions_init(&actions));
    assert(!posix_spawn_file_actions_adddup2(&actions, pipe_fd[1], STDOUT_FILENO));
    assert(!posix_spawn_file_actions_addclose(&actions, pipe_fd[0]));
    assert(!posix_spawn_file_actions_addclose(&actions, pipe_fd[1]));
    assert(!vaultly_spawn_chdir(&actions, path));
    char *args[] = {"pwd", "-P", NULL};
    char *env[] = {"LC_ALL=C", NULL};
    pid_t child;
    int rc = (search ? vaultly_spawnp : vaultly_spawn)(&child, "/bin/pwd", &actions, NULL, args, env);
    assert(!vaultly_spawn_destroy(&actions));
    close(pipe_fd[1]);
    if (rc) {
        assert(rc == ENOENT && access(path, F_OK) == -1);
    } else {
        char expected[PATH_MAX], actual[PATH_MAX + 1];
        assert(realpath(path, expected));
        ssize_t total = 0, count;
        while ((count = read(pipe_fd[0], actual + total, sizeof(actual) - total)) > 0) total += count;
        assert(count == 0 && total > 0 && actual[total - 1] == '\n');
        actual[total - 1] = '\0';
        assert(!strcmp(expected, actual));
        int status;
        assert(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    }
    close(pipe_fd[0]);
}

int main(void) {
    alarm(20);
    char before[PATH_MAX], after[PATH_MAX];
    char dir[] = "/private/tmp/vaultly spawn.XXXXXX";
    assert(getcwd(before, sizeof before) && mkdtemp(dir));
    check_dir(dir, 0);
    check_dir(dir, 1);
    assert(!rmdir(dir));
    check_dir(dir, 0);
    assert(getcwd(after, sizeof after) && !strcmp(after, before));
    return 0;
}
