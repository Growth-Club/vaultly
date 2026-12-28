// Narrow OS adapter. Blood resolves and verifies programs and assembles the
// exact argument and environment vectors. No shell, PATH lookup or inherited
// environment is used here. Process input and output are borrowed byte slices.
#ifndef _WIN32
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

extern int vaultly_stopping(void);

static char *copy_string(const unsigned char *src, size_t len) {
    if (!len || len > 1024 * 1024 || memchr(src, 0, len)) return NULL;
    char *s = malloc(len + 1);
    if (s) { memcpy(s, src, len); s[len] = 0; }
    return s;
}

static char **unpack(const unsigned char *src, size_t len) {
    if (!len || src[len - 1]) return NULL;
    size_t count = 0;
    for (size_t i = 0; i < len; i++) if (!src[i]) count++;
    if (count > 65536) return NULL;
    char **list = calloc(count + 1, sizeof *list);
    if (!list) return NULL;
    for (size_t i = 0, k = 0; i < len; i++) {
        if (i == 0 || !src[i - 1]) list[k++] = (char *)src + i;
    }
    return list;
}

#ifdef _WIN32
#include "process_windows.h"
#else
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <mach-o/dyld.h>
#ifdef VAULTLY_INTEL_SPAWN
#include "darwin_spawn.h"
#define posix_spawn_file_actions_addchdir_np vaultly_spawn_chdir
#define posix_spawn_file_actions_destroy vaultly_spawn_destroy
#define posix_spawn vaultly_spawn
#endif
#endif

int32_t vaultly_system_path(int32_t action, const unsigned char *raw, size_t len,
                            unsigned char *out, size_t cap) {
    if (action == 8) {
#if defined(__linux__)
        ssize_t n = readlink("/proc/self/exe", (char *)out, cap);
        return n > 0 && (size_t)n < cap ? (int32_t)n : -1;
#elif defined(__APPLE__)
        uint32_t size = (uint32_t)cap;
        if (_NSGetExecutablePath((char *)out, &size) != 0) return -1;
        return (int32_t)strlen((const char *)out);
#else
        return -1;
#endif
    }
    if (action == 1) {
        char buf[16384];
        struct passwd entry, *found = NULL;
        if (getpwuid_r(geteuid(), &entry, buf, sizeof buf, &found) || !found || !entry.pw_dir) return -1;
        size_t n = strlen(entry.pw_dir);
        if (!n || n > cap) return -1;
        memcpy(out, entry.pw_dir, n);
        return (int32_t)n;
    }
    char *path = copy_string(raw, len);
    if (!path) return -1;
    if (action == 2) {
        struct stat st;
        int ok = stat(path, &st) == 0 && S_ISREG(st.st_mode) && (st.st_mode & 0111)
            && !(st.st_mode & 0022) && (st.st_uid == 0 || st.st_uid == geteuid());
        free(path);
        return ok;
    }
    char *resolved = realpath(path, NULL);
    free(path);
    if (!resolved) return -1;
    size_t n = strlen(resolved);
    if (n <= cap) memcpy(out, resolved, n);
    free(resolved);
    return n <= cap ? (int32_t)n : -1;
}

static uint64_t millis(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000;
}

static void finish_fd(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}

static int channel(int p[2], int parent) {
    if (pipe(p)) return errno;
    for (int i = 0; i < 2; i++) {
        if (p[i] < 3) {
            int copy = fcntl(p[i], F_DUPFD_CLOEXEC, 3);
            if (copy < 0) return errno;
            close(p[i]);
            p[i] = copy;
        }
        if (fcntl(p[i], F_SETFD, FD_CLOEXEC)) return errno;
    }
    if (fcntl(p[parent], F_SETFL, O_NONBLOCK)) return errno;
    return 0;
}

static void receive(int *fd, unsigned char *dst, size_t cap, uint64_t *used, uint64_t *flags) {
    unsigned char discard[8192];
    size_t room = cap - *used;
    ssize_t n = room ? read(*fd, dst + *used, room) : read(*fd, discard, sizeof discard);
    if (!n || (n < 0 && errno != EINTR && errno != EAGAIN)) finish_fd(fd);
    if (n <= 0) return;
    if (room) *used += (uint64_t)n;
    else {
        OPENSSL_cleanse(discard, (size_t)n);
        *flags |= 1;
    }
}

// Return a nonnegative exit code, or a negative errno if starting or
// communicating with the child failed. stats contains lengths and flags.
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
    int from[2] = {-1, -1}, to[2] = {-1, -1}, diag[2] = {-1, -1};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attributes;
    int initialized = 0, attr = 0, failure = EINVAL, result = 1;
    pid_t pid = 0;
    if (!argv || !argv[0] || argv[0][0] != '/' || !envp || (clen && !dir)) goto done;
#define CHECK(call) do { failure = (call); if (failure) goto done; } while (0)
    CHECK(channel(from, 0));
    CHECK(channel(diag, 0));
    if (ilen) CHECK(channel(to, 1));
    CHECK(posix_spawn_file_actions_init(&actions));
    initialized = 1;
    CHECK(posix_spawnattr_init(&attributes));
    attr = 1;
    if (ilen) CHECK(posix_spawn_file_actions_adddup2(&actions, to[0], STDIN_FILENO));
    else CHECK(posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0));
    CHECK(posix_spawn_file_actions_adddup2(&actions, from[1], STDOUT_FILENO));
    CHECK(posix_spawn_file_actions_adddup2(&actions, diag[1], STDERR_FILENO));
    if (dir) CHECK(posix_spawn_file_actions_addchdir_np(&actions, dir));
    short flags = POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGDEF | POSIX_SPAWN_SETSIGMASK;
#if defined(__APPLE__)
    flags |= POSIX_SPAWN_CLOEXEC_DEFAULT;
#elif defined(__GLIBC__) && defined(__GLIBC_PREREQ)
#if __GLIBC_PREREQ(2, 34)
    CHECK(posix_spawn_file_actions_addclosefrom_np(&actions, 3));
#endif
#endif
    sigset_t mask;
    sigemptyset(&mask);
    CHECK(posix_spawnattr_setsigmask(&attributes, &mask));
    sigaddset(&mask, SIGPIPE);
    CHECK(posix_spawnattr_setsigdefault(&attributes, &mask));
    CHECK(posix_spawnattr_setpgroup(&attributes, 0));
    CHECK(posix_spawnattr_setflags(&attributes, flags));
    CHECK(posix_spawn(&pid, argv[0], &actions, &attributes, argv, envp));
#undef CHECK
    finish_fd(&to[0]);
    finish_fd(&from[1]);
    finish_fd(&diag[1]);
    size_t sent = 0;
    uint64_t start = millis(), ended = 0;
    int status = 0;
    for (;;) {
        uint64_t now = millis();
        if (!ended) {
            siginfo_t state = {0};
            int rc = waitid(P_PID, (id_t)pid, &state, WEXITED | WNOHANG | WNOWAIT);
            if (rc && errno == EINTR) continue;
            if (rc) { failure = errno; break; }
            if (state.si_pid || vaultly_stopping() || now - start >= timeout) {
                // Retain the leader until its process group has been killed.
                if (!state.si_pid) stats[4] = 1;
                kill(-pid, SIGKILL);
                while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
                pid = 0;
                ended = now;
                if (sent < ilen && !stats[4]) failure = EPIPE;
                finish_fd(&to[1]);
            }
        }
        if (ended && from[0] < 0 && diag[0] < 0) break;
        if (ended && now - ended >= 1000) {
            if (from[0] >= 0) stats[2] |= 2;
            if (diag[0] >= 0) stats[3] |= 2;
            break;
        }
        struct pollfd fds[] = {{to[1], POLLOUT, 0}, {from[0], POLLIN, 0}, {diag[0], POLLIN, 0}};
        int rc = poll(fds, 3, 15);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) { failure = errno; break; }
        if (fds[0].revents) {
            ssize_t n = write(to[1], input + sent, ilen - sent);
            if (n < 0 && errno != EINTR && errno != EAGAIN) { failure = errno; break; }
            if (n > 0) sent += (size_t)n;
            if (sent == ilen) finish_fd(&to[1]);
        }
        if (fds[1].revents) receive(&from[0], out, olen, stats, stats + 2);
        if (fds[2].revents) receive(&diag[0], err, errlen, stats + 1, stats + 3);
    }
    if (pid > 0) {
        kill(-pid, SIGKILL);
        while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    }
    if (stats[4]) result = 124;
    else if (WIFEXITED(status)) result = WEXITSTATUS(status);
done:
    for (int i = 0; i < 2; i++) {
        finish_fd(&from[i]);
        finish_fd(&to[i]);
        finish_fd(&diag[i]);
    }
    if (initialized) posix_spawn_file_actions_destroy(&actions);
    if (attr) posix_spawnattr_destroy(&attributes);
    free(argv);
    free(envp);
    free(dir);
    return failure ? -failure : result;
}
#endif
