/* Blood 0.0.25 emits process-local, naturally aligned, 32-bit waits.
 * The equivalent os_sync entry points only ship on macOS 15 and later.
 * Use the same pthread implementation on both supported Mac CPUs so the
 * hosted tests exercise the path used by older systems as well. */
#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>

typedef struct Waiter {
    const void *address;
    struct Waiter *next;
    pthread_cond_t condition;
    int notified;
} Waiter;

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static Waiter *pending;

static int failed(int error) {
    errno = error;
    return -1;
}

static int valid(const void *address, size_t size, unsigned flags) {
    return address && size == sizeof(uint32_t) && ((uintptr_t)address % size) == 0 && !flags;
}

static int count_waiters(const void *address) {
    int n = 0;
    for (Waiter *p = pending; p; p = p->next) {
        if (p->address == address && !p->notified) n++;
    }
    return n;
}

static int suspend_waiter(Waiter *w, uint64_t ns) {
    if (!ns) return pthread_cond_wait(&w->condition, &lock);
    struct timespec time = { (time_t)(ns / 1000000000), (long)(ns % 1000000000) };
#ifdef __APPLE__
    return pthread_cond_timedwait_relative_np(&w->condition, &lock, &time);
#else
    /* The off-host pthread test uses the standard absolute-time API. */
    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now)) return errno;
    time.tv_sec += now.tv_sec;
    time.tv_nsec += now.tv_nsec;
    if (time.tv_nsec >= 1000000000) { time.tv_sec++; time.tv_nsec -= 1000000000; }
    return pthread_cond_timedwait(&w->condition, &lock, &time);
#endif
}

static int wait_at(void *address, uint64_t expected, size_t size, unsigned flags, uint64_t ns) {
    if (!valid(address, size, flags)) return failed(EINVAL);
    int previous, rc = pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous);
    if (rc) return failed(rc);
    pthread_mutex_lock(&lock);
    /* Testing the word while holding the queue lock closes the gap between
     * the caller's load and registering a waiter. A notifier updates the
     * word before taking the same lock. */
    if (__atomic_load_n((uint32_t *)address, __ATOMIC_ACQUIRE) == (uint32_t)expected) {
        Waiter w = { .address = address, .next = pending };
        rc = pthread_cond_init(&w.condition, NULL);
        if (!rc) {
            pending = &w;
            rc = suspend_waiter(&w, ns);
            if (w.notified) rc = 0;
            else if (!rc) rc = EINTR;
            Waiter **link = &pending;
            while (*link != &w) link = &(*link)->next;
            *link = w.next;
            pthread_cond_destroy(&w.condition);
        }
    }
    int remaining = count_waiters(address);
    pthread_mutex_unlock(&lock);
    pthread_setcancelstate(previous, NULL);
    return rc ? failed(rc) : remaining;
}

static int notify(void *address, size_t size, unsigned flags, int all) {
    if (!valid(address, size, flags)) return failed(EINVAL);
    int found = 0;
    pthread_mutex_lock(&lock);
    for (Waiter *w = pending; w; w = w->next) {
        if (w->address == address && !w->notified) {
            w->notified = found = 1;
            pthread_cond_signal(&w->condition);
            if (!all) break;
        }
    }
    pthread_mutex_unlock(&lock);
    return found ? 0 : failed(ENOENT);
}

int vaultly_wait(void *address, uint64_t value, size_t size, unsigned flags) {
    return wait_at(address, value, size, flags, 0);
}

int vaultly_wait_for(void *address, uint64_t value, size_t size, unsigned flags,
                     unsigned clock_id, uint64_t ns) {
    /* OS_CLOCK_MACH_ABSOLUTE_TIME, expressed in relative nanoseconds. */
    if (clock_id != 32 || !ns) return failed(EINVAL);
    return wait_at(address, value, size, flags, ns);
}

int vaultly_wake_one(void *address, size_t size, unsigned flags) {
    return notify(address, size, flags, 0);
}

int vaultly_wake_all(void *address, size_t size, unsigned flags) {
    return notify(address, size, flags, 1);
}
