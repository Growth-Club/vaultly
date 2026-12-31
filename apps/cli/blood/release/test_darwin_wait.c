/* Build separately from the CLI. Exercise the actual waiting code on Linux
 * and macOS, including wake-before-park, one waiter and multiple waiters. */
#include <assert.h>
#include <stdatomic.h>
#include <unistd.h>
#include "darwin_wait.c"

enum { THREADS = 12, ROUNDS = 20000 };
static uint32_t word, other;
static _Atomic int completed;

static void *sleep_on(void *arg) {
    int rc;
    do {
        rc = vaultly_wait_for(arg, 0, 4, 0, 32, 5000000000);
    } while (rc < 0 && errno == EINTR);
    assert(rc >= 0);
    atomic_fetch_add(&completed, 1);
    return NULL;
}

static void await_count(int n) {
    for (;;) {
        pthread_mutex_lock(&lock);
        int count = count_waiters(&word);
        pthread_mutex_unlock(&lock);
        if (count == n) return;
        usleep(100);
    }
}

static void *pass_turn(void *arg) {
    uint32_t turn = (arg != NULL);
    for (int i = 0; i < ROUNDS; i++) {
        while (__atomic_load_n(&word, __ATOMIC_ACQUIRE) != turn) {
            int rc = vaultly_wait(&word, 1 - turn, 4, 0);
            assert(rc >= 0 || errno == EINTR);
        }
        __atomic_store_n(&word, 1 - turn, __ATOMIC_RELEASE);
        int rc = vaultly_wake_one(&word, 4, 0);
        assert(rc == 0 || errno == ENOENT);
    }
    return NULL;
}

int main(void) {
    alarm(30);
    assert(vaultly_wait(&word, 1, 4, 0) == 0);
    assert(vaultly_wait(&word, 0, 8, 0) == -1 && errno == EINVAL);
    assert(vaultly_wait_for(&word, 0, 4, 0, 32, 0) == -1 && errno == EINVAL);
    assert(vaultly_wait_for(&word, 0, 4, 0, 32, 5000000) == -1 && errno == ETIMEDOUT);
    assert(vaultly_wake_all(&word, 4, 0) == -1 && errno == ENOENT);
    pthread_t threads[THREADS];
    for (int i = 0; i < THREADS; i++) assert(!pthread_create(&threads[i], NULL, sleep_on, &word));
    await_count(THREADS);
    assert(vaultly_wake_one(&other, 4, 0) == -1 && errno == ENOENT);
    assert(!vaultly_wake_one(&word, 4, 0));
    await_count(THREADS - 1);
    assert(vaultly_wait(&word, 1, 4, 0) == THREADS - 1);
    assert(!vaultly_wake_all(&word, 4, 0));
    for (int i = 0; i < THREADS; i++) assert(!pthread_join(threads[i], NULL));
    assert(atomic_load(&completed) == THREADS);
    assert(!pthread_create(&threads[0], NULL, pass_turn, NULL));
    assert(!pthread_create(&threads[1], NULL, pass_turn, &other));
    for (int i = 0; i < 2; i++) assert(!pthread_join(threads[i], NULL));
    assert(word == 0 && pending == NULL);
    return 0;
}
