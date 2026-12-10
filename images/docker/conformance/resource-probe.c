/* Bounded resource probes for a private nested cgroup v2 workload. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int counters(const char *phase) {
    char limit[32], key[32];
    long value, oom = -1, killed = -1;
    FILE *stream = fopen("/sys/fs/cgroup/memory.max", "r");
    if (!stream) return 1;
    int observed = fscanf(stream, "%31s", limit);
    fclose(stream);
    if (observed != 1) return 1;
    stream = fopen("/sys/fs/cgroup/memory.events.local", "r");
    if (!stream) return 1;
    while (fscanf(stream, "%31s %ld", key, &value) == 2) {
        if (strcmp(key, "oom") == 0) oom = value;
        if (strcmp(key, "oom_kill") == 0) killed = value;
    }
    fclose(stream);
    if (oom < 0 || killed < 0) return 1;
    return printf("%s %s %ld %ld\n", phase, limit, oom, killed) < 0 || fflush(stdout) != 0;
}

static int single_pid1_memory(void) {
    if (counters("before")) return 5;
    volatile unsigned char *blocks[128];
    for (int n = 0; n < 128; ++n) {
        blocks[n] = malloc(1024 * 1024);
        if (!blocks[n]) return 3;
        for (int offset = 0; offset < 1024 * 1024; offset += 4096) blocks[n][offset] = 1;
    }
    for (int n = 0; n < 128; ++n) free((void *)blocks[n]);
    return 4;
}

static int memory(void) {
    if (counters("before")) return 5;
    pid_t child = fork();
    if (child < 0) return 5;
    if (child == 0) {
        /* Keep the supervisor alive long enough to read its own cgroup counters. */
        FILE *score = fopen("/proc/self/oom_score_adj", "w");
        if (!score || fputs("1000\n", score) < 0 || fclose(score) != 0) _exit(5);
        size_t bytes = 96u * 1024 * 1024;
        volatile unsigned char *data = malloc(bytes);
        if (!data) _exit(5);
        for (size_t i = 0; i < bytes; ++i) data[i] = (unsigned char)(i | 1);
        if (printf("written %zu\n", bytes) < 0 || fflush(stdout) != 0) _exit(5);
        _exit(0);
    }
    int status;
    if (waitpid(child, &status, 0) != child || counters("after")) return 5;
    if (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) {
        /* Preserve the real child status while allowing Engine to receive its OOM event. */
        if (puts("child-sigkill") == EOF || fflush(stdout) != 0) return 5;
        const struct timespec delay = {.tv_sec = 2};
        if (nanosleep(&delay, NULL) != 0) return 5;
        return 128 + SIGKILL;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 5;
}

static long pid_events(void) {
    FILE *stream = fopen("/sys/fs/cgroup/pids.events", "r");
    char key[32];
    long value = -1;
    if (!stream) return -1;
    if (fscanf(stream, "%31s %ld", key, &value) != 2 || strcmp(key, "max") != 0) value = -1;
    fclose(stream);
    return value;
}

static int pids(void) {
    long before = pid_events();
    if (before < 0) return 7;
    int refused = 0;
    for (int n = 0; n < 64; ++n) {
        pid_t child = fork();
        if (child == 0) { sleep(2); _exit(0); }
        if (child < 0) {
            refused = errno == EAGAIN;
            break;
        }
    }
    while (wait(NULL) > 0 || errno == EINTR) {}
    long after = pid_events();
    if (!refused || after <= before) return 6;
    printf("bounded-pid-refusal events-before=%ld events-after=%ld\n", before, after);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2 || getpid() != 1) return 2;
    alarm(12);
    if (strcmp(argv[1], "memory") == 0) return memory();
    if (strcmp(argv[1], "memory-single-pid1") == 0) return single_pid1_memory();
    if (strcmp(argv[1], "pids") == 0) return pids();
    return 2;
}
