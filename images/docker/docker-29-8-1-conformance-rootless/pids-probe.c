/* Held, childless leaf readback followed by bounded local enforcement controls. */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t released;
static void release_probe(int signal_number) { (void)signal_number; released = 1; }
static void timeout_probe(int signal_number) { (void)signal_number; _exit(124); }

static long events(void) {
    FILE *stream = fopen("/sys/fs/cgroup/pids.events.local", "r");
    char key[32];
    long value = -1;
    if (!stream) return -1;
    if (fscanf(stream, "%31s %ld", key, &value) != 2 || strcmp(key, "max")) value = -1;
    fclose(stream);
    return value;
}

int main(int argc, char **argv) {
    if (argc != 2 || getpid() != 1) return 2;
    const int finite = strcmp(argv[1], "16") == 0;
    if (!finite && strcmp(argv[1], "64") && strcmp(argv[1], "max")) return 2;
    sigset_t blocked, previous;
    sigemptyset(&blocked);
    sigaddset(&blocked, SIGUSR1);
    struct sigaction action = {0};
    action.sa_handler = timeout_probe;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGALRM, &action, NULL)) return 3;
    alarm(12);
    action.sa_handler = release_probe;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGUSR1, &action, NULL) || sigprocmask(SIG_BLOCK, &blocked, &previous)) return 3;
    char limit[32];
    FILE *stream = fopen("/sys/fs/cgroup/pids.max", "r");
    if (!stream) return 3;
    int observed = fscanf(stream, "%31s", limit);
    fclose(stream);
    if (observed != 1 || strcmp(limit, argv[1])) return 4;
    long before = events();
    if (before < 0 || puts("ready-childless") == EOF || fflush(stdout)) return 3;
    while (!released) sigsuspend(&previous);
    if (sigprocmask(SIG_SETMASK, &previous, NULL)) return 3;
    pid_t children[32];
    int acquired = 0, refused = 0;
    for (int n = 0; n < 32; ++n) {
        pid_t child = fork();
        if (child == 0) { for (;;) pause(); }
        if (child < 0) { refused = errno == EAGAIN; break; }
        children[acquired++] = child;
    }
    long after = events();
    for (int n = 0; n < acquired; ++n) {
        if (kill(children[n], SIGKILL) || waitpid(children[n], NULL, 0) != children[n]) return 3;
    }
    if (finite ? (acquired != 15 || !refused || after <= before)
               : (acquired != 32 || refused || after != before)) return 5;
    pid_t reuse = fork();
    if (reuse == 0) _exit(0);
    int status;
    if (reuse < 0 || waitpid(reuse, &status, 0) != reuse || status != 0) return 6;
    printf("pids limit=%s acquired=%d refused=%d local-events=%ld reuse=1\n",
           limit, acquired, refused, after - before);
    return 0;
}
