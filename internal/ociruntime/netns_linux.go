package ociruntime

// CGO constructor: runs before Go's runtime initializes (before any OS threads
// are created), so setns affects all subsequent goroutine scheduling threads.
// When _KUDZU_NETNS_PID is set, we enter that process's network namespace.
// This is the same trick used by nvidia-container-runtime and containernetworking plugins.

/*
#define _GNU_SOURCE
#include <sched.h>
#include <stdlib.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdio.h>

__attribute__((constructor)) static void enter_netns_if_requested(void) {
    const char *pid_str = getenv("_KUDZU_NETNS_PID");
    if (!pid_str) return;

    char path[64];
    snprintf(path, sizeof(path), "/proc/%s/ns/net", pid_str);

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;

    setns(fd, CLONE_NEWNET);
    close(fd);

    unsetenv("_KUDZU_NETNS_PID");
}
*/
import "C"
