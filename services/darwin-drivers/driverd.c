// SPDX-License-Identifier: MIT
/* Subscribe before coldplug so buses created by a probe cannot be missed. */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <libkmod.h>
#include <linux/netlink.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static void fatal(const char *what)
{
    perror(what);
    exit(EXIT_FAILURE);
}

static void probe(struct kmod_ctx *ctx, const char *alias)
{
    struct kmod_list *matches = NULL, *entry;
    int rc = kmod_module_new_from_lookup(ctx, alias, &matches);
    if (rc < 0) {
        fprintf(stderr, "driverd: lookup %s: %s\n", alias, strerror(-rc));
        return;
    }
    kmod_list_foreach(entry, matches) {
        struct kmod_module *mod = kmod_module_get_module(entry);
        if (kmod_module_get_initstate(mod) < 0) {
            rc = kmod_module_probe_insert_module(mod, KMOD_PROBE_APPLY_BLACKLIST,
                                                 NULL, NULL, NULL, NULL);
            if (rc < 0 && rc != -EEXIST && rc != -ENODEV)
                fprintf(stderr, "driverd: load %s: %s\n", kmod_module_get_name(mod),
                        strerror(-rc));
            else if (!rc)
                fprintf(stderr, "driverd: loaded %s\n", kmod_module_get_name(mod));
        }
        kmod_module_unref(mod);
    }
    kmod_module_unref_list(matches);
}

/* Read the bus-generated alias, including buses that only publish it in
 * uevent. Never write "add" into sysfs: other listeners already saw it. */
static void scan(struct kmod_ctx *ctx, int fd)
{
    DIR *dir = fdopendir(fd);
    if (!dir) {
        close(fd);
        return;
    }
    int event = openat(fd, "uevent", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (event >= 0) {
        char buf[8193];
        ssize_t n = read(event, buf, sizeof(buf) - 1);
        close(event);
        if (n > 0) {
            buf[n] = '\0';
            char *line, *rest = buf;
            while ((line = strsep(&rest, "\n")) != NULL) {
                if (!strncmp(line, "MODALIAS=", 9) && line[9])
                    probe(ctx, line + 9);
            }
        }
    }
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.' || (de->d_type != DT_DIR && de->d_type != DT_UNKNOWN))
            continue;
        int child = openat(fd, de->d_name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
        if (child >= 0)
            scan(ctx, child);
    }
    closedir(dir);
}

static void coldplug(struct kmod_ctx *ctx)
{
    int fd = open("/sys/devices", O_RDONLY | O_CLOEXEC | O_DIRECTORY);
    if (fd < 0)
        fatal("driverd: open /sys/devices");
    scan(ctx, fd);
}

static const char *event_alias(const char *buf, size_t size)
{
    if (size < 5 || buf[size - 1] || memcmp(buf, "add@", 4))
        return NULL;
    for (const char *field = buf; field < buf + size; field += strlen(field) + 1) {
        if (!strncmp(field, "MODALIAS=", 9) && field[9])
            return field + 9;
    }
    return NULL;
}

static void dispatch(struct kmod_ctx *ctx, int fd, bool drain)
{
    for (;;) {
        struct sockaddr_nl from = {};
        socklen_t len = sizeof(from);
        char buf[16384];
        ssize_t n = recvfrom(fd, buf, sizeof(buf), MSG_TRUNC | (drain ? MSG_DONTWAIT : 0),
                             (struct sockaddr *)&from, &len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            if (drain && errno == EAGAIN)
                return;
            if (errno == ENOBUFS) {
                coldplug(ctx);
                continue;
            }
            fatal("driverd: recvfrom");
        }
        if (len != sizeof(from) || from.nl_pid || from.nl_family != AF_NETLINK)
            continue;
        if ((size_t)n > sizeof(buf)) {
            coldplug(ctx);
            continue;
        }
        const char *alias = event_alias(buf, (size_t)n);
        if (alias)
            probe(ctx, alias);
    }
}

int main(void)
{
    struct sockaddr_nl address = { .nl_family = AF_NETLINK, .nl_groups = 1 };
    int fd = socket(AF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_KOBJECT_UEVENT);
    int size = 4 * 1024 * 1024;
    if (fd < 0 || setsockopt(fd, SOL_SOCKET, SO_RCVBUFFORCE, &size, sizeof(size)) < 0 ||
        bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0)
        fatal("driverd: subscribe");

    struct kmod_ctx *ctx = kmod_new(NULL, NULL);
    if (!ctx)
        fatal("driverd: kmod_new");
    int rc = kmod_load_resources(ctx);
    if (rc < 0) {
        errno = -rc;
        fatal("driverd: depmod indexes");
    }
    coldplug(ctx);
    dispatch(ctx, fd, true);
    pid_t pid = fork();
    if (pid < 0)
        fatal("driverd: fork");
    if (pid) {
        fprintf(stderr, "driverd: coldplug complete, listening pid=%d\n", pid);
        return 0;
    }
    if (setsid() < 0)
        fatal("driverd: setsid");
    int oom = open("/proc/self/oom_score_adj", O_WRONLY | O_CLOEXEC);
    if (oom >= 0) {
        ssize_t n = write(oom, "-1000\n", 6);
        (void)n;
        close(oom);
    }
    dispatch(ctx, fd, false);
    return EXIT_FAILURE;
}
