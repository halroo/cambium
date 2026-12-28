/* SPDX-License-Identifier: MIT */
#include <fcntl.h>
#include <linux/dm-ioctl.h>
#include <linux/loadpin.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

struct verity_table {
    struct dm_ioctl request;
    struct dm_target_spec target;
    char parameters[320];
};

static void fail(const char *operation)
{
    perror(operation);
    exit(1);
}

static void init_request(struct dm_ioctl *req, uint32_t size, const char *name)
{
    memset(req, 0, size);
    req->version[0] = DM_VERSION_MAJOR;
    req->data_size = size;
    req->data_start = sizeof(*req);
    strcpy(req->name, name);
}

static void trust_digest(const char *path)
{
    int policy = open("/sys/kernel/security/loadpin/dm-verity", O_RDONLY | O_CLOEXEC);
    int digest = open(path, O_RDONLY | O_CLOEXEC);
    if (policy < 0 || digest < 0 ||
        ioctl(policy, LOADPIN_IOC_SET_TRUSTED_VERITY_DIGESTS, &digest) < 0)
        fail("LOADPIN_IOC_SET_TRUSTED_VERITY_DIGESTS");
    close(digest);
    close(policy);
}

int main(int argc, char **argv)
{
    const char *name = "darwin-root";
    char **args = argv + 1;
    int count = argc - 1;
    if (count >= 2 && !strcmp(args[0], "--name")) {
        name = args[1];
        args += 2;
        count -= 2;
    }
    int appended = count && !strcmp(args[0], "--appended-hash");
    if (appended) {
        ++args;
        --count;
    }
    if ((count != 3 && count != 4) || !*name || strlen(name) >= DM_NAME_LEN ||
        strspn(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != strlen(name))
        return 2;
    char root[65], salt[65], extra;
    unsigned long long blocks;
    FILE *geometry = fopen(args[2], "r");
    if (!geometry)
        fail("open verity geometry");
    int fields = fscanf(geometry, "%llu %64[0-9a-f] %64[0-9a-f] %c", &blocks, root, salt, &extra);
    fclose(geometry);
    if (fields != 3 || !blocks || blocks > UINT64_MAX / 8 ||
        strlen(root) != 64 || strlen(salt) != 64)
        return 2;

    if (count == 4)
        trust_digest(args[3]);

    int control = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (control < 0)
        fail("open device mapper");

    struct dm_ioctl req;
    init_request(&req, sizeof(req), name);
    if (ioctl(control, DM_DEV_CREATE, &req) < 0)
        fail("DM_DEV_CREATE");

    struct verity_table table;
    init_request(&table.request, sizeof(table), name);
    table.request.flags = DM_READONLY_FLAG;
    table.request.target_count = 1;
    table.target.length = blocks * 8;
    table.target.next = sizeof(table.target) + sizeof(table.parameters);
    strcpy(table.target.target_type, "verity");
    int n = snprintf(table.parameters, sizeof(table.parameters),
                     "1 %s %s 4096 4096 %llu %llu sha256 %s %s 1 try_verify_in_tasklet",
                     args[0], args[1], blocks, appended ? blocks : 0ULL, root, salt);
    if (n < 0 || (size_t)n >= sizeof(table.parameters))
        return 2;
    if (ioctl(control, DM_TABLE_LOAD, &table.request) < 0)
        fail("DM_TABLE_LOAD");

    init_request(&req, sizeof(req), name);
    if (ioctl(control, DM_DEV_SUSPEND, &req) < 0)
        fail("DM_DEV_SUSPEND (resume)");
    close(control);
    return 0;
}
