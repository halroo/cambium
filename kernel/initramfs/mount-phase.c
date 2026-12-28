/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <errno.h>
#include <err.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/dm-ioctl.h>
#include <linux/fs.h>
#include <linux/magic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#define DATA_ROOT "/System/Volumes/Data"
#define APPLE_MOUNT "/dev/linux-platform/apple-mount"
#define APPLE_FSCK_APFS "/dev/linux-platform/apple-fsck-apfs"
#define VERITY_GEOMETRY "/dev/linux-platform/verity.geometry"
#define PREBOOT_ROOT "/System/Volumes/Preboot"
#define PREBOOT_GEOMETRY "/dev/linux-platform/preboot-verity.geometry"
#define BOOT_DEVICES "/dev/linux-platform/boot-devices"
#define FIRMLINK_COUNT 19
#define EXT4_ROOT_INO 2
#define MACHO_APFS_IOCTL_MAGIC 0x41504653U

struct boot_layout {
    char system[256];
    char system_hash[256];
    char data[256];
    char data_whole[256];
    char preboot[256];
    char preboot_hash[256];
};

static void load_boot_layout(struct boot_layout *cfg)
{
    snprintf(cfg->system, sizeof(cfg->system), "/dev/vda");
    snprintf(cfg->system_hash, sizeof(cfg->system_hash), "/dev/vdb");
    snprintf(cfg->data, sizeof(cfg->data), "/dev/vdc");
    snprintf(cfg->data_whole, sizeof(cfg->data_whole), "/dev/vdc");
    snprintf(cfg->preboot, sizeof(cfg->preboot), "/dev/vdd");
    snprintf(cfg->preboot_hash, sizeof(cfg->preboot_hash), "/dev/vde");

    struct stat st;
    if (lstat(BOOT_DEVICES, &st) < 0) {
        if (errno == ENOENT)
            return;
        err(1, "stat %s", BOOT_DEVICES);
    }
    if (!S_ISREG(st.st_mode))
        errx(1, "%s is not a regular file", BOOT_DEVICES);

    struct statfs fs;
    if (statfs(BOOT_DEVICES, &fs) < 0)
        err(1, "statfs %s", BOOT_DEVICES);
    if (!(fs.f_flags & ST_RDONLY))
        errx(1, "%s must be mounted read-only", BOOT_DEVICES);

    FILE *fp = fopen(BOOT_DEVICES, "r");
    if (!fp)
        err(1, "open %s", BOOT_DEVICES);

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (!strncmp(line, "system=", 7))
            snprintf(cfg->system, sizeof(cfg->system), "%s", line + 7);
        else if (!strncmp(line, "system_hash=", 12))
            snprintf(cfg->system_hash, sizeof(cfg->system_hash), "%s", line + 12);
        else if (!strncmp(line, "data=", 5))
            snprintf(cfg->data, sizeof(cfg->data), "%s", line + 5);
        else if (!strncmp(line, "data_whole=", 11))
            snprintf(cfg->data_whole, sizeof(cfg->data_whole), "%s", line + 11);
        else if (!strncmp(line, "preboot=", 8))
            snprintf(cfg->preboot, sizeof(cfg->preboot), "%s", line + 8);
        else if (!strncmp(line, "preboot_hash=", 13))
            snprintf(cfg->preboot_hash, sizeof(cfg->preboot_hash), "%s", line + 13);
    }
    if (ferror(fp))
        err(1, "read %s", BOOT_DEVICES);
    fclose(fp);
}

static struct statx mount_dir(const char *path)
{
    struct statx st;
    unsigned int mask = STATX_TYPE | STATX_INO | STATX_MNT_ID;

    if (statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW, mask, &st) < 0)
        err(1, "statx %s", path);
    if ((st.stx_mask & mask) != mask || !S_ISDIR(st.stx_mode))
        errx(1, "%s is not a directory with a mount ID", path);
    return st;
}

static dev_t block_device(const char *path)
{
    struct stat st;

    if (lstat(path, &st) < 0)
        err(1, "stat %s", path);
    if (!S_ISBLK(st.st_mode))
        errx(1, "%s is not a block device", path);
    return st.st_rdev;
}

static dev_t mount_device(const struct statx *st)
{
    return makedev(st->stx_dev_major, st->stx_dev_minor);
}

static void verify_ext4(const char *path, int readonly)
{
    struct statfs fs;

    if (statfs(path, &fs) < 0)
        err(1, "statfs %s", path);
    if (fs.f_type != EXT4_SUPER_MAGIC || !!(fs.f_flags & ST_RDONLY) != readonly)
        errx(1, "%s is not %s ext4", path, readonly ? "read-only" : "writable");
}

static struct statx verify_volume(const char *path, dev_t device, int readonly)
{
    struct statx dir = mount_dir(path);

    if (mount_device(&dir) != device || dir.stx_ino != EXT4_ROOT_INO)
        errx(1, "%s is not the root of the expected disk", path);
    verify_ext4(path, readonly);
    return dir;
}

struct dm_status {
    struct dm_ioctl request;
    struct dm_target_spec target;
    char params[512];
};

static void verify_verity_status(int fd, const char *name, dev_t device, uint64_t sectors,
                                 unsigned int flags, const char *params)
{
    struct dm_status status = { 0 };
    struct dm_ioctl *req = &status.request;

    strcpy(req->name, name);
    req->version[0] = DM_VERSION_MAJOR;
    req->data_size = sizeof(status);
    req->data_start = sizeof(*req);
    req->flags = flags;
    if (ioctl(fd, DM_TABLE_STATUS, req) < 0)
        err(1, "DM_TABLE_STATUS %s", name);
    if (req->dev != device || req->target_count != 1 ||
        (req->flags & (DM_READONLY_FLAG | DM_ACTIVE_PRESENT_FLAG)) !=
            (DM_READONLY_FLAG | DM_ACTIVE_PRESENT_FLAG) ||
        (req->flags & (DM_SUSPEND_FLAG | DM_INTERNAL_SUSPEND_FLAG |
                       DM_INACTIVE_PRESENT_FLAG | DM_BUFFER_FULL_FLAG)) ||
        req->data_start != sizeof(*req) || req->data_size > sizeof(status) ||
        req->data_size <= sizeof(*req) + sizeof(status.target))
        errx(1, "%s dm-verity mapping is not active and read-only", name);
    if (status.target.sector_start != 0 || status.target.length != sectors ||
        strncmp(status.target.target_type, "verity", sizeof(status.target.target_type)) ||
        req->data_size != sizeof(*req) + sizeof(status.target) + strlen(params) + 1 ||
        strcmp(status.params, params))
        errx(1, "%s dm-verity target %s mismatch", name,
             flags & DM_STATUS_TABLE_FLAG ? "table" : "status");
}

static void verify_verity(const char *name, const char *geometry, const char *disk,
                          dev_t device, dev_t payload, dev_t hashes)
{
    unsigned long long blocks;
    char expected[384], root[65], salt[65], extra;
    uint64_t bytes;
    FILE *fp = fopen(geometry, "r");

    if (!fp)
        err(1, "open %s", geometry);
    if (fscanf(fp, "%llu %64[0-9a-f] %64[0-9a-f] %c", &blocks, root, salt, &extra) != 3 ||
        !blocks || blocks > UINT64_MAX / 4096 || strlen(root) != 64 || strlen(salt) != 64)
        errx(1, "invalid %s verity geometry", name);
    fclose(fp);

    int fd = open(disk, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || ioctl(fd, BLKGETSIZE64, &bytes) < 0)
        err(1, "get %s disk size", disk);
    close(fd);
    if (bytes != blocks * 4096)
        errx(1, "%s verity must cover the entire %s disk", name, disk);

    snprintf(expected, sizeof(expected),
             "1 %u:%u %u:%u 4096 4096 %llu 0 sha256 %s %s 1 try_verify_in_tasklet",
             major(payload), minor(payload), major(hashes), minor(hashes), blocks, root, salt);
    fd = open("/dev/mapper/control", O_RDWR | O_CLOEXEC);
    if (fd < 0)
        err(1, "open device mapper control");
    verify_verity_status(fd, name, device, blocks * 8, DM_STATUS_TABLE_FLAG, expected);
    verify_verity_status(fd, name, device, blocks * 8, 0, "V -");
    close(fd);
}

static void verify_readonly_disk(const char *path)
{
    int readonly;
    int fd = open(path, O_RDONLY | O_CLOEXEC);

    if (fd < 0 || ioctl(fd, BLKROGET, &readonly) < 0)
        err(1, "get %s read-only flag", path);
    close(fd);
    if (!readonly)
        errx(1, "%s must be read-only", path);
}

static void verify_preboot(const struct boot_layout *cfg, dev_t system,
                           dev_t payload, dev_t hashes, dev_t data)
{
    struct stat geometry;

    if (lstat(PREBOOT_GEOMETRY, &geometry) < 0) {
        if (errno == ENOENT)
            return;
        err(1, "stat %s", PREBOOT_GEOMETRY);
    }
    if (!S_ISREG(geometry.st_mode))
        errx(1, "Preboot geometry is not a regular file");

    dev_t device = block_device("/dev/dm-1");
    dev_t preboot_payload = block_device(cfg->preboot);
    dev_t preboot_hashes = block_device(cfg->preboot_hash);
    dev_t disks[] = {system, payload, hashes, data, device, preboot_payload, preboot_hashes};

    for (unsigned int i = 4; i < sizeof(disks) / sizeof(disks[0]); ++i)
        for (unsigned int j = 0; j < i; ++j)
            if (disks[i] == disks[j])
                errx(1, "Preboot, its payload and hash disks must be independent");
    if (block_device("/dev/disk2") != device || block_device("/dev/rdisk2") != device)
        errx(1, "Preboot disk aliases do not refer to darwin-preboot");
    verify_volume(PREBOOT_ROOT, device, 1);
    verify_readonly_disk(cfg->preboot);
    verify_readonly_disk(cfg->preboot_hash);
    verify_readonly_disk("/dev/dm-1");
    verify_verity("darwin-preboot", PREBOOT_GEOMETRY, cfg->preboot,
                  device, preboot_payload, preboot_hashes);
    puts("mount-phase-2: verified independent read-only Preboot and whole-disk dm-verity");
}

static void verify_firmlinks(const struct statx *system, const struct statx *data)
{
    uint64_t targets[FIRMLINK_COUNT];
    unsigned int count = 0;
    char line[PATH_MAX];
    struct statx table;
    FILE *fp = fopen("/usr/share/firmlinks", "r");

    if (!fp)
        err(1, "open System firmlink table");
    if (statx(fileno(fp), "", AT_EMPTY_PATH, STATX_TYPE | STATX_MNT_ID, &table) < 0)
        err(1, "statx System firmlink table");
    if (!(table.stx_mask & STATX_MNT_ID) || table.stx_mnt_id != system->stx_mnt_id ||
        !S_ISREG(table.stx_mode))
        errx(1, "firmlink table is not on the verified System volume");

    while (fgets(line, sizeof(line), fp)) {
        char *next = NULL;
        char *target = strtok_r(line, " \t\n", &next);
        char *relative = strtok_r(NULL, " \t\n", &next);
        char source[PATH_MAX];

        if (!target || target[0] == '#')
            continue;
        if (count == FIRMLINK_COUNT || target[0] != '/' || !relative ||
            relative[0] == '/' || strtok_r(NULL, " \t\n", &next) ||
            snprintf(source, sizeof(source), DATA_ROOT "/%s", relative) >= (int)sizeof(source))
            errx(1, "invalid System firmlink entry for %s", target);

        struct statx from = mount_dir(source);
        struct statx to = mount_dir(target);
        if (from.stx_mnt_id != data->stx_mnt_id || from.stx_mnt_id == to.stx_mnt_id ||
            mount_device(&from) != mount_device(&to) || from.stx_ino != to.stx_ino)
            errx(1, "%s is not a bind of %s", target, source);
        for (unsigned int i = 0; i < count; ++i)
            if (targets[i] == to.stx_mnt_id)
                errx(1, "duplicate firmlink mount for %s", target);
        verify_ext4(target, 0);
        targets[count++] = to.stx_mnt_id;
    }
    if (ferror(fp))
        err(1, "read System firmlink table");
    fclose(fp);
    if (count != FIRMLINK_COUNT)
        errx(1, "System firmlink table has %u of %u entries", count, FIRMLINK_COUNT);
}

static bool is_linux_boot_volume_device(const struct boot_layout *cfg, const char *arg)
{
    char devpath[PATH_MAX];
    struct stat st;

    if (!strncmp(arg, "/dev/", 5))
        snprintf(devpath, sizeof(devpath), "%s", arg);
    else
        snprintf(devpath, sizeof(devpath), "/dev/%s", arg);

    if (lstat(devpath, &st) < 0 || (!S_ISBLK(st.st_mode) && !S_ISCHR(st.st_mode)))
        return false;

    const char *candidates[] = {
        "/dev/dm-0", "/dev/disk0", "/dev/rdisk0",
        "/dev/dm-1", "/dev/disk2", "/dev/rdisk2",
        "/dev/disk1", "/dev/rdisk1",
        cfg->system, cfg->system_hash, cfg->data, cfg->data_whole,
        cfg->preboot, cfg->preboot_hash,
    };
    for (size_t i = 0; i < sizeof(candidates) / sizeof(candidates[0]); ++i) {
        struct stat cst;
        if (candidates[i][0] && lstat(candidates[i], &cst) == 0 &&
            (S_ISBLK(cst.st_mode) || S_ISCHR(cst.st_mode)) &&
            cst.st_rdev == st.st_rdev)
            return true;
    }
    return false;
}

static bool is_macho_apfs_virtual_device(const char *arg)
{
    char devpath[PATH_MAX];
    uint32_t magic = 0;
    bool ok = false;
    int fd;

    if (!strncmp(arg, "/dev/", 5))
        snprintf(devpath, sizeof(devpath), "%s", arg);
    else
        snprintf(devpath, sizeof(devpath), "/dev/%s", arg);

    fd = open(devpath, O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        if (ioctl(fd, MACHO_APFS_IOCTL_MAGIC, &magic) == 0 &&
            magic == MACHO_APFS_IOCTL_MAGIC)
            ok = true;
        close(fd);
    }
    return ok;
}

static void verify_boot_volumes(const struct boot_layout *cfg)
{
    dev_t root_device = block_device("/dev/dm-0");
    dev_t payload = block_device(cfg->system);
    dev_t hashes = block_device(cfg->system_hash);
    dev_t data_device = block_device(cfg->data);
    dev_t data_whole = block_device(cfg->data_whole);
    struct statx system = verify_volume("/", root_device, 1);
    struct statx data = verify_volume(DATA_ROOT, data_device, 0);

    if (block_device("/dev/disk0") != root_device || block_device("/dev/rdisk0") != root_device)
        errx(1, "System disk aliases do not refer to darwin-root");
    if (block_device("/dev/disk1") != data_whole || block_device("/dev/rdisk1") != data_whole)
        errx(1, "Data disk aliases do not refer to the Data whole disk");
    if (root_device == data_device || data_device == payload || data_device == hashes ||
        payload == hashes)
        errx(1, "System, verity hash, and Data must be distinct block devices");

    verify_readonly_disk(cfg->system);
    verify_readonly_disk(cfg->system_hash);
    verify_readonly_disk("/dev/dm-0");

    int readonly;
    int fd = open(cfg->data, O_RDONLY | O_CLOEXEC);
    if (fd < 0 || ioctl(fd, BLKROGET, &readonly) < 0)
        err(1, "get Data disk read-only flag");
    close(fd);
    if (readonly)
        errx(1, "Data disk is read-only");
    verify_verity("darwin-root", VERITY_GEOMETRY, cfg->system, root_device, payload, hashes);
    verify_preboot(cfg, root_device, payload, hashes, data_device);
    verify_firmlinks(&system, &data);
}

int main(int argc, char **argv)
{
    const char *prog = (argc > 0 && argv[0]) ? strrchr(argv[0], '/') : NULL;
    prog = prog ? prog + 1 : ((argc > 0 && argv[0]) ? argv[0] : "");

    if (!strcmp(prog, "fsck_apfs")) {
        struct boot_layout cfg;
        load_boot_layout(&cfg);

        bool has_dev_arg = false;
        bool all_boot_devs = true;
        bool all_virtual_apfs = true;
        for (int i = 1; i < argc; ++i) {
            if (argv[i][0] == '-')
                continue;
            has_dev_arg = true;
            if (!is_linux_boot_volume_device(&cfg, argv[i]))
                all_boot_devs = false;
            if (!is_macho_apfs_virtual_device(argv[i]))
                all_virtual_apfs = false;
        }
        if (!has_dev_arg || all_boot_devs) {
            verify_boot_volumes(&cfg);
            return 0;
        }
        if (has_dev_arg && all_virtual_apfs)
            return 0;
        execv(APPLE_FSCK_APFS, argv);
        err(1, "exec %s", APPLE_FSCK_APFS);
    }

    if (argc != 3 || strcmp(argv[1], "-P") ||
        (strcmp(argv[2], "1") && strcmp(argv[2], "2"))) {
        execv(APPLE_MOUNT, argv);
        err(1, "exec %s", APPLE_MOUNT);
    }

    struct boot_layout cfg;
    load_boot_layout(&cfg);
    verify_boot_volumes(&cfg);
    printf("mount-phase-%s: verified read-only System, writable Data and 19 firmlinks\n", argv[2]);
    return 0;
}
