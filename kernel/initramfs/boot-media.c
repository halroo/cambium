/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/fs.h>
#include <linux/soundcard.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#define MAX_EXTRA_DISKS 5

struct gpt_header_raw {
    char signature[8];
    uint32_t revision;
    uint32_t header_size;
    uint32_t header_crc32;
    uint32_t reserved;
    uint64_t my_lba;
    uint64_t alternate_lba;
    uint64_t first_usable_lba;
    uint64_t last_usable_lba;
    uint8_t disk_guid[16];
    uint64_t partition_entry_lba;
    uint32_t num_partition_entries;
    uint32_t sizeof_partition_entry;
    uint32_t partition_entry_array_crc32;
} __attribute__((packed));

struct boot_specs {
    char system[128];
    char system_hash[128];
    char data[128];
    char preboot[128];
    char preboot_hash[128];
    bool layout_coexist;
};

struct resolved_boot {
    char system[320];
    char system_hash[320];
    char data[320];
    char data_whole[320];
    char preboot[320];
    char preboot_hash[320];
    char extra_disks[MAX_EXTRA_DISKS][320];
    unsigned int extra_count;
    bool coexist;
};

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t get_le64(const uint8_t *p)
{
    return (uint64_t)get_le32(p) | ((uint64_t)get_le32(p + 4) << 32);
}

static void format_efi_guid(const uint8_t g[16], char out[37])
{
    snprintf(out, 37,
             "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
             get_le32(g), get_le16(g + 4), get_le16(g + 6),
             g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
}

static bool read_small_file(const char *path, char *buf, size_t cap)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    ssize_t n = read(fd, buf, cap - 1);
    close(fd);
    if (n < 0)
        return false;
    buf[n] = '\0';
    return true;
}

static void parse_cmdline(struct boot_specs *specs)
{
    char cmdline[4096];
    if (!read_small_file("/proc/cmdline", cmdline, sizeof(cmdline)))
        return;

    char *save = NULL;
    for (char *tok = strtok_r(cmdline, " \t\r\n", &save); tok;
         tok = strtok_r(NULL, " \t\r\n", &save)) {
        if (!strncmp(tok, "darwin.system=", 14))
            snprintf(specs->system, sizeof(specs->system), "%s", tok + 14);
        else if (!strncmp(tok, "darwin.system_hash=", 19))
            snprintf(specs->system_hash, sizeof(specs->system_hash), "%s", tok + 19);
        else if (!strncmp(tok, "darwin.data=", 12))
            snprintf(specs->data, sizeof(specs->data), "%s", tok + 12);
        else if (!strncmp(tok, "darwin.preboot=", 15))
            snprintf(specs->preboot, sizeof(specs->preboot), "%s", tok + 15);
        else if (!strncmp(tok, "darwin.preboot_hash=", 20))
            snprintf(specs->preboot_hash, sizeof(specs->preboot_hash), "%s", tok + 20);
        else if (!strcmp(tok, "darwin.layout=coexist"))
            specs->layout_coexist = true;
        else if (!strcmp(tok, "darwin.layout=partitions"))
            specs->layout_coexist = false;
    }
}

static bool is_blk_node(const char *devpath)
{
    struct stat st;
    return stat(devpath, &st) == 0 && S_ISBLK(st.st_mode);
}

static bool find_parent_whole_disk(const char *block_name, char *whole_name, size_t cap)
{
    char link_path[PATH_MAX], resolved[PATH_MAX], part_file[PATH_MAX];
    snprintf(part_file, sizeof(part_file), "/sys/class/block/%s/partition", block_name);
    if (access(part_file, F_OK) != 0) {
        snprintf(whole_name, cap, "%s", block_name);
        return true;
    }
    snprintf(link_path, sizeof(link_path), "/sys/class/block/%s", block_name);
    if (!realpath(link_path, resolved))
        return false;
    char *slash = strrchr(resolved, '/');
    if (!slash || slash == resolved)
        return false;
    *slash = '\0';
    char *parent = strrchr(resolved, '/');
    if (!parent || !parent[1])
        return false;
    snprintf(whole_name, cap, "%s", parent + 1);
    return true;
}

static bool read_gpt_partuuid(const char *block_name, char uuid_out[37])
{
    char part_path[PATH_MAX], num_buf[32], whole_name[64], whole_dev[96];
    snprintf(part_path, sizeof(part_path), "/sys/class/block/%s/partition", block_name);
    if (!read_small_file(part_path, num_buf, sizeof(num_buf)))
        return false;
    unsigned long partno = strtoul(num_buf, NULL, 10);
    if (!partno || partno > 128)
        return false;
    if (!find_parent_whole_disk(block_name, whole_name, sizeof(whole_name)))
        return false;
    snprintf(whole_dev, sizeof(whole_dev), "/dev/%s", whole_name);

    int fd = open(whole_dev, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;

    int lbs = 512;
    if (ioctl(fd, BLKSSZGET, &lbs) < 0 || lbs < 512 || lbs > 4096)
        lbs = 512;

    struct gpt_header_raw hdr;
    if (pread(fd, &hdr, sizeof(hdr), (off_t)lbs) != (ssize_t)sizeof(hdr) ||
        memcmp(hdr.signature, "EFI PART", 8) != 0) {
        close(fd);
        return false;
    }

    uint64_t entry_lba = get_le64((const uint8_t *)&hdr.partition_entry_lba);
    uint32_t num_entries = get_le32((const uint8_t *)&hdr.num_partition_entries);
    uint32_t entry_size = get_le32((const uint8_t *)&hdr.sizeof_partition_entry);
    if (partno > num_entries || entry_size < 128 || entry_size > 4096) {
        close(fd);
        return false;
    }

    uint8_t entry[512];
    size_t read_len = entry_size < sizeof(entry) ? entry_size : sizeof(entry);
    off_t entry_off = (off_t)(entry_lba * (uint64_t)lbs + (partno - 1) * (uint64_t)entry_size);
    if (pread(fd, entry, read_len, entry_off) != (ssize_t)read_len) {
        close(fd);
        return false;
    }
    close(fd);

    format_efi_guid(entry + 16, uuid_out);
    return true;
}

static bool uevent_partlabel_matches(const char *block_name, const char *wanted)
{
    char path[PATH_MAX], buf[2048];
    snprintf(path, sizeof(path), "/sys/class/block/%s/uevent", block_name);
    if (!read_small_file(path, buf, sizeof(buf)))
        return false;
    char *save = NULL;
    for (char *line = strtok_r(buf, "\r\n", &save); line;
         line = strtok_r(NULL, "\r\n", &save)) {
        if (!strncmp(line, "PARTNAME=", 9) && !strcmp(line + 9, wanted))
            return true;
    }
    return false;
}

static bool resolve_spec(const char *spec, char *out_dev, size_t cap)
{
    if (!spec || !spec[0])
        return false;
    if (spec[0] == '/') {
        if (!is_blk_node(spec))
            return false;
        snprintf(out_dev, cap, "%s", spec);
        return true;
    }

    bool by_uuid = !strncasecmp(spec, "PARTUUID=", 9);
    bool by_label = !strncasecmp(spec, "PARTLABEL=", 10);
    if (!by_uuid && !by_label)
        return false;
    const char *needle = strchr(spec, '=') + 1;
    if (!needle[0])
        return false;

    DIR *dir = opendir("/sys/class/block");
    if (!dir)
        return false;

    bool found = false;
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        if (de->d_name[0] == '.' || strlen(de->d_name) > 64)
            continue;
        char candidate[96];
        if (snprintf(candidate, sizeof(candidate), "/dev/%s", de->d_name) >= (int)sizeof(candidate))
            continue;
        if (!is_blk_node(candidate))
            continue;

        if (by_label && uevent_partlabel_matches(de->d_name, needle)) {
            if (snprintf(out_dev, cap, "%s", candidate) >= (int)cap)
                continue;
            found = true;
            break;
        }
        if (by_uuid) {
            char part_uuid[37];
            if (read_gpt_partuuid(de->d_name, part_uuid) &&
                !strcasecmp(part_uuid, needle)) {
                if (snprintf(out_dev, cap, "%s", candidate) >= (int)cap)
                    continue;
                found = true;
                break;
            }
        }
    }
    closedir(dir);
    return found;
}

static bool any_separate_darwin_partitions_present(void)
{
    char tmp[320];
    return resolve_spec("PARTLABEL=darwin-system", tmp, sizeof(tmp)) ||
           resolve_spec("PARTLABEL=darwin-system-verity", tmp, sizeof(tmp)) ||
           resolve_spec("PARTLABEL=darwin-preboot", tmp, sizeof(tmp)) ||
           resolve_spec("PARTLABEL=darwin-preboot-verity", tmp, sizeof(tmp));
}

static bool try_resolve_all(const struct boot_specs *specs, bool have_preboot,
                            struct resolved_boot *out)
{
    memset(out, 0, sizeof(*out));
    bool explicit_non_data = specs->system[0] || specs->system_hash[0] ||
                             specs->preboot[0] || specs->preboot_hash[0];
    bool explicit_any = explicit_non_data || specs->data[0];

    if (specs->layout_coexist) {
        if (explicit_non_data)
            return false;
        if (!resolve_spec(specs->data[0] ? specs->data : "PARTLABEL=darwin-data",
                          out->data, sizeof(out->data)))
            return false;
        out->coexist = true;
        return true;
    }

    if (explicit_any) {
        if (resolve_spec(specs->system[0] ? specs->system : "PARTLABEL=darwin-system",
                         out->system, sizeof(out->system)) &&
            resolve_spec(specs->system_hash[0] ? specs->system_hash : "PARTLABEL=darwin-system-verity",
                         out->system_hash, sizeof(out->system_hash)) &&
            resolve_spec(specs->data[0] ? specs->data : "PARTLABEL=darwin-data",
                         out->data, sizeof(out->data)) &&
            (!have_preboot ||
             (resolve_spec(specs->preboot[0] ? specs->preboot : "PARTLABEL=darwin-preboot",
                           out->preboot, sizeof(out->preboot)) &&
              resolve_spec(specs->preboot_hash[0] ? specs->preboot_hash : "PARTLABEL=darwin-preboot-verity",
                           out->preboot_hash, sizeof(out->preboot_hash))))) {
            return true;
        }
        if (!explicit_non_data && !any_separate_darwin_partitions_present()) {
            memset(out, 0, sizeof(*out));
            if (resolve_spec(specs->data, out->data, sizeof(out->data))) {
                out->coexist = true;
                return true;
            }
        }
        return false;
    }

    /* 1. Automatic GPT PARTLABEL discovery across NVMe, SATA AHCI, USB, MMC, VirtIO. */
    if (resolve_spec("PARTLABEL=darwin-system", out->system, sizeof(out->system)) &&
        resolve_spec("PARTLABEL=darwin-system-verity", out->system_hash, sizeof(out->system_hash)) &&
        resolve_spec("PARTLABEL=darwin-data", out->data, sizeof(out->data)) &&
        (!have_preboot ||
         (resolve_spec("PARTLABEL=darwin-preboot", out->preboot, sizeof(out->preboot)) &&
          resolve_spec("PARTLABEL=darwin-preboot-verity", out->preboot_hash, sizeof(out->preboot_hash))))) {
        return true;
    }

    /* 2. Legacy 5-disk unpartitioned block-device layout fallback. */
    memset(out, 0, sizeof(*out));
    if (is_blk_node("/dev/vda") && is_blk_node("/dev/vdb") && is_blk_node("/dev/vdc") &&
        access("/sys/class/block/vda/vda1", F_OK) != 0 &&
        (!have_preboot || (is_blk_node("/dev/vdd") && is_blk_node("/dev/vde")))) {
        snprintf(out->system, sizeof(out->system), "/dev/vda");
        snprintf(out->system_hash, sizeof(out->system_hash), "/dev/vdb");
        snprintf(out->data, sizeof(out->data), "/dev/vdc");
        if (have_preboot) {
            snprintf(out->preboot, sizeof(out->preboot), "/dev/vdd");
            snprintf(out->preboot_hash, sizeof(out->preboot_hash), "/dev/vde");
        }
        return true;
    }

    /* 3. Single-partition coexistence (data-loop) discovery when separate volumes are absent. */
    memset(out, 0, sizeof(*out));
    if (!any_separate_darwin_partitions_present() &&
        resolve_spec("PARTLABEL=darwin-data", out->data, sizeof(out->data))) {
        out->coexist = true;
        return true;
    }
    return false;
}

static void enforce_readonly(const char *devpath)
{
    int one = 1, ro = 0;
    int fd = open(devpath, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        err(1, "open %s", devpath);
    if (ioctl(fd, BLKROSET, &one) < 0)
        err(1, "BLKROSET %s", devpath);
    if (ioctl(fd, BLKROGET, &ro) < 0 || !ro)
        errx(1, "%s failed read-only verification", devpath);
    close(fd);
}

static bool disk_is_physical_candidate(const char *name)
{
    return !strncmp(name, "nvme", 4) || !strncmp(name, "sd", 2) ||
           !strncmp(name, "vd", 2) || !strncmp(name, "mmcblk", 6);
}

static void collect_whole_and_extras(bool have_preboot, struct resolved_boot *res)
{
    const char *used_devs[5] = {
        res->system, res->system_hash, res->data,
        have_preboot ? res->preboot : NULL,
        have_preboot ? res->preboot_hash : NULL,
    };
    char used_wholes[5][64] = {};

    for (size_t i = 0; i < 5; i++) {
        if (!used_devs[i] || !used_devs[i][0] || strncmp(used_devs[i], "/dev/", 5))
            continue;
        if (!find_parent_whole_disk(used_devs[i] + 5, used_wholes[i], sizeof(used_wholes[i])))
            errx(1, "cannot determine whole disk for %s", used_devs[i]);
    }
    if (!used_wholes[2][0])
        errx(1, "missing Data whole disk");
    if (snprintf(res->data_whole, sizeof(res->data_whole), "/dev/%s", used_wholes[2]) >=
        (int)sizeof(res->data_whole))
        errx(1, "whole disk path too long");
    if (!is_blk_node(res->data_whole))
        errx(1, "whole disk %s is not a block device", res->data_whole);

    DIR *dir = opendir("/sys/block");
    if (!dir)
        return;

    struct dirent *de;
    while ((de = readdir(dir)) != NULL && res->extra_count < MAX_EXTRA_DISKS) {
        if (de->d_name[0] == '.' || strlen(de->d_name) > 64 ||
            !disk_is_physical_candidate(de->d_name))
            continue;
        bool already_used = false;
        for (size_t i = 0; i < 5; i++) {
            if (used_wholes[i][0] && !strcmp(de->d_name, used_wholes[i])) {
                already_used = true;
                break;
            }
        }
        if (already_used)
            continue;

        char size_path[PATH_MAX], hidden_path[PATH_MAX], size_buf[64], dev_path[96];
        snprintf(hidden_path, sizeof(hidden_path), "/sys/block/%s/hidden", de->d_name);
        if (read_small_file(hidden_path, size_buf, sizeof(size_buf)) &&
            strtoull(size_buf, NULL, 10) != 0)
            continue;
        snprintf(size_path, sizeof(size_path), "/sys/block/%s/size", de->d_name);
        if (!read_small_file(size_path, size_buf, sizeof(size_buf)) ||
            strtoull(size_buf, NULL, 10) == 0)
            continue;
        if (snprintf(dev_path, sizeof(dev_path), "/dev/%s", de->d_name) >= (int)sizeof(dev_path))
            continue;
        if (!is_blk_node(dev_path))
            continue;
        if (snprintf(res->extra_disks[res->extra_count],
                     sizeof(res->extra_disks[0]), "%s", dev_path) <
            (int)sizeof(res->extra_disks[0]))
            res->extra_count++;
    }
    closedir(dir);
}

static void init_oss_audio(void)
{
    if (access("/dev/dsp", F_OK) == 0 && access("/dev/dsp0", F_OK) != 0 &&
        link("/dev/dsp", "/dev/dsp0") < 0)
        errno = 0;
    (void)chmod("/dev/dsp", 0666);
    (void)chmod("/dev/dsp0", 0666);
    (void)chmod("/dev/mixer", 0666);

    int mixer = open("/dev/mixer", O_RDWR | O_CLOEXEC);
    if (mixer >= 0) {
        int vol = (85 << 8) | 85;
        (void)ioctl(mixer, SOUND_MIXER_WRITE_VOLUME, &vol);
        (void)ioctl(mixer, SOUND_MIXER_WRITE_PCM, &vol);
        close(mixer);
    }
}

static void finalize_coexist_manifest(const char *out_manifest, bool have_preboot,
                                      int nloops, char **loops)
{
    if (nloops != (have_preboot ? 4 : 2))
        errx(2, "--finalize-coexist expects %d loop device paths", have_preboot ? 4 : 2);

    dev_t rdevs[5] = {};
    for (int i = 0; i < nloops; i++) {
        struct stat st;
        if (strncmp(loops[i], "/dev/", 5) || lstat(loops[i], &st) < 0 || !S_ISBLK(st.st_mode))
            errx(1, "invalid coexistence block device: %s", loops[i]);
        enforce_readonly(loops[i]);
        rdevs[i] = st.st_rdev;
    }

    int fd = open(out_manifest, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0)
        err(1, "open %s", out_manifest);
    struct stat mst;
    if (fstat(fd, &mst) < 0 || !S_ISREG(mst.st_mode))
        errx(1, "%s is not a regular file", out_manifest);
    if ((mst.st_mode & 0222) == 0)
        errx(1, "%s is already sealed read-only", out_manifest);

    FILE *in = fdopen(fd, "r");
    if (!in)
        err(1, "fdopen %s", out_manifest);

    struct resolved_boot res = {};
    char line[320];
    while (fgets(line, sizeof(line), in)) {
        line[strcspn(line, "\r\n")] = '\0';
        if (!strncmp(line, "data=", 5)) {
            if (snprintf(res.data, sizeof(res.data), "%s", line + 5) >= (int)sizeof(res.data))
                errx(1, "data path too long in %s", out_manifest);
        } else if (!strncmp(line, "data_whole=", 11)) {
            if (snprintf(res.data_whole, sizeof(res.data_whole), "%s", line + 11) >=
                (int)sizeof(res.data_whole))
                errx(1, "data_whole path too long in %s", out_manifest);
        } else if (!strncmp(line, "extra_disk=", 11) && res.extra_count < MAX_EXTRA_DISKS) {
            if (snprintf(res.extra_disks[res.extra_count], sizeof(res.extra_disks[0]), "%s",
                         line + 11) >= (int)sizeof(res.extra_disks[0]))
                errx(1, "extra_disk path too long in %s", out_manifest);
            res.extra_count++;
        }
    }
    if (ferror(in))
        err(1, "read %s", out_manifest);
    fclose(in);

    struct stat dst;
    if (!res.data[0] || !res.data_whole[0] || lstat(res.data, &dst) < 0 ||
        !S_ISBLK(dst.st_mode) || !is_blk_node(res.data_whole))
        errx(1, "incomplete coexistence Data metadata in %s", out_manifest);
    rdevs[nloops] = dst.st_rdev;
    for (int i = 0; i <= nloops; i++) {
        for (int j = 0; j < i; j++) {
            if (rdevs[i] == rdevs[j])
                errx(1, "coexistence boot devices must be distinct");
        }
    }

    char tmp_path[PATH_MAX];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", out_manifest);
    (void)unlink(tmp_path);
    int tfd = open(tmp_path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0444);
    if (tfd < 0)
        err(1, "create %s", tmp_path);
    FILE *fp = fdopen(tfd, "w");
    if (!fp)
        err(1, "fdopen %s", tmp_path);
    fprintf(fp, "system=%s\nsystem_hash=%s\ndata=%s\ndata_whole=%s\n",
            loops[0], loops[1], res.data, res.data_whole);
    if (have_preboot)
        fprintf(fp, "preboot=%s\npreboot_hash=%s\n", loops[2], loops[3]);
    for (unsigned int i = 0; i < res.extra_count; i++)
        fprintf(fp, "extra_disk=%s\n", res.extra_disks[i]);
    if (fclose(fp) != 0)
        err(1, "close %s", tmp_path);
    if (chmod(tmp_path, 0444) < 0)
        err(1, "chmod %s", tmp_path);
    if (rename(tmp_path, out_manifest) < 0)
        err(1, "rename %s -> %s", tmp_path, out_manifest);
}

int main(int argc, char **argv)
{
    bool have_preboot = false;
    bool finalize_coexist = false;
    int finalize_idx = 0;
    const char *out_manifest = "/boot-devices";
    const char *out_env = "/boot-devices.sh";

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--have-preboot")) {
            have_preboot = true;
        } else if (!strcmp(argv[i], "--init-audio")) {
            init_oss_audio();
            return 0;
        } else if (!strcmp(argv[i], "--manifest") && i + 1 < argc) {
            out_manifest = argv[++i];
        } else if (!strcmp(argv[i], "--env-out") && i + 1 < argc) {
            out_env = argv[++i];
        } else if (!strcmp(argv[i], "--finalize-coexist")) {
            finalize_coexist = true;
            finalize_idx = i + 1;
            break;
        } else {
            errx(2, "unknown option: %s", argv[i]);
        }
    }

    if (finalize_coexist) {
        int nloops = argc - finalize_idx;
        if (nloops == 4)
            have_preboot = true;
        finalize_coexist_manifest(out_manifest, have_preboot, nloops, argv + finalize_idx);
        return 0;
    }

    struct boot_specs specs = {};
    parse_cmdline(&specs);

    struct resolved_boot res = {};
    bool ok = false;
    struct timespec nap = { .tv_sec = 0, .tv_nsec = 100 * 1000 * 1000 };
    for (int attempt = 0; attempt < 150; attempt++) {
        if (try_resolve_all(&specs, have_preboot, &res)) {
            ok = true;
            break;
        }
        nanosleep(&nap, NULL);
    }
    if (!ok)
        errx(1, "timed out waiting for System, verity, Preboot, or Data storage devices");

    if (!res.coexist) {
        enforce_readonly(res.system);
        enforce_readonly(res.system_hash);
        if (have_preboot) {
            enforce_readonly(res.preboot);
            enforce_readonly(res.preboot_hash);
        }
    }
    collect_whole_and_extras(have_preboot, &res);

    FILE *fp = fopen(out_manifest, "w");
    if (!fp)
        err(1, "open %s", out_manifest);
    fprintf(fp, "system=%s\nsystem_hash=%s\ndata=%s\ndata_whole=%s\n",
            res.system, res.system_hash, res.data, res.data_whole);
    if (have_preboot)
        fprintf(fp, "preboot=%s\npreboot_hash=%s\n", res.preboot, res.preboot_hash);
    for (unsigned int i = 0; i < res.extra_count; i++)
        fprintf(fp, "extra_disk=%s\n", res.extra_disks[i]);
    if (fclose(fp) != 0)
        err(1, "close %s", out_manifest);
    if (chmod(out_manifest, res.coexist ? 0600 : 0444) < 0)
        err(1, "chmod %s", out_manifest);

    fp = fopen(out_env, "w");
    if (!fp)
        err(1, "open %s", out_env);
    fprintf(fp,
            "boot_coexist='%d'\n"
            "boot_system='%s'\n"
            "boot_system_hash='%s'\n"
            "boot_data='%s'\n"
            "boot_data_whole='%s'\n"
            "boot_preboot='%s'\n"
            "boot_preboot_hash='%s'\n"
            "boot_extra_disks='",
            res.coexist ? 1 : 0,
            res.system, res.system_hash, res.data, res.data_whole,
            res.preboot, res.preboot_hash);
    for (unsigned int i = 0; i < res.extra_count; i++)
        fprintf(fp, "%s%s", i ? " " : "", res.extra_disks[i]);
    fprintf(fp, "'\n");
    if (fclose(fp) != 0)
        err(1, "close %s", out_env);
    return 0;
}
