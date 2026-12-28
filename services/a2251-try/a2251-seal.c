// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "a2251-prep.h"
#include "sha256.h"

#define VERITY_BLOCK      4096U
#define VERITY_DIGEST     32U
#define VERITY_PER_BLOCK  (VERITY_BLOCK / VERITY_DIGEST) /* 128 */

static int hex_nibble(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static bool parse_hex32(const char *s, uint8_t out[32], char norm_hex[65])
{
    if (!s || strlen(s) != 64)
        return false;
    for (size_t i = 0; i < 32; ++i) {
        int hi = hex_nibble(s[i * 2]);
        int lo = hex_nibble(s[i * 2 + 1]);
        if (hi < 0 || lo < 0)
            return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    if (norm_hex)
        a2251_hex_encode(out, 32, norm_hex);
    return true;
}

static void salted_block_sha256(const uint8_t salt[32], const uint8_t block[VERITY_BLOCK], uint8_t out[32])
{
    a2251_sha256_ctx ctx;
    a2251_sha256_init(&ctx);
    a2251_sha256_update(&ctx, salt, 32);
    a2251_sha256_update(&ctx, block, VERITY_BLOCK);
    a2251_sha256_final(&ctx, out);
}

struct verity_job {
    int fd;
    uint64_t total_blocks;
    uint64_t next_block;
    pthread_mutex_t lock;
    uint8_t salt[32];
    uint8_t *level0;
};

static void pread_all(int fd, void *buf, size_t len, off_t off)
{
    uint8_t *p = (uint8_t *)buf;
    while (len > 0) {
        ssize_t got = pread(fd, p, len, off);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            err(1, "pread verity data");
        }
        if (got == 0 || (size_t)got > len)
            errx(1, "unexpected EOF while reading verity data");
        p += (size_t)got;
        len -= (size_t)got;
        off += got;
    }
}

static void *verity_worker(void *arg)
{
    struct verity_job *job = (struct verity_job *)arg;
    const uint64_t chunk_blocks = 256; /* 1 MiB per pread batch */
    const size_t buf_cap = (size_t)(chunk_blocks * VERITY_BLOCK);
    uint8_t *buf = malloc(buf_cap);
    if (!buf)
        err(1, "malloc worker buffer");

    for (;;) {
        uint64_t start = 0;
        uint64_t count = 0;
        pthread_mutex_lock(&job->lock);
        if (job->next_block < job->total_blocks) {
            start = job->next_block;
            count = job->total_blocks - start;
            if (count > chunk_blocks)
                count = chunk_blocks;
            job->next_block += count;
        }
        pthread_mutex_unlock(&job->lock);

        if (count == 0)
            break;

        pread_all(job->fd, buf, (size_t)(count * VERITY_BLOCK),
                  (off_t)(start * VERITY_BLOCK));

        for (uint64_t i = 0; i < count; ++i) {
            salted_block_sha256(job->salt,
                                buf + i * VERITY_BLOCK,
                                job->level0 + (start + i) * VERITY_DIGEST);
        }
    }

    free(buf);
    return NULL;
}

static void write_all(int fd, const void *buf, size_t len)
{
    const uint8_t *p = (const uint8_t *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            err(1, "write");
        }
        if (n == 0)
            errx(1, "short write");
        p += (size_t)n;
        len -= (size_t)n;
    }
}

int a2251_cmd_verity_seal(int argc, char **argv)
{
    const char *data_path = NULL;
    const char *salt_str = NULL;
    const char *hash_out = NULL;
    bool append_mode = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--data") == 0 && i + 1 < argc) {
            data_path = argv[++i];
        } else if (strcmp(argv[i], "--salt") == 0 && i + 1 < argc) {
            salt_str = argv[++i];
        } else if (strcmp(argv[i], "--hash-out") == 0 && i + 1 < argc) {
            hash_out = argv[++i];
        } else if (strcmp(argv[i], "--append") == 0) {
            append_mode = true;
        } else {
            errx(2, "usage: a2251-prep verity-seal --data <img_path> --salt <64hex> [--hash-out <detached.hash> | --append]");
        }
    }

    if (!data_path || !salt_str || (append_mode == (hash_out != NULL)))
        errx(2, "verity-seal requires --data, --salt, and exactly one of --hash-out or --append");

    uint8_t salt[32];
    char norm_salt[65];
    if (!parse_hex32(salt_str, salt, norm_salt))
        errx(2, "verity-seal --salt must be 64 hexadecimal characters");

    int open_flags = append_mode ? O_RDWR : O_RDONLY;
    int fd = open(data_path, open_flags);
    if (fd < 0)
        err(1, "open %s", data_path);

    struct stat st;
    if (fstat(fd, &st) < 0)
        err(1, "fstat %s", data_path);
    if (!S_ISREG(st.st_mode))
        errx(1, "%s must be a regular file", data_path);
    if (st.st_size <= 0 || (st.st_size % VERITY_BLOCK) != 0)
        errx(1, "%s size (%" PRId64 ") must be a positive multiple of 4096",
             data_path, (int64_t)st.st_size);

    uint64_t data_bytes = (uint64_t)st.st_size;
    uint64_t data_blocks = data_bytes / VERITY_BLOCK;

    uint8_t root_digest[32];
    uint8_t *levels[16];
    uint64_t level_blocks[16];
    size_t num_levels = 0;

    if (data_blocks == 1) {
        uint8_t blk[VERITY_BLOCK];
        ssize_t got = pread(fd, blk, VERITY_BLOCK, 0);
        if (got != (ssize_t)VERITY_BLOCK)
            err(1, "read single block %s", data_path);
        salted_block_sha256(salt, blk, root_digest);
    } else {
        uint64_t l0_blocks = (data_blocks + VERITY_PER_BLOCK - 1) / VERITY_PER_BLOCK;
        uint8_t *l0 = calloc((size_t)l0_blocks, VERITY_BLOCK);
        if (!l0)
            err(1, "calloc verity level 0");

        struct verity_job job;
        memset(&job, 0, sizeof(job));
        job.fd = fd;
        job.total_blocks = data_blocks;
        job.next_block = 0;
        pthread_mutex_init(&job.lock, NULL);
        memcpy(job.salt, salt, 32);
        job.level0 = l0;

        long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
        if (ncpu < 1)
            ncpu = 4;
        if (ncpu > 16)
            ncpu = 16;
        if ((uint64_t)ncpu > (data_blocks + 255) / 256)
            ncpu = (long)((data_blocks + 255) / 256);
        if (ncpu < 1)
            ncpu = 1;

        pthread_t threads[16];
        for (long t = 0; t < ncpu; ++t) {
            if (pthread_create(&threads[t], NULL, verity_worker, &job) != 0)
                err(1, "pthread_create");
        }
        for (long t = 0; t < ncpu; ++t)
            pthread_join(threads[t], NULL);
        pthread_mutex_destroy(&job.lock);

        levels[0] = l0;
        level_blocks[0] = l0_blocks;
        num_levels = 1;

        while (level_blocks[num_levels - 1] > 1) {
            if (num_levels >= 16)
                errx(1, "verity tree depth overflow");
            uint64_t prev_b = level_blocks[num_levels - 1];
            const uint8_t *prev = levels[num_levels - 1];
            uint64_t cur_b = (prev_b + VERITY_PER_BLOCK - 1) / VERITY_PER_BLOCK;
            uint8_t *cur = calloc((size_t)cur_b, VERITY_BLOCK);
            if (!cur)
                err(1, "calloc verity level");
            for (uint64_t j = 0; j < prev_b; ++j)
                salted_block_sha256(salt, prev + j * VERITY_BLOCK, cur + j * VERITY_DIGEST);
            levels[num_levels] = cur;
            level_blocks[num_levels] = cur_b;
            num_levels++;
        }

        salted_block_sha256(salt, levels[num_levels - 1], root_digest);
    }

    uint64_t tree_bytes = 0;
    for (size_t i = 0; i < num_levels; ++i)
        tree_bytes += level_blocks[i] * VERITY_BLOCK;

    uint64_t out_total_bytes = 0;
    if (append_mode) {
        if (lseek(fd, (off_t)data_bytes, SEEK_SET) < 0)
            err(1, "lseek %s", data_path);
        for (size_t i = num_levels; i > 0; --i) {
            size_t idx = i - 1;
            write_all(fd, levels[idx], (size_t)(level_blocks[idx] * VERITY_BLOCK));
        }
        if (fsync(fd) < 0)
            err(1, "fsync %s", data_path);
        out_total_bytes = data_bytes + tree_bytes;
    } else {
        int out_fd = open(hash_out, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (out_fd < 0)
            err(1, "create %s", hash_out);
        for (size_t i = num_levels; i > 0; --i) {
            size_t idx = i - 1;
            write_all(out_fd, levels[idx], (size_t)(level_blocks[idx] * VERITY_BLOCK));
        }
        if (fsync(out_fd) < 0)
            err(1, "fsync %s", hash_out);
        close(out_fd);
        out_total_bytes = tree_bytes;
    }

    for (size_t i = 0; i < num_levels; ++i)
        free(levels[i]);
    close(fd);

    char root_hex[65];
    a2251_hex_encode(root_digest, 32, root_hex);
    printf("%" PRIu64 " %s %s %" PRIu64 "\n", data_blocks, root_hex, norm_salt, out_total_bytes);
    return 0;
}

static uint8_t *read_exact_file_sha(const char *path, size_t expected_sz,
                                    const char *sha1_ok, const char *sha2_ok,
                                    const char *label)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        err(1, "open %s (%s)", label, path);
    struct stat st;
    if (fstat(fd, &st) < 0)
        err(1, "fstat %s (%s)", label, path);
    if (!S_ISREG(st.st_mode))
        errx(1, "%s (%s) is not a regular file", label, path);
    if ((uint64_t)st.st_size != (uint64_t)expected_sz)
        errx(1, "%s (%s) size mismatch: got %" PRId64 ", expected %zu",
             label, path, (int64_t)st.st_size, expected_sz);

    uint8_t *buf = malloc(expected_sz);
    if (!buf)
        err(1, "malloc %s", label);
    size_t done = 0;
    while (done < expected_sz) {
        ssize_t got = read(fd, buf + done, expected_sz - done);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            err(1, "read %s", path);
        }
        if (got == 0)
            errx(1, "short read on %s", path);
        done += (size_t)got;
    }
    close(fd);

    uint8_t digest[32];
    char hex[65];
    a2251_sha256_buf(buf, expected_sz, digest);
    a2251_hex_encode(digest, 32, hex);
    bool match = (strcmp(hex, sha1_ok) == 0) || (sha2_ok && strcmp(hex, sha2_ok) == 0);
    if (!match)
        errx(1, "%s (%s) SHA-256 mismatch: got %s", label, path, hex);
    return buf;
}

static void parse_geom_triplet(const char *geom, const char *label,
                               uint64_t *out_blocks, char out_root[65], char out_salt[65])
{
    unsigned long long b = 0;
    char r[128], s[128], extra = '\0';
    if (!geom || sscanf(geom, "%llu %127s %127s %c", &b, r, s, &extra) != 3 || b == 0)
        errx(2, "invalid %s geometry triplet: %s", label, geom ? geom : "(null)");
    uint8_t tmp[32];
    if (!parse_hex32(r, tmp, out_root) || !parse_hex32(s, tmp, out_salt))
        errx(2, "invalid hex digest/salt in %s geometry: %s", label, geom);
    *out_blocks = (uint64_t)b;
}

static uint64_t calc_verity_tree_bytes(uint64_t blocks)
{
    uint64_t sz = 0;
    while (blocks > 1) {
        blocks = (blocks + VERITY_PER_BLOCK - 1) / VERITY_PER_BLOCK;
        sz += blocks * VERITY_BLOCK;
    }
    return sz;
}

static void write_cpio_entry(int fd, uint32_t *ino_counter, const char *name,
                             uint32_t mode, const void *payload, size_t payload_len)
{
    size_t namesize = strlen(name) + 1;
    uint32_t ino = (mode == 0) ? 0U : (*ino_counter)++;
    uint32_t nlink = (mode == 0) ? 1U : 1U;
    char hdr[111];
    int n = snprintf(hdr, sizeof(hdr),
                     "070701"
                     "%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X%08X",
                     ino,
                     mode,
                     0U, /* uid */
                     0U, /* gid */
                     nlink,
                     0U, /* mtime */
                     (uint32_t)payload_len,
                     0U, /* devmajor */
                     0U, /* devminor */
                     0U, /* rdevmajor */
                     0U, /* rdevminor */
                     (uint32_t)namesize,
                     0U  /* check */);
    if (n != 110)
        errx(1, "internal cpio header format error");

    static const uint8_t zeros[4] = { 0, 0, 0, 0 };
    write_all(fd, hdr, 110);
    write_all(fd, name, namesize);
    size_t pad1 = (4U - ((110U + namesize) % 4U)) % 4U;
    if (pad1)
        write_all(fd, zeros, pad1);

    if (payload_len > 0) {
        write_all(fd, payload, payload_len);
        size_t pad2 = (4U - (payload_len % 4U)) % 4U;
        if (pad2)
            write_all(fd, zeros, pad2);
    }
}

int a2251_cmd_pack_initrd_tail(int argc, char **argv)
{
    const char *platform_tc = NULL;
    const char *sys_tc = NULL;
    const char *app_tc = NULL;
    const char *sys_geom = NULL;
    const char *pre_geom = NULL;
    const char *drv_geom = NULL;
    const char *drv_bytes_str = NULL;
    const char *out_path = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--platform-tc") == 0 && i + 1 < argc)
            platform_tc = argv[++i];
        else if (strcmp(argv[i], "--sys-tc") == 0 && i + 1 < argc)
            sys_tc = argv[++i];
        else if (strcmp(argv[i], "--app-tc") == 0 && i + 1 < argc)
            app_tc = argv[++i];
        else if (strcmp(argv[i], "--sys-geom") == 0 && i + 1 < argc)
            sys_geom = argv[++i];
        else if (strcmp(argv[i], "--pre-geom") == 0 && i + 1 < argc)
            pre_geom = argv[++i];
        else if (strcmp(argv[i], "--drv-geom") == 0 && i + 1 < argc)
            drv_geom = argv[++i];
        else if (strcmp(argv[i], "--drv-bytes") == 0 && i + 1 < argc)
            drv_bytes_str = argv[++i];
        else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc)
            out_path = argv[++i];
        else
            errx(2, "unknown pack-initrd-tail argument: %s", argv[i]);
    }

    if (!platform_tc || !sys_tc || !app_tc || !sys_geom || !pre_geom || !drv_geom || !drv_bytes_str || !out_path)
        errx(2, "pack-initrd-tail requires --platform-tc --sys-tc --app-tc --sys-geom --pre-geom --drv-geom --drv-bytes --out");

    /* Verify exact 25G342 trustcache sizes & SHA-256 digests */
    const size_t plat_sz = 364105U;
    const size_t sys_sz  = 3719U;
    const size_t app_sz  = 1415U;
    uint8_t *plat_buf = read_exact_file_sha(
        platform_tc, plat_sz,
        "3a4626d8442dacf3cc9db0f95c6638fbe135ce8e0497fae323e327ef32a1c61d",
        "da1a3b5064eb48a2610126609240cc435d36029d5ea4674b6aa5192df107a687",
        "platform trustcache");
    uint8_t *sys_buf = read_exact_file_sha(
        sys_tc, sys_sz,
        "93fe9e9381a497b0ac5f0af654a1db83a373f55e19263b7d26499f2081e94da3",
        NULL,
        "cryptex-system trustcache");
    uint8_t *app_buf = read_exact_file_sha(
        app_tc, app_sz,
        "6a6e3e02ed46e98e77af4d453e7c83495afe891eaba1204392d6f83b0c5affc7",
        NULL,
        "cryptex-app trustcache");

    uint64_t sys_b = 0, pre_b = 0, drv_b = 0;
    char sys_r[65], sys_s[65], pre_r[65], pre_s[65], drv_r[65], drv_s[65];
    parse_geom_triplet(sys_geom, "system", &sys_b, sys_r, sys_s);
    parse_geom_triplet(pre_geom, "preboot", &pre_b, pre_r, pre_s);
    parse_geom_triplet(drv_geom, "driver", &drv_b, drv_r, drv_s);

    char *endp = NULL;
    unsigned long long drv_bytes = strtoull(drv_bytes_str, &endp, 10);
    if (!drv_bytes_str[0] || (endp && *endp != '\0') || drv_bytes == 0 || (drv_bytes % VERITY_BLOCK) != 0)
        errx(2, "invalid --drv-bytes: %s", drv_bytes_str);
    uint64_t expected_drv_bytes = drv_b * VERITY_BLOCK + calc_verity_tree_bytes(drv_b);
    if ((uint64_t)drv_bytes != expected_drv_bytes)
        errx(2, "--drv-bytes %llu does not match driver blocks %" PRIu64 " + verity tree (%" PRIu64 ")",
             drv_bytes, drv_b, expected_drv_bytes);

    char sys_geom_txt[256], pre_geom_txt[256], drv_geom_txt[256], drv_bytes_txt[64], digests_txt[512];
    snprintf(sys_geom_txt, sizeof(sys_geom_txt), "%" PRIu64 " %s %s\n", sys_b, sys_r, sys_s);
    snprintf(pre_geom_txt, sizeof(pre_geom_txt), "%" PRIu64 " %s %s\n", pre_b, pre_r, pre_s);
    snprintf(drv_geom_txt, sizeof(drv_geom_txt), "%" PRIu64 " %s %s\n", drv_b, drv_r, drv_s);
    snprintf(drv_bytes_txt, sizeof(drv_bytes_txt), "%llu\n", drv_bytes);
    snprintf(digests_txt, sizeof(digests_txt),
             "# LOADPIN_TRUSTED_VERITY_ROOT_DIGESTS\n%s\n%s\n%s\n",
             sys_r, pre_r, drv_r);

    int fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0)
        err(1, "create %s", out_path);

    uint32_t ino = 0x10000U;
    const uint32_t reg_0444 = 0100444U;
    write_cpio_entry(fd, &ino, "macho-platform.trustcache", reg_0444, plat_buf, plat_sz);
    write_cpio_entry(fd, &ino, "macho-cryptex-system.trustcache", reg_0444, sys_buf, sys_sz);
    write_cpio_entry(fd, &ino, "macho-cryptex-app.trustcache", reg_0444, app_buf, app_sz);
    write_cpio_entry(fd, &ino, "verity.geometry", reg_0444, sys_geom_txt, strlen(sys_geom_txt));
    write_cpio_entry(fd, &ino, "preboot-verity.geometry", reg_0444, pre_geom_txt, strlen(pre_geom_txt));
    write_cpio_entry(fd, &ino, "driver.geometry", reg_0444, drv_geom_txt, strlen(drv_geom_txt));
    write_cpio_entry(fd, &ino, "driver.bytes", reg_0444, drv_bytes_txt, strlen(drv_bytes_txt));
    write_cpio_entry(fd, &ino, "trusted.digests", reg_0444, digests_txt, strlen(digests_txt));
    write_cpio_entry(fd, &ino, "TRAILER!!!", 0, NULL, 0);

    off_t cur_pos = lseek(fd, 0, SEEK_CUR);
    if (cur_pos < 0)
        err(1, "lseek %s", out_path);
    size_t tail_pad = (512U - ((size_t)cur_pos % 512U)) % 512U;
    if (tail_pad) {
        uint8_t z[512];
        memset(z, 0, tail_pad);
        write_all(fd, z, tail_pad);
    }
    if (fsync(fd) < 0)
        err(1, "fsync %s", out_path);
    close(fd);

    free(plat_buf);
    free(sys_buf);
    free(app_buf);
    return 0;
}
