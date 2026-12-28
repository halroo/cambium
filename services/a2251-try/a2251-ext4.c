// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include <ctype.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <time.h>
#include <unistd.h>

#include "a2251-prep.h"

static char g_prog_dir[PATH_MAX];

void a2251_set_prog_path(const char *argv0)
{
    if (!argv0 || !argv0[0])
        return;
    char resolved[PATH_MAX];
    if (realpath(argv0, resolved)) {
        char *slash = strrchr(resolved, '/');
        if (slash) {
            *slash = '\0';
            snprintf(g_prog_dir, sizeof(g_prog_dir), "%s", resolved);
            return;
        }
    }
    const char *slash = strrchr(argv0, '/');
    if (slash) {
        size_t len = (size_t)(slash - argv0);
        if (len < sizeof(g_prog_dir)) {
            memcpy(g_prog_dir, argv0, len);
            g_prog_dir[len] = '\0';
        }
    }
}

void a2251_find_tool(const char *tool_name, char *out, size_t out_sz)
{
    const char *env_dir = getenv("A2251_TOOL_DIR");
    if (env_dir && env_dir[0]) {
        snprintf(out, out_sz, "%s/%s", env_dir, tool_name);
        if (access(out, X_OK) == 0)
            return;
    }
    if (g_prog_dir[0]) {
        snprintf(out, out_sz, "%s/%s", g_prog_dir, tool_name);
        if (access(out, X_OK) == 0)
            return;
    }
    const char *path_env = getenv("PATH");
    if (path_env && path_env[0]) {
        char *copy = strdup(path_env);
        if (copy) {
            char *save = NULL;
            for (char *tok = strtok_r(copy, ":", &save); tok; tok = strtok_r(NULL, ":", &save)) {
                snprintf(out, out_sz, "%s/%s", tok, tool_name);
                if (access(out, X_OK) == 0) {
                    free(copy);
                    return;
                }
            }
            free(copy);
        }
    }
    static const char *const fallbacks[] = { "/usr/sbin", "/sbin", "/usr/local/sbin", "/usr/local/bin", "/usr/bin" };
    for (size_t i = 0; i < sizeof(fallbacks) / sizeof(fallbacks[0]); ++i) {
        snprintf(out, out_sz, "%s/%s", fallbacks[i], tool_name);
        if (access(out, X_OK) == 0)
            return;
    }
    errx(1, "required helper tool not found: %s", tool_name);
}

void a2251_run_cmd(char *const argv[], const char *desc, bool allow_exit_1)
{
    pid_t pid = fork();
    if (pid < 0)
        err(1, "fork for %s", desc);
    if (pid == 0) {
        execv(argv[0], argv);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            err(1, "waitpid for %s", desc);
    }
    if (!WIFEXITED(status))
        errx(1, "%s terminated abnormally", desc);
    int code = WEXITSTATUS(status);
    if (code == 0 || (allow_exit_1 && code == 1))
        return;
    errx(1, "%s failed with exit code %d (%s)", desc, code, argv[0]);
}

static void run_capture_line(char *const argv[], const char *desc, char *out, size_t out_sz)
{
    int pipefd[2];
    if (pipe(pipefd) < 0)
        err(1, "pipe for %s", desc);
    pid_t pid = fork();
    if (pid < 0)
        err(1, "fork for %s", desc);
    if (pid == 0) {
        close(pipefd[0]);
        if (dup2(pipefd[1], STDOUT_FILENO) < 0)
            _exit(126);
        close(pipefd[1]);
        execv(argv[0], argv);
        _exit(127);
    }
    close(pipefd[1]);
    size_t used = 0;
    while (used + 1 < out_sz) {
        ssize_t n = read(pipefd[0], out + used, out_sz - 1 - used);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            err(1, "read stdout of %s", desc);
        }
        if (n == 0)
            break;
        used += (size_t)n;
    }
    out[used] = '\0';
    close(pipefd[0]);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR)
            err(1, "waitpid for %s", desc);
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0)
        errx(1, "%s failed (%s)", desc, argv[0]);
}

void a2251_run_e2fsck_ro(const char *img_path)
{
    char e2fsck_bin[PATH_MAX];
    a2251_find_tool("e2fsck", e2fsck_bin, sizeof(e2fsck_bin));
    char *argv[] = { e2fsck_bin, "-f", "-n", (char *)img_path, NULL };
    a2251_run_cmd(argv, "e2fsck -fn", false);
}

void a2251_format_ext4(const char *img_path, uint64_t size_bytes, uint64_t inode_count, bool no_journal)
{
    struct stat st;
    if (lstat(img_path, &st) < 0) {
        if (errno != ENOENT)
            err(1, "lstat %s", img_path);
        if (size_bytes == 0 || (size_bytes % A2251_BLOCK_SIZE) != 0)
            errx(1, "size_bytes must be a positive multiple of 4096 when creating %s", img_path);
        int fd = open(img_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
        if (fd < 0)
            err(1, "create %s", img_path);
        if (ftruncate(fd, (off_t)size_bytes) < 0)
            err(1, "ftruncate %s", img_path);
        close(fd);
    } else if (S_ISREG(st.st_mode)) {
        if (size_bytes > 0) {
            if ((size_bytes % A2251_BLOCK_SIZE) != 0)
                errx(1, "size_bytes must be a multiple of 4096");
            int fd = open(img_path, O_RDWR | O_TRUNC);
            if (fd < 0)
                err(1, "open %s", img_path);
            if (ftruncate(fd, (off_t)size_bytes) < 0)
                err(1, "ftruncate %s", img_path);
            close(fd);
        }
    } else if (!S_ISBLK(st.st_mode) && !S_ISCHR(st.st_mode)) {
        errx(1, "%s is neither a regular file nor a device node", img_path);
    }

    char mke2fs_bin[PATH_MAX];
    a2251_find_tool("mke2fs", mke2fs_bin, sizeof(mke2fs_bin));
    char inodes_buf[32];
    snprintf(inodes_buf, sizeof(inodes_buf), "%llu", (unsigned long long)inode_count);

    if (no_journal) {
        char *argv[] = {
            mke2fs_bin, "-q", "-F", "-t", "ext4",
            "-b", "4096", "-m", "0", "-O", "^has_journal",
            "-N", inodes_buf, (char *)img_path, NULL
        };
        a2251_run_cmd(argv, "mke2fs (^has_journal)", false);
    } else {
        char *argv[] = {
            mke2fs_bin, "-q", "-F", "-t", "ext4",
            "-b", "4096", "-m", "0",
            "-N", inodes_buf, (char *)img_path, NULL
        };
        a2251_run_cmd(argv, "mke2fs", false);
    }
}

void a2251_apply_casefold(const char *img_path)
{
    char casefold_bin[PATH_MAX];
    char tune2fs_bin[PATH_MAX];
    char e2fsck_bin[PATH_MAX];
    a2251_find_tool("ext4-casefold", casefold_bin, sizeof(casefold_bin));
    a2251_find_tool("tune2fs", tune2fs_bin, sizeof(tune2fs_bin));
    a2251_find_tool("e2fsck", e2fsck_bin, sizeof(e2fsck_bin));

    char before[256], marked[256], verified[256];
    char *audit_argv[] = { casefold_bin, "audit", (char *)img_path, NULL };
    run_capture_line(audit_argv, "ext4-casefold audit", before, sizeof(before));
    if (strncmp(before, "directories=", 12) != 0)
        errx(1, "unexpected ext4-casefold audit output: %s", before);

    char *tune_argv[] = { tune2fs_bin, "-O", "casefold", (char *)img_path, NULL };
    a2251_run_cmd(tune_argv, "tune2fs -O casefold", false);

    char *mark_argv[] = { casefold_bin, "mark", (char *)img_path, NULL };
    run_capture_line(mark_argv, "ext4-casefold mark", marked, sizeof(marked));
    if (strcmp(before, marked) != 0)
        errx(1, "directory inventory changed during ext4-casefold mark");

    char *reindex_argv[] = { e2fsck_bin, "-fpD", (char *)img_path, NULL };
    a2251_run_cmd(reindex_argv, "e2fsck -fpD", true);

    a2251_run_e2fsck_ro(img_path);

    char *verify_argv[] = { casefold_bin, "verify", (char *)img_path, NULL };
    run_capture_line(verify_argv, "ext4-casefold verify", verified, sizeof(verified));
    if (strcmp(before, verified) != 0)
        errx(1, "directory inventory changed after e2fsck -fpD reindex");
}

void a2251_meta_init(struct darwin_meta *m, uint16_t mode, uint32_t uid, uint32_t gid, uint32_t bsd_flags)
{
    memset(m, 0, sizeof(*m));
    m->mode = mode & 07777U;
    m->uid = uid;
    m->gid = gid;
    m->bsd_flags = bsd_flags & ~DARWIN_UF_COMPRESSED;
}

void a2251_meta_free(struct darwin_meta *m)
{
    for (size_t i = 0; i < m->xattr_count; ++i) {
        free(m->xattrs[i].name);
        free(m->xattrs[i].value);
    }
    free(m->xattrs);
    memset(m, 0, sizeof(*m));
}

bool a2251_valid_xattr_chars(const char *name)
{
    if (!name || !name[0])
        return false;
    for (const char *p = name; *p; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '.' || c == '-'))
            return false;
    }
    return true;
}

void a2251_meta_add_xattr(struct darwin_meta *m, const char *ext4_name, const void *val, size_t len)
{
    if (!a2251_valid_xattr_chars(ext4_name))
        return;
    for (size_t i = 0; i < m->xattr_count; ++i) {
        if (strcmp(m->xattrs[i].name, ext4_name) == 0) {
            free(m->xattrs[i].value);
            m->xattrs[i].value = len ? malloc(len) : NULL;
            if (len && !m->xattrs[i].value)
                err(1, "malloc xattr");
            if (len)
                memcpy(m->xattrs[i].value, val, len);
            m->xattrs[i].value_len = len;
            return;
        }
    }
    struct darwin_xattr *next = realloc(m->xattrs, (m->xattr_count + 1) * sizeof(*next));
    if (!next)
        err(1, "realloc xattrs");
    m->xattrs = next;
    m->xattrs[m->xattr_count].name = strdup(ext4_name);
    if (!m->xattrs[m->xattr_count].name)
        err(1, "strdup xattr name");
    m->xattrs[m->xattr_count].value = len ? malloc(len) : NULL;
    if (len && !m->xattrs[m->xattr_count].value)
        err(1, "malloc xattr value");
    if (len)
        memcpy(m->xattrs[m->xattr_count].value, val, len);
    m->xattrs[m->xattr_count].value_len = len;
    m->xattr_count++;
}

static ssize_t portable_llistxattr(const char *path, char *buf, size_t size)
{
#ifdef __APPLE__
    return listxattr(path, buf, size, XATTR_NOFOLLOW);
#else
    return llistxattr(path, buf, size);
#endif
}

static ssize_t portable_lgetxattr(const char *path, const char *name, void *val, size_t size)
{
#ifdef __APPLE__
    return getxattr(path, name, val, size, 0, XATTR_NOFOLLOW);
#else
    return lgetxattr(path, name, val, size);
#endif
}

void a2251_read_host_meta(const char *host_path, const struct stat *st, struct darwin_meta *out)
{
    uint32_t raw_flags = 0;
#ifdef __APPLE__
    raw_flags = (uint32_t)st->st_flags;
#endif
    bool was_compressed = (raw_flags & DARWIN_UF_COMPRESSED) != 0;
    a2251_meta_init(out, (uint16_t)(st->st_mode & 07777U), st->st_uid, st->st_gid, raw_flags);

#ifdef __APPLE__
    out->mtime_sec = st->st_mtimespec.tv_sec;
    out->mtime_nsec = (uint32_t)st->st_mtimespec.tv_nsec;
    out->atime_sec = st->st_atimespec.tv_sec;
    out->atime_nsec = (uint32_t)st->st_atimespec.tv_nsec;
    out->ctime_sec = st->st_ctimespec.tv_sec;
    out->ctime_nsec = (uint32_t)st->st_ctimespec.tv_nsec;
    out->crtime_sec = st->st_birthtimespec.tv_sec;
    out->crtime_nsec = (uint32_t)st->st_birthtimespec.tv_nsec;
#else
    out->mtime_sec = st->st_mtim.tv_sec;
    out->mtime_nsec = (uint32_t)st->st_mtim.tv_nsec;
    out->atime_sec = st->st_atim.tv_sec;
    out->atime_nsec = (uint32_t)st->st_atim.tv_nsec;
    out->ctime_sec = st->st_ctim.tv_sec;
    out->ctime_nsec = (uint32_t)st->st_ctim.tv_nsec;
    out->crtime_sec = st->st_mtim.tv_sec;
    out->crtime_nsec = (uint32_t)st->st_mtim.tv_nsec;
    struct statx stx;
    if (statx(AT_FDCWD, host_path, AT_SYMLINK_NOFOLLOW, STATX_BTIME, &stx) == 0 &&
        (stx.stx_mask & STATX_BTIME)) {
        out->crtime_sec = stx.stx_btime.tv_sec;
        out->crtime_nsec = stx.stx_btime.tv_nsec;
    }
#endif

    ssize_t list_sz = portable_llistxattr(host_path, NULL, 0);
    if (list_sz <= 0)
        return;
    char *names = malloc((size_t)list_sz + 1);
    if (!names)
        err(1, "malloc xattr list");
    list_sz = portable_llistxattr(host_path, names, (size_t)list_sz);
    if (list_sz <= 0) {
        free(names);
        return;
    }

    /* First pass on Linux test hosts: check user.darwin.bsd_flags for mock UF_COMPRESSED */
#ifndef __APPLE__
    for (ssize_t off = 0; off < list_sz; off += (ssize_t)strlen(names + off) + 1) {
        const char *xname = names + off;
        if (strcmp(xname, "user.darwin.bsd_flags") == 0 ||
            strcmp(xname, "trusted.darwin.bsd_flags") == 0) {
            uint8_t fbuf[4];
            if (portable_lgetxattr(host_path, xname, fbuf, sizeof(fbuf)) == 4) {
                raw_flags = (uint32_t)fbuf[0] | ((uint32_t)fbuf[1] << 8) |
                            ((uint32_t)fbuf[2] << 16) | ((uint32_t)fbuf[3] << 24);
                was_compressed = (raw_flags & DARWIN_UF_COMPRESSED) != 0;
                out->bsd_flags = raw_flags & ~DARWIN_UF_COMPRESSED;
            }
        }
    }
#endif

    for (ssize_t off = 0; off < list_sz; off += (ssize_t)strlen(names + off) + 1) {
        const char *raw_name = names + off;
        const char *darwin_name = raw_name;
#ifndef __APPLE__
        if (strcmp(raw_name, "user.darwin.bsd_flags") == 0 ||
            strcmp(raw_name, "trusted.darwin.bsd_flags") == 0)
            continue;
        if (strncmp(raw_name, "user.", 5) == 0)
            darwin_name = raw_name + 5;
        else if (strncmp(raw_name, "trusted.darwin.", 15) == 0)
            darwin_name = raw_name + 15;
        else
            continue;
#endif
        if (strcmp(darwin_name, "com.apple.decmpfs") == 0)
            continue;
        if (was_compressed && strcmp(darwin_name, "com.apple.ResourceFork") == 0)
            continue;
        if (!a2251_valid_xattr_chars(darwin_name))
            continue;

        ssize_t val_sz = portable_lgetxattr(host_path, raw_name, NULL, 0);
        if (val_sz < 0)
            continue;
        uint8_t *val = val_sz > 0 ? malloc((size_t)val_sz) : NULL;
        if (val_sz > 0 && !val)
            err(1, "malloc xattr val");
        if (val_sz > 0) {
            ssize_t got = portable_lgetxattr(host_path, raw_name, val, (size_t)val_sz);
            if (got < 0) {
                free(val);
                continue;
            }
            val_sz = got;
        }
        char full_name[512];
        snprintf(full_name, sizeof(full_name), "trusted.darwin.%s", darwin_name);
        a2251_meta_add_xattr(out, full_name, val, (size_t)val_sz);
        free(val);
    }
    free(names);
}

void a2251_check_ext2(errcode_t e, const char *op)
{
    if (e)
        errx(1, "%s: %s", op, error_message(e));
}

ext2_filsys a2251_open_ext4_rw(const char *img_path)
{
    initialize_ext2_error_table();
    ext2_filsys fs = NULL;
    a2251_check_ext2(ext2fs_open(img_path, EXT2_FLAG_RW | EXT2_FLAG_64BITS | EXT2_FLAG_EXCLUSIVE,
                                 0, 0, unix_io_manager, &fs),
                     "ext2fs_open");
    a2251_check_ext2(ext2fs_read_inode_bitmap(fs), "ext2fs_read_inode_bitmap");
    a2251_check_ext2(ext2fs_read_block_bitmap(fs), "ext2fs_read_block_bitmap");
    return fs;
}

void a2251_close_ext4(ext2_filsys fs)
{
    a2251_check_ext2(ext2fs_close(fs), "ext2fs_close");
}

static int release_block_cb(ext2_filsys fs, blk64_t *blocknr, e2_blkcnt_t blockcnt,
                            blk64_t ref_block, int ref_offset, void *priv)
{
    (void)blockcnt;
    (void)ref_block;
    (void)ref_offset;
    (void)priv;
    if (*blocknr) {
        ext2fs_block_alloc_stats2(fs, *blocknr, -1);
        *blocknr = 0;
        return BLOCK_CHANGED;
    }
    return 0;
}

void a2251_remove_lost_and_found(ext2_filsys fs)
{
    ext2_ino_t lf_ino = 0;
    errcode_t e = ext2fs_lookup(fs, EXT2_ROOT_INO, "lost+found", 10, NULL, &lf_ino);
    if (e == EXT2_ET_FILE_NOT_FOUND || !lf_ino)
        return;
    a2251_check_ext2(e, "lookup lost+found");

    a2251_check_ext2(ext2fs_block_iterate3(fs, lf_ino, BLOCK_FLAG_DEPTH_TRAVERSE,
                                           NULL, release_block_cb, NULL),
                     "free lost+found blocks");
    a2251_check_ext2(ext2fs_unlink(fs, EXT2_ROOT_INO, "lost+found", lf_ino, 0),
                     "unlink lost+found");

    struct ext2_inode inode;
    a2251_check_ext2(ext2fs_read_inode(fs, lf_ino, &inode), "read lost+found inode");
    memset(&inode, 0, sizeof(inode));
    inode.i_dtime = (uint32_t)time(NULL);
    a2251_check_ext2(ext2fs_write_inode(fs, lf_ino, &inode), "clear lost+found inode");
    ext2fs_inode_alloc_stats2(fs, lf_ino, -1, 1);

    struct ext2_inode root_ino;
    a2251_check_ext2(ext2fs_read_inode(fs, EXT2_ROOT_INO, &root_ino), "read root inode");
    if (root_ino.i_links_count > 2)
        root_ino.i_links_count--;
    a2251_check_ext2(ext2fs_write_inode(fs, EXT2_ROOT_INO, &root_ino), "write root inode");
}

void a2251_hl_free(struct hardlink_map *hl)
{
    free(hl->entries);
    memset(hl, 0, sizeof(*hl));
}

ext2_ino_t a2251_hl_lookup(const struct hardlink_map *hl, dev_t dev, ino_t ino)
{
    for (size_t i = 0; i < hl->count; ++i) {
        if (hl->entries[i].dev == dev && hl->entries[i].ino == ino)
            return hl->entries[i].ext2_ino;
    }
    return 0;
}

void a2251_hl_insert(struct hardlink_map *hl, dev_t dev, ino_t ino, ext2_ino_t ext2_ino)
{
    if (hl->count == hl->cap) {
        size_t ncap = hl->cap ? hl->cap * 2 : 1024;
        struct hardlink_entry *next = realloc(hl->entries, ncap * sizeof(*next));
        if (!next)
            err(1, "realloc hardlink_map");
        hl->entries = next;
        hl->cap = ncap;
    }
    hl->entries[hl->count].dev = dev;
    hl->entries[hl->count].ino = ino;
    hl->entries[hl->count].ext2_ino = ext2_ino;
    hl->count++;
}

static void encode_ext4_time(int64_t sec, uint32_t nsec, uint32_t *lo, uint32_t *extra)
{
    if (sec < 0)
        sec = 0;
    if (sec > 0x3ffffffffLL)
        sec = 0x3ffffffffLL;
    if (nsec >= 1000000000U)
        nsec = 999999999U;
    *lo = (uint32_t)((uint64_t)sec & 0xffffffffULL);
    *extra = (nsec << 2) | (uint32_t)(((uint64_t)sec >> 32) & 0x3ULL);
}

void a2251_apply_inode_meta(ext2_filsys fs, ext2_ino_t ino, const struct darwin_meta *meta)
{
    struct ext2_inode_large large;
    memset(&large, 0, sizeof(large));
    a2251_check_ext2(ext2fs_read_inode_full(fs, ino, (struct ext2_inode *)&large, sizeof(large)),
                     "ext2fs_read_inode_full");

    large.i_mode = (uint16_t)((large.i_mode & LINUX_S_IFMT) | (meta->mode & 07777U));
    large.i_uid = (uint16_t)(meta->uid & 0xffffU);
    large.osd2.linux2.l_i_uid_high = (uint16_t)((meta->uid >> 16) & 0xffffU);
    large.i_gid = (uint16_t)(meta->gid & 0xffffU);
    large.osd2.linux2.l_i_gid_high = (uint16_t)((meta->gid >> 16) & 0xffffU);

    bool is_large = EXT2_INODE_SIZE(fs->super) > EXT2_GOOD_OLD_INODE_SIZE;
    if (is_large && large.i_extra_isize == 0)
        large.i_extra_isize = 32;

    uint32_t m_extra = 0, a_extra = 0, c_extra = 0, cr_extra = 0;
    encode_ext4_time(meta->mtime_sec, meta->mtime_nsec, &large.i_mtime, &m_extra);
    encode_ext4_time(meta->atime_sec, meta->atime_nsec, &large.i_atime, &a_extra);
    encode_ext4_time(meta->ctime_sec, meta->ctime_nsec, &large.i_ctime, &c_extra);
    if (is_large) {
        large.i_mtime_extra = m_extra;
        large.i_atime_extra = a_extra;
        large.i_ctime_extra = c_extra;
        encode_ext4_time(meta->crtime_sec, meta->crtime_nsec, &large.i_crtime, &cr_extra);
        large.i_crtime_extra = cr_extra;
    }

    a2251_check_ext2(ext2fs_write_inode_full(fs, ino, (struct ext2_inode *)&large, sizeof(large)),
                     "ext2fs_write_inode_full");

    uint32_t clean_flags = meta->bsd_flags & ~DARWIN_UF_COMPRESSED;
    if (clean_flags == 0 && meta->xattr_count == 0)
        return;

    struct ext2_xattr_handle *xh = NULL;
    a2251_check_ext2(ext2fs_xattrs_open(fs, ino, &xh), "ext2fs_xattrs_open");
    a2251_check_ext2(ext2fs_xattrs_read(xh), "ext2fs_xattrs_read");

    if (clean_flags != 0) {
        uint8_t le[4] = {
            (uint8_t)(clean_flags & 0xffU),
            (uint8_t)((clean_flags >> 8) & 0xffU),
            (uint8_t)((clean_flags >> 16) & 0xffU),
            (uint8_t)((clean_flags >> 24) & 0xffU),
        };
        a2251_check_ext2(ext2fs_xattr_set(xh, "trusted.darwin.bsd_flags", le, 4),
                         "ext2fs_xattr_set bsd_flags");
    }
    for (size_t i = 0; i < meta->xattr_count; ++i) {
        a2251_check_ext2(ext2fs_xattr_set(xh, meta->xattrs[i].name,
                                          meta->xattrs[i].value ? (const void *)meta->xattrs[i].value : "",
                                          meta->xattrs[i].value_len),
                         "ext2fs_xattr_set");
    }
    a2251_check_ext2(ext2fs_xattrs_close(&xh), "ext2fs_xattrs_close");
}

static void link_into_dir(ext2_filsys fs, ext2_ino_t parent, const char *name,
                          ext2_ino_t child, int ft)
{
    errcode_t e = ext2fs_link(fs, parent, name, child, ft);
    if (e == EXT2_ET_DIR_NO_SPACE) {
        a2251_check_ext2(ext2fs_expand_dir(fs, parent), "ext2fs_expand_dir");
        e = ext2fs_link(fs, parent, name, child, ft);
    }
    a2251_check_ext2(e, "ext2fs_link");
}

ext2_ino_t a2251_ensure_dir(ext2_filsys fs, ext2_ino_t parent, const char *name,
                            const struct darwin_meta *meta, bool *created)
{
    ext2_ino_t ino = 0;
    errcode_t e = ext2fs_lookup(fs, parent, name, (int)strlen(name), NULL, &ino);
    if (e == 0 && ino != 0) {
        struct ext2_inode existing;
        a2251_check_ext2(ext2fs_read_inode(fs, ino, &existing), "read existing dir");
        if (!LINUX_S_ISDIR(existing.i_mode))
            errx(1, "expected directory at %s in parent %u, found mode 0%o", name, parent, existing.i_mode);
        if (created)
            *created = false;
        if (meta)
            a2251_apply_inode_meta(fs, ino, meta);
        return ino;
    }
    if (e != EXT2_ET_FILE_NOT_FOUND)
        a2251_check_ext2(e, "ext2fs_lookup dir");

    e = ext2fs_mkdir(fs, parent, 0, name);
    if (e == EXT2_ET_DIR_NO_SPACE) {
        a2251_check_ext2(ext2fs_expand_dir(fs, parent), "ext2fs_expand_dir mkdir");
        e = ext2fs_mkdir(fs, parent, 0, name);
    }
    a2251_check_ext2(e, "ext2fs_mkdir");

    a2251_check_ext2(ext2fs_lookup(fs, parent, name, (int)strlen(name), NULL, &ino),
                     "lookup newly created dir");
    if (created)
        *created = true;
    if (meta) {
        a2251_apply_inode_meta(fs, ino, meta);
    } else {
        struct darwin_meta def;
        a2251_meta_init(&def, 0755, 0, 0, 0);
        a2251_apply_inode_meta(fs, ino, &def);
    }
    return ino;
}

ext2_ino_t a2251_ensure_dir_path(ext2_filsys fs, const char *rel_path, const struct darwin_meta *leaf_meta)
{
    while (*rel_path == '/')
        rel_path++;
    if (!*rel_path || strcmp(rel_path, ".") == 0) {
        if (leaf_meta)
            a2251_apply_inode_meta(fs, EXT2_ROOT_INO, leaf_meta);
        return EXT2_ROOT_INO;
    }
    char *copy = strdup(rel_path);
    if (!copy)
        err(1, "strdup");
    ext2_ino_t cur = EXT2_ROOT_INO;
    char *p = copy;
    while (*p) {
        char *slash = strchr(p, '/');
        bool is_leaf = (slash == NULL);
        if (slash)
            *slash = '\0';
        if (*p)
            cur = a2251_ensure_dir(fs, cur, p, is_leaf ? leaf_meta : NULL, NULL);
        if (!slash)
            break;
        p = slash + 1;
        while (*p == '/')
            p++;
    }
    free(copy);
    return cur;
}

ext2_ino_t a2251_create_symlink(ext2_filsys fs, ext2_ino_t parent, const char *name,
                                const char *target, const struct darwin_meta *meta)
{
    ext2_ino_t existing = 0;
    if (ext2fs_lookup(fs, parent, name, (int)strlen(name), NULL, &existing) == 0 && existing != 0)
        errx(1, "symlink destination %s already exists in parent %u", name, parent);

    errcode_t e = ext2fs_symlink(fs, parent, 0, name, target);
    if (e == EXT2_ET_DIR_NO_SPACE) {
        a2251_check_ext2(ext2fs_expand_dir(fs, parent), "ext2fs_expand_dir symlink");
        e = ext2fs_symlink(fs, parent, 0, name, target);
    }
    a2251_check_ext2(e, "ext2fs_symlink");

    ext2_ino_t ino = 0;
    a2251_check_ext2(ext2fs_lookup(fs, parent, name, (int)strlen(name), NULL, &ino),
                     "lookup newly created symlink");
    if (meta) {
        a2251_apply_inode_meta(fs, ino, meta);
    } else {
        struct darwin_meta def;
        a2251_meta_init(&def, 0755, 0, 0, 0);
        a2251_apply_inode_meta(fs, ino, &def);
    }
    return ino;
}

void a2251_add_hardlink(ext2_filsys fs, ext2_ino_t parent, const char *name, ext2_ino_t target_ino)
{
    struct ext2_inode inode;
    a2251_check_ext2(ext2fs_read_inode(fs, target_ino, &inode), "read hardlink target");
    int ft = LINUX_S_ISREG(inode.i_mode) ? EXT2_FT_REG_FILE : EXT2_FT_UNKNOWN;
    link_into_dir(fs, parent, name, target_ino, ft);
    inode.i_links_count++;
    a2251_check_ext2(ext2fs_write_inode(fs, target_ino, &inode), "increment hardlink count");
}

static ext2_ino_t alloc_reg_inode(ext2_filsys fs, ext2_ino_t parent, const char *name, uint16_t perm)
{
    ext2_ino_t existing = 0;
    if (ext2fs_lookup(fs, parent, name, (int)strlen(name), NULL, &existing) == 0 && existing != 0)
        errx(1, "regular file %s already exists in parent %u", name, parent);

    ext2_ino_t ino = 0;
    a2251_check_ext2(ext2fs_new_inode(fs, parent, LINUX_S_IFREG | (perm & 07777U), 0, &ino),
                     "ext2fs_new_inode");
    link_into_dir(fs, parent, name, ino, EXT2_FT_REG_FILE);
    ext2fs_inode_alloc_stats2(fs, ino, +1, 0);

    struct ext2_inode inode;
    memset(&inode, 0, sizeof(inode));
    inode.i_mode = LINUX_S_IFREG | (perm & 07777U);
    inode.i_links_count = 1;
    if (ext2fs_has_feature_extents(fs->super)) {
        ext2_extent_handle_t eh = NULL;
        inode.i_flags &= ~EXT4_EXTENTS_FL;
        a2251_check_ext2(ext2fs_extent_open2(fs, ino, &inode, &eh), "ext2fs_extent_open2");
        ext2fs_extent_free(eh);
    }
    a2251_check_ext2(ext2fs_write_new_inode(fs, ino, &inode), "ext2fs_write_new_inode");
    return ino;
}

static bool block_is_zero(const uint8_t *p, size_t len)
{
    for (size_t i = 0; i < len; ++i) {
        if (p[i] != 0)
            return false;
    }
    return true;
}

ext2_ino_t a2251_write_file_from_fd(ext2_filsys fs, ext2_ino_t parent, const char *name,
                                    int fd, const struct darwin_meta *meta)
{
    uint16_t perm = meta ? meta->mode : 0644U;
    ext2_ino_t ino = alloc_reg_inode(fs, parent, name, perm);

    ext2_file_t e2f = NULL;
    a2251_check_ext2(ext2fs_file_open(fs, ino, EXT2_FILE_WRITE, &e2f), "ext2fs_file_open");

    const size_t buf_sz = 256U * 1024U;
    uint8_t *buf = malloc(buf_sz);
    if (!buf)
        err(1, "malloc copy buffer");

    uint64_t logical_off = 0;
    for (;;) {
        ssize_t got = read(fd, buf, buf_sz);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            err(1, "read source file %s", name);
        }
        if (got == 0)
            break;

        size_t pos = 0;
        while (pos < (size_t)got) {
            size_t chunk = fs->blocksize;
            if (chunk > (size_t)got - pos)
                chunk = (size_t)got - pos;
            if (chunk == (size_t)fs->blocksize && block_is_zero(buf + pos, chunk)) {
                pos += chunk;
                logical_off += chunk;
                continue;
            }
            a2251_check_ext2(ext2fs_file_llseek(e2f, logical_off, EXT2_SEEK_SET, NULL),
                             "ext2fs_file_llseek");
            size_t rem = chunk;
            const uint8_t *ptr = buf + pos;
            while (rem > 0) {
                unsigned int written = 0;
                a2251_check_ext2(ext2fs_file_write(e2f, ptr, (unsigned int)rem, &written),
                                 "ext2fs_file_write");
                if (written == 0)
                    errx(1, "short ext2fs_file_write on %s", name);
                ptr += written;
                rem -= written;
            }
            pos += chunk;
            logical_off += chunk;
        }
    }
    free(buf);

    a2251_check_ext2(ext2fs_file_set_size2(e2f, (ext2_off64_t)logical_off), "ext2fs_file_set_size2");
    a2251_check_ext2(ext2fs_file_close(e2f), "ext2fs_file_close");

    if (meta)
        a2251_apply_inode_meta(fs, ino, meta);
    return ino;
}

ext2_ino_t a2251_write_file_from_buf(ext2_filsys fs, ext2_ino_t parent, const char *name,
                                     const void *buf, size_t len, const struct darwin_meta *meta)
{
    uint16_t perm = meta ? meta->mode : 0644U;
    ext2_ino_t ino = alloc_reg_inode(fs, parent, name, perm);

    if (len > 0) {
        ext2_file_t e2f = NULL;
        a2251_check_ext2(ext2fs_file_open(fs, ino, EXT2_FILE_WRITE, &e2f), "ext2fs_file_open");
        const uint8_t *ptr = (const uint8_t *)buf;
        size_t rem = len;
        while (rem > 0) {
            unsigned int chunk = rem > 65536U ? 65536U : (unsigned int)rem;
            unsigned int written = 0;
            a2251_check_ext2(ext2fs_file_write(e2f, ptr, chunk, &written), "ext2fs_file_write");
            if (written == 0)
                errx(1, "short ext2fs_file_write on %s", name);
            ptr += written;
            rem -= written;
        }
        a2251_check_ext2(ext2fs_file_set_size2(e2f, (ext2_off64_t)len), "ext2fs_file_set_size2");
        a2251_check_ext2(ext2fs_file_close(e2f), "ext2fs_file_close");
    }

    if (meta)
        a2251_apply_inode_meta(fs, ino, meta);
    return ino;
}

bool a2251_lookup_path(ext2_filsys fs, const char *rel_path, ext2_ino_t *out_ino, uint16_t *out_mode)
{
    while (*rel_path == '/')
        rel_path++;
    ext2_ino_t cur = EXT2_ROOT_INO;
    if (*rel_path && strcmp(rel_path, ".") != 0) {
        errcode_t e = ext2fs_namei(fs, EXT2_ROOT_INO, EXT2_ROOT_INO, rel_path, &cur);
        if (e != 0 || cur == 0)
            return false;
    }
    struct ext2_inode inode;
    a2251_check_ext2(ext2fs_read_inode(fs, cur, &inode), "read looked-up inode");
    if (out_ino)
        *out_ino = cur;
    if (out_mode)
        *out_mode = inode.i_mode;
    return true;
}

char *a2251_read_symlink_target(ext2_filsys fs, ext2_ino_t ino)
{
    struct ext2_inode inode;
    a2251_check_ext2(ext2fs_read_inode(fs, ino, &inode), "read symlink inode");
    if (!LINUX_S_ISLNK(inode.i_mode))
        errx(1, "inode %u is not a symlink", ino);
    uint64_t sz = EXT2_I_SIZE(&inode);
    if (sz == 0 || sz > PATH_MAX)
        errx(1, "invalid symlink length %llu on inode %u", (unsigned long long)sz, ino);

    char *out = malloc((size_t)sz + 1);
    if (!out)
        err(1, "malloc symlink target");

    if (ext2fs_is_fast_symlink(&inode)) {
        memcpy(out, inode.i_block, (size_t)sz);
        out[sz] = '\0';
        return out;
    }

    ext2_file_t e2f = NULL;
    a2251_check_ext2(ext2fs_file_open(fs, ino, 0, &e2f), "open slow symlink");
    unsigned int got = 0;
    a2251_check_ext2(ext2fs_file_read(e2f, out, (unsigned int)sz, &got), "read slow symlink");
    a2251_check_ext2(ext2fs_file_close(e2f), "close slow symlink");
    if (got != (unsigned int)sz)
        errx(1, "short read on slow symlink inode %u", ino);
    out[sz] = '\0';
    return out;
}
