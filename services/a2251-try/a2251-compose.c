// SPDX-License-Identifier: MIT
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "a2251-prep.h"

#define GiB_BYTES (1024ULL * 1024ULL * 1024ULL)
#define MiB_BYTES (1024ULL * 1024ULL)

static int cmp_str_p(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* Normalize a POSIX path without leading slash ("" represents root).
 * Rejects any path that traverses above root ("..").
 */
static void normalize_rel_path(const char *in, char *out, size_t out_sz)
{
    char *copy = strdup(in);
    if (!copy)
        err(1, "strdup");
    const char *segs[128];
    size_t nseg = 0;

    char *save = NULL;
    for (char *tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0 || tok[0] == '\0')
            continue;
        if (strcmp(tok, "..") == 0) {
            if (nseg == 0)
                errx(1, "path escapes root: %s", in);
            nseg--;
            continue;
        }
        if (nseg >= 128)
            errx(1, "path depth overflow: %s", in);
        segs[nseg++] = tok;
    }

    size_t pos = 0;
    out[0] = '\0';
    for (size_t i = 0; i < nseg; ++i) {
        if (i > 0) {
            if (pos + 1 >= out_sz)
                errx(1, "normalized path too long: %s", in);
            out[pos++] = '/';
        }
        size_t slen = strlen(segs[i]);
        if (pos + slen >= out_sz)
            errx(1, "normalized path too long: %s", in);
        memcpy(out + pos, segs[i], slen);
        pos += slen;
    }
    out[pos] = '\0';
    free(copy);
}

static void split_parent_base(const char *rel_path, char *parent_out, size_t parent_sz,
                              const char **base_out)
{
    const char *slash = strrchr(rel_path, '/');
    if (!slash) {
        parent_out[0] = '\0';
        *base_out = rel_path;
    } else {
        size_t plen = (size_t)(slash - rel_path);
        if (plen >= parent_sz)
            errx(1, "parent path overflow: %s", rel_path);
        memcpy(parent_out, rel_path, plen);
        parent_out[plen] = '\0';
        *base_out = slash + 1;
    }
}

static void load_firmlinks_table(const char *root_dir, dev_t root_dev,
                                 struct firmlink_pair **out_pairs, size_t *out_cnt)
{
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/usr/share/firmlinks",
             strcmp(root_dir, "/") == 0 ? "" : root_dir);

    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        err(1, "open %s", path);
    struct stat st;
    if (fstat(fd, &st) < 0)
        err(1, "fstat %s", path);
    if (st.st_dev != root_dev || !S_ISREG(st.st_mode))
        errx(1, "%s must be a regular file on the root filesystem", path);
    if (st.st_size <= 0 || st.st_size > 65536)
        errx(1, "unexpected size on %s", path);

    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf)
        err(1, "malloc firmlinks");
    ssize_t got = read(fd, buf, (size_t)st.st_size);
    if (got != st.st_size)
        err(1, "read %s", path);
    buf[got] = '\0';
    close(fd);

    struct firmlink_pair *pairs = NULL;
    size_t cnt = 0;

    char *save_line = NULL;
    for (char *line = strtok_r(buf, "\r\n", &save_line); line; line = strtok_r(NULL, "\r\n", &save_line)) {
        while (*line && isspace((unsigned char)*line))
            line++;
        if (!*line || *line == '#')
            continue;
        char *save_col = NULL;
        char *col1 = strtok_r(line, " \t", &save_col);
        char *col2 = strtok_r(NULL, " \t", &save_col);
        char *col3 = strtok_r(NULL, " \t", &save_col);
        if (!col1 || !col2 || col3 || col1[0] != '/' || col2[0] == '/')
            errx(1, "invalid /usr/share/firmlinks entry");

        char norm_src[PATH_MAX], norm_dst[PATH_MAX];
        normalize_rel_path(col1 + 1, norm_src, sizeof(norm_src));
        normalize_rel_path(col2, norm_dst, sizeof(norm_dst));
        if (!norm_src[0] || !norm_dst[0])
            errx(1, "root firmlink is invalid");

        for (size_t i = 0; i < cnt; ++i) {
            if (strcmp(pairs[i].source, norm_src) == 0)
                errx(1, "duplicate firmlink source: %s", norm_src);
        }

        struct firmlink_pair *next = realloc(pairs, (cnt + 1) * sizeof(*next));
        if (!next)
            err(1, "realloc firmlinks");
        pairs = next;
        pairs[cnt].source = strdup(norm_src);
        pairs[cnt].target = strdup(norm_dst);
        if (!pairs[cnt].source || !pairs[cnt].target)
            err(1, "strdup firmlink");
        cnt++;
    }
    free(buf);

    if (cnt != A2251_FIRMLINK_COUNT)
        errx(1, "expected %u firmlinks in /usr/share/firmlinks, found %zu",
             A2251_FIRMLINK_COUNT, cnt);

    for (size_t i = 0; i < cnt; ++i) {
        size_t len_i = strlen(pairs[i].source);
        for (size_t j = 0; j < cnt; ++j) {
            if (i == j)
                continue;
            if (strncmp(pairs[j].source, pairs[i].source, len_i) == 0 &&
                pairs[j].source[len_i] == '/')
                errx(1, "overlapping firmlinks: %s and %s", pairs[i].source, pairs[j].source);
        }
    }

    *out_pairs = pairs;
    *out_cnt = cnt;
}

static void free_firmlinks(struct firmlink_pair *pairs, size_t cnt)
{
    for (size_t i = 0; i < cnt; ++i) {
        free(pairs[i].source);
        free(pairs[i].target);
    }
    free(pairs);
}

static bool is_firmlink_source(const char *rel_path, const struct firmlink_pair *pairs, size_t cnt)
{
    for (size_t i = 0; i < cnt; ++i) {
        if (strcmp(rel_path, pairs[i].source) == 0)
            return true;
    }
    return false;
}

static bool is_forced_empty_system_dir(const char *rel_path,
                                       const struct firmlink_pair *pairs, size_t cnt)
{
    if (strcmp(rel_path, "dev") == 0 ||
        strcmp(rel_path, "System/Volumes/Data") == 0 ||
        strcmp(rel_path, "System/Volumes/Preboot") == 0)
        return true;
    return is_firmlink_source(rel_path, pairs, cnt);
}

struct prescan_stats {
    uint64_t logical_bytes;
    uint64_t entry_count;
    struct hardlink_map seen;
};

static void prescan_dir(const char *host_dir, const char *rel_dir, dev_t allowed_dev,
                        const struct firmlink_pair *firmlinks, size_t firmlink_cnt,
                        bool system_mode, struct prescan_stats *stats)
{
    DIR *dp = opendir(host_dir);
    if (!dp)
        err(1, "opendir %s", host_dir);

    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (!rel_dir[0] && strcmp(de->d_name, "lost+found") == 0)
            continue;

        char child_rel[PATH_MAX];
        if (rel_dir[0])
            snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, de->d_name);
        else
            snprintf(child_rel, sizeof(child_rel), "%s", de->d_name);

        if (system_mode) {
            if (is_forced_empty_system_dir(child_rel, firmlinks, firmlink_cnt)) {
                stats->entry_count++;
                continue;
            }
            if (strcmp(child_rel, "System/Cryptexes/OS") == 0 ||
                strcmp(child_rel, "System/Cryptexes/App") == 0) {
                stats->entry_count++;
                continue;
            }
        }

        char child_host[PATH_MAX];
        snprintf(child_host, sizeof(child_host), "%s/%s",
                 strcmp(host_dir, "/") == 0 ? "" : host_dir, de->d_name);
        struct stat st;
        if (lstat(child_host, &st) < 0)
            err(1, "lstat %s", child_host);

        if (st.st_dev != allowed_dev) {
            if (system_mode && strncmp(child_rel, "System/Volumes/", 15) == 0 &&
                !strchr(child_rel + 15, '/') && S_ISDIR(st.st_mode))
                stats->entry_count++;
            continue;
        }

        stats->entry_count++;
        if (S_ISDIR(st.st_mode)) {
            prescan_dir(child_host, child_rel, allowed_dev, firmlinks, firmlink_cnt,
                        system_mode, stats);
        } else if (S_ISREG(st.st_mode)) {
            if (st.st_nlink > 1) {
                if (a2251_hl_lookup(&stats->seen, st.st_dev, st.st_ino) != 0)
                    continue;
                a2251_hl_insert(&stats->seen, st.st_dev, st.st_ino, 1);
            }
            uint64_t sz = st.st_size > 0 ? (uint64_t)st.st_size : 0ULL;
            stats->logical_bytes += (sz + A2251_BLOCK_SIZE - 1) & ~(uint64_t)(A2251_BLOCK_SIZE - 1);
        }
    }
    closedir(dp);
}

static const char *system_volumes_rootless_policy(const char *subname)
{
    if (strcmp(subname, "Preboot") == 0 || strcmp(subname, "xarts") == 0)
        return "early_boot_mount";
    if (strncmp(subname, "FieldService", 12) == 0)
        return "MobileStorageMounter";
    return "apfs_boot_mount";
}

static void populate_tree_recursive(ext2_filsys fs, ext2_ino_t parent_ino,
                                    const char *host_dir, const char *rel_dir,
                                    dev_t allowed_dev,
                                    const struct firmlink_pair *firmlinks, size_t firmlink_cnt,
                                    bool system_mode, struct hardlink_map *hl)
{
    DIR *dp = opendir(host_dir);
    if (!dp)
        err(1, "opendir %s", host_dir);

    char **names = NULL;
    size_t ncnt = 0, ncap = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (!rel_dir[0] && strcmp(de->d_name, "lost+found") == 0)
            continue;
        if (ncnt == ncap) {
            size_t nc = ncap ? ncap * 2 : 64;
            char **nn = realloc(names, nc * sizeof(*nn));
            if (!nn)
                err(1, "realloc dir names");
            names = nn;
            ncap = nc;
        }
        names[ncnt] = strdup(de->d_name);
        if (!names[ncnt])
            err(1, "strdup");
        ncnt++;
    }
    closedir(dp);
    if (ncnt > 1)
        qsort(names, ncnt, sizeof(*names), cmp_str_p);

    for (size_t i = 0; i < ncnt; ++i) {
        const char *name = names[i];
        char child_rel[PATH_MAX];
        if (rel_dir[0])
            snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_dir, name);
        else
            snprintf(child_rel, sizeof(child_rel), "%s", name);

        if (system_mode) {
            if (is_forced_empty_system_dir(child_rel, firmlinks, firmlink_cnt) ||
                strcmp(child_rel, "System/Cryptexes/OS") == 0 ||
                strcmp(child_rel, "System/Cryptexes/App") == 0) {
                free(names[i]);
                continue;
            }
        }

        char child_host[PATH_MAX];
        snprintf(child_host, sizeof(child_host), "%s/%s",
                 strcmp(host_dir, "/") == 0 ? "" : host_dir, name);
        struct stat st;
        if (lstat(child_host, &st) < 0)
            err(1, "lstat %s", child_host);

        if (st.st_dev != allowed_dev) {
            /* Direct mountpoints inside /System/Volumes (e.g. VM, Update) on live macOS
             * remain empty directories with their canonical rootless policy.
             */
            if (system_mode && strcmp(rel_dir, "System/Volumes") == 0 && S_ISDIR(st.st_mode)) {
                struct darwin_meta vm_meta;
                a2251_meta_init(&vm_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
                const char *pol = system_volumes_rootless_policy(name);
                a2251_meta_add_xattr(&vm_meta, "trusted.darwin.com.apple.rootless", pol, strlen(pol));
                a2251_ensure_dir(fs, parent_ino, name, &vm_meta, NULL);
                a2251_meta_free(&vm_meta);
            }
            free(names[i]);
            continue;
        }

        struct darwin_meta meta;
        a2251_read_host_meta(child_host, &st, &meta);

        if (S_ISDIR(st.st_mode)) {
            ext2_ino_t dir_ino = a2251_ensure_dir(fs, parent_ino, name, &meta, NULL);
            populate_tree_recursive(fs, dir_ino, child_host, child_rel, allowed_dev,
                                    firmlinks, firmlink_cnt, system_mode, hl);
        } else if (S_ISLNK(st.st_mode)) {
            char ltarget[PATH_MAX];
            ssize_t lsz = readlink(child_host, ltarget, sizeof(ltarget) - 1);
            if (lsz < 0)
                err(1, "readlink %s", child_host);
            ltarget[lsz] = '\0';
            a2251_create_symlink(fs, parent_ino, name, ltarget, &meta);
        } else if (S_ISREG(st.st_mode)) {
            ext2_ino_t prev_ino = (st.st_nlink > 1) ? a2251_hl_lookup(hl, st.st_dev, st.st_ino) : 0;
            if (prev_ino != 0) {
                a2251_add_hardlink(fs, parent_ino, name, prev_ino);
            } else {
                int fd = open(child_host, O_RDONLY | O_NOFOLLOW);
                if (fd < 0)
                    err(1, "open %s", child_host);
                struct stat fd_st;
                if (fstat(fd, &fd_st) < 0 || fd_st.st_dev != allowed_dev || !S_ISREG(fd_st.st_mode))
                    errx(1, "source changed while opening %s", child_host);
                ext2_ino_t new_ino = a2251_write_file_from_fd(fs, parent_ino, name, fd, &meta);
                close(fd);
                if (st.st_nlink > 1)
                    a2251_hl_insert(hl, st.st_dev, st.st_ino, new_ino);
            }
        }

        a2251_meta_free(&meta);
        free(names[i]);
    }
    free(names);
}

/* ---- Canonical Cryptex Graft Projection ---- */

struct cryptex_node {
    char *rel_path;       /* normalized relative path inside Cryptex ("" for root) */
    char kind;            /* 'D', 'F', 'L' */
    char *symlink_target; /* non-NULL when kind == 'L' */
    struct darwin_meta proj_meta; /* carries mode=0755, uid/gid/flags/timestamps + com.apple.rootless */
};

struct cryptex_inventory {
    const char *label; /* "OS" or "App" */
    struct cryptex_node *nodes;
    size_t count;
    size_t cap;
};

static int cmp_cryptex_node(const void *a, const void *b)
{
    const struct cryptex_node *na = (const struct cryptex_node *)a;
    const struct cryptex_node *nb = (const struct cryptex_node *)b;
    return strcmp(na->rel_path, nb->rel_path);
}

static const struct cryptex_node *cryptex_find(const struct cryptex_inventory *inv, const char *rel_path)
{
    if (!inv || inv->count == 0)
        return NULL;
    size_t lo = 0, hi = inv->count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(inv->nodes[mid].rel_path, rel_path);
        if (c == 0)
            return &inv->nodes[mid];
        if (c < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return NULL;
}

static void scan_cryptex_dir(const char *host_dir, const char *rel_dir, dev_t allowed_dev,
                             struct cryptex_inventory *inv)
{
    struct stat st;
    if (lstat(host_dir, &st) < 0)
        err(1, "lstat %s", host_dir);
    if (st.st_dev != allowed_dev)
        return;

    char kind = S_ISDIR(st.st_mode) ? 'D' : S_ISLNK(st.st_mode) ? 'L' : S_ISREG(st.st_mode) ? 'F' : 0;
    if (!kind)
        return;

    if (inv->count == inv->cap) {
        size_t nc = inv->cap ? inv->cap * 2 : 1024;
        struct cryptex_node *nn = realloc(inv->nodes, nc * sizeof(*nn));
        if (!nn)
            err(1, "realloc cryptex_inventory");
        inv->nodes = nn;
        inv->cap = nc;
    }

    struct cryptex_node *cn = &inv->nodes[inv->count++];
    memset(cn, 0, sizeof(*cn));
    cn->rel_path = strdup(rel_dir);
    if (!cn->rel_path)
        err(1, "strdup");
    cn->kind = kind;

    if (kind == 'L') {
        char lbuf[PATH_MAX];
        ssize_t lsz = readlink(host_dir, lbuf, sizeof(lbuf) - 1);
        if (lsz < 0)
            err(1, "readlink %s", host_dir);
        lbuf[lsz] = '\0';
        cn->symlink_target = strdup(lbuf);
        if (!cn->symlink_target)
            err(1, "strdup symlink_target");
    }

    struct darwin_meta full_meta;
    a2251_read_host_meta(host_dir, &st, &full_meta);
    a2251_meta_init(&cn->proj_meta, 0755, full_meta.uid, full_meta.gid, full_meta.bsd_flags);
    cn->proj_meta.mtime_sec = full_meta.mtime_sec;
    cn->proj_meta.mtime_nsec = full_meta.mtime_nsec;
    cn->proj_meta.atime_sec = full_meta.atime_sec;
    cn->proj_meta.atime_nsec = full_meta.atime_nsec;
    cn->proj_meta.ctime_sec = full_meta.ctime_sec;
    cn->proj_meta.ctime_nsec = full_meta.ctime_nsec;
    cn->proj_meta.crtime_sec = full_meta.crtime_sec;
    cn->proj_meta.crtime_nsec = full_meta.crtime_nsec;
    for (size_t x = 0; x < full_meta.xattr_count; ++x) {
        if (strcmp(full_meta.xattrs[x].name, "trusted.darwin.com.apple.rootless") == 0) {
            a2251_meta_add_xattr(&cn->proj_meta, full_meta.xattrs[x].name,
                                 full_meta.xattrs[x].value, full_meta.xattrs[x].value_len);
        }
    }
    a2251_meta_free(&full_meta);

    if (kind != 'D')
        return;

    DIR *dp = opendir(host_dir);
    if (!dp)
        err(1, "opendir %s", host_dir);
    char **names = NULL;
    size_t ncnt = 0, ncap = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
            continue;
        if (ncnt == ncap) {
            size_t nc = ncap ? ncap * 2 : 64;
            char **nn = realloc(names, nc * sizeof(*nn));
            if (!nn)
                err(1, "realloc");
            names = nn;
            ncap = nc;
        }
        names[ncnt] = strdup(de->d_name);
        if (!names[ncnt])
            err(1, "strdup");
        ncnt++;
    }
    closedir(dp);
    if (ncnt > 1)
        qsort(names, ncnt, sizeof(*names), cmp_str_p);

    for (size_t i = 0; i < ncnt; ++i) {
        char ch_host[PATH_MAX], ch_rel[PATH_MAX];
        snprintf(ch_host, sizeof(ch_host), "%s/%s", host_dir, names[i]);
        if (rel_dir[0])
            snprintf(ch_rel, sizeof(ch_rel), "%s/%s", rel_dir, names[i]);
        else
            snprintf(ch_rel, sizeof(ch_rel), "%s", names[i]);
        scan_cryptex_dir(ch_host, ch_rel, allowed_dev, inv);
        free(names[i]);
    }
    free(names);
}

static void free_cryptex_inventory(struct cryptex_inventory *inv)
{
    for (size_t i = 0; i < inv->count; ++i) {
        free(inv->nodes[i].rel_path);
        free(inv->nodes[i].symlink_target);
        a2251_meta_free(&inv->nodes[i].proj_meta);
    }
    free(inv->nodes);
    memset(inv, 0, sizeof(*inv));
}

struct view_ctx {
    ext2_filsys fs;
    const char *root_dir;
    dev_t root_dev;
    const struct firmlink_pair *firmlinks;
    size_t firmlink_cnt;
    const struct cryptex_inventory *os_inv;
    const struct cryptex_inventory *app_inv;
};

static bool lookup_view_node(const struct view_ctx *ctx, const char *prefix,
                             char *out_kind, char **out_link_target)
{
    *out_link_target = NULL;
    if (!prefix[0]) {
        *out_kind = 'D';
        return true;
    }

    const char *os_pfx = "System/Volumes/Preboot/Cryptexes/OS";
    size_t os_len = strlen(os_pfx);
    if (strcmp(prefix, "System/Volumes/Preboot/Cryptexes") == 0) {
        *out_kind = 'D';
        return true;
    }
    if (strcmp(prefix, os_pfx) == 0 || (strncmp(prefix, os_pfx, os_len) == 0 && prefix[os_len] == '/')) {
        const char *sub = (prefix[os_len] == '/') ? (prefix + os_len + 1) : "";
        const struct cryptex_node *cn = cryptex_find(ctx->os_inv, sub);
        if (!cn)
            return false;
        *out_kind = cn->kind;
        if (cn->kind == 'L' && cn->symlink_target)
            *out_link_target = strdup(cn->symlink_target);
        return true;
    }

    const char *app_pfx = "System/Volumes/Preboot/Cryptexes/App";
    size_t app_len = strlen(app_pfx);
    if (strcmp(prefix, app_pfx) == 0 || (strncmp(prefix, app_pfx, app_len) == 0 && prefix[app_len] == '/')) {
        const char *sub = (prefix[app_len] == '/') ? (prefix + app_len + 1) : "";
        const struct cryptex_node *cn = cryptex_find(ctx->app_inv, sub);
        if (!cn)
            return false;
        *out_kind = cn->kind;
        if (cn->kind == 'L' && cn->symlink_target)
            *out_link_target = strdup(cn->symlink_target);
        return true;
    }

    const char *data_pfx = "System/Volumes/Data";
    size_t data_len = strlen(data_pfx);
    if (strcmp(prefix, data_pfx) == 0 || (strncmp(prefix, data_pfx, data_len) == 0 && prefix[data_len] == '/')) {
        const char *sub = (prefix[data_len] == '/') ? (prefix + data_len + 1) : "";
        if (!sub[0]) {
            *out_kind = 'D';
            return true;
        }
        /* Check Data template on root_dev */
        char tpath[PATH_MAX * 2];
        int tn = snprintf(tpath, sizeof(tpath), "%s/System/Library/Templates/Data/%s",
                          strcmp(ctx->root_dir, "/") == 0 ? "" : ctx->root_dir, sub);
        if (tn < 0 || (size_t)tn >= sizeof(tpath))
            errx(1, "template path overflow");
        struct stat st;
        if (lstat(tpath, &st) == 0 && st.st_dev == ctx->root_dev) {
            if (S_ISDIR(st.st_mode)) {
                *out_kind = 'D';
                return true;
            }
            if (S_ISLNK(st.st_mode)) {
                char lbuf[PATH_MAX];
                ssize_t lsz = readlink(tpath, lbuf, sizeof(lbuf) - 1);
                if (lsz >= 0) {
                    lbuf[lsz] = '\0';
                    *out_kind = 'L';
                    *out_link_target = strdup(lbuf);
                    return true;
                }
            }
            if (S_ISREG(st.st_mode)) {
                *out_kind = 'F';
                return true;
            }
        }
        /* Bootstrapped firmlink target directory or parent on Data */
        for (size_t i = 0; i < ctx->firmlink_cnt; ++i) {
            const char *ft = ctx->firmlinks[i].target;
            size_t sub_len = strlen(sub);
            if (strcmp(sub, ft) == 0 ||
                (strncmp(ft, sub, sub_len) == 0 && ft[sub_len] == '/')) {
                *out_kind = 'D';
                return true;
            }
        }
        return false;
    }

    ext2_ino_t ino = 0;
    uint16_t mode = 0;
    if (!a2251_lookup_path(ctx->fs, prefix, &ino, &mode))
        return false;
    if (LINUX_S_ISDIR(mode)) {
        *out_kind = 'D';
        return true;
    }
    if (LINUX_S_ISLNK(mode)) {
        *out_kind = 'L';
        *out_link_target = a2251_read_symlink_target(ctx->fs, ino);
        return true;
    }
    *out_kind = 'F';
    return true;
}

struct resolve_result {
    bool is_missing;
    char resolved_path[PATH_MAX];
    char missing_prefix[PATH_MAX];
    size_t remaining_components;
    char kind;
};

static void resolve_in_view(const struct view_ctx *ctx, const char *input_path,
                            struct resolve_result *res)
{
    memset(res, 0, sizeof(*res));
    char cur_path[PATH_MAX];
    normalize_rel_path(input_path, cur_path, sizeof(cur_path));

    for (int hop = 0; hop < 80; ++hop) {
        if (!cur_path[0]) {
            res->kind = 'D';
            return;
        }

        /* Split cur_path into component offsets */
        char copy[PATH_MAX];
        snprintf(copy, sizeof(copy), "%s", cur_path);
        char *parts[128];
        size_t nparts = 0;
        char *save = NULL;
        for (char *tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
            if (nparts >= 128)
                errx(1, "path component overflow: %s", cur_path);
            parts[nparts++] = tok;
        }

        bool restarted = false;
        for (size_t idx = 0; idx < nparts; ++idx) {
            char prefix[PATH_MAX];
            size_t ppos = 0;
            prefix[0] = '\0';
            for (size_t k = 0; k <= idx; ++k) {
                if (k > 0)
                    prefix[ppos++] = '/';
                size_t l = strlen(parts[k]);
                memcpy(prefix + ppos, parts[k], l);
                ppos += l;
            }
            prefix[ppos] = '\0';

            char rest[PATH_MAX];
            size_t rpos = 0;
            rest[0] = '\0';
            for (size_t k = idx + 1; k < nparts; ++k) {
                if (k > idx + 1)
                    rest[rpos++] = '/';
                size_t l = strlen(parts[k]);
                memcpy(rest + rpos, parts[k], l);
                rpos += l;
            }
            rest[rpos] = '\0';
            size_t rem_cnt = nparts - 1 - idx;

            /* 1. Firmlink traversal */
            const char *fl_target = NULL;
            for (size_t f = 0; f < ctx->firmlink_cnt; ++f) {
                if (strcmp(prefix, ctx->firmlinks[f].source) == 0) {
                    fl_target = ctx->firmlinks[f].target;
                    break;
                }
            }
            if (fl_target) {
                char next_raw[PATH_MAX * 2];
                if (rest[0])
                    snprintf(next_raw, sizeof(next_raw), "System/Volumes/Data/%s/%s", fl_target, rest);
                else
                    snprintf(next_raw, sizeof(next_raw), "System/Volumes/Data/%s", fl_target);
                normalize_rel_path(next_raw, cur_path, sizeof(cur_path));
                restarted = true;
                break;
            }

            /* 2. Node lookup */
            char kind = 0;
            char *link_target = NULL;
            if (!lookup_view_node(ctx, prefix, &kind, &link_target)) {
                res->is_missing = true;
                snprintf(res->resolved_path, sizeof(res->resolved_path), "%s", cur_path);
                snprintf(res->missing_prefix, sizeof(res->missing_prefix), "%s", prefix);
                res->remaining_components = rem_cnt;
                return;
            }

            if (kind == 'L') {
                char joined[PATH_MAX * 3];
                if (link_target[0] == '/') {
                    if (rest[0])
                        snprintf(joined, sizeof(joined), "%s/%s", link_target + 1, rest);
                    else
                        snprintf(joined, sizeof(joined), "%s", link_target + 1);
                } else {
                    char dir_pfx[PATH_MAX];
                    const char *unused_base = NULL;
                    split_parent_base(prefix, dir_pfx, sizeof(dir_pfx), &unused_base);
                    if (dir_pfx[0] && rest[0])
                        snprintf(joined, sizeof(joined), "%s/%s/%s", dir_pfx, link_target, rest);
                    else if (dir_pfx[0])
                        snprintf(joined, sizeof(joined), "%s/%s", dir_pfx, link_target);
                    else if (rest[0])
                        snprintf(joined, sizeof(joined), "%s/%s", link_target, rest);
                    else
                        snprintf(joined, sizeof(joined), "%s", link_target);
                }
                free(link_target);
                normalize_rel_path(joined, cur_path, sizeof(cur_path));
                restarted = true;
                break;
            }
            free(link_target);

            if (kind != 'D' && rest[0])
                errx(1, "Cryptex canonical path is blocked by non-directory: %s", prefix);

            if (idx + 1 == nparts) {
                res->is_missing = false;
                snprintf(res->resolved_path, sizeof(res->resolved_path), "%s", cur_path);
                res->kind = kind;
                return;
            }
        }
        if (!restarted)
            break;
    }
    errx(1, "symlink cycle in canonical Cryptex view for %s", input_path);
}

struct planned_projection {
    const char *label;
    char *destination;
    char *target;
    const struct darwin_meta *meta;
};

static int cmp_projection(const void *a, const void *b)
{
    const struct planned_projection *pa = (const struct planned_projection *)a;
    const struct planned_projection *pb = (const struct planned_projection *)b;
    return strcmp(pa->destination, pb->destination);
}

static size_t project_cryptex_grafts(ext2_filsys fs, const char *root_dir, dev_t root_dev,
                                     const struct firmlink_pair *firmlinks, size_t firmlink_cnt,
                                     const char *cryptex_os_dir, const char *cryptex_app_dir)
{
    struct cryptex_inventory os_inv = { .label = "OS" };
    struct cryptex_inventory app_inv = { .label = "App" };

    if (cryptex_os_dir && cryptex_os_dir[0]) {
        struct stat st;
        if (lstat(cryptex_os_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            scan_cryptex_dir(cryptex_os_dir, "", st.st_dev, &os_inv);
            qsort(os_inv.nodes, os_inv.count, sizeof(*os_inv.nodes), cmp_cryptex_node);
        }
    }
    if (cryptex_app_dir && cryptex_app_dir[0]) {
        struct stat st;
        if (lstat(cryptex_app_dir, &st) == 0 && S_ISDIR(st.st_mode)) {
            scan_cryptex_dir(cryptex_app_dir, "", st.st_dev, &app_inv);
            qsort(app_inv.nodes, app_inv.count, sizeof(*app_inv.nodes), cmp_cryptex_node);
        }
    }

    if (os_inv.count == 0 && app_inv.count == 0) {
        free_cryptex_inventory(&os_inv);
        free_cryptex_inventory(&app_inv);
        return 0;
    }

    struct view_ctx vctx = {
        .fs = fs,
        .root_dir = root_dir,
        .root_dev = root_dev,
        .firmlinks = firmlinks,
        .firmlink_cnt = firmlink_cnt,
        .os_inv = &os_inv,
        .app_inv = &app_inv,
    };

    const struct cryptex_inventory *invs[2] = { &os_inv, &app_inv };
    struct planned_projection *projs = NULL;
    size_t proj_cnt = 0, proj_cap = 0;

    for (int b = 0; b < 2; ++b) {
        const struct cryptex_inventory *inv = invs[b];
        for (size_t i = 0; i < inv->count; ++i) {
            const char *path = inv->nodes[i].rel_path;
            if (!path[0])
                continue;

            struct resolve_result existing, target_res;
            resolve_in_view(&vctx, path, &existing);

            char preboot_path[PATH_MAX];
            snprintf(preboot_path, sizeof(preboot_path),
                     "System/Volumes/Preboot/Cryptexes/%s/%s", inv->label, path);
            resolve_in_view(&vctx, preboot_path, &target_res);

            if (strcmp(existing.resolved_path, target_res.resolved_path) == 0)
                continue;

            if (existing.is_missing) {
                if (strncmp(existing.missing_prefix, "System/Volumes/", 15) == 0)
                    errx(1, "refusing Cryptex projection into System/Volumes: %s", existing.missing_prefix);

                /* Compute canonical = first (total_parts - remaining_components) components of path */
                char pcopy[PATH_MAX];
                snprintf(pcopy, sizeof(pcopy), "%s", path);
                char *parts[128];
                size_t nparts = 0;
                char *save = NULL;
                for (char *tok = strtok_r(pcopy, "/", &save); tok; tok = strtok_r(NULL, "/", &save))
                    parts[nparts++] = tok;
                if (existing.remaining_components >= nparts)
                    errx(1, "internal projection component count mismatch on %s", path);
                size_t keep = nparts - existing.remaining_components;
                char canonical[PATH_MAX];
                size_t cpos = 0;
                canonical[0] = '\0';
                for (size_t k = 0; k < keep; ++k) {
                    if (k > 0)
                        canonical[cpos++] = '/';
                    size_t l = strlen(parts[k]);
                    memcpy(canonical + cpos, parts[k], l);
                    cpos += l;
                }
                canonical[cpos] = '\0';

                bool already = false;
                for (size_t p = 0; p < proj_cnt; ++p) {
                    if (strcmp(projs[p].destination, existing.missing_prefix) == 0) {
                        if (strcmp(projs[p].label, inv->label) != 0)
                            errx(1, "OS and App Cryptexes conflict on canonical projection: %s",
                                 existing.missing_prefix);
                        already = true;
                        break;
                    }
                }
                if (!already) {
                    const struct cryptex_node *canon_node = cryptex_find(inv, canonical);
                    if (!canon_node)
                        errx(1, "missing Cryptex metadata for canonical prefix %s", canonical);

                    if (proj_cnt == proj_cap) {
                        size_t nc = proj_cap ? proj_cap * 2 : 128;
                        struct planned_projection *np = realloc(projs, nc * sizeof(*np));
                        if (!np)
                            err(1, "realloc projections");
                        projs = np;
                        proj_cap = nc;
                    }
                    char link_dst[PATH_MAX];
                    snprintf(link_dst, sizeof(link_dst), "/System/Cryptexes/%s/%s", inv->label, canonical);
                    projs[proj_cnt].label = inv->label;
                    projs[proj_cnt].destination = strdup(existing.missing_prefix);
                    projs[proj_cnt].target = strdup(link_dst);
                    projs[proj_cnt].meta = &canon_node->proj_meta;
                    if (!projs[proj_cnt].destination || !projs[proj_cnt].target)
                        err(1, "strdup projection");
                    proj_cnt++;
                }
            }
        }
    }

    if (proj_cnt > 1)
        qsort(projs, proj_cnt, sizeof(*projs), cmp_projection);

    for (size_t i = 0; i < proj_cnt; ++i) {
        char parent_rel[PATH_MAX];
        const char *base = NULL;
        split_parent_base(projs[i].destination, parent_rel, sizeof(parent_rel), &base);

        ext2_ino_t parent_ino = EXT2_ROOT_INO;
        uint16_t parent_mode = LINUX_S_IFDIR;
        if (parent_rel[0]) {
            if (!a2251_lookup_path(fs, parent_rel, &parent_ino, &parent_mode) || !LINUX_S_ISDIR(parent_mode))
                errx(1, "Cryptex projection parent is not a real directory: %s", parent_rel);
        }
        a2251_create_symlink(fs, parent_ino, base, projs[i].target, projs[i].meta);
        free(projs[i].destination);
        free(projs[i].target);
    }
    free(projs);

    free_cryptex_inventory(&os_inv);
    free_cryptex_inventory(&app_inv);
    return proj_cnt;
}

static void project_automount_links(ext2_filsys fs, const char *root_dir, dev_t root_dev)
{
    char master_path[PATH_MAX];
    snprintf(master_path, sizeof(master_path),
             "%s/System/Library/Templates/Data/private/etc/auto_master",
             strcmp(root_dir, "/") == 0 ? "" : root_dir);

    int fd = open(master_path, O_RDONLY | O_NOFOLLOW);
    if (fd >= 0) {
        struct stat st;
        if (fstat(fd, &st) == 0 && st.st_dev == root_dev && S_ISREG(st.st_mode) &&
            st.st_size > 0 && st.st_size < 65536) {
            char *buf = malloc((size_t)st.st_size + 1);
            if (!buf)
                err(1, "malloc auto_master");
            ssize_t got = read(fd, buf, (size_t)st.st_size);
            if (got > 0) {
                buf[got] = '\0';
                char *save_line = NULL;
                for (char *line = strtok_r(buf, "\r\n", &save_line);
                     line;
                     line = strtok_r(NULL, "\r\n", &save_line)) {
                    char *hash = strchr(line, '#');
                    if (hash)
                        *hash = '\0';
                    char *save_tok = NULL;
                    char *mnt = strtok_r(line, " \t", &save_tok);
                    char *map = strtok_r(NULL, " \t", &save_tok);
                    if (!mnt || !map || mnt[0] != '/' || strcmp(map, "-null") == 0)
                        continue;
                    while (strlen(mnt) > 1 && mnt[strlen(mnt) - 1] == '/')
                        mnt[strlen(mnt) - 1] = '\0';
                    if (strcmp(mnt, "/") == 0 || strcmp(mnt, "/-") == 0 ||
                        strncmp(mnt, "/System/Volumes/Data/", 21) == 0)
                        continue;
                    char top[256];
                    const char *slash2 = strchr(mnt + 1, '/');
                    size_t tlen = slash2 ? (size_t)(slash2 - (mnt + 1)) : strlen(mnt + 1);
                    if (tlen == 0 || tlen >= sizeof(top))
                        continue;
                    memcpy(top, mnt + 1, tlen);
                    top[tlen] = '\0';
                    if (strcmp(top, ".") == 0 || strcmp(top, "..") == 0)
                        continue;

                    if (a2251_lookup_path(fs, top, NULL, NULL))
                        continue;

                    char data_dir[PATH_MAX];
                    snprintf(data_dir, sizeof(data_dir),
                             "%s/System/Library/Templates/Data/%s",
                             strcmp(root_dir, "/") == 0 ? "" : root_dir, top);
                    struct stat dst;
                    if (lstat(data_dir, &dst) != 0 || dst.st_dev != root_dev || !S_ISDIR(dst.st_mode))
                        continue;

                    bool hidden = false;
                    for (char *opt = strtok_r(NULL, " \t", &save_tok); opt; opt = strtok_r(NULL, " \t", &save_tok)) {
                        if (strstr(opt, "hidefromfinder") != NULL)
                            hidden = true;
                    }

                    char target[512];
                    snprintf(target, sizeof(target), "/System/Volumes/Data/%s", top);
                    struct darwin_meta lmeta;
                    a2251_meta_init(&lmeta, 0755, 0, 0, hidden ? DARWIN_UF_HIDDEN : 0);
                    a2251_create_symlink(fs, EXT2_ROOT_INO, top, target, &lmeta);
                }
            }
            free(buf);
        }
        close(fd);
    }

    /* Guarantee /home -> /System/Volumes/Data/home if still absent */
    if (!a2251_lookup_path(fs, "home", NULL, NULL)) {
        struct darwin_meta hmeta;
        a2251_meta_init(&hmeta, 0755, 0, 0, DARWIN_UF_HIDDEN);
        a2251_create_symlink(fs, EXT2_ROOT_INO, "home", "/System/Volumes/Data/home", &hmeta);
    }
}

int a2251_cmd_compose_system(int argc, char **argv)
{
    const char *root_dir = "/";
    const char *out_img = NULL;
    const char *cryptex_os = NULL;
    const char *cryptex_app = NULL;
    uint64_t size_bytes = 24ULL * GiB_BYTES;
    bool case_sensitive = false;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root_dir = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_img = argv[++i];
        } else if (strcmp(argv[i], "--size-gib") == 0 && i + 1 < argc) {
            unsigned long long g = strtoull(argv[++i], NULL, 10);
            if (g == 0)
                errx(2, "invalid --size-gib");
            size_bytes = g * GiB_BYTES;
        } else if (strcmp(argv[i], "--size-mib") == 0 && i + 1 < argc) {
            unsigned long long m = strtoull(argv[++i], NULL, 10);
            if (m < 16)
                errx(2, "--size-mib must be >= 16");
            size_bytes = m * MiB_BYTES;
        } else if (strcmp(argv[i], "--cryptex-os") == 0 && i + 1 < argc) {
            cryptex_os = argv[++i];
        } else if (strcmp(argv[i], "--cryptex-app") == 0 && i + 1 < argc) {
            cryptex_app = argv[++i];
        } else if (strcmp(argv[i], "--case-sensitive") == 0) {
            case_sensitive = true;
        } else {
            errx(2, "unknown compose-system option: %s", argv[i]);
        }
    }
    if (!out_img)
        errx(2, "compose-system requires --out <img_path>");

    struct stat root_st;
    if (lstat(root_dir, &root_st) < 0)
        err(1, "lstat %s", root_dir);
    if (!S_ISDIR(root_st.st_mode))
        errx(1, "%s is not a directory", root_dir);

    char def_os[PATH_MAX], def_app[PATH_MAX];
    if (!cryptex_os) {
        snprintf(def_os, sizeof(def_os), "%s/System/Volumes/Preboot/Cryptexes/OS",
                 strcmp(root_dir, "/") == 0 ? "" : root_dir);
        cryptex_os = def_os;
    }
    if (!cryptex_app) {
        snprintf(def_app, sizeof(def_app), "%s/System/Volumes/Preboot/Cryptexes/App",
                 strcmp(root_dir, "/") == 0 ? "" : root_dir);
        cryptex_app = def_app;
    }

    struct firmlink_pair *firmlinks = NULL;
    size_t firmlink_cnt = 0;
    load_firmlinks_table(root_dir, root_st.st_dev, &firmlinks, &firmlink_cnt);

    struct prescan_stats pstats;
    memset(&pstats, 0, sizeof(pstats));
    prescan_dir(root_dir, "", root_st.st_dev, firmlinks, firmlink_cnt, true, &pstats);
    a2251_hl_free(&pstats.seen);

    uint64_t sys_pad = pstats.logical_bytes >= (64ULL * MiB_BYTES) ? (128ULL * MiB_BYTES) : (8ULL * MiB_BYTES);
    uint64_t needed_bytes = pstats.logical_bytes + (pstats.logical_bytes / 6) +
                            pstats.entry_count * 1024ULL + sys_pad;
    if (size_bytes < needed_bytes) {
        uint64_t bumped_gib = (needed_bytes + GiB_BYTES - 1) / GiB_BYTES + 1;
        fprintf(stderr, "[a2251-prep] expanding System image from %" PRIu64 " MiB to %" PRIu64 " GiB for uncompressed APFS payload\n",
                (uint64_t)(size_bytes / MiB_BYTES), bumped_gib);
        size_bytes = bumped_gib * GiB_BYTES;
    }

    uint64_t inode_cnt = pstats.entry_count * 2 + 4096;
    if (size_bytes >= GiB_BYTES && inode_cnt < 65536)
        inode_cnt = 65536;
    if (inode_cnt > size_bytes / 8192ULL)
        inode_cnt = size_bytes / 8192ULL;

    a2251_format_ext4(out_img, size_bytes, inode_cnt, true);

    ext2_filsys fs = a2251_open_ext4_rw(out_img);

    struct darwin_meta root_meta;
    a2251_read_host_meta(root_dir, &root_st, &root_meta);
    a2251_apply_inode_meta(fs, EXT2_ROOT_INO, &root_meta);
    a2251_meta_free(&root_meta);

    struct hardlink_map hl = { 0 };
    populate_tree_recursive(fs, EXT2_ROOT_INO, root_dir, "", root_st.st_dev,
                            firmlinks, firmlink_cnt, true, &hl);
    a2251_hl_free(&hl);

    /* Emit all 19 /usr/share/firmlinks source directories as empty dirs with SF_FIRMLINK */
    for (size_t i = 0; i < firmlink_cnt; ++i) {
        const char *src_rel = firmlinks[i].source;
        const char *dst_rel = firmlinks[i].target;

        char parent_rel[PATH_MAX];
        const char *base = NULL;
        split_parent_base(src_rel, parent_rel, sizeof(parent_rel), &base);
        ext2_ino_t pino = parent_rel[0] ? a2251_ensure_dir_path(fs, parent_rel, NULL) : EXT2_ROOT_INO;

        struct darwin_meta fmeta;
        char src_host[PATH_MAX], tmpl_host[PATH_MAX];
        snprintf(src_host, sizeof(src_host), "%s/%s",
                 strcmp(root_dir, "/") == 0 ? "" : root_dir, src_rel);
        snprintf(tmpl_host, sizeof(tmpl_host), "%s/System/Library/Templates/Data/%s",
                 strcmp(root_dir, "/") == 0 ? "" : root_dir, dst_rel);

        struct stat st;
        if (lstat(src_host, &st) == 0 && st.st_dev == root_st.st_dev && S_ISDIR(st.st_mode)) {
            a2251_read_host_meta(src_host, &st, &fmeta);
        } else if (lstat(tmpl_host, &st) == 0 && st.st_dev == root_st.st_dev && S_ISDIR(st.st_mode)) {
            a2251_read_host_meta(tmpl_host, &st, &fmeta);
        } else {
            a2251_meta_init(&fmeta, 0755, 0, 0, 0);
        }
        fmeta.bsd_flags |= DARWIN_SF_FIRMLINK;
        a2251_meta_add_xattr(&fmeta, "trusted.darwin.com.apple.fs.firmlink",
                             dst_rel, strlen(dst_rel) + 1);
        a2251_ensure_dir(fs, pino, base, &fmeta, NULL);
        a2251_meta_free(&fmeta);
    }

    /* Emit empty /dev, /System/Volumes/Data, and /System/Volumes/Preboot */
    struct darwin_meta dev_meta, sv_meta, data_meta, pre_meta;
    a2251_meta_init(&dev_meta, 0555, 0, 0, DARWIN_UF_HIDDEN);
    a2251_ensure_dir(fs, EXT2_ROOT_INO, "dev", &dev_meta, NULL);

    a2251_meta_init(&sv_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
    ext2_ino_t sv_ino = a2251_ensure_dir_path(fs, "System/Volumes", &sv_meta);

    a2251_meta_init(&data_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
    a2251_meta_add_xattr(&data_meta, "trusted.darwin.com.apple.rootless", "apfs_boot_mount", 15);
    a2251_ensure_dir(fs, sv_ino, "Data", &data_meta, NULL);
    a2251_meta_free(&data_meta);

    a2251_meta_init(&pre_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
    a2251_meta_add_xattr(&pre_meta, "trusted.darwin.com.apple.rootless", "early_boot_mount", 16);
    a2251_ensure_dir(fs, sv_ino, "Preboot", &pre_meta, NULL);
    a2251_meta_free(&pre_meta);

    /* Create empty /System/Library/Extensions/reims-graphics.bundle (0755, 0:0) */
    struct darwin_meta bundle_meta;
    a2251_meta_init(&bundle_meta, 0755, 0, 0, 0);
    ext2_ino_t ext_ino = a2251_ensure_dir_path(fs, "System/Library/Extensions", NULL);
    a2251_ensure_dir(fs, ext_ino, "reims-graphics.bundle", &bundle_meta, NULL);

    /* Ensure /System/Cryptexes/{OS,App} -> ../../System/Volumes/Preboot/Cryptexes/{OS,App} */
    struct darwin_meta cx_meta;
    a2251_meta_init(&cx_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
    ext2_ino_t cx_ino = a2251_ensure_dir_path(fs, "System/Cryptexes", &cx_meta);
    a2251_create_symlink(fs, cx_ino, "OS", "../../System/Volumes/Preboot/Cryptexes/OS", &cx_meta);
    a2251_create_symlink(fs, cx_ino, "App", "../../System/Volumes/Preboot/Cryptexes/App", &cx_meta);

    /* Project static auto_master symlinks (/home -> /System/Volumes/Data/home) */
    project_automount_links(fs, root_dir, root_st.st_dev);

    /* Project canonical Cryptex graft symlinks (including /System/Library/dyld) */
    size_t projections = project_cryptex_grafts(fs, root_dir, root_st.st_dev,
                                                firmlinks, firmlink_cnt,
                                                cryptex_os, cryptex_app);

    a2251_close_ext4(fs);
    free_firmlinks(firmlinks, firmlink_cnt);

    if (case_sensitive)
        a2251_run_e2fsck_ro(out_img);
    else
        a2251_apply_casefold(out_img);

    printf("composed_system=%s bytes=%" PRIu64 " firmlinks=%u projections=%zu\n",
           out_img, size_bytes, A2251_FIRMLINK_COUNT, projections);
    return 0;
}

int a2251_cmd_compose_preboot(int argc, char **argv)
{
    const char *cryptex_os = "/System/Volumes/Preboot/Cryptexes/OS";
    const char *cryptex_app = "/System/Volumes/Preboot/Cryptexes/App";
    const char *out_img = NULL;
    uint64_t size_bytes = 8ULL * GiB_BYTES;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--cryptex-os") == 0 && i + 1 < argc) {
            cryptex_os = argv[++i];
        } else if (strcmp(argv[i], "--cryptex-app") == 0 && i + 1 < argc) {
            cryptex_app = argv[++i];
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_img = argv[++i];
        } else if (strcmp(argv[i], "--size-gib") == 0 && i + 1 < argc) {
            unsigned long long g = strtoull(argv[++i], NULL, 10);
            if (g == 0)
                errx(2, "invalid --size-gib");
            size_bytes = g * GiB_BYTES;
        } else if (strcmp(argv[i], "--size-mib") == 0 && i + 1 < argc) {
            unsigned long long m = strtoull(argv[++i], NULL, 10);
            if (m < 16)
                errx(2, "--size-mib must be >= 16");
            size_bytes = m * MiB_BYTES;
        } else {
            errx(2, "unknown compose-preboot option: %s", argv[i]);
        }
    }
    if (!out_img)
        errx(2, "compose-preboot requires --out <img_path>");

    struct stat os_st, app_st;
    if (lstat(cryptex_os, &os_st) < 0)
        err(1, "lstat %s", cryptex_os);
    if (lstat(cryptex_app, &app_st) < 0)
        err(1, "lstat %s", cryptex_app);
    if (!S_ISDIR(os_st.st_mode) || !S_ISDIR(app_st.st_mode))
        errx(1, "cryptex-os and cryptex-app must be directories");

    struct prescan_stats pstats;
    memset(&pstats, 0, sizeof(pstats));
    prescan_dir(cryptex_os, "", os_st.st_dev, NULL, 0, false, &pstats);
    a2251_hl_free(&pstats.seen);
    prescan_dir(cryptex_app, "", app_st.st_dev, NULL, 0, false, &pstats);
    a2251_hl_free(&pstats.seen);

    uint64_t pre_pad = pstats.logical_bytes >= (32ULL * MiB_BYTES) ? (64ULL * MiB_BYTES) : (8ULL * MiB_BYTES);
    uint64_t needed_bytes = pstats.logical_bytes + (pstats.logical_bytes / 7) +
                            pstats.entry_count * 1024ULL + pre_pad;
    if (size_bytes < needed_bytes) {
        uint64_t bumped_gib = (needed_bytes + GiB_BYTES - 1) / GiB_BYTES + 1;
        fprintf(stderr, "[a2251-prep] expanding Preboot image from %" PRIu64 " MiB to %" PRIu64 " GiB for uncompressed Cryptexes\n",
                (uint64_t)(size_bytes / MiB_BYTES), bumped_gib);
        size_bytes = bumped_gib * GiB_BYTES;
    }

    uint64_t inode_cnt = pstats.entry_count * 2 + 4096;
    if (size_bytes >= GiB_BYTES && inode_cnt < 32768)
        inode_cnt = 32768;
    if (inode_cnt > size_bytes / 8192ULL)
        inode_cnt = size_bytes / 8192ULL;

    a2251_format_ext4(out_img, size_bytes, inode_cnt, true);

    ext2_filsys fs = a2251_open_ext4_rw(out_img);
    a2251_remove_lost_and_found(fs);

    struct darwin_meta pre_root_meta, cx_dir_meta, os_meta, app_meta;
    a2251_meta_init(&pre_root_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
    a2251_meta_add_xattr(&pre_root_meta, "trusted.darwin.com.apple.rootless", "early_boot_mount", 16);
    a2251_apply_inode_meta(fs, EXT2_ROOT_INO, &pre_root_meta);
    a2251_meta_free(&pre_root_meta);

    a2251_meta_init(&cx_dir_meta, 0755, 0, 0, 0);
    ext2_ino_t cx_ino = a2251_ensure_dir(fs, EXT2_ROOT_INO, "Cryptexes", &cx_dir_meta, NULL);

    a2251_read_host_meta(cryptex_os, &os_st, &os_meta);
    ext2_ino_t os_ino = a2251_ensure_dir(fs, cx_ino, "OS", &os_meta, NULL);
    a2251_meta_free(&os_meta);

    struct hardlink_map os_hl = { 0 };
    populate_tree_recursive(fs, os_ino, cryptex_os, "", os_st.st_dev, NULL, 0, false, &os_hl);
    a2251_hl_free(&os_hl);

    a2251_read_host_meta(cryptex_app, &app_st, &app_meta);
    ext2_ino_t app_ino = a2251_ensure_dir(fs, cx_ino, "App", &app_meta, NULL);
    a2251_meta_free(&app_meta);

    struct hardlink_map app_hl = { 0 };
    populate_tree_recursive(fs, app_ino, cryptex_app, "", app_st.st_dev, NULL, 0, false, &app_hl);
    a2251_hl_free(&app_hl);

    a2251_close_ext4(fs);
    a2251_run_e2fsck_ro(out_img);

    printf("composed_preboot=%s bytes=%" PRIu64 " entries=%" PRIu64 "\n",
           out_img, size_bytes, pstats.entry_count);
    return 0;
}

struct inject_spec {
    char *src;
    char *dst_name; /* single filename in root inode 2, e.g. ".darwin-system.img" */
};

int a2251_cmd_init_data(int argc, char **argv)
{
    const char *root_dir = "/";
    const char *dev_path = NULL;
    uint64_t size_bytes = 0;
    bool case_sensitive = false;

    struct inject_spec *injects = NULL;
    size_t inject_cnt = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            root_dir = argv[++i];
        } else if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev_path = argv[++i];
        } else if (strcmp(argv[i], "--size-gib") == 0 && i + 1 < argc) {
            unsigned long long g = strtoull(argv[++i], NULL, 10);
            if (g == 0)
                errx(2, "invalid --size-gib");
            size_bytes = g * GiB_BYTES;
        } else if (strcmp(argv[i], "--size-mib") == 0 && i + 1 < argc) {
            unsigned long long m = strtoull(argv[++i], NULL, 10);
            if (m < 16)
                errx(2, "--size-mib must be >= 16");
            size_bytes = m * MiB_BYTES;
        } else if (strcmp(argv[i], "--inject") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            const char *colon = strrchr(arg, ':');
            if (!colon || colon == arg || colon[1] != '/' || !colon[2] || strchr(colon + 2, '/'))
                errx(2, "--inject requires <host_src>:/<root_filename>, got: %s", arg);
            struct inject_spec *next = realloc(injects, (inject_cnt + 1) * sizeof(*next));
            if (!next)
                err(1, "realloc injects");
            injects = next;
            injects[inject_cnt].src = strndup(arg, (size_t)(colon - arg));
            injects[inject_cnt].dst_name = strdup(colon + 2);
            if (!injects[inject_cnt].src || !injects[inject_cnt].dst_name)
                err(1, "strdup inject");
            inject_cnt++;
        } else if (strcmp(argv[i], "--case-sensitive") == 0) {
            case_sensitive = true;
        } else {
            errx(2, "unknown init-data option: %s", argv[i]);
        }
    }
    if (!dev_path)
        errx(2, "init-data requires --dev <partition_or_img>");

    struct stat root_st;
    if (lstat(root_dir, &root_st) < 0)
        err(1, "lstat %s", root_dir);
    if (!S_ISDIR(root_st.st_mode))
        errx(1, "%s is not a directory", root_dir);

    char tmpl_dir[PATH_MAX];
    snprintf(tmpl_dir, sizeof(tmpl_dir), "%s/System/Library/Templates/Data",
             strcmp(root_dir, "/") == 0 ? "" : root_dir);
    struct stat tmpl_st;
    if (lstat(tmpl_dir, &tmpl_st) < 0)
        err(1, "lstat %s", tmpl_dir);
    if (tmpl_st.st_dev != root_st.st_dev || !S_ISDIR(tmpl_st.st_mode))
        errx(1, "%s must be a directory on the root filesystem", tmpl_dir);

    struct firmlink_pair *firmlinks = NULL;
    size_t firmlink_cnt = 0;
    load_firmlinks_table(root_dir, root_st.st_dev, &firmlinks, &firmlink_cnt);

    struct prescan_stats pstats;
    memset(&pstats, 0, sizeof(pstats));
    prescan_dir(tmpl_dir, "", root_st.st_dev, NULL, 0, false, &pstats);
    a2251_hl_free(&pstats.seen);

    uint64_t eff_size = size_bytes;
    if (eff_size == 0) {
        blk64_t dev_blocks = 0;
        if (ext2fs_get_device_size2(dev_path, A2251_BLOCK_SIZE, &dev_blocks) == 0 && dev_blocks > 0) {
            eff_size = (uint64_t)dev_blocks * A2251_BLOCK_SIZE;
        } else {
            struct stat dst_st;
            if (stat(dev_path, &dst_st) == 0 && S_ISREG(dst_st.st_mode) && dst_st.st_size > 0)
                eff_size = (uint64_t)dst_st.st_size;
        }
    }
    uint64_t inode_cnt = pstats.entry_count * 2 + 4096;
    if (eff_size == 0 || eff_size >= GiB_BYTES) {
        if (inode_cnt < 65536)
            inode_cnt = 65536;
        if (eff_size > 0 && eff_size / 16384ULL > inode_cnt)
            inode_cnt = eff_size / 16384ULL;
    } else if (inode_cnt > eff_size / 8192ULL) {
        inode_cnt = eff_size / 8192ULL;
    }

    a2251_format_ext4(dev_path, size_bytes, inode_cnt, false);

    ext2_filsys fs = a2251_open_ext4_rw(dev_path);

    struct darwin_meta tmpl_root_meta;
    a2251_read_host_meta(tmpl_dir, &tmpl_st, &tmpl_root_meta);
    tmpl_root_meta.bsd_flags &= ~DARWIN_SF_FIRMLINK;
    a2251_apply_inode_meta(fs, EXT2_ROOT_INO, &tmpl_root_meta);
    a2251_meta_free(&tmpl_root_meta);

    struct hardlink_map hl = { 0 };
    populate_tree_recursive(fs, EXT2_ROOT_INO, tmpl_dir, "", root_st.st_dev, NULL, 0, false, &hl);
    a2251_hl_free(&hl);

    /* Ensure all 19 firmlink target directories exist on Data with SF_FIRMLINK cleared */
    for (size_t i = 0; i < firmlink_cnt; ++i) {
        const char *target = firmlinks[i].target;
        ext2_ino_t ex_ino = 0;
        uint16_t ex_mode = 0;
        if (a2251_lookup_path(fs, target, &ex_ino, &ex_mode)) {
            if (!LINUX_S_ISDIR(ex_mode))
                errx(1, "Data firmlink target is not a directory: %s", target);
            continue;
        }
        struct darwin_meta bmeta;
        char src_host[PATH_MAX];
        snprintf(src_host, sizeof(src_host), "%s/%s",
                 strcmp(root_dir, "/") == 0 ? "" : root_dir, firmlinks[i].source);
        struct stat sst;
        if (lstat(src_host, &sst) == 0 && sst.st_dev == root_st.st_dev && S_ISDIR(sst.st_mode)) {
            a2251_read_host_meta(src_host, &sst, &bmeta);
            bmeta.bsd_flags &= ~DARWIN_SF_FIRMLINK;
            /* Strip any com.apple.fs.firmlink xattr from the Data target side */
            for (size_t x = 0; x < bmeta.xattr_count; ++x) {
                if (strcmp(bmeta.xattrs[x].name, "trusted.darwin.com.apple.fs.firmlink") == 0) {
                    free(bmeta.xattrs[x].name);
                    free(bmeta.xattrs[x].value);
                    bmeta.xattrs[x] = bmeta.xattrs[bmeta.xattr_count - 1];
                    bmeta.xattr_count--;
                    break;
                }
            }
        } else {
            a2251_meta_init(&bmeta, 0755, 0, 0, 0);
        }
        a2251_ensure_dir_path(fs, target, &bmeta);
        a2251_meta_free(&bmeta);
    }
    free_firmlinks(firmlinks, firmlink_cnt);

    /* Ensure /private/var/db/KernelExtensionManagement (0755, 0:0, SF_RESTRICTED,
     * com.apple.rootless=KernelExtensionManagement, no pre-created Staging)
     */
    struct darwin_meta kem_meta;
    a2251_meta_init(&kem_meta, 0755, 0, 0, DARWIN_SF_RESTRICTED);
    a2251_meta_add_xattr(&kem_meta, "trusted.darwin.com.apple.rootless",
                         "KernelExtensionManagement", 25);
    ext2_ino_t kem_ino = a2251_ensure_dir_path(fs, "private/var/db/KernelExtensionManagement", &kem_meta);
    a2251_meta_free(&kem_meta);

    ext2_ino_t staging_ino = 0;
    if (ext2fs_lookup(fs, kem_ino, "Staging", 7, NULL, &staging_ino) == 0 && staging_ino != 0)
        errx(1, "Data template unexpectedly contains KernelExtensionManagement/Staging");

    /* Stream injected sealed boot images into root inode 2 (0100400, 0:0, links=1) */
    struct darwin_meta sealed_meta;
    a2251_meta_init(&sealed_meta, 0400, 0, 0, 0);

    for (size_t i = 0; i < inject_cnt; ++i) {
        int fd = open(injects[i].src, O_RDONLY | O_NOFOLLOW);
        if (fd < 0)
            err(1, "open inject source %s", injects[i].src);
        struct stat ist;
        if (fstat(fd, &ist) < 0)
            err(1, "fstat %s", injects[i].src);
        if (!S_ISREG(ist.st_mode) || ist.st_size <= 0)
            errx(1, "inject source %s must be a non-empty regular file", injects[i].src);

        ext2_ino_t ino = a2251_write_file_from_fd(fs, EXT2_ROOT_INO, injects[i].dst_name,
                                                  fd, &sealed_meta);
        close(fd);

        struct ext2_inode written;
        a2251_check_ext2(ext2fs_read_inode(fs, ino, &written), "verify injected inode");
        if (written.i_mode != (LINUX_S_IFREG | 0400U) ||
            written.i_uid != 0 || written.i_gid != 0 ||
            written.i_links_count != 1 ||
            EXT2_I_SIZE(&written) != (uint64_t)ist.st_size) {
            errx(1, "injected inode verification failed for /%s", injects[i].dst_name);
        }
        free(injects[i].src);
        free(injects[i].dst_name);
    }
    free(injects);

    a2251_close_ext4(fs);

    if (case_sensitive)
        a2251_run_e2fsck_ro(dev_path);
    else
        a2251_apply_casefold(dev_path);

    printf("initialized_data=%s injected=%zu\n", dev_path, inject_cnt);
    return 0;
}

int a2251_cmd_inject_data(int argc, char **argv)
{
    const char *dev_path = NULL;
    struct inject_spec *injects = NULL;
    size_t inject_cnt = 0;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--dev") == 0 && i + 1 < argc) {
            dev_path = argv[++i];
        } else if (strcmp(argv[i], "--inject") == 0 && i + 1 < argc) {
            const char *arg = argv[++i];
            const char *colon = strrchr(arg, ':');
            if (!colon || colon == arg || colon[1] != '/' || !colon[2] || strchr(colon + 2, '/'))
                errx(2, "--inject requires <host_src>:/<root_filename>, got: %s", arg);
            struct inject_spec *next = realloc(injects, (inject_cnt + 1) * sizeof(*next));
            if (!next)
                err(1, "realloc injects");
            injects = next;
            injects[inject_cnt].src = strndup(arg, (size_t)(colon - arg));
            injects[inject_cnt].dst_name = strdup(colon + 2);
            if (!injects[inject_cnt].src || !injects[inject_cnt].dst_name)
                err(1, "strdup inject");
            inject_cnt++;
        } else {
            errx(2, "unknown inject-data option: %s", argv[i]);
        }
    }
    if (!dev_path || inject_cnt == 0)
        errx(2, "inject-data requires --dev <part_or_img> and at least one --inject <src>:/<name>");

    ext2_filsys fs = a2251_open_ext4_rw(dev_path);
    struct darwin_meta sealed_meta;
    a2251_meta_init(&sealed_meta, 0400, 0, 0, 0);

    for (size_t i = 0; i < inject_cnt; ++i) {
        ext2_ino_t old_ino = 0;
        if (ext2fs_lookup(fs, EXT2_ROOT_INO, injects[i].dst_name,
                          (int)strlen(injects[i].dst_name), NULL, &old_ino) == 0 && old_ino != 0)
            errx(1, "/%s already exists on %s", injects[i].dst_name, dev_path);

        int fd = open(injects[i].src, O_RDONLY | O_NOFOLLOW);
        if (fd < 0)
            err(1, "open inject source %s", injects[i].src);
        struct stat ist;
        if (fstat(fd, &ist) < 0)
            err(1, "fstat %s", injects[i].src);
        if (!S_ISREG(ist.st_mode) || ist.st_size <= 0)
            errx(1, "inject source %s must be a non-empty regular file", injects[i].src);

        ext2_ino_t ino = a2251_write_file_from_fd(fs, EXT2_ROOT_INO, injects[i].dst_name,
                                                  fd, &sealed_meta);
        close(fd);

        struct ext2_inode written;
        a2251_check_ext2(ext2fs_read_inode(fs, ino, &written), "verify injected inode");
        if (written.i_mode != (LINUX_S_IFREG | 0400U) ||
            written.i_uid != 0 || written.i_gid != 0 ||
            written.i_links_count != 1 ||
            EXT2_I_SIZE(&written) != (uint64_t)ist.st_size) {
            errx(1, "injected inode verification failed for /%s", injects[i].dst_name);
        }
        free(injects[i].src);
        free(injects[i].dst_name);
    }
    free(injects);

    a2251_close_ext4(fs);
    a2251_run_e2fsck_ro(dev_path);
    printf("injected_data=%s count=%zu\n", dev_path, inject_cnt);
    return 0;
}
