// SPDX-License-Identifier: MIT
/*
 * Broadcom T2 Wi-Fi firmware renaming & injection into Drivers.img.
 * Implements the MIT-licensed t2linux WiFiFWCollection renaming specification
 * (commit 11fc0a8d8cfb61affd0cb9d1ac245c1b6c16d3cd) directly via libext2fs.
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "a2251-prep.h"
#include "sha256.h"

static const char *const CHIP_DIRS[] = {
    "C-4355__s-C1",
    "C-4364__s-B2",
    "C-4364__s-B3",
    "C-4377__s-B3",
};

static const char *const DIMS[] = { "C", "s", "P", "M", "V", "m", "A" };
#define NUM_DIMS 7

struct fw_blob {
    uint8_t *data;
    size_t len;
    char sha[65];
};

struct fw_edge {
    char *key;
    struct fw_node *child;
};

struct fw_node {
    struct fw_blob *this_blob; /* borrowed from pool */
    struct fw_edge *leaves;
    size_t leaf_count;
};

struct raw_chip_file {
    char *name;       /* basename inside chip dir */
    bool is_symlink;
    char *link_dest;  /* for symlinks */
    uint8_t *data;
    size_t len;
    bool valid;
};

struct out_fw_entry {
    char *filename;
    struct fw_blob *blob;
    bool is_bin;
};

static bool match_runtime_trx(const char *name)
{
    /* [A-Za-z0-9]+(-[A-Za-z0-9]+)?\.trx */
    const char *dot = strrchr(name, '.');
    if (!dot || strcmp(dot, ".trx") != 0 || dot == name)
        return false;
    bool seen_dash = false;
    for (const char *p = name; p < dot; ++p) {
        if (isalnum((unsigned char)*p))
            continue;
        if (*p == '-' && !seen_dash && p > name && (p + 1) < dot && isalnum((unsigned char)p[1])) {
            seen_dash = true;
            continue;
        }
        return false;
    }
    return true;
}

static bool match_calibration(const char *name)
{
    /* [A-Za-z0-9_.-]+\.(txt|clmb|txcb) */
    const char *dot = strrchr(name, '.');
    if (!dot || dot == name)
        return false;
    if (strcmp(dot, ".txt") != 0 && strcmp(dot, ".clmb") != 0 && strcmp(dot, ".txcb") != 0)
        return false;
    for (const char *p = name; p < dot; ++p) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '.' || c == '-'))
            return false;
    }
    return true;
}

static bool match_renamed_output(const char *name)
{
    /* brcmfmac[0-9a-z]+-pcie\.apple(,[A-Za-z0-9_.-]+)?\.(bin|txt|clm_blob|txcap_blob) */
    if (strncmp(name, "brcmfmac", 8) != 0)
        return false;
    const char *p = name + 8;
    const char *pcie = strstr(p, "-pcie.apple");
    if (!pcie || pcie == p)
        return false;
    for (const char *q = p; q < pcie; ++q) {
        if (!(isdigit((unsigned char)*q) || (*q >= 'a' && *q <= 'z')))
            return false;
    }
    p = pcie + strlen("-pcie.apple");
    const char *dot = strrchr(p, '.');
    if (!dot)
        return false;
    if (strcmp(dot, ".bin") != 0 && strcmp(dot, ".txt") != 0 &&
        strcmp(dot, ".clm_blob") != 0 && strcmp(dot, ".txcap_blob") != 0)
        return false;
    if (dot > p) {
        if (*p != ',' || dot == p + 1)
            return false;
        for (const char *q = p + 1; q < dot; ++q) {
            unsigned char c = (unsigned char)*q;
            if (!(isalnum(c) || c == '_' || c == '.' || c == '-'))
                return false;
        }
    }
    return true;
}

static const char *map_ext(const char *ext)
{
    if (strcmp(ext, "trx") == 0)
        return "bin";
    if (strcmp(ext, "txt") == 0)
        return "txt";
    if (strcmp(ext, "clmb") == 0)
        return "clm_blob";
    if (strcmp(ext, "txcb") == 0)
        return "txcap_blob";
    return NULL;
}

static uint8_t *process_nvram_txt(const uint8_t *in, size_t in_len, size_t *out_len)
{
    /* Exact match to WiFiFWCollection.process_nvram():
     * split on '\n', skip empty/whitespace/comment lines, split on first '=', trim whitespace on key.
     */
    uint8_t *out = malloc(in_len + 64);
    if (!out)
        err(1, "malloc nvram");
    size_t pos = 0;
    size_t start = 0;
    while (start <= in_len) {
        size_t end = start;
        while (end < in_len && in[end] != '\n')
            end++;
        size_t line_len = end - start;
        const uint8_t *line = in + start;
        if (line_len > 0 && line[line_len - 1] == '\r')
            line_len--;
        size_t lead = 0;
        while (lead < line_len && isspace(line[lead]))
            lead++;
        if (lead < line_len && line[lead] != '#') {
            const uint8_t *eq = memchr(line, '=', line_len);
            if (!eq)
                errx(1, "malformed Wi-Fi NVRAM line without '='");
            size_t kstart = lead;
            size_t kend = (size_t)(eq - line);
            while (kend > kstart && isspace(line[kend - 1]))
                kend--;
            size_t klen = kend - kstart;
            size_t vlen = line_len - (size_t)(eq - line) - 1;
            if (pos + klen + 1 + vlen + 2 > in_len + 64)
                errx(1, "nvram buffer overflow");
            memcpy(out + pos, line + kstart, klen);
            pos += klen;
            out[pos++] = '=';
            memcpy(out + pos, eq + 1, vlen);
            pos += vlen;
            out[pos++] = '\n';
        }
        if (end == in_len)
            break;
        start = end + 1;
    }
    *out_len = pos;
    return out;
}

static struct fw_node *node_new(void)
{
    struct fw_node *n = calloc(1, sizeof(*n));
    if (!n)
        err(1, "calloc fw_node");
    return n;
}

static struct fw_node *node_get_or_add(struct fw_node *parent, const char *key)
{
    for (size_t i = 0; i < parent->leaf_count; ++i) {
        if (strcmp(parent->leaves[i].key, key) == 0)
            return parent->leaves[i].child;
    }
    struct fw_edge *next = realloc(parent->leaves, (parent->leaf_count + 1) * sizeof(*next));
    if (!next)
        err(1, "realloc fw_edge");
    parent->leaves = next;
    parent->leaves[parent->leaf_count].key = strdup(key);
    parent->leaves[parent->leaf_count].child = node_new();
    if (!parent->leaves[parent->leaf_count].key)
        err(1, "strdup key");
    parent->leaf_count++;
    return parent->leaves[parent->leaf_count - 1].child;
}

static void node_clear_leaves(struct fw_node *n);

static void node_free(struct fw_node *n)
{
    if (!n)
        return;
    node_clear_leaves(n);
    free(n);
}

static void node_clear_leaves(struct fw_node *n)
{
    for (size_t i = 0; i < n->leaf_count; ++i) {
        free(n->leaves[i].key);
        node_free(n->leaves[i].child);
    }
    free(n->leaves);
    n->leaves = NULL;
    n->leaf_count = 0;
}

static bool blob_equal(const struct fw_blob *a, const struct fw_blob *b)
{
    if (a == b)
        return true;
    if (!a || !b)
        return false;
    return strcmp(a->sha, b->sha) == 0;
}

static bool node_equal(const struct fw_node *a, const struct fw_node *b)
{
    if (!blob_equal(a->this_blob, b->this_blob))
        return false;
    if (a->leaf_count != b->leaf_count)
        return false;
    for (size_t i = 0; i < a->leaf_count; ++i) {
        const char *k = a->leaves[i].key;
        const struct fw_node *found = NULL;
        for (size_t j = 0; j < b->leaf_count; ++j) {
            if (strcmp(b->leaves[j].key, k) == 0) {
                found = b->leaves[j].child;
                break;
            }
        }
        if (!found || !node_equal(a->leaves[i].child, found))
            return false;
    }
    return true;
}

static void node_prune(struct fw_node *node, int depth)
{
    for (size_t i = 0; i < node->leaf_count; ++i)
        node_prune(node->leaves[i].child, depth + 1);

    if (!node->this_blob && node->leaf_count > 0 && depth > 3) {
        const struct fw_node *first = node->leaves[0].child;
        bool all_same = true;
        for (size_t i = 1; i < node->leaf_count; ++i) {
            if (!node_equal(node->leaves[i].child, first)) {
                all_same = false;
                break;
            }
        }
        if (all_same)
            node->this_blob = first->this_blob;
    }

    if (node->leaf_count > 0) {
        bool can_collapse = true;
        for (size_t i = 0; i < node->leaf_count; ++i) {
            struct fw_node *ch = node->leaves[i].child;
            if (!ch->this_blob || !node->this_blob || !blob_equal(ch->this_blob, node->this_blob)) {
                can_collapse = false;
                break;
            }
        }
        if (can_collapse)
            node_clear_leaves(node);
    }
}

static void collect_outputs(const struct fw_node *node, const char **ident, size_t ident_len,
                            struct out_fw_entry **outs, size_t *out_cnt, size_t *out_cap)
{
    if (node->this_blob) {
        if (ident_len < 3)
            errx(1, "internal Wi-Fi trie depth < 3");
        const char *ext_mapped = map_ext(ident[0]);
        if (!ext_mapped)
            errx(1, "unknown Wi-Fi ext %s", ident[0]);
        const char *chip = ident[1];
        char rev_low[32];
        snprintf(rev_low, sizeof(rev_low), "%s", ident[2]);
        for (char *p = rev_low; *p; ++p)
            *p = (char)tolower((unsigned char)*p);

        char rest[256];
        rest[0] = '\0';
        if (ident_len > 3) {
            size_t pos = 0;
            rest[pos++] = ',';
            for (size_t i = 3; i < ident_len; ++i) {
                if (i > 3)
                    rest[pos++] = '-';
                int w = snprintf(rest + pos, sizeof(rest) - pos, "%s", ident[i]);
                if (w < 0 || (size_t)w >= sizeof(rest) - pos)
                    errx(1, "Wi-Fi rest filename overflow");
                pos += (size_t)w;
            }
            rest[pos] = '\0';
        }

        char fname[512];
        snprintf(fname, sizeof(fname), "brcmfmac%s%s-pcie.apple%s.%s",
                 chip, rev_low, rest, ext_mapped);
        if (!match_renamed_output(fname))
            errx(1, "unexpected Wi-Fi converter output name: %s", fname);

        if (*out_cnt == *out_cap) {
            size_t ncap = *out_cap ? *out_cap * 2 : 256;
            struct out_fw_entry *next = realloc(*outs, ncap * sizeof(*next));
            if (!next)
                err(1, "realloc out_fw_entry");
            *outs = next;
            *out_cap = ncap;
        }
        (*outs)[*out_cnt].filename = strdup(fname);
        (*outs)[*out_cnt].blob = node->this_blob;
        (*outs)[*out_cnt].is_bin = (strcmp(ext_mapped, "bin") == 0);
        if (!(*outs)[*out_cnt].filename)
            err(1, "strdup filename");
        (*out_cnt)++;
    }

    for (size_t i = 0; i < node->leaf_count; ++i) {
        if (ident_len >= 16)
            errx(1, "Wi-Fi trie depth overflow");
        const char *next_ident[16];
        memcpy(next_ident, ident, ident_len * sizeof(char *));
        next_ident[ident_len] = node->leaves[i].key;
        collect_outputs(node->leaves[i].child, next_ident, ident_len + 1, outs, out_cnt, out_cap);
    }
}

static int cmp_str_ptr(const void *a, const void *b)
{
    const char *const *sa = (const char *const *)a;
    const char *const *sb = (const char *const *)b;
    return strcmp(*sa, *sb);
}

static int cmp_out_fw(const void *a, const void *b)
{
    const struct out_fw_entry *ea = (const struct out_fw_entry *)a;
    const struct out_fw_entry *eb = (const struct out_fw_entry *)b;
    return strcmp(ea->filename, eb->filename);
}

static uint8_t *read_regular_file_bytes(const char *path, dev_t expected_dev, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        err(1, "open %s", path);
    struct stat st;
    if (fstat(fd, &st) < 0)
        err(1, "fstat %s", path);
    if (st.st_dev != expected_dev || !S_ISREG(st.st_mode))
        errx(1, "unexpected device/type on %s", path);

    size_t cap = st.st_size > 0 ? (size_t)st.st_size : 4096U;
    uint8_t *buf = malloc(cap + 1);
    if (!buf)
        err(1, "malloc %s", path);
    size_t used = 0;
    for (;;) {
        if (used == cap) {
            cap *= 2;
            uint8_t *nb = realloc(buf, cap + 1);
            if (!nb)
                err(1, "realloc %s", path);
            buf = nb;
        }
        ssize_t got = read(fd, buf + used, cap - used);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            err(1, "read %s", path);
        }
        if (got == 0)
            break;
        used += (size_t)got;
    }
    close(fd);
    buf[used] = '\0';
    *out_len = used;
    return buf;
}

static void insert_into_trie(struct fw_node *root, const char *chip_dir, const char *fname,
                             const uint8_t *raw_data, size_t raw_len,
                             struct fw_blob ***pool, size_t *pool_cnt, size_t *pool_cap)
{
    bool is_txt = (strlen(fname) > 4 && strcmp(fname + strlen(fname) - 4, ".txt") == 0);
    char id_full[512];
    if (!is_txt)
        snprintf(id_full, sizeof(id_full), "%s/P-%s", chip_dir, fname);
    else
        snprintf(id_full, sizeof(id_full), "%s/%s", chip_dir, fname);

    char *dot = strrchr(id_full, '.');
    if (!dot)
        return;
    *dot = '\0';
    const char *ext = dot + 1;
    if (!map_ext(ext))
        return;

    for (char *p = id_full; *p; ++p) {
        if (*p == '/')
            *p = '_';
    }

    char *props_val[NUM_DIMS];
    memset(props_val, 0, sizeof(props_val));

    char *save = NULL;
    for (char *tok = strtok_r(id_full, "_", &save); tok; tok = strtok_r(NULL, "_", &save)) {
        if (!tok[0])
            continue;
        char *dash = strchr(tok, '-');
        if (!dash) {
            for (int d = 0; d < NUM_DIMS; ++d)
                free(props_val[d]);
            return;
        }
        *dash = '\0';
        const char *k = tok;
        const char *v = dash + 1;

        if (strcmp(k, "P") == 0) {
            const char * dash2 = strchr(v, '-');
            if (dash2) {
                size_t plen = (size_t)(dash2 - v);
                free(props_val[2]);
                free(props_val[6]);
                props_val[2] = strndup(v, plen);
                props_val[6] = strdup(dash2 + 1);
                continue;
            }
        }
        int dim_idx = -1;
        for (int d = 0; d < NUM_DIMS; ++d) {
            if (strcmp(k, DIMS[d]) == 0) {
                dim_idx = d;
                break;
            }
        }
        if (dim_idx < 0) {
            for (int d = 0; d < NUM_DIMS; ++d)
                free(props_val[d]);
            return;
        }
        free(props_val[dim_idx]);
        props_val[dim_idx] = strdup(v);
    }

    struct fw_node *cur = node_get_or_add(root, ext);
    for (int d = 0; d < NUM_DIMS; ++d) {
        if (props_val[d]) {
            cur = node_get_or_add(cur, props_val[d]);
            free(props_val[d]);
        }
    }

    struct fw_blob *blob = calloc(1, sizeof(*blob));
    if (!blob)
        err(1, "calloc fw_blob");
    if (is_txt) {
        blob->data = process_nvram_txt(raw_data, raw_len, &blob->len);
    } else {
        blob->data = malloc(raw_len ? raw_len : 1);
        if (!blob->data)
            err(1, "malloc fw_blob");
        if (raw_len)
            memcpy(blob->data, raw_data, raw_len);
        blob->len = raw_len;
    }
    uint8_t dig[32];
    a2251_sha256_buf(blob->data, blob->len, dig);
    a2251_hex_encode(dig, 32, blob->sha);

    if (*pool_cnt == *pool_cap) {
        size_t ncap = *pool_cap ? *pool_cap * 2 : 256;
        struct fw_blob **next = realloc(*pool, ncap * sizeof(*next));
        if (!next)
            err(1, "realloc pool");
        *pool = next;
        *pool_cap = ncap;
    }
    (*pool)[(*pool_cnt)++] = blob;
    cur->this_blob = blob;
}

static int wifi_release_block_cb(ext2_filsys fs, blk64_t *blocknr, e2_blkcnt_t blockcnt,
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

static void remove_existing_if_any(ext2_filsys fs, ext2_ino_t dir_ino, const char *name)
{
    ext2_ino_t old_ino = 0;
    if (ext2fs_lookup(fs, dir_ino, name, (int)strlen(name), NULL, &old_ino) != 0 || !old_ino)
        return;
    a2251_check_ext2(ext2fs_unlink(fs, dir_ino, name, old_ino, 0), "unlink existing brcm entry");
    struct ext2_inode ino_st;
    a2251_check_ext2(ext2fs_read_inode(fs, old_ino, &ino_st), "read unlinked brcm inode");
    if (ino_st.i_links_count > 0)
        ino_st.i_links_count--;
    if (ino_st.i_links_count == 0) {
        if (!LINUX_S_ISLNK(ino_st.i_mode) || !ext2fs_is_fast_symlink(&ino_st)) {
            a2251_check_ext2(ext2fs_block_iterate3(fs, old_ino, BLOCK_FLAG_DEPTH_TRAVERSE,
                                                   NULL, wifi_release_block_cb, NULL),
                             "free unlinked brcm blocks");
            a2251_check_ext2(ext2fs_read_inode(fs, old_ino, &ino_st), "reread unlinked brcm inode");
        }
        bool is_dir = LINUX_S_ISDIR(ino_st.i_mode);
        memset(&ino_st, 0, sizeof(ino_st));
        ino_st.i_dtime = (uint32_t)time(NULL);
        a2251_check_ext2(ext2fs_write_inode(fs, old_ino, &ino_st), "clear unlinked brcm inode");
        ext2fs_inode_alloc_stats2(fs, old_ino, -1, is_dir ? 1 : 0);
    } else {
        a2251_check_ext2(ext2fs_write_inode(fs, old_ino, &ino_st), "write unlinked brcm inode");
    }
}

int a2251_cmd_inject_wifi(int argc, char **argv)
{
    const char *wifi_dir = NULL;
    const char *drivers_img = NULL;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--wifi-dir") == 0 && i + 1 < argc)
            wifi_dir = argv[++i];
        else if (strcmp(argv[i], "--drivers-img") == 0 && i + 1 < argc)
            drivers_img = argv[++i];
        else
            errx(2, "usage: a2251-prep inject-wifi --wifi-dir /usr/share/firmware/wifi --drivers-img Drivers.img");
    }
    if (!wifi_dir || !drivers_img)
        errx(2, "inject-wifi requires --wifi-dir and --drivers-img");

    struct stat root_st;
    if (lstat(wifi_dir, &root_st) < 0)
        err(1, "lstat %s", wifi_dir);
    if (!S_ISDIR(root_st.st_mode))
        errx(1, "%s is not a directory", wifi_dir);

    struct fw_node *trie = node_new();
    struct fw_blob **pool = NULL;
    size_t pool_cnt = 0, pool_cap = 0;
    size_t imported_inputs = 0;

    for (size_t c = 0; c < sizeof(CHIP_DIRS) / sizeof(CHIP_DIRS[0]); ++c) {
        const char *chip = CHIP_DIRS[c];
        char chip_path[PATH_MAX];
        snprintf(chip_path, sizeof(chip_path), "%s/%s", wifi_dir, chip);

        struct stat cst;
        if (lstat(chip_path, &cst) < 0) {
            if (errno == ENOENT)
                continue;
            err(1, "lstat %s", chip_path);
        }
        if (cst.st_dev != root_st.st_dev || !S_ISDIR(cst.st_mode))
            continue;

        DIR *dp = opendir(chip_path);
        if (!dp)
            err(1, "opendir %s", chip_path);

        char **names = NULL;
        size_t ncnt = 0, ncap = 0;
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0)
                continue;
            if (ncnt == ncap) {
                size_t nc = ncap ? ncap * 2 : 128;
                char **nn = realloc(names, nc * sizeof(*nn));
                if (!nn)
                    err(1, "realloc names");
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
            qsort(names, ncnt, sizeof(*names), cmp_str_ptr);

        struct raw_chip_file *files = calloc(ncnt ? ncnt : 1, sizeof(*files));
        if (!files)
            err(1, "calloc raw_chip_file");

        for (size_t i = 0; i < ncnt; ++i) {
            files[i].name = names[i];
            bool is_trx = match_runtime_trx(names[i]);
            bool is_cal = match_calibration(names[i]);
            if (!is_trx && !is_cal)
                continue;

            char fpath[PATH_MAX * 2];
            int fn = snprintf(fpath, sizeof(fpath), "%s/%s", chip_path, names[i]);
            if (fn < 0 || (size_t)fn >= sizeof(fpath))
                errx(1, "Wi-Fi file path overflow");
            struct stat fst;
            if (lstat(fpath, &fst) < 0 || fst.st_dev != root_st.st_dev)
                continue;

            if (is_trx && S_ISLNK(fst.st_mode)) {
                char lbuf[256];
                ssize_t lsz = readlink(fpath, lbuf, sizeof(lbuf) - 1);
                if (lsz > 0 && lsz < 60) {
                    lbuf[lsz] = '\0';
                    if (!strchr(lbuf, '/') && match_runtime_trx(lbuf)) {
                        files[i].is_symlink = true;
                        files[i].link_dest = strdup(lbuf);
                    }
                }
            } else if (S_ISREG(fst.st_mode)) {
                files[i].data = read_regular_file_bytes(fpath, root_st.st_dev, &files[i].len);
                files[i].valid = true;
            }
        }
        free(names);

        /* Materialize intra-chip .trx symlink chains (cycle-safe, max 8 hops) */
        for (size_t i = 0; i < ncnt; ++i) {
            if (!files[i].is_symlink)
                continue;
            const char *target_name = files[i].link_dest;
            for (int hop = 0; hop < 8 && target_name; ++hop) {
                ssize_t found = -1;
                for (size_t j = 0; j < ncnt; ++j) {
                    if (strcmp(files[j].name, target_name) == 0) {
                        found = (ssize_t)j;
                        break;
                    }
                }
                if (found < 0)
                    break;
                if (files[found].valid && !files[found].is_symlink) {
                    files[i].data = malloc(files[found].len ? files[found].len : 1);
                    if (!files[i].data)
                        err(1, "malloc alias copy");
                    if (files[found].len)
                        memcpy(files[i].data, files[found].data, files[found].len);
                    files[i].len = files[found].len;
                    files[i].valid = true;
                    break;
                }
                if (files[found].is_symlink)
                    target_name = files[found].link_dest;
                else
                    break;
            }
        }

        for (size_t i = 0; i < ncnt; ++i) {
            if (files[i].valid) {
                insert_into_trie(trie, chip, files[i].name, files[i].data, files[i].len,
                                 &pool, &pool_cnt, &pool_cap);
                imported_inputs++;
            }
            free(files[i].name);
            free(files[i].link_dest);
            free(files[i].data);
        }
        free(files);
    }

    if (imported_inputs == 0)
        errx(1, "no supported Broadcom Wi-Fi firmware records found in %s", wifi_dir);

    node_prune(trie, 0);

    struct out_fw_entry *outs = NULL;
    size_t out_cnt = 0, out_cap = 0;
    const char *empty_ident[1] = { NULL };
    collect_outputs(trie, empty_ident, 0, &outs, &out_cnt, &out_cap);
    if (out_cnt == 0)
        errx(1, "Wi-Fi converter produced zero output files");
    qsort(outs, out_cnt, sizeof(*outs), cmp_out_fw);

    size_t runtime_cnt = 0;
    for (size_t i = 0; i < out_cnt; ++i) {
        if (outs[i].is_bin)
            runtime_cnt++;
    }
    if (runtime_cnt == 0)
        errx(1, "Wi-Fi converter produced zero .bin runtime files");

    /* Inject into Drivers.img /lib/firmware/brcm via libext2fs */
    ext2_filsys fs = a2251_open_ext4_rw(drivers_img);
    struct darwin_meta dir_meta, file_meta, link_meta;
    a2251_meta_init(&dir_meta, 0755, 0, 0, 0);
    a2251_meta_init(&file_meta, 0644, 0, 0, 0);
    a2251_meta_init(&link_meta, 0777, 0, 0, 0);

    ext2_ino_t brcm_ino = a2251_ensure_dir_path(fs, "lib/firmware/brcm", &dir_meta);

    struct dedup_rec {
        char sha[65];
        char *first_name;
        ext2_ino_t first_ino;
    };
    struct dedup_rec *seen = calloc(out_cnt, sizeof(*seen));
    if (!seen)
        err(1, "calloc dedup_rec");
    size_t seen_cnt = 0;

    for (size_t i = 0; i < out_cnt; ++i) {
        remove_existing_if_any(fs, brcm_ino, outs[i].filename);
        char zst_name[540];
        snprintf(zst_name, sizeof(zst_name), "%s.zst", outs[i].filename);
        remove_existing_if_any(fs, brcm_ino, zst_name);

        ssize_t match_idx = -1;
        for (size_t s = 0; s < seen_cnt; ++s) {
            if (strcmp(seen[s].sha, outs[i].blob->sha) == 0) {
                match_idx = (ssize_t)s;
                break;
            }
        }

        if (match_idx < 0) {
            ext2_ino_t ino = a2251_write_file_from_buf(fs, brcm_ino, outs[i].filename,
                                                       outs[i].blob->data, outs[i].blob->len,
                                                       &file_meta);
            snprintf(seen[seen_cnt].sha, sizeof(seen[seen_cnt].sha), "%s", outs[i].blob->sha);
            seen[seen_cnt].first_name = outs[i].filename;
            seen[seen_cnt].first_ino = ino;
            seen_cnt++;
        } else if (outs[i].is_bin) {
            a2251_create_symlink(fs, brcm_ino, outs[i].filename,
                                 seen[match_idx].first_name, &link_meta);
        } else {
            a2251_add_hardlink(fs, brcm_ino, outs[i].filename, seen[match_idx].first_ino);
        }
    }

    a2251_close_ext4(fs);
    a2251_run_e2fsck_ro(drivers_img);

    printf("injected_wifi_files=%zu runtime_bins=%zu unique_blobs=%zu\n",
           out_cnt, runtime_cnt, seen_cnt);

    free(seen);
    for (size_t i = 0; i < out_cnt; ++i)
        free(outs[i].filename);
    free(outs);
    node_free(trie);
    for (size_t i = 0; i < pool_cnt; ++i) {
        free(pool[i]->data);
        free(pool[i]);
    }
    free(pool);
    return 0;
}
