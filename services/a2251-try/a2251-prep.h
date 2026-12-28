/* SPDX-License-Identifier: MIT */
#ifndef A2251_PREP_H
#define A2251_PREP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <ext2fs/ext2fs.h>

#define A2251_BLOCK_SIZE       4096U
#define A2251_FIRMLINK_COUNT   19U

/* Darwin BSD flags */
#define DARWIN_UF_COMPRESSED   0x00000020U
#define DARWIN_UF_HIDDEN       0x00008000U
#define DARWIN_SF_RESTRICTED   0x00080000U
#define DARWIN_SF_NOUNLINK     0x00100000U
#define DARWIN_SF_FIRMLINK     0x00800000U

struct darwin_xattr {
    char *name;       /* full ext4 xattr name, e.g. "trusted.darwin.com.apple.rootless" */
    uint8_t *value;
    size_t value_len;
};

struct darwin_meta {
    uint16_t mode;    /* permission + suid/sgid/sticky bits (& 07777) */
    uint32_t uid;
    uint32_t gid;
    uint32_t bsd_flags;
    int64_t mtime_sec;
    uint32_t mtime_nsec;
    int64_t atime_sec;
    uint32_t atime_nsec;
    int64_t ctime_sec;
    uint32_t ctime_nsec;
    int64_t crtime_sec;
    uint32_t crtime_nsec;
    struct darwin_xattr *xattrs;
    size_t xattr_count;
};

struct hardlink_entry {
    dev_t dev;
    ino_t ino;
    ext2_ino_t ext2_ino;
};

struct hardlink_map {
    struct hardlink_entry *entries;
    size_t count;
    size_t cap;
};

struct firmlink_pair {
    char *source; /* relative path without leading slash, e.g. "Users" */
    char *target; /* relative path on Data without leading slash, e.g. "Users" */
};

/* Tool execution & path discovery */
void a2251_set_prog_path(const char *argv0);
void a2251_find_tool(const char *tool_name, char *out, size_t out_sz);
void a2251_run_cmd(char *const argv[], const char *desc, bool allow_exit_1);
void a2251_run_e2fsck_ro(const char *img_path);
void a2251_format_ext4(const char *img_path, uint64_t size_bytes, uint64_t inode_count, bool no_journal);
void a2251_apply_casefold(const char *img_path);

/* Host Darwin metadata inspection (portable across macOS & Linux test harnesses) */
void a2251_meta_init(struct darwin_meta *m, uint16_t mode, uint32_t uid, uint32_t gid, uint32_t bsd_flags);
void a2251_meta_free(struct darwin_meta *m);
void a2251_meta_add_xattr(struct darwin_meta *m, const char *ext4_name, const void *val, size_t len);
bool a2251_valid_xattr_chars(const char *name);
void a2251_read_host_meta(const char *host_path, const struct stat *st, struct darwin_meta *out);

/* libext2fs manipulation helpers */
void a2251_check_ext2(errcode_t err, const char *op);
ext2_filsys a2251_open_ext4_rw(const char *img_path);
void a2251_close_ext4(ext2_filsys fs);
void a2251_remove_lost_and_found(ext2_filsys fs);

void a2251_hl_free(struct hardlink_map *hl);
ext2_ino_t a2251_hl_lookup(const struct hardlink_map *hl, dev_t dev, ino_t ino);
void a2251_hl_insert(struct hardlink_map *hl, dev_t dev, ino_t ino, ext2_ino_t ext2_ino);

void a2251_apply_inode_meta(ext2_filsys fs, ext2_ino_t ino, const struct darwin_meta *meta);
ext2_ino_t a2251_ensure_dir(ext2_filsys fs, ext2_ino_t parent, const char *name,
                            const struct darwin_meta *meta, bool *created);
ext2_ino_t a2251_ensure_dir_path(ext2_filsys fs, const char *rel_path, const struct darwin_meta *meta);
ext2_ino_t a2251_create_symlink(ext2_filsys fs, ext2_ino_t parent, const char *name,
                                const char *target, const struct darwin_meta *meta);
void a2251_add_hardlink(ext2_filsys fs, ext2_ino_t parent, const char *name, ext2_ino_t target_ino);
ext2_ino_t a2251_write_file_from_fd(ext2_filsys fs, ext2_ino_t parent, const char *name,
                                    int fd, const struct darwin_meta *meta);
ext2_ino_t a2251_write_file_from_buf(ext2_filsys fs, ext2_ino_t parent, const char *name,
                                     const void *buf, size_t len, const struct darwin_meta *meta);
bool a2251_lookup_path(ext2_filsys fs, const char *rel_path, ext2_ino_t *out_ino, uint16_t *out_mode);
char *a2251_read_symlink_target(ext2_filsys fs, ext2_ino_t ino);

/* Subcommands */
int a2251_cmd_compose_system(int argc, char **argv);
int a2251_cmd_compose_preboot(int argc, char **argv);
int a2251_cmd_init_data(int argc, char **argv);
int a2251_cmd_inject_data(int argc, char **argv);
int a2251_cmd_inject_wifi(int argc, char **argv);
int a2251_cmd_verity_seal(int argc, char **argv);
int a2251_cmd_pack_initrd_tail(int argc, char **argv);

#endif /* A2251_PREP_H */
