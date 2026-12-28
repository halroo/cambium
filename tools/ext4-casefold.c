// SPDX-License-Identifier: MIT
/* Prepare unpublished ext4 stages for native Unicode casefolded lookup.
 * Rebuild directory indexes with e2fsck -D before mounting the result.
 */
#include <err.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ext2fs/ext2fs.h>
#include <openssl/evp.h>

struct name {
	ext2_ino_t ino;
	ext2_dirhash_t hash;
	unsigned char len;
	char text[EXT2_NAME_LEN + 1];
};

struct directory {
	struct name *names;
	size_t count, capacity;
	const struct ext2fs_nls_table *encoding;
};

static void check(errcode_t error, const char *operation)
{
	if (error)
		errx(1, "%s: %s", operation, error_message(error));
}

static int collect(ext2_ino_t dir, int type, struct ext2_dir_entry *entry,
		   int offset, int size, char *buffer, void *data)
{
	struct directory *d = data;
	struct name *name;
	char *bad;
	int len = ext2fs_dirent_name_len(entry);

	(void)offset;
	(void)size;
	(void)buffer;
	if (!entry->inode || type != DIRENT_OTHER_FILE)
		return 0;
	if (len <= 0 || len > EXT2_NAME_LEN)
		errx(1, "bad name length in directory %u", dir);
	if (d->count == d->capacity) {
		d->capacity = d->capacity ? d->capacity * 2 : 32;
		d->names = reallocarray(d->names, d->capacity, sizeof(*d->names));
		if (!d->names)
			err(1, "grow directory");
	}
	name = &d->names[d->count++];
	name->ino = entry->inode;
	name->len = len;
	memcpy(name->text, entry->name, len);
	name->text[len] = 0;
	if (ext2fs_check_encoded_name(d->encoding, name->text, len, &bad))
		errx(1, "invalid UTF-8 in directory %u, inode %u", dir, name->ino);
	/* Names containing default-ignorable characters may alias a reserved
	 * component even though the literal dot entries are skipped above. */
	for (size_t n = 0; n <= 2; ++n)
		if (!ext2fs_casefold_cmp(d->encoding, (unsigned char *)name->text, len,
					 (const unsigned char *)"..", n))
			errx(1, "reserved name after casefold in directory %u, inode %u",
			     dir, name->ino);
	check(ext2fs_dirhash2(EXT2_HASH_HALF_MD4, name->text, len, d->encoding,
			      EXT4_CASEFOLD_FL, NULL, &name->hash, NULL), "fold name");
	return 0;
}

static int compare(const void *left, const void *right)
{
	const struct name *a = left, *b = right;

	if (a->hash != b->hash)
		return a->hash < b->hash ? -1 : 1;
	return strcmp(a->text, b->text);
}

static void digest(EVP_MD_CTX *md, const void *data, size_t bytes)
{
	if (EVP_DigestUpdate(md, data, bytes) != 1)
		errx(1, "directory digest failed");
}

/* Hash logical names and inode numbers, independent of htree and block order. */
static void audit(struct directory *d, ext2_ino_t ino, EVP_MD_CTX *md)
{
	if (d->count > 1)
		qsort(d->names, d->count, sizeof(*d->names), compare);
	digest(md, &ino, sizeof(ino));
	digest(md, &d->count, sizeof(d->count));
	for (size_t i = 0; i < d->count; ++i) {
		struct name *a = &d->names[i];

		for (size_t j = i + 1; j < d->count && d->names[j].hash == a->hash; ++j) {
			struct name *b = &d->names[j];

			if (!ext2fs_casefold_cmp(d->encoding, (unsigned char *)a->text, a->len,
						(unsigned char *)b->text, b->len))
				errx(1, "casefold collision in directory %u: %s and %s",
				     ino, a->text, b->text);
		}
		digest(md, &a->ino, sizeof(a->ino));
		digest(md, &a->len, sizeof(a->len));
		digest(md, a->text, a->len);
	}
}

int main(int argc, char **argv)
{
	struct directory d = {0};
	struct ext2_inode inode;
	ext2_ino_t ino, *dirs = NULL;
	size_t count = 0, entries = 0;
	unsigned char sum[EVP_MAX_MD_SIZE];
	unsigned int length;
	EVP_MD_CTX *md;
	ext2_inode_scan scan;
	ext2_filsys fs;
	int flags = EXT2_FLAG_64BITS, mounted;
	bool mark, verify;

	if (argc != 3 || (strcmp(argv[1], "audit") && strcmp(argv[1], "mark") &&
			  strcmp(argv[1], "verify")))
		errx(2, "usage: %s audit|mark|verify STAGING-IMAGE", argv[0]);
	mark = !strcmp(argv[1], "mark");
	verify = !strcmp(argv[1], "verify");
	initialize_ext2_error_table();
	if (mark) {
		check(ext2fs_check_if_mounted(argv[2], &mounted), "check mount");
		if (mounted & (EXT2_MF_MOUNTED | EXT2_MF_BUSY))
			errx(1, "staging filesystem is in use");
		flags |= EXT2_FLAG_RW | EXT2_FLAG_EXCLUSIVE;
	}
	check(ext2fs_open(argv[2], flags, 0, 0, unix_io_manager, &fs), "open ext4");
	if ((mark || verify || ext2fs_has_feature_casefold(fs->super)) &&
	    (!ext2fs_has_feature_casefold(fs->super) ||
	     fs->super->s_encoding != EXT4_ENC_UTF8_12_1))
		errx(1, "expected ext4 casefold with UTF-8 12.1");
	d.encoding = ext2fs_load_nls_table(EXT4_ENC_UTF8_12_1);
	md = EVP_MD_CTX_new();
	if (!d.encoding || !md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1)
		errx(1, "cannot initialize Unicode or digest");
	check(ext2fs_read_inode_bitmap(fs), "read inode bitmap");
	check(ext2fs_open_inode_scan(fs, 0, &scan), "open inode scan");
	for (;;) {
		check(ext2fs_get_next_inode(scan, &ino, &inode), "scan inode");
		if (!ino)
			break;
		if (!LINUX_S_ISDIR(inode.i_mode) || !ext2fs_test_inode_bitmap2(fs->inode_map, ino))
			continue;
		if (inode.i_flags & EXT4_ENCRYPT_FL)
			errx(1, "encrypted directory %u requires a separate import", ino);
		if (verify && !(inode.i_flags & EXT4_CASEFOLD_FL))
			errx(1, "missing casefold flag on directory %u", ino);
		d.count = 0;
		check(ext2fs_dir_iterate2(fs, ino, 0, NULL, collect, &d), "read directory");
		audit(&d, ino, md);
		entries += d.count;
		if (mark) {
			if (!(count % 4096)) {
				dirs = reallocarray(dirs, count + 4096, sizeof(*dirs));
				if (!dirs)
					err(1, "grow inode list");
			}
			dirs[count] = ino;
		}
		++count;
	}
	ext2fs_close_inode_scan(scan);
	if (!count || EVP_DigestFinal_ex(md, sum, &length) != 1)
		errx(1, "incomplete directory scan");
	EVP_MD_CTX_free(md);
	free(d.names);

	/* A collision anywhere must fail before the first inode write. */
	if (mark) {
		for (size_t i = 0; i < count; ++i) {
			check(ext2fs_read_inode(fs, dirs[i], &inode), "reread directory");
			inode.i_flags |= EXT4_CASEFOLD_FL;
			check(ext2fs_write_inode(fs, dirs[i], &inode), "set casefold");
		}
		free(dirs);
	}
	check(ext2fs_close(fs), "close ext4");
	printf("directories=%zu entries=%zu names_sha256=", count, entries);
	for (unsigned int i = 0; i < length; ++i)
		printf("%02x", sum[i]);
	puts("");
	return 0;
}
