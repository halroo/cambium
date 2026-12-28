# SPDX-License-Identifier: MIT
CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror

INITRAMFS_BINS := \
	build/initramfs/verity \
	build/initramfs/boot-media \
	build/initramfs/macho-platform-helper

.PHONY: all darwin-netd darwin-btd initramfs-tools clean
all: darwin-netd darwin-btd initramfs-tools

darwin-netd:
	$(MAKE) -C services/darwin-netd

darwin-btd: build/darwin-btd/darwin-btd

build/darwin-btd/darwin-btd: services/darwin-btd/darwin-btd.c
	@mkdir -p $(dir $@)
	$(CC) -static $(CFLAGS) $< -o $@

initramfs-tools: $(INITRAMFS_BINS)

build/initramfs/verity: kernel/initramfs/verity.c
	@mkdir -p $(dir $@)
	$(CC) -static $(CFLAGS) $< -o $@

build/initramfs/boot-media: kernel/initramfs/boot-media.c
	@mkdir -p $(dir $@)
	$(CC) -static $(CFLAGS) $< -o $@

build/initramfs/macho-platform-helper: kernel/initramfs/mount-phase.c
	@mkdir -p $(dir $@)
	$(CC) -static $(CFLAGS) $< -o $@

clean:
	rm -rf build/darwin-netd build/darwin-btd build/initramfs
