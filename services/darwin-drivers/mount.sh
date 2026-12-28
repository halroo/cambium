#!/bin/busybox sh
# SPDX-License-Identifier: MIT
# Installed media place the driver image after the System verity tree. Older
# layouts with just the tree keep the same authenticated image on Data.
# Live media expose the same verified image directly from the payload.
set -eu
bb=/bin/busybox
read -r length < /driver.bytes
src=$1
kind=$2
case "$2" in
    installed)
        read -r sectors < "/sys/class/block/${src##*/}/size"
        # The System tree uses 4 KiB blocks, 128 SHA-256 digests per block,
        # no superblock. Select by geometry before attempting verification.
        # Never switch sources after an authentication or mount failure.
        read -r blocks digest salt < /verity.geometry
        tree=0
        while [ "$blocks" -gt 1 ]; do
            blocks=$(((blocks + 127) / 128))
            tree=$((tree + blocks * 4096))
        done
        bytes=$((sectors * 512))
        if [ "$bytes" = "$tree" ]; then
            [ -n "${3:-}" ] || exit 1
            src=$3/.darwin-drivers.img
            [ -f "$src" ] && [ ! -L "$src" ] || exit 1
            [ "$($bb stat -c '%u:%g:%a:%h:%s' "$src")" = "0:0:400:1:$length" ] || exit 1
            offset=0
            source=data-file
        else
            offset=$((bytes - length))
            [ "$offset" -ge "$tree" ] && [ $((offset % 4096)) = 0 ] || exit 1
            source=hash-tail
        fi
        # System init has already registered all roots with LoadPin.
        set --
        ;;
    live)
        [ "$($bb stat -c %s "$src")" = "$length" ] || exit 1
        offset=0
        source=live
        set -- /trusted.digests
        ;;
    *) exit 2 ;;
esac
loop=$($bb losetup -f)
$bb losetup -r -o "$offset" "$loop" "$src"
/bin/verity --name darwin-drivers --appended-hash "$loop" "$loop" /driver.geometry "$@"
$bb mkdir -p /drivers /run /sbin /lib /lib64 /etc
device=
for entry in /sys/block/dm-*/dm/name; do
    read -r name < "$entry"
    if [ "$name" = darwin-drivers ]; then
        node=${entry%/dm/name}
        device="/dev/${node##*/}"
        break
    fi
done
[ -b "$device" ]
$bb mount -t ext4 -o ro,noload,nodev,nosuid,noatime "$device" /drivers
release=$($bb uname -r)
[ -s "/drivers/lib/modules/$release/modules.alias.bin" ]
bind_dir() {
    $bb mkdir -p "$2"
    $bb mount -o bind "$1" "$2"
}
if [ "$kind" = live ]; then
    # Keep the Live installer's own libc, fsck and font libraries.
    for path in lib/firmware lib/modules; do
        bind_dir "/drivers/$path" "/$path"
    done
    for file in /drivers/lib/x86_64-linux-gnu/* /drivers/lib64/*; do
        target=${file#/drivers}
        [ -f "$file" ] || continue
        $bb mkdir -p "${target%/*}"
        [ -e "$target" ] || $bb ln -s "$file" "$target"
    done
else
    for path in lib lib64 etc/vulkan darwin-net; do
        if [ -d "/drivers/$path" ]; then bind_dir "/drivers/$path" "/$path"; fi
    done
    # /reims/cache is writable and private to this boot.
    if [ -d /drivers/reims ]; then
        $bb mkdir -p /reims
        for file in /drivers/reims/*; do
            target=${file#/drivers}
            if [ -d "$file" ]; then
                bind_dir "$file" "$target"
            else
                $bb ln -s "$file" "$target"
            fi
        done
    fi
    for file in /drivers/bin/darwin-* /drivers/sbin/*; do
        [ -f "$file" ] || continue
        target=${file#/drivers}
        [ -e "$target" ] || $bb ln -s "$file" "$target"
    done
fi
if [ -d /drivers/etc/modprobe.d ]; then
    bind_dir /drivers/etc/modprobe.d /etc/modprobe.d
fi
[ -x /sbin/modprobe ] || $bb ln -s /drivers/sbin/modprobe /sbin/modprobe
# Built-in cfg80211 requests the regulatory database before the driver
# volume exists. Retry through nl80211 before probing any wireless device.
if [ -d /sys/module/cfg80211 ] && [ -x /sbin/iw ] &&
   { [ -f /lib/firmware/regulatory.db ] || [ -f /lib/firmware/regulatory.db.zst ] || [ -f /lib/firmware/regulatory.db.xz ]; }; then
    /sbin/iw reg reload || echo 'driver-layer: regulatory database reload failed' >&2
fi
echo "driver-layer: verified $release on $device offset=$offset source=$source"
/drivers/bin/driverd </dev/null
