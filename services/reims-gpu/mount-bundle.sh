#!/bin/busybox sh
# SPDX-License-Identifier: MIT
# Run before launchd, after the verified driver runtime has been mounted.
set -eu
bb=/bin/busybox
root=${1:?Darwin root mountpoint}
ext=$root/System/Library/Extensions
bundle=reims-graphics.bundle
stage=/reims/sle-overlay
base=/reims/system-extensions
[ -d "$ext" ] && [ ! -L "$ext" ] || exit 1
[ ! -L "$ext/$bundle" ] || exit 1
[ ! -L "$root/Library/GPUBundles" ] || exit 1
if [ -e "$root/Library/GPUBundles/$bundle" ] || [ -L "$root/Library/GPUBundles/$bundle" ]; then
    echo 'reims: conflicting Data volume GPU plugin' >&2
    exit 1
fi

# Prepare only our signed user-space bundle. Never change the contents or
# attributes of the original System or the read-only driver volume.
$bb mkdir "$stage"
# OverlayFS requires matching casefold policy and encoding across layers.
# Mirror the lookup behavior of the System tree before populating the stage,
# so subdirectories inherit the same policy on direct bind mounts as well.
if [ "$ext" -ef "$root/System/Library/extensions" ]; then
    $bb mount -t tmpfs -o mode=755,nosuid,nodev,casefold=utf8-12.1.0,root_casefold tmpfs "$stage"
fi
$bb cp -a "/reims/$bundle" "$stage/"
$bb find "$stage/$bundle" -exec /reims/setfattr \
    -n trusted.darwin.com.apple.rootless -v KernelExtensionManagement '{}' +
$bb mount -o bind "$stage" "$stage"
$bb mount -o remount,bind,ro,nosuid,nodev "$stage"

# New System images reserve an empty directory at composition time. Only
# the driver is a separate mount. Refuse to obscure an existing installation.
if [ -e "$ext/$bundle" ]; then
    [ -d "$ext/$bundle" ] && [ -z "$($bb ls -A "$ext/$bundle")" ] || exit 1
    $bb mount -o bind "$stage/$bundle" "$ext/$bundle"
    echo 'reims: system driver mount ready'
    exit 0
fi

# Already sealed images have no slot. Merge the two directories read-only,
# then retain the native System mounts of existing user-space bundles. CGL
# checks the volume of each renderer when discovering available devices.
$bb mkdir "$base"
$bb mount -o bind "$ext" "$base"
trap '$bb umount "$base"' EXIT
$bb mount -t overlay overlay -o "ro,lowerdir=$stage:$base" "$ext"
for item in "$base/"*.bundle; do
    [ -d "$item" ] && [ ! -L "$item" ] || continue
    if ! $bb mount -o bind "$item" "$ext/${item##*/}"; then
        $bb umount -l "$ext"
        exit 1
    fi
done
echo 'reims: read-only driver merge ready, original renderer volumes preserved'
