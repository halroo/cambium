#!/bin/busybox sh
# SPDX-License-Identifier: MIT
set -eu

bb=/bin/busybox
root=/macos
data=$root/System/Volumes/Data
preboot=$root/System/Volumes/Preboot
have_preboot=0
[ ! -f /preboot-verity.geometry ] || have_preboot=1
trap 'echo "macos-boot: init setup failed" >&2; $bb reboot -f' EXIT

fail() {
    printf 'macos-boot: %s\n' "$1" >&2
    exit 1
}

actual_dir() {
    [ -d "$1" ] && [ "$($bb realpath "$1")" = "$1" ]
}

empty_dir() {
    actual_dir "$1" || return 1
    first=$($bb find "$1" -mindepth 1 -maxdepth 1 -print -quit) || return 1
    [ -z "$first" ]
}

$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
$bb mount -t securityfs securityfs /sys/kernel/security
$bb mount -t devtmpfs devtmpfs /dev
if [ -d /sys/kernel/config ]; then
    $bb mount -t configfs configfs /sys/kernel/config 2>/dev/null || true
fi
if [ -d /sys/firmware/efi/efivars ]; then
    $bb mount -t efivarfs efivarfs /sys/firmware/efi/efivars 2>/dev/null || true
fi
cs_dir=/sys/devices/system/clocksource/clocksource0
if [ -r "$cs_dir/available_clocksource" ] && [ -w "$cs_dir/current_clocksource" ]; then
    read -r cur_cs < "$cs_dir/current_clocksource" || cur_cs=""
    read -r avail_cs < "$cs_dir/available_clocksource" || avail_cs=""
    case " $avail_cs " in
        *" tsc "*)
            if [ "$cur_cs" != "tsc" ]; then
                echo tsc > "$cs_dir/current_clocksource" 2>/dev/null || true
            fi
            ;;
    esac
fi

if [ "$have_preboot" = 1 ]; then
    /bin/boot-media --have-preboot || fail 'System, verity, Preboot, or Data storage unavailable'
else
    /bin/boot-media || fail 'System, verity, or Data storage unavailable'
fi
. /boot-devices.sh
$bb rm -f /boot-devices.sh

verify_coexist_file() {
    [ -f "$1" ] && [ ! -L "$1" ] || fail "missing regular coexistence image: $1"
    [ "$($bb stat -c '%u:%g:%a:%h' "$1")" = "0:0:400:1" ] ||
        fail "invalid coexistence image metadata on $1"
}

for q in /sys/block/vd*/queue/scheduler; do
    [ -w "$q" ] && echo none > "$q" 2>/dev/null || true
done

if [ "${boot_coexist:-0}" = 1 ] || [ -z "$boot_system" ]; then
    $bb mkdir -p /data-host
    # Do not defer timestamps to final iput. Under pressure the dentry shrinker
    # can otherwise enter ext4's journal and a NOFAIL allocation from kswapd.
    $bb mount -t ext4 -o rw,relatime,darwin_flags "$boot_data" /data-host
    verify_coexist_file /data-host/.darwin-system.img
    verify_coexist_file /data-host/.darwin-system.hash
    boot_system=$($bb losetup -f) || fail 'no free loop device for System image'
    $bb losetup -r "$boot_system" /data-host/.darwin-system.img ||
        fail 'unable to attach read-only System loop device'
    boot_system_hash=$($bb losetup -f) || fail 'no free loop device for System verity tree'
    $bb losetup -r "$boot_system_hash" /data-host/.darwin-system.hash ||
        fail 'unable to attach read-only System verity loop device'
    if [ "$have_preboot" = 1 ]; then
        verify_coexist_file /data-host/.darwin-preboot.img
        verify_coexist_file /data-host/.darwin-preboot.hash
        boot_preboot=$($bb losetup -f) || fail 'no free loop device for Preboot image'
        $bb losetup -r "$boot_preboot" /data-host/.darwin-preboot.img ||
            fail 'unable to attach read-only Preboot loop device'
        boot_preboot_hash=$($bb losetup -f) || fail 'no free loop device for Preboot verity tree'
        $bb losetup -r "$boot_preboot_hash" /data-host/.darwin-preboot.hash ||
            fail 'unable to attach read-only Preboot verity loop device'
        /bin/boot-media --have-preboot --finalize-coexist \
            "$boot_system" "$boot_system_hash" "$boot_preboot" "$boot_preboot_hash" ||
            fail 'unable to finalize coexistence boot-devices manifest'
    else
        /bin/boot-media --finalize-coexist "$boot_system" "$boot_system_hash" ||
            fail 'unable to finalize coexistence boot-devices manifest'
    fi
    printf 'macos-boot: resolved coexistence storage system=%s hash=%s data=%s (whole=%s)\n' \
        "$boot_system" "$boot_system_hash" "$boot_data" "$boot_data_whole"
    /bin/verity "$boot_system" "$boot_system_hash" /verity.geometry /trusted.digests
    $bb mount -t ext4 -o ro,noload,noatime,darwin_flags /dev/dm-0 "$root"
    empty_dir "$data" || fail 'System/Volumes/Data must be an empty directory on System'
    $bb mount --move /data-host "$data"
    $bb rmdir /data-host
else
    printf 'macos-boot: resolved storage system=%s hash=%s data=%s (whole=%s)\n' \
        "$boot_system" "$boot_system_hash" "$boot_data" "$boot_data_whole"
    /bin/verity "$boot_system" "$boot_system_hash" /verity.geometry /trusted.digests
    $bb mount -t ext4 -o ro,noload,noatime,darwin_flags /dev/dm-0 "$root"
    empty_dir "$data" || fail 'System/Volumes/Data must be an empty directory on System'
    # Do not defer timestamps to final iput. Under pressure the dentry shrinker
    # can otherwise enter ext4's journal and a NOFAIL allocation from kswapd.
    $bb mount -t ext4 -o rw,relatime,darwin_flags "$boot_data" "$data"
fi

# Apply first-boot language seed passed by the Live Installer (cmdline or Data seed file), once.
if [ ! -f "$data/private/var/db/.DarwinFirstBootLanguageApplied" ]; then
    fb_lang=""
    fb_locale=""
    if [ -r "$data/private/var/db/.DarwinFirstBootLanguage" ]; then
        while IFS='=' read -r k v; do
            case "$k" in
                DARWIN_LANG) fb_lang="$v" ;;
                DARWIN_LOCALE) fb_locale="$v" ;;
            esac
        done < "$data/private/var/db/.DarwinFirstBootLanguage"
    fi
    for tok in $($bb cat /proc/cmdline 2>/dev/null || true); do
        case "$tok" in
            darwin.lang=*) fb_lang="${tok#darwin.lang=}" ;;
            darwin.locale=*) fb_locale="${tok#darwin.locale=}" ;;
        esac
    done
    case "$fb_lang" in
        ''|*[!A-Za-z0-9._-]*) fb_lang="" ;;
    esac
    case "$fb_locale" in
        ''|*[!A-Za-z0-9._-]*) fb_locale="" ;;
    esac
    if [ -n "$fb_lang" ]; then
        [ -n "$fb_locale" ] || fb_locale="en_US"
        $bb mkdir -p "$data/Library/Preferences" "$data/private/var/root/Library/Preferences" "$data/private/var/db"
        $bb cat > "$data/Library/Preferences/.GlobalPreferences.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AppleLanguages</key>
	<array>
		<string>${fb_lang}</string>
	</array>
	<key>AppleLocale</key>
	<string>${fb_locale}</string>
</dict>
</plist>
EOF
        $bb chmod 0644 "$data/Library/Preferences/.GlobalPreferences.plist"
        $bb cat > "$data/private/var/root/Library/Preferences/.GlobalPreferences.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>AppleKeyboardUIMode</key>
	<integer>3</integer>
	<key>AppleLanguages</key>
	<array>
		<string>${fb_lang}</string>
	</array>
	<key>AppleLocale</key>
	<string>${fb_locale}</string>
</dict>
</plist>
EOF
        $bb chmod 0600 "$data/private/var/root/Library/Preferences/.GlobalPreferences.plist"
        $bb rm -f "$data/private/var/db/.RunLanguageChooserToo"
        printf 'DARWIN_LANG=%s\nDARWIN_LOCALE=%s\n' "$fb_lang" "$fb_locale" > "$data/private/var/db/.DarwinFirstBootLanguageApplied"
        $bb chmod 0644 "$data/private/var/db/.DarwinFirstBootLanguageApplied"
        echo "macos-boot: applied first-boot language lang=${fb_lang} locale=${fb_locale}"
    fi
fi

if [ "$have_preboot" = 1 ]; then
    actual_dir "$preboot" || fail 'missing System/Volumes/Preboot mountpoint'
    # All roots were installed in LoadPin by the first verity invocation.
    /bin/verity --name darwin-preboot "$boot_preboot" "$boot_preboot_hash" /preboot-verity.geometry
    $bb mount -t ext4 -o ro,noload,noatime,darwin_flags /dev/dm-1 "$preboot"
    echo "macos-boot: independent read-only Preboot mounted; geometry: $($bb cat /preboot-verity.geometry)"
fi

# Allocate the driver mapping after System and Preboot to preserve their
# fixed Darwin disk aliases. The netlink listener survives the launchd chroot.
if [ -f /driver.geometry ]; then
    "$bb" sh /bin/mount-drivers "$boot_system_hash" installed "$data" ||
        fail 'verified driver volume or coldplug unavailable'
fi

# The verified image supplies the original System-to-Data path table.
firmlinks=$root/usr/share/firmlinks
[ -s "$firmlinks" ] && [ "$($bb realpath "$firmlinks")" = "$firmlinks" ] || fail 'missing System firmlink table'
while read -r system_path data_path extra || [ -n "$system_path" ]; do
    case "$system_path" in
        ''|\#*) continue ;;
        /*) ;;
        *) fail "invalid System firmlink path: $system_path" ;;
    esac
    case "$data_path" in
        ''|/*) fail "invalid Data firmlink path: $data_path" ;;
    esac
    [ -z "$extra" ] || fail "invalid firmlink record for $system_path"
    source=$data/$data_path
    target=$root$system_path
    actual_dir "$source" || fail "missing Data firmlink directory: $data_path"
    empty_dir "$target" || fail "System firmlink target must be an empty directory: $system_path"
    $bb mount -o bind "$source" "$target"
done < "$firmlinks"

actual_dir "$root/dev" || fail 'missing System device mountpoint'
$bb mkdir -p /dev/pts /dev/shm /dev/fd
$bb mount -t devpts -o mode=0620,ptmxmode=0666 devpts /dev/pts 2>/dev/null || true
$bb mount -t darwinshm -o mode=1777,nodev,nosuid,noexec darwinshm /dev/shm
$bb mount -t fdesc -o nodev,nosuid,noexec fdesc /dev/fd 2>/dev/null || true
$bb ln -snf fd/0 /dev/stdin
$bb ln -snf fd/1 /dev/stdout
$bb ln -snf fd/2 /dev/stderr
$bb sh /bin/desktop-devices
/bin/boot-media --init-audio || true
if [ -r /sys/module/drm_macho_client/parameters/prefer_external ]; then
    read -r prefer_ext < /sys/module/drm_macho_client/parameters/prefer_external || prefer_ext="N"
    if [ "$prefer_ext" = "Y" ] || [ "$prefer_ext" = "1" ]; then
        ext_conn=0
        for st in /sys/class/drm/card*-DP-*/status /sys/class/drm/card*-HDMI-*/status; do
            [ -r "$st" ] || continue
            read -r cur_st < "$st" || cur_st=""
            [ "$cur_st" = "connected" ] && ext_conn=1
        done
        if [ "$ext_conn" = 0 ]; then
            for st in /sys/class/drm/card*-DP-*/status /sys/class/drm/card*-HDMI-*/status; do
                [ -w "$st" ] && echo detect > "$st" 2>/dev/null || true
            done
        fi
    fi
fi
# WindowServer uses the _windowserver account (UID 88).
for card in /dev/fb[0-9]* /dev/dri/card[0-9]*; do
    [ -c "$card" ] || continue
    $bb chmod 0600 "$card"
    $bb chown 88:0 "$card"
done
link_disk_partitions() {
    whole_dev=$1
    unit=$2
    whole_base=${whole_dev#/dev/}
    [ -d "/sys/block/$whole_base" ] || return 0
    for part_dir in "/sys/block/$whole_base/$whole_base"*; do
        [ -r "$part_dir/partition" ] || continue
        read -r part_no < "$part_dir/partition" || continue
        part_base=${part_dir##*/}
        [ -b "/dev/$part_base" ] || continue
        $bb ln -f "/dev/$part_base" "/dev/disk${unit}s${part_no}" 2>/dev/null || true
        $bb ln -f "/dev/$part_base" "/dev/rdisk${unit}s${part_no}" 2>/dev/null || true
    done
}

$bb ln /dev/dm-0 /dev/disk0
$bb ln /dev/dm-0 /dev/rdisk0
$bb ln "$boot_data_whole" /dev/disk1
$bb ln "$boot_data_whole" /dev/rdisk1
link_disk_partitions "$boot_data_whole" 1
next_unit=2
if [ "$have_preboot" = 1 ]; then
    $bb ln /dev/dm-1 /dev/disk2
    $bb ln /dev/dm-1 /dev/rdisk2
    next_unit=3
fi
for extra_disk in $boot_extra_disks; do
    [ "$next_unit" -lt 8 ] || break
    [ -b "$extra_disk" ] || continue
    $bb ln "$extra_disk" "/dev/disk$next_unit"
    $bb ln "$extra_disk" "/dev/rdisk$next_unit"
    link_disk_partitions "$extra_disk" "$next_unit"
    printf 'macos-boot: published secondary disk %s as disk%s\n' "$extra_disk" "$next_unit"
    next_unit=$((next_unit + 1))
done

if [ -w /sys/kernel/mm/transparent_hugepage/enabled ]; then
    echo madvise > /sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true
fi
if [ -w /sys/kernel/mm/transparent_hugepage/defrag ]; then
    echo never > /sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null || true
fi
if [ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ]; then
    echo advise > /sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || true
fi
for gov in /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor; do
    [ -w "$gov" ] && echo powersave > "$gov" 2>/dev/null || true
done
# Upstream HZ=1000 iowait boost latches HWP_REQ.min across MWAIT, hurting single-core Turbo & idle C6.
if [ -w /sys/devices/system/cpu/intel_pstate/hwp_dynamic_boost ]; then
    echo 0 > /sys/devices/system/cpu/intel_pstate/hwp_dynamic_boost 2>/dev/null || true
fi
for epp in /sys/devices/system/cpu/cpu*/cpufreq/energy_performance_preference; do
    [ -w "$epp" ] || continue
    echo 32 > "$epp" 2>/dev/null || echo balance_performance > "$epp" 2>/dev/null || true
done
rapl=/sys/class/powercap/intel-rapl:0
if [ -r "$rapl/constraint_0_max_power_uw" ] && [ -r "$rapl/constraint_0_power_limit_uw" ] && [ -w "$rapl/constraint_0_power_limit_uw" ]; then
    read -r rapl_tdp < "$rapl/constraint_0_max_power_uw" || rapl_tdp=0
    read -r rapl_pl1 < "$rapl/constraint_0_power_limit_uw" || rapl_pl1=0
    if [ "$rapl_tdp" -ge 10000000 ] 2>/dev/null && [ "$rapl_tdp" -le 45000000 ] 2>/dev/null && [ "$rapl_pl1" -gt $((rapl_tdp * 3 / 2)) ] 2>/dev/null; then
        target_pl1=$((rapl_tdp * 6 / 7))
        target_pl2=$((rapl_tdp * 11 / 7))
        echo "$target_pl1" > "$rapl/constraint_0_power_limit_uw" 2>/dev/null || true
        if [ -w "$rapl/constraint_1_power_limit_uw" ]; then
            echo "$target_pl2" > "$rapl/constraint_1_power_limit_uw" 2>/dev/null || true
        fi
    fi
fi

platform=/dev/linux-platform
$bb mkdir -m 0755 "$platform"
if [ -d /drivers/lib/firmware ]; then
    # The firmware loader resolves names from PID 1's root. Keep the same
    # authenticated tree available on both sides of the launchd chroot.
    $bb mkdir -m 0755 "$platform/firmware"
    $bb mount -o bind /drivers/lib/firmware "$platform/firmware"
    $bb mount -o remount,bind,ro,nosuid,nodev,noexec "$platform/firmware"
    echo "$platform/firmware" > /sys/module/firmware_class/parameters/path
fi
stock_mount=$root/sbin/mount
[ -f "$stock_mount" ] && [ "$($bb realpath "$stock_mount")" = "$stock_mount" ] || fail 'missing original /sbin/mount'
stock_fsck_apfs=$root/System/Library/Filesystems/apfs.fs/Contents/Resources/fsck_apfs
for path in apple-mount verity.geometry boot-devices; do
    : > "$platform/$path"
done
$bb mount -o bind "$stock_mount" "$platform/apple-mount"
$bb mount -o remount,bind,ro,nosuid,nodev "$platform/apple-mount"
if [ -f "$stock_fsck_apfs" ] && [ "$($bb realpath "$stock_fsck_apfs")" = "$stock_fsck_apfs" ]; then
    : > "$platform/apple-fsck-apfs"
    $bb mount -o bind "$stock_fsck_apfs" "$platform/apple-fsck-apfs"
    $bb mount -o remount,bind,ro,nosuid,nodev "$platform/apple-fsck-apfs"
fi
$bb mount -o bind /verity.geometry "$platform/verity.geometry"
$bb mount -o remount,bind,ro,nosuid,nodev,noexec "$platform/verity.geometry"
$bb mount -o bind /boot-devices "$platform/boot-devices"
$bb mount -o remount,bind,ro,nosuid,nodev,noexec "$platform/boot-devices"
if [ "$have_preboot" = 1 ]; then
    : > "$platform/preboot-verity.geometry"
    $bb mount -o bind /preboot-verity.geometry "$platform/preboot-verity.geometry"
    $bb mount -o remount,bind,ro,nosuid,nodev,noexec "$platform/preboot-verity.geometry"
fi
$bb mount -o rbind /dev "$root/dev"
$bb mount -o bind /macho-platform-helper "$stock_mount"
$bb mount -o remount,bind,ro,nosuid,nodev "$stock_mount"
if [ -f "$platform/apple-fsck-apfs" ]; then
    $bb mount -o bind /macho-platform-helper "$stock_fsck_apfs"
    $bb mount -o remount,bind,ro,nosuid,nodev "$stock_fsck_apfs"
fi
$bb ip link set lo up
if [ -b /dev/zram0 ] && [ -w /sys/block/zram0/disksize ]; then
    echo 3221225472 > /sys/block/zram0/disksize
    $bb mkswap /dev/zram0 >/dev/null
    $bb swapon -d /dev/zram0
    [ -w /proc/sys/vm/page-cluster ] && echo 0 > /proc/sys/vm/page-cluster || true
    [ -w /proc/sys/vm/swappiness ] && echo 40 > /proc/sys/vm/swappiness || true
fi

if [ -x /darwin-net/start.sh ]; then
    echo 'macos-boot: starting darwin-netd network stack helper'
    "$bb" sh /darwin-net/start.sh "$root" || fail 'darwin-net startup failed'
fi

if [ -x /bin/livepatch-load ] && [ ! -d /sys/kernel/livepatch ]; then
    fail 'the desktop livepatch loader requires a livepatch-capable kernel'
fi
if [ -x /bin/probe-agent ]; then
    $bb chmod 0600 /dev/ttyS1 || fail 'desktop probe UART unavailable'
    # Retain the initramfs view, including the original /proc and /sys mounts.
    /bin/probe-agent --initramfs &
fi

if [ -f /native-start ]; then
    echo 'macos-boot: starting configured native services before launchd'
    "$bb" sh /native-start "$root" || fail 'native startup hook failed'
fi

if [ -w /sys/module/macho_lid/parameters/sleep_on_close ]; then
    echo 1 > /sys/module/macho_lid/parameters/sleep_on_close
fi
echo 'macos-boot: verified System and persistent Data mounted, starting /sbin/launchd as PID 1'
if [ -x /bin/trace-guest-exec ]; then
    export DARWIN_TRACE_SYSCALLS=full
    if [ -f /macos-trace-image ]; then
        IFS= read -r DARWIN_TRACE_IMAGE < /macos-trace-image
        export DARWIN_TRACE_IMAGE
    fi
    export DARWIN_TRACE_INIT_FAULT_LOG=/private/var/log/com.apple.xpc.launchd/launchd.log
    exec /bin/trace-guest-exec --pid1-root "$root" /sbin/launchd
fi
exec "$bb" chroot "$root" /sbin/launchd
