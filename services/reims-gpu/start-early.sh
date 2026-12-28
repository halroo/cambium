#!/bin/busybox sh
# SPDX-License-Identifier: MIT
# Boot hook: install dual-ABI GPUBundle, prepare /reims-unixroot, and publish direct KMS + GPU (0 daemons).
set -eu
bb=/bin/busybox
root=${1:?Darwin root mountpoint}
log=/reims/broker.log

optional=0
disable_gpu=0
if [ -r /proc/cmdline ]; then
    for token in $("$bb" cat /proc/cmdline); do
        case "$token" in
            reims.optional=1) optional=1 ;;
            reims.disable=1|nomodeset) disable_gpu=1 ;;
        esac
    done
fi

has_render=0
for rnode in /dev/dri/renderD*; do
    if [ -c "$rnode" ]; then
        has_render=1
        break
    fi
done

if [ "$disable_gpu" -eq 1 ] || { [ "$has_render" -eq 0 ] && [ ! -f /etc/vulkan/icd.d/lvp_icd.json ]; }; then
    echo 'reims-boot: no Vulkan provider enabled, continuing in software display mode'
    exit 0
fi

if [ -w /sys/module/udmabuf/parameters/list_limit ]; then
    cur_limit=$("$bb" cat /sys/module/udmabuf/parameters/list_limit 2>/dev/null || echo 0)
    if [ "${cur_limit:-0}" -lt 262144 ] 2>/dev/null; then
        echo 262144 >/sys/module/udmabuf/parameters/list_limit 2>/dev/null || true
    fi
fi

mem_kb=0
if [ -r /proc/meminfo ]; then
    mem_kb=$("$bb" awk '/^MemTotal:/ { print $2; exit }' /proc/meminfo 2>/dev/null || echo 0)
fi
if [ "${mem_kb:-0}" -ge 14680064 ] 2>/dev/null; then
    # Avoid zeroing a full PMD per sparse region during process startup.
    # Once one PMD of anonymous memory is resident, use the normal policy.
    thp=/sys/kernel/mm/transparent_hugepage
    if [ -w "$thp/anon_fault_min_rss_kb" ] && [ -r "$thp/hpage_pmd_size" ]; then
        pmd_bytes=$("$bb" cat "$thp/hpage_pmd_size" 2>/dev/null || echo 0)
        echo "$((pmd_bytes / 1024))" >"$thp/anon_fault_min_rss_kb" 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/enabled ]; then
        echo always >/sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/defrag ]; then
        echo never >/sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ]; then
        echo within_size >/sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/khugepaged/pages_to_scan ]; then
        echo 4096 >/sys/kernel/mm/transparent_hugepage/khugepaged/pages_to_scan 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/khugepaged/scan_sleep_millisecs ]; then
        echo 10000 >/sys/kernel/mm/transparent_hugepage/khugepaged/scan_sleep_millisecs 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/khugepaged/alloc_sleep_millisecs ]; then
        echo 1000 >/sys/kernel/mm/transparent_hugepage/khugepaged/alloc_sleep_millisecs 2>/dev/null || true
    fi
else
    if [ -w /sys/kernel/mm/transparent_hugepage/enabled ]; then
        echo madvise >/sys/kernel/mm/transparent_hugepage/enabled 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/defrag ]; then
        echo never >/sys/kernel/mm/transparent_hugepage/defrag 2>/dev/null || true
    fi
    if [ -w /sys/kernel/mm/transparent_hugepage/shmem_enabled ]; then
        echo advise >/sys/kernel/mm/transparent_hugepage/shmem_enabled 2>/dev/null || true
    fi
fi
if [ -w /proc/sys/vm/compaction_proactiveness ]; then
    echo 0 >/proc/sys/vm/compaction_proactiveness 2>/dev/null || true
fi

cache_dir=/run/reims-vk-cache
if [ -d "$root/System/Volumes/Data/private/var/db" ] && [ -w "$root/System/Volumes/Data/private/var/db" ]; then
    cache_dir="$root/System/Volumes/Data/private/var/db/reims-vk.cache"
elif [ -d "$root/private/var/db" ] && [ -w "$root/private/var/db" ]; then
    cache_dir="$root/private/var/db/reims-vk.cache"
elif [ ! -d /run ] || [ ! -w /run ]; then
    cache_dir=/reims/cache
fi
"$bb" mkdir -p "$cache_dir" /reims 2>/dev/null || true
"$bb" chmod 1777 "$cache_dir" 2>/dev/null || true
export HOME="${HOME:-/reims}"
export REIMS_CACHE_DIR="${REIMS_CACHE_DIR:-$cache_dir}"
export XDG_CACHE_HOME="${XDG_CACHE_HOME:-$cache_dir}"

if "$bb" sh /reims/start.sh "$root" >"$log" 2>&1 </dev/null && "$bb" grep -q '^reims-publish: ready ' "$log"; then
    "$bb" cat "$log"
    echo 'reims-boot: direct dual-ABI GPU published (0 daemons)'
    exit 0
fi

"$bb" cat "$log" >&2 || true
if [ "$optional" -eq 1 ]; then
    echo 'reims-boot: Vulkan renderer unavailable (reims.optional=1); falling back to software display mode' >&2
    exit 0
fi
echo 'reims-boot: renderer did not publish a live device before launchd' >&2
exit 1
