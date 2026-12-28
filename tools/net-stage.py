#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Stage darwin-netd, darwin-btd, DHCP/DNS helpers, wpa_supplicant, and optional NIC/Wi-Fi/BT firmware into an initramfs CPIO."""

import argparse
import sys
import os
from pathlib import Path
import re
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DEFAULT_BTD_SRC = ROOT / "services/darwin-btd/darwin-btd.c"
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import stage_libs

START_SH = """#!/bin/busybox sh
set -eu
bb=/bin/busybox
root=${1:-/macos}
$bb mkdir -p /run/darwin-net

if [ -x /darwin-net/sim-ap.sh ]; then
    "$bb" sh /darwin-net/sim-ap.sh
fi

/bin/darwin-netd --rename-once --macos-root "$root"
/bin/darwin-netd --macos-root "$root" >/run/darwin-net/netd.log 2>&1 </dev/null &
netd_pid=$!
printf '%s\\n' "$netd_pid" >/run/darwin-net/netd.pid
[ -w "/proc/$netd_pid/oom_score_adj" ] && echo -1000 > "/proc/$netd_pid/oom_score_adj" 2>/dev/null || true

if [ -x /bin/darwin-btd ]; then
    /bin/darwin-btd --macos-root "$root" >/run/darwin-net/btd.log 2>&1 </dev/null &
    btd_pid=$!
    printf '%s\\n' "$btd_pid" >/run/darwin-net/btd.pid
    [ -w "/proc/$btd_pid/oom_score_adj" ] && echo -1000 > "/proc/$btd_pid/oom_score_adj" 2>/dev/null || true
fi
"""

SIM_AP_SH = """#!/bin/busybox sh
set -eu
bb=/bin/busybox
ssid={ssid}
psk={psk}

for _ in $($bb seq 1 30); do
    if [ -d /sys/class/ieee80211/phy1 ] && [ -d /sys/class/net/wlan1 ]; then
        break
    fi
    $bb sleep 0.1
done
[ -d /sys/class/ieee80211/phy1 ] || exit 1

$bb rm -f /run/darwin-net/ap.ready
$bb mkdir -p /var/run /tmp
$bb unshare -m -n "$bb" sh /darwin-net/ap-ns-inner.sh "$ssid" "$psk" >/run/darwin-net/ap.log 2>&1 </dev/null &
ap_pid=$!
printf '%s\\n' "$ap_pid" >/run/darwin-net/ap.pid

for _ in $($bb seq 1 30); do
    if [ -e "/proc/$ap_pid/ns/net" ] &&
       [ "$($bb readlink "/proc/$ap_pid/ns/net")" != "$($bb readlink "/proc/$$/ns/net")" ]; then
        break
    fi
    $bb sleep 0.05
done

/sbin/iw phy phy1 set netns "$ap_pid"

for _ in $($bb seq 1 80); do
    if [ -f /run/darwin-net/ap.ready ]; then
        exit 0
    fi
    $bb sleep 0.1
done
echo 'darwin-net: simulated AP failed to become ready' >&2
$bb cat /run/darwin-net/ap.log >&2 || true
$bb tail -n 50 /run/ap_wpa/wpa.debug >&2 || true
exit 1
"""

AP_NS_INNER_SH = """#!/bin/busybox sh
set -eu
bb=/bin/busybox
ssid=$1
psk=$2
control=${3:-}
umask 077

$bb mount -t sysfs sysfs /sys
for _ in $($bb seq 1 50); do
    # A live netd may have renamed the radio before it moved to this namespace.
    for path in /sys/class/net/*; do
        [ -e "$path/phy80211" ] || continue
        name=${path##*/}
        if [ "$name" != wlan1 ]; then
            $bb ip link set "$name" down
            $bb ip link set "$name" name wlan1
        fi
        break 2
    done
    $bb sleep 0.1
done
$bb ifconfig wlan1 >/dev/null 2>&1 || exit 1

$bb ip link set lo up
$bb ifconfig wlan1 192.0.2.1 netmask 255.255.255.0 up
$bb mkdir -p /var/run /tmp /run/ap_wpa /run/ap_www

# This network and its random passphrase exist only in the hwsim guest.
if [ -z "$psk" ]; then
    psk=$($bb od -An -N16 -tx1 /dev/urandom | $bb tr -d ' ')
fi
case "$psk" in *[!a-zA-Z0-9._-]*) exit 1;; esac
[ "${#psk}" -ge 8 ] && [ "${#psk}" -le 63 ] || exit 1
fixture=/macos/private/var/run/darwin-hwsim.psk
tmp=$($bb mktemp "$fixture.XXXXXX")
printf '%s' "$psk" > "$tmp"
$bb mv -f "$tmp" "$fixture"
$bb cat > /run/ap_wpa/ap.conf <<EOF
ctrl_interface=/run/ap_wpa
p2p_disabled=1
network={
    ssid="$ssid"
    mode=2
    frequency=2412
    scan_freq=2412
    key_mgmt=WPA-PSK
    proto=RSN
    pairwise=CCMP
    group=CCMP
    psk="$psk"
}
EOF

children=
cleanup() {
    for pid in $children; do kill "$pid" 2>/dev/null || true; done
    wait
    $bb rm -f /run/darwin-net/ap.ready "$fixture"
}
trap cleanup EXIT
/sbin/wpa_supplicant -i wlan1 -c /run/ap_wpa/ap.conf -D nl80211 -P /run/ap_wpa/wpa.pid &
children=$!

$bb cat > /run/ap_wpa/udhcpd.conf <<'EOF'
start 192.0.2.20
end 192.0.2.99
interface wlan1
pidfile /run/ap_wpa/udhcpd.pid
lease_file /run/ap_wpa/udhcpd.leases
option subnet 255.255.255.0
option router 192.0.2.1
option dns 10.0.2.3 192.0.2.1
option lease 3600
EOF
: > /run/ap_wpa/udhcpd.leases
$bb udhcpd -f /run/ap_wpa/udhcpd.conf >/run/ap_wpa/udhcpd.log 2>&1 &
children="$children $!"

printf 'DARWIN_WIFI_AP_OK ssid=%s\\n' "$ssid" > /run/ap_www/index.html
$bb httpd -f -p 192.0.2.1:8080 -h /run/ap_www >/run/ap_wpa/httpd.log 2>&1 &
children="$children $!"

for _ in $($bb seq 1 50); do
    if [ -S /run/ap_wpa/wlan1 ] &&
       /sbin/wpa_cli -p /run/ap_wpa -i wlan1 status | $bb grep -qx wpa_state=COMPLETED; then
        for pid in $children; do kill -0 "$pid"; done
        : > /run/darwin-net/ap.ready
        break
    fi
    $bb sleep 0.1
done
if [ ! -f /run/darwin-net/ap.ready ]; then
    /sbin/wpa_cli -p /run/ap_wpa -i wlan1 status >&2 || true
    /sbin/iw dev wlan1 info >&2 || true
    exit 1
fi
if [ -n "$control" ]; then
    for _ in $($bb seq 1 240); do
        [ ! -f "$control/stop" ] || exit 0
        $bb sleep 1
    done
    exit 1
fi
wait
"""

FIRMWARE_PREFIXES = (
    "iwlwifi-",
    "rtl_nic/",
    "rtw88/",
    "rtw89/",
    "mediatek/",
    "ath10k/",
    "ath11k/",
    "brcm/",
)


def resolve_deps(binary: Path, extra_lib_dir: Path | None) -> dict[Path, Path]:
    env = {**os.environ, "LC_ALL": "C"}
    if extra_lib_dir and extra_lib_dir.is_dir():
        cur = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{extra_lib_dir}:{cur}" if cur else str(extra_lib_dir)
    out = subprocess.check_output(["ldd", str(binary)], text=True, env=env)
    staged: dict[Path, Path] = {}
    for line in out.splitlines():
        if "=> not found" in line:
            raise RuntimeError(f"{binary} has missing library: {line.strip()}")
        m = re.match(r"\s*(\S+) => (/.*?) \(0x[\da-f]+\)$", line)
        if m:
            soname, real = m.group(1), Path(m.group(2)).resolve()
            staged[Path("/lib/x86_64-linux-gnu") / soname] = real
            continue
        m = re.match(r"\s*(/\S+) \(0x[\da-f]+\)$", line)
        if m:
            interp = Path(m.group(1))
            staged[interp] = interp.resolve()
    return staged


def find_wifi_tool(name: str, wifi_root: Path | None) -> Path | None:
    candidates = []
    if wifi_root:
        candidates.extend([
            wifi_root / "usr/sbin" / name,
            wifi_root / "sbin" / name,
            wifi_root / "usr/bin" / name,
        ])
    candidates.extend([
        Path("/usr/sbin") / name,
        Path("/sbin") / name,
        Path("/usr/bin") / name,
    ])
    for c in candidates:
        if c.is_file():
            return c.resolve()
    return None


def find_regdb(wifi_root: Path | None) -> tuple[Path | None, Path | None]:
    roots = []
    if wifi_root:
        roots.extend([wifi_root / "usr/lib/firmware", wifi_root / "lib/firmware"])
    roots.extend([Path("/lib/firmware"), Path("/usr/lib/firmware")])
    for r in roots:
        for db_name, p7s_name in (
            ("regulatory.db", "regulatory.db.p7s"),
            ("regulatory.db-upstream", "regulatory.db.p7s-upstream"),
            ("regulatory.db-debian", "regulatory.db.p7s-debian"),
        ):
            db = r / db_name
            p7s = r / p7s_name
            if db.is_file():
                return db.resolve(), (p7s.resolve() if p7s.is_file() else None)
    return None, None


def sh_quote(s: str) -> str:
    return "'" + s.replace("'", "'\"'\"'") + "'"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_cpio", type=Path)
    parser.add_argument("--gen-init-cpio", type=Path, default=None)
    parser.add_argument("--netd", type=Path, default=ROOT / "build/darwin-netd/darwin-netd")
    parser.add_argument("--btd-src", type=Path, default=None)
    parser.add_argument("--wifi-root", type=Path, default=ROOT / "build/host-tools/wifi-root")
    parser.add_argument("--wifi", action="store_true", help="Include wpa_supplicant, iw, rfkill, and regulatory.db")
    parser.add_argument("--no-regdb", action="store_true",
                        help="The driver layer supplies its own regulatory database and signature")
    parser.add_argument("--sim-ap", action="store_true", help="Configure simulated WPA2-PSK AP on phy1 in netns")
    parser.add_argument("--sim-ssid", default="DarwinTestWiFi")
    parser.add_argument("--sim-psk", default=os.environ.get("MACOS_WIFI_SIM_PSK", ""))
    parser.add_argument("--firmware-dir", type=Path, help="Optional /lib/firmware directory for bare-metal NIC/Wi-Fi blobs")
    args = parser.parse_args()

    if not args.netd.is_file():
        subprocess.run(["make", "-C", str(ROOT / "services/darwin-netd")], check=True)
    netd = args.netd.resolve()
    btd_src = None
    if args.btd_src is not None:
        btd_src = args.btd_src.resolve()
        if not btd_src.is_file():
            raise FileNotFoundError(f"missing darwin-btd source: {btd_src}")
    elif DEFAULT_BTD_SRC is not None and DEFAULT_BTD_SRC.is_file():
        btd_src = DEFAULT_BTD_SRC.resolve()
    cc = os.environ.get("CC", "gcc")

    files: dict[Path, Path] = {
        Path("/bin/darwin-netd"): netd,
        Path("/darwin-net/udhcpc.script"): (ROOT / "services/darwin-netd/udhcpc.script").resolve(),
        Path("/darwin-net/sync-scutil.sh"): (ROOT / "services/darwin-netd/sync-scutil.sh").resolve(),
    }

    if args.wifi or args.sim_ap:
        extra_lib = args.wifi_root / "usr/lib/x86_64-linux-gnu" if args.wifi_root else None
        for tool in ("wpa_supplicant", "wpa_cli", "iw", "rfkill"):
            src = find_wifi_tool(tool, args.wifi_root)
            if src is None:
                if tool in ("wpa_supplicant", "iw") or (args.sim_ap and tool == "wpa_cli"):
                    raise RuntimeError(f"Required Wi-Fi tool {tool} not found (checked {args.wifi_root} and system)")
                continue
            files[Path("/sbin") / tool] = src
            files.update(resolve_deps(src, extra_lib))
        if not args.no_regdb:
            reg_db, reg_p7s = find_regdb(args.wifi_root)
            if reg_db:
                files[Path("/lib/firmware/regulatory.db")] = reg_db
            if reg_p7s:
                files[Path("/lib/firmware/regulatory.db.p7s")] = reg_p7s

    if args.firmware_dir and args.firmware_dir.is_dir():
        fw_root = args.firmware_dir.resolve()
        for item in fw_root.rglob("*"):
            if not item.is_file() or item.is_symlink():
                continue
            rel = item.relative_to(fw_root).as_posix()
            if any(rel.startswith(prefix) for prefix in FIRMWARE_PREFIXES):
                files[Path("/lib/firmware") / rel] = item

    with tempfile.TemporaryDirectory(prefix="darwin-net-stage-") as tmp:
        tmpdir = Path(tmp)
        if btd_src is not None:
            btd_bin = tmpdir / "darwin-btd"
            subprocess.run(
                [cc, "-static", "-O2", "-Wall", "-Wextra", "-Werror", str(btd_src), "-o", str(btd_bin)],
                check=True,
            )
            btd_bin.chmod(0o755)
            files[Path("/bin/darwin-btd")] = btd_bin

        gen_init_cpio = args.gen_init_cpio
        if gen_init_cpio is None:
            for candidate in (
                ROOT / "build/linux-kernel/usr/gen_init_cpio",
                ROOT / "build/kernel/usr/gen_init_cpio",
            ):
                if candidate.is_file():
                    gen_init_cpio = candidate
                    break
            if gen_init_cpio is None:
                gen_init_cpio = tmpdir / "gen_init_cpio"
                subprocess.run(
                    [cc, "-O2", str(ROOT / "linux/usr/gen_init_cpio.c"), "-o", str(gen_init_cpio)],
                    check=True,
                )

        start_sh = tmpdir / "start.sh"
        start_sh.write_text(START_SH)
        start_sh.chmod(0o755)
        files[Path("/darwin-net/start.sh")] = start_sh

        if args.sim_ap:
            sim_ap = tmpdir / "sim-ap.sh"
            sim_ap.write_text(SIM_AP_SH.format(
                ssid=sh_quote(args.sim_ssid),
                psk=sh_quote(args.sim_psk),
            ))
            sim_ap.chmod(0o755)
            ap_inner = tmpdir / "ap-ns-inner.sh"
            ap_inner.write_text(AP_NS_INNER_SH)
            ap_inner.chmod(0o755)
            files[Path("/darwin-net/sim-ap.sh")] = sim_ap
            files[Path("/darwin-net/ap-ns-inner.sh")] = ap_inner

        args.output_cpio.parent.mkdir(parents=True, exist_ok=True)
        stage_libs.write_archive(gen_init_cpio, args.output_cpio, files)


if __name__ == "__main__":
    main()
