#!/bin/bash
# SPDX-License-Identifier: MIT
#
# Cambium One-Click Coexistence Experience for MacBookPro16,2 (A2251, T2)
#
# Designed for clean Stock macOS 25G342 (macOS 26.7.3) with zero Xcode / CLT /
# Homebrew requirement. Strictly Bash 3.2 compatible; uses only built-in macOS
# utilities plus bundled self-contained Mach-O x86_64 e2fsprogs & a2251-prep.
#
# T2 Bare-Metal Safety Invariants:
#   - Stock macOS remains the ONLY permanent default boot target (efi-boot-device).
#   - Writes ONLY to <ESP>/EFI/DARWIN/ (never touches EFI/APPLE or EFI/BOOT).
#   - Arms single-shot boot exclusively via `bless ... --setBoot --nextonly`.
#   - Holds a transient caffeinate assertion during volume composition only.
#   - Reboots exclusively via async `(sleep 1; sudo reboot -q) >/dev/null 2>&1 &`.

if [ -z "${BASH_VERSION:-}" ]; then
    exec /bin/bash "$0" "$@"
fi

set -eu
set -o pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

DEFAULT_VERITY_SALT="50444c61756e6368645665726974790000000000000000000000000000000000"
DRIVER_VERITY_SALT="1356e5ff44b04dbe8c64105f2b055fe6e9f38f545d7eb08b6b2796db4b02f874"
T2_SEC_GUID="94b73556-2197-4702-82a8-3e1337dafbfb"
EFI_GLOBAL_GUID="8be4df61-93ca-11d2-aa0d-00e098032b8c"

EXPECTED_MODEL="MacBookPro16,2"
EXPECTED_BOARD="Mac-5F9802EFE386AA28"
EXPECTED_BRIDGE="J214kAP"
EXPECTED_BUILD="25G342"

EXPECTED_PLAT_TC_SIZE="364105"
EXPECTED_PLAT_TC_SHA_LTRS="3a4626d8442dacf3cc9db0f95c6638fbe135ce8e0497fae323e327ef32a1c61d"
EXPECTED_PLAT_TC_SHA_XSTC="da1a3b5064eb48a2610126609240cc435d36029d5ea4674b6aa5192df107a687"
EXPECTED_SYS_TC_SIZE="3719"
EXPECTED_SYS_TC_SHA="93fe9e9381a497b0ac5f0af654a1db83a373f55e19263b7d26499f2081e94da3"
EXPECTED_APP_TC_SIZE="1415"
EXPECTED_APP_TC_SHA="6a6e3e02ed46e98e77af4d453e7c83495afe891eaba1204392d6f83b0c5affc7"

MIN_STAGING_GIB=26
APFS_RESERVE_GIB=30
DEFAULT_DATA_GIB=56

# ---- Testable Mock Root Plumbing (active ONLY when DARWIN_TRY_TEST_MOCK_ROOT is set) ----
MOCK_ROOT="${DARWIN_TRY_TEST_MOCK_ROOT:-}"
if [ -n "$MOCK_ROOT" ]; then
    SYS_ROOT="${DARWIN_TRY_SYS_ROOT:-$MOCK_ROOT/sysroot}"
    DEFAULT_WORK_PARENT="${DARWIN_TRY_WORK_PARENT:-$MOCK_ROOT/var-tmp}"
    mkdir -p "$DEFAULT_WORK_PARENT"
else
    SYS_ROOT=""
    DEFAULT_WORK_PARENT="/private/var/tmp"
fi

sys_path() {
    local rel="$1"
    if [ -n "$SYS_ROOT" ]; then
        printf '%s%s\n' "$SYS_ROOT" "$rel"
    else
        printf '%s\n' "$rel"
    fi
}

resolve_cmd() {
    local name="$1"
    local std_path="$2"
    if [ -n "$MOCK_ROOT" ] && [ -x "$MOCK_ROOT/mock-bin/$name" ]; then
        printf '%s\n' "$MOCK_ROOT/mock-bin/$name"
        return 0
    fi
    if [ -x "$std_path" ]; then
        printf '%s\n' "$std_path"
        return 0
    fi
    command -v "$name"
}

run_priv() {
    if [ -n "$MOCK_ROOT" ]; then
        if [ -x "$MOCK_ROOT/mock-bin/sudo" ]; then
            "$MOCK_ROOT/mock-bin/sudo" "$@"
        else
            "$@"
        fi
        return $?
    fi
    if [ "$(id -u)" -eq 0 ]; then
        "$@"
    else
        /usr/bin/sudo "$@"
    fi
}

cmd_uname()       { "$(resolve_cmd uname /usr/bin/uname)" "$@"; }
cmd_sysctl()      { "$(resolve_cmd sysctl /usr/sbin/sysctl)" "$@"; }
cmd_ioreg()       { "$(resolve_cmd ioreg /usr/sbin/ioreg)" "$@"; }
cmd_sw_vers()     { "$(resolve_cmd sw_vers /usr/bin/sw_vers)" "$@"; }
cmd_pmset()       { "$(resolve_cmd pmset /usr/bin/pmset)" "$@"; }
cmd_nvram()       { "$(resolve_cmd nvram /usr/sbin/nvram)" "$@"; }
cmd_csrutil()     { "$(resolve_cmd csrutil /usr/bin/csrutil)" "$@"; }
cmd_fdesetup()    { "$(resolve_cmd fdesetup /usr/bin/fdesetup)" "$@"; }
cmd_diskutil()    { "$(resolve_cmd diskutil /usr/sbin/diskutil)" "$@"; }
cmd_bless()       { "$(resolve_cmd bless /usr/sbin/bless)" "$@"; }
cmd_systemsetup() { "$(resolve_cmd systemsetup /usr/sbin/systemsetup)" "$@"; }
cmd_df()          { "$(resolve_cmd df /bin/df)" "$@"; }
cmd_tar()         { "$(resolve_cmd tar /usr/bin/tar)" "$@"; }
cmd_curl()        { "$(resolve_cmd curl /usr/bin/curl)" "$@"; }
cmd_gzip()        { "$(resolve_cmd gzip /usr/bin/gzip)" "$@"; }
cmd_perl()        { "$(resolve_cmd perl /usr/bin/perl)" "$@"; }

# ---- Terminal UI Helpers ----
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
    C_BOLD="$(printf '\033[1m')"
    C_CYAN="$(printf '\033[1;36m')"
    C_GREEN="$(printf '\033[1;32m')"
    C_YELLOW="$(printf '\033[1;33m')"
    C_RED="$(printf '\033[1;31m')"
    C_RESET="$(printf '\033[0m')"
else
    C_BOLD=""
    C_CYAN=""
    C_GREEN=""
    C_YELLOW=""
    C_RED=""
    C_RESET=""
fi

ui_banner() {
    printf '\n%s======================================================================%s\n' "$C_CYAN" "$C_RESET"
    printf '%s  Cambium One-Click Experience for MacBookPro16,2 (A2251 T2)%s\n' "$C_BOLD" "$C_RESET"
    printf '%s  macOS 26.7.3 (25G342) Non-Destructive Coexistence & One-Shot Boot%s\n' "$C_CYAN" "$C_RESET"
    printf '%s======================================================================%s\n\n' "$C_CYAN" "$C_RESET"
}

ui_step() {
    printf '%s==>%s %s%s%s\n' "$C_CYAN" "$C_RESET" "$C_BOLD" "$1" "$C_RESET"
}

ui_ok() {
    printf '  %s[OK]%s %s\n' "$C_GREEN" "$C_RESET" "$1"
}

ui_warn() {
    printf '  %s[WARN]%s %s\n' "$C_YELLOW" "$C_RESET" "$1" >&2
}

die() {
    printf '\n%s[ERROR] %s%s\n' "$C_RED" "$1" "$C_RESET" >&2
    if [ "${2:-}" != "" ]; then
        printf '%s  Fix:%s %s\n' "$C_YELLOW" "$C_RESET" "$2" >&2
    fi
    exit 1
}

# ---- Portable Perl Crypto, File Size, JSON & Plist Helpers ----
file_sha256() {
    local target="$1"
    if [ -x /usr/bin/shasum ]; then
        /usr/bin/shasum -a 256 "$target" | awk '{print tolower($1)}'
    elif command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$target" | awk '{print tolower($1)}'
    else
        cmd_perl -MDigest::SHA=sha256_hex -e '
            open my $fh, "<:raw", $ARGV[0] or die $!;
            my $ctx = Digest::SHA->new(256);
            $ctx->addfile($fh);
            print lc($ctx->hexdigest), "\n";
        ' "$target"
    fi
}

file_bytes() {
    cmd_perl -e 'my @s = lstat($ARGV[0]); die "stat $ARGV[0]: $!\n" unless @s; print $s[7], "\n";' "$1"
}

json_get() {
    local file="$1"
    local key="$2"
    cmd_perl -MJSON::PP -e '
        local $/;
        open my $fh, "<", $ARGV[0] or die "open $ARGV[0]: $!\n";
        my $obj = decode_json(<$fh>);
        my $v = $obj->{$ARGV[1]};
        if (!defined $v) { exit 1; }
        if (JSON::PP::is_bool($v)) { print($v ? "true\n" : "false\n"); }
        else { print "$v\n"; }
    ' "$file" "$key"
}

plist_get_xml() {
    # Extract simple top-level string/integer/boolean value from `diskutil info -plist` XML
    local key="$1"
    A2251_PLIST_KEY="$key" cmd_perl -0777 -ne '
        my $k = quotemeta($ENV{A2251_PLIST_KEY});
        if (/<key>$k<\/key>\s*<(?:string|integer)>([^<]*)<\/(?:string|integer)>/s) {
            print "$1\n";
            exit 0;
        }
        if (/<key>$k<\/key>\s*<(true|false)\s*\/>/s) {
            print "$1\n";
            exit 0;
        }
        exit 1;
    '
}

usage() {
    cat <<'EOF'
Usage:
  bash try-a2251.sh [options]

Modes:
  (default)                   Run preflight, prepare coexistence Data partition,
                              compose & dm-verity seal volumes in-place, stage
                              one-shot UEFI boot under EFI/DARWIN, and reboot.
  --preflight                 Run all read-only hardware, T2 security, storage,
                              and on-device 25G342 input checks and exit 0/1.
  --boot-once                 Verify an existing coexistence install, arm
                              single-shot bless --nextonly, and reboot once
                              into Cambium.
  --uninstall                 Clear BootNext, remove ONLY <ESP>/EFI/DARWIN and
                              staging files, and if created_partition=true,
                              reclaim the exact PARTUUID partition back into
                              the Stock macOS APFS container.

Options:
  --bundle <dir_or_tar.xz>    Path to local OSS bundle directory or .tar.xz
  --bundle-url <https_url>    Download OSS bundle .tar.xz via curl
  --sha256 <64hex>            Expected SHA-256 of --bundle / --bundle-url archive
  --size-gib <int>            Coexistence Data partition size in GiB (default: 56)
  --reuse-partition <spec>    Use existing partition (/dev/disk0sN or PARTUUID)
                              without shrinking APFS (sets created_partition=false)
  --work-dir <dir>            Parent directory for temporary staging (/private/var/tmp)
  --extra-cmdline "<args>"    Extra kernel parameters appended to GRUB.CFG
  --no-reboot                 Arm one-shot bless --nextonly without rebooting now
  --yes                       Non-interactive mode (accept confirmation prompts)
  -h, --help                  Show this help message
EOF
}

# ---- CLI Parsing ----
MODE="install"
BUNDLE_SRC=""
BUNDLE_URL=""
BUNDLE_SHA256=""
DATA_SIZE_GIB="$DEFAULT_DATA_GIB"
REUSE_PARTITION=""
WORK_PARENT="$DEFAULT_WORK_PARENT"
EXTRA_CMDLINE=""
NO_REBOOT=0
ASSUME_YES=0

while [ $# -gt 0 ]; do
    case "$1" in
        --preflight)
            MODE="preflight"
            shift
            ;;
        --boot-once)
            MODE="boot-once"
            shift
            ;;
        --uninstall)
            MODE="uninstall"
            shift
            ;;
        --bundle)
            [ $# -ge 2 ] || die "--bundle requires a path argument"
            BUNDLE_SRC="$2"
            shift 2
            ;;
        --bundle-url)
            [ $# -ge 2 ] || die "--bundle-url requires a URL argument"
            BUNDLE_URL="$2"
            shift 2
            ;;
        --sha256)
            [ $# -ge 2 ] || die "--sha256 requires a 64-character hex digest"
            BUNDLE_SHA256="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --size-gib)
            [ $# -ge 2 ] || die "--size-gib requires an integer GiB size"
            DATA_SIZE_GIB="$2"
            shift 2
            ;;
        --reuse-partition)
            [ $# -ge 2 ] || die "--reuse-partition requires a device or PARTUUID"
            REUSE_PARTITION="$2"
            shift 2
            ;;
        --work-dir)
            [ $# -ge 2 ] || die "--work-dir requires a directory path"
            WORK_PARENT="$2"
            shift 2
            ;;
        --extra-cmdline)
            [ $# -ge 2 ] || die "--extra-cmdline requires a string"
            EXTRA_CMDLINE="$2"
            shift 2
            ;;
        --no-reboot)
            NO_REBOOT=1
            shift
            ;;
        --yes|-y)
            ASSUME_YES=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            die "Unknown option: $1" "Run 'bash try-a2251.sh --help' for usage."
            ;;
    esac
done

case "$DATA_SIZE_GIB" in
    ''|*[!0-9]*)
        die "Invalid --size-gib '$DATA_SIZE_GIB' (must be a positive integer)"
        ;;
esac
if [ "$MODE" = "install" ] && [ -z "$REUSE_PARTITION" ] && [ "$DATA_SIZE_GIB" -lt 40 ]; then
    die "--size-gib $DATA_SIZE_GIB is too small for 25G342 System + Preboot + Drivers + Data" \
        "Specify --size-gib 48 or larger (default: 56)."
fi

if [ -n "$BUNDLE_SHA256" ]; then
    printf '%s' "$BUNDLE_SHA256" | grep -Eq '^[0-9a-f]{64}$' || \
        die "Invalid --sha256 digest: $BUNDLE_SHA256"
fi

if [ -n "$EXTRA_CMDLINE" ]; then
    case "$EXTRA_CMDLINE" in
        *$'\n'*|*$'\r'*|*'"'*|*'`'*|*'$'*)
            die "--extra-cmdline contains forbidden control or shell characters"
            ;;
        *darwin.data=*|*darwin.layout=*|*macho.platform_profile=*|*macho.native_helper_sha256=*|*macho.kc_catalog_sha256=*|*loadpin.enforce=*|*lsm=*)
            die "--extra-cmdline must not override core security or storage boot parameters"
            ;;
    esac
fi

# ---- Cleanup Tracking ----
ACTIVE_ESP_MNT=""
ACTIVE_ESP_DEV=""
ACTIVE_STAGE_DIR=""
KEEP_STAGE_ON_ERR=0

rm_stage_rf() {
    local target
    for target in "$@"; do
        [ -n "$target" ] || continue
        if [ -e "$target" ] || [ -L "$target" ]; then
            rm -rf "$target" >/dev/null 2>&1 || run_priv /bin/rm -rf "$target" >/dev/null 2>&1 || true
        fi
    done
}

cleanup_mounts() {
    if [ -n "$ACTIVE_ESP_MNT" ]; then
        if [ -n "$ACTIVE_ESP_DEV" ]; then
            run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" unmount "$ACTIVE_ESP_MNT" >/dev/null 2>&1 || \
            run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" unmount "$ACTIVE_ESP_DEV" >/dev/null 2>&1 || true
        fi
        rmdir "$ACTIVE_ESP_MNT" >/dev/null 2>&1 || true
        ACTIVE_ESP_MNT=""
    fi
    if [ -n "$ACTIVE_STAGE_DIR" ] && [ "$KEEP_STAGE_ON_ERR" -eq 0 ] && [ -d "$ACTIVE_STAGE_DIR" ]; then
        rm_stage_rf "$ACTIVE_STAGE_DIR"
    fi
}
trap cleanup_mounts EXIT

# ---- Discovered System State Globals ----
INITIAL_EFI_BOOT_DEVICE=""
WHOLE_DISK=""
ESP_DISK=""
APFS_CONTAINER=""
APFS_PHYS_STORE=""
APFS_CEILING_BYTES=""
APFS_FREE_BYTES=""
FOUND_PLAT_TC=""
FOUND_SYS_TC=""
FOUND_APP_TC=""
FOUND_CRYPTEX_OS=""
FOUND_CRYPTEX_APP=""
FOUND_WIFI_DIR=""

read_efi_boot_device() {
    local nv_out
    nv_out="$(cmd_nvram -p 2>/dev/null || true)"
    printf '%s\n' "$nv_out" | awk -F'\t' '$1 == "efi-boot-device" { print $2; exit }'
}

check_os_and_hardware() {
    local os_s arch_m model_s ioreg_out build_v
    os_s="$(cmd_uname -s 2>/dev/null || true)"
    [ "$os_s" = "Darwin" ] || \
        die "Unsupported host OS '$os_s' (this script must run inside Stock macOS Terminal)." \
            "Boot into Stock macOS 25G342 on MacBookPro16,2 and run this script in Terminal.app."

    arch_m="$(cmd_uname -m 2>/dev/null || true)"
    [ "$arch_m" = "x86_64" ] || \
        die "Unsupported CPU architecture '$arch_m' (expected x86_64)."

    model_s="$(cmd_sysctl -n hw.model 2>/dev/null || true)"
    [ "$model_s" = "$EXPECTED_MODEL" ] || \
        die "Unsupported Mac model '$model_s' (only $EXPECTED_MODEL / A2251 is supported)."

    ioreg_out="$(cmd_ioreg -rd1 -c IOPlatformExpertDevice 2>/dev/null | tr -d '\000' || true)"
    printf '%s\n' "$ioreg_out" | grep -Fq "$EXPECTED_BOARD" || \
        die "Board-ID mismatch in IOPlatformExpertDevice (expected $EXPECTED_BOARD)."
    printf '%s\n' "$ioreg_out" | grep -Fiq "$EXPECTED_BRIDGE" || \
        die "T2 bridge model mismatch in IOPlatformExpertDevice (expected $EXPECTED_BRIDGE)."

    ui_ok "Hardware verified: $EXPECTED_MODEL ($EXPECTED_BOARD / $EXPECTED_BRIDGE, x86_64)"

    build_v="$(cmd_sw_vers -buildVersion 2>/dev/null || true)"
    [ "$build_v" = "$EXPECTED_BUILD" ] || \
        die "Unsupported Stock macOS build '$build_v' (exact build $EXPECTED_BUILD is required)." \
            "Update or boot into Stock macOS 26.7.3 (Build $EXPECTED_BUILD) before running."
    ui_ok "Stock macOS build verified: $EXPECTED_BUILD"
}

check_power_and_t2_security() {
    local batt_out sb_pol win_pol sip_out
    batt_out="$(cmd_pmset -g batt 2>/dev/null || true)"
    printf '%s\n' "$batt_out" | grep -Fq "AC Power" || \
        die "MacBook is running on Battery Power; AC Power is required for safe disk & boot setup." \
            "Plug in a USB-C wall charger until Menu Bar / pmset reports 'AC Power', then retry."
    ui_ok "Power source verified: AC Power connected"

    sb_pol="$(cmd_nvram "${T2_SEC_GUID}:AppleSecureBootPolicy" 2>/dev/null | tr -d '\r' || true)"
    case "$sb_pol" in
        *%00)
            ui_ok "T2 Secure Boot policy verified: No Security (%00)"
            ;;
        *)
            die "T2 Secure Boot is not set to 'No Security' (AppleSecureBootPolicy='${sb_pol:-missing}')." \
                "Hold Cmd+R at startup -> Utilities -> Startup Security Utility -> select 'No Security'."
            ;;
    esac

    win_pol="$(cmd_nvram "${T2_SEC_GUID}:AppleSecureBootWindowsPolicy" 2>/dev/null | tr -d '\r' || true)"
    case "$win_pol" in
        *%01)
            ui_ok "T2 Allowed Boot Media verified: External/non-Apple UEFI media allowed (%01)"
            ;;
        *)
            die "T2 Startup Security blocks non-Apple UEFI bootloaders (AppleSecureBootWindowsPolicy='${win_pol:-missing}')." \
                "Hold Cmd+R at startup -> Utilities -> Startup Security Utility -> select 'Allow booting from external or removable media'."
            ;;
    esac

    sip_out="$(cmd_csrutil status 2>/dev/null || true)"
    if printf '%s\n' "$sip_out" | grep -Fiq "System Integrity Protection status: disabled" || \
       printf '%s\n' "$sip_out" | grep -Fiq "NVRAM Protections: disabled"; then
        ui_ok "SIP NVRAM blessing check verified: bless --setBoot --nextonly permitted"
    else
        die "System Integrity Protection (SIP) blocks one-shot NVRAM blessing ($sip_out)." \
            "Boot macOS Recovery (hold Cmd+R) -> Utilities -> Terminal -> run 'csrutil disable' (or 'csrutil enable --without nvram'), reboot into Stock macOS, and retry."
    fi
}

check_default_boot_and_storage() {
    local check_space="$1"
    INITIAL_EFI_BOOT_DEVICE="$(read_efi_boot_device)"
    [ -n "$INITIAL_EFI_BOOT_DEVICE" ] || \
        die "NVRAM 'efi-boot-device' is empty; refusing to proceed without a verified Stock macOS permanent default boot entry."

    if printf '%s' "$INITIAL_EFI_BOOT_DEVICE" | grep -Fiq "EFI\\DARWIN" || \
       printf '%s' "$INITIAL_EFI_BOOT_DEVICE" | grep -Fiq "EFI/DARWIN" || \
       printf '%s' "$INITIAL_EFI_BOOT_DEVICE" | grep -Fiq "BOOTX64.EFI"; then
        die "Permanent NVRAM 'efi-boot-device' does not point to Stock macOS!" \
            "Open System Settings -> General -> Startup Disk and re-select Macintosh HD as your permanent default startup disk."
    fi
    if ! printf '%s' "$INITIAL_EFI_BOOT_DEVICE" | grep -Fiq "boot.efi" && \
       ! printf '%s' "$INITIAL_EFI_BOOT_DEVICE" | grep -Fiq "Preboot"; then
        die "Permanent NVRAM 'efi-boot-device' is not recognized as Stock macOS Preboot ($INITIAL_EFI_BOOT_DEVICE)." \
            "Re-select Macintosh HD in System Settings -> General -> Startup Disk."
    fi
    ui_ok "Permanent default startup disk verified: Stock macOS Preboot (untouched)"

    local fde_out apfs_txt
    fde_out="$(cmd_fdesetup status 2>/dev/null || true)"
    apfs_txt="$(cmd_diskutil apfs list 2>/dev/null || true)"
    if printf '%s\n%s\n' "$fde_out" "$apfs_txt" | grep -Eiq "Encryption in progress|Decryption in progress|Conversion Progress|Converting"; then
        die "Active FileVault encryption/decryption conversion is in progress." \
            "Wait for FileVault conversion to finish completely in System Settings -> Privacy & Security -> FileVault before resizing or installing."
    fi
    ui_ok "FileVault conversion check verified: no active background conversion"

    # Discover root APFS container, physical store, internal whole disk, and ESP
    local root_plist store_plist esp_plist
    root_plist="$(cmd_diskutil info -plist /)"
    APFS_CONTAINER="$(printf '%s' "$root_plist" | plist_get_xml APFSContainerReference || true)"
    [ -n "$APFS_CONTAINER" ] || \
        die "Could not determine APFSContainerReference for '/' from diskutil."

    local apfs_plist
    apfs_plist="$(cmd_diskutil apfs list -plist "$APFS_CONTAINER")"
    local parsed_apfs
    parsed_apfs="$(printf '%s' "$apfs_plist" | cmd_perl -0777 -ne '
        my ($ceil) = /<key>CapacityCeiling<\/key>\s*<integer>(\d+)<\/integer>/s;
        my ($free) = /<key>CapacityFree<\/key>\s*<integer>(\d+)<\/integer>/s;
        my ($store) = /<key>APFSPhysicalStores<\/key>\s*<array>.*?<key>DeviceIdentifier<\/key>\s*<string>([^<]+)<\/string>/s;
        if (!$store) {
            ($store) = /<key>PhysicalStores<\/key>\s*<array>.*?<key>DeviceIdentifier<\/key>\s*<string>([^<]+)<\/string>/s;
        }
        die "missing fields\n" unless defined($ceil) && defined($free) && defined($store);
        print "$store $ceil $free\n";
    ' || true)"
    [ -n "$parsed_apfs" ] || \
        die "Failed to parse APFS container $APFS_CONTAINER capacity and physical store."
    APFS_PHYS_STORE="$(printf '%s' "$parsed_apfs" | awk '{print $1}')"
    APFS_CEILING_BYTES="$(printf '%s' "$parsed_apfs" | awk '{print $2}')"
    APFS_FREE_BYTES="$(printf '%s' "$parsed_apfs" | awk '{print $3}')"

    store_plist="$(cmd_diskutil info -plist "/dev/$APFS_PHYS_STORE")"
    WHOLE_DISK="$(printf '%s' "$store_plist" | plist_get_xml ParentWholeDisk || true)"
    [ -n "$WHOLE_DISK" ] || \
        die "Failed to resolve ParentWholeDisk for APFS physical store $APFS_PHYS_STORE."

    ESP_DISK="${WHOLE_DISK}s1"
    esp_plist="$(cmd_diskutil info -plist "/dev/$ESP_DISK" 2>/dev/null || true)"
    local esp_content
    esp_content="$(printf '%s' "$esp_plist" | plist_get_xml Content || true)"
    [ "$esp_content" = "EFI" ] || \
        die "Expected /dev/$ESP_DISK to be the internal EFI System Partition (found Content='${esp_content:-unknown}')."
    ui_ok "Internal storage layout verified: disk=$WHOLE_DISK esp=$ESP_DISK apfs=$APFS_CONTAINER ($APFS_PHYS_STORE)"

    if [ "$check_space" = "1" ]; then
        mkdir -p "$WORK_PARENT" 2>/dev/null || true
        local df_target="$WORK_PARENT"
        [ -d "$df_target" ] || df_target="$(dirname "$WORK_PARENT")"
        local free_kib
        free_kib="$(cmd_df -Pk "$df_target" | awk 'NR==2 {print $4}')"
        local min_stage_kib=$((MIN_STAGING_GIB * 1024 * 1024))
        if [ -z "$free_kib" ] || [ "$free_kib" -lt "$min_stage_kib" ]; then
            local have_gib=$(( ${free_kib:-0} / 1024 / 1024 ))
            die "Insufficient staging disk space on $df_target (${have_gib} GiB available; need >= ${MIN_STAGING_GIB} GiB)." \
                "Free disk space on Macintosh HD or pass --work-dir on a volume with >= ${MIN_STAGING_GIB} GiB free."
        fi
        ui_ok "Staging space verified on $df_target: $((free_kib / 1024 / 1024)) GiB free (>= ${MIN_STAGING_GIB} GiB)"

        if [ -z "$REUSE_PARTITION" ]; then
            local need_apfs_gib=$((DATA_SIZE_GIB + APFS_RESERVE_GIB))
            local free_apfs_gib
            free_apfs_gib="$(cmd_perl -e "printf '%d', int($APFS_FREE_BYTES / (1024*1024*1024));")"
            local enough_apfs
            enough_apfs="$(cmd_perl -e "print ($APFS_FREE_BYTES >= ($need_apfs_gib * 1024 * 1024 * 1024) ? 1 : 0);")"
            if [ "$enough_apfs" != "1" ]; then
                die "Insufficient free space in APFS container $APFS_CONTAINER (${free_apfs_gib} GiB free; need >= ${need_apfs_gib} GiB = ${DATA_SIZE_GIB} GiB Data + ${APFS_RESERVE_GIB} GiB Stock macOS safety reserve)." \
                    "Free up disk space in macOS or pass a smaller --size-gib (minimum 40) / --reuse-partition."
            fi
            ui_ok "APFS container free space verified: ${free_apfs_gib} GiB free (required >= ${need_apfs_gib} GiB)"
        fi
    fi
}

check_on_device_apple_inputs() {
    local plat_tc
    plat_tc="$(sys_path "/System/Library/Security/OSLaunchPolicyData")"
    [ -f "$plat_tc" ] && [ -r "$plat_tc" ] || \
        die "Missing readable platform static trustcache at $plat_tc."
    local plat_sz plat_sha
    plat_sz="$(file_bytes "$plat_tc")"
    plat_sha="$(file_sha256 "$plat_tc")"
    if [ "$plat_sz" != "$EXPECTED_PLAT_TC_SIZE" ] || \
       { [ "$plat_sha" != "$EXPECTED_PLAT_TC_SHA_LTRS" ] && [ "$plat_sha" != "$EXPECTED_PLAT_TC_SHA_XSTC" ]; }; then
        die "OSLaunchPolicyData size/SHA-256 mismatch ($plat_sz B, $plat_sha) — not Stock macOS $EXPECTED_BUILD."
    fi
    FOUND_PLAT_TC="$plat_tc"

    # Discover Preboot UUID directory containing os.dmg.trustcache & app.dmg.trustcache
    local preboot_base chosen_uuid cand
    preboot_base="$(sys_path "/System/Volumes/Preboot")"
    chosen_uuid="$(cmd_ioreg -rd1 -p IODeviceTree -n chosen 2>/dev/null | tr -d '\000' | \
        sed -n 's/.*"apfs-preboot-uuid"[[:space:]]*=[[:space:]]*<"\([^"]*\)">.*/\1/p' | head -n 1 || true)"

    FOUND_SYS_TC=""
    FOUND_APP_TC=""
    if [ -n "$chosen_uuid" ] && [ -f "$preboot_base/$chosen_uuid/cryptex1/current/os.dmg.trustcache" ]; then
        FOUND_SYS_TC="$preboot_base/$chosen_uuid/cryptex1/current/os.dmg.trustcache"
        FOUND_APP_TC="$preboot_base/$chosen_uuid/cryptex1/current/app.dmg.trustcache"
    else
        for cand in "$preboot_base"/*/cryptex1/current/os.dmg.trustcache; do
            if [ -f "$cand" ]; then
                FOUND_SYS_TC="$cand"
                FOUND_APP_TC="$(dirname "$cand")/app.dmg.trustcache"
                break
            fi
        done
    fi
    [ -n "$FOUND_SYS_TC" ] && [ -r "$FOUND_SYS_TC" ] && [ -r "$FOUND_APP_TC" ] || \
        die "Missing readable Preboot Cryptex trustcaches under $preboot_base/*/cryptex1/current/."

    if [ "$(file_bytes "$FOUND_SYS_TC")" != "$EXPECTED_SYS_TC_SIZE" ] || \
       [ "$(file_sha256 "$FOUND_SYS_TC")" != "$EXPECTED_SYS_TC_SHA" ]; then
        die "os.dmg.trustcache size/SHA-256 mismatch ($FOUND_SYS_TC)."
    fi
    if [ "$(file_bytes "$FOUND_APP_TC")" != "$EXPECTED_APP_TC_SIZE" ] || \
       [ "$(file_sha256 "$FOUND_APP_TC")" != "$EXPECTED_APP_TC_SHA" ]; then
        die "app.dmg.trustcache size/SHA-256 mismatch ($FOUND_APP_TC)."
    fi
    ui_ok "On-device 25G342 TrustCaches verified (platform + os.dmg + app.dmg SHA-256 exact match)"

    FOUND_CRYPTEX_OS="$(sys_path "/System/Volumes/Preboot/Cryptexes/OS")"
    FOUND_CRYPTEX_APP="$(sys_path "/System/Volumes/Preboot/Cryptexes/App")"
    [ -d "$FOUND_CRYPTEX_OS/System/Library/dyld" ] || \
        die "Live Cryptex OS graft directory missing or unmounted at $FOUND_CRYPTEX_OS/System/Library/dyld."
    [ -d "$FOUND_CRYPTEX_APP" ] || \
        die "Live Cryptex App graft directory missing at $FOUND_CRYPTEX_APP."
    ui_ok "Live Preboot Cryptex trees verified: OS & App readable without DMG decryption"

    FOUND_WIFI_DIR="$(sys_path "/usr/share/firmware/wifi")"
    [ -d "$FOUND_WIFI_DIR/C-4364__s-B3" ] && [ -r "$FOUND_WIFI_DIR/C-4364__s-B3" ] || \
        die "On-device Broadcom BCM4364 B3 Wi-Fi directory missing at $FOUND_WIFI_DIR/C-4364__s-B3."
    local trx_found=0
    local wf
    for wf in "$FOUND_WIFI_DIR/C-4364__s-B3"/*.trx; do
        if [ -e "$wf" ] || [ -L "$wf" ]; then
            trx_found=1
            break
        fi
    done
    [ "$trx_found" -eq 1 ] || \
        die "No Broadcom .trx runtime files found in $FOUND_WIFI_DIR/C-4364__s-B3."
    ui_ok "On-device BCM4364 B3 Wi-Fi firmware directory verified"

    local firmlinks_f tmpl_d
    firmlinks_f="$(sys_path "/usr/share/firmlinks")"
    tmpl_d="$(sys_path "/System/Library/Templates/Data")"
    [ -f "$firmlinks_f" ] && [ -d "$tmpl_d" ] || \
        die "Missing /usr/share/firmlinks or /System/Library/Templates/Data on sealed root."
}

run_full_preflight() {
    local check_space="$1"
    local check_apple_inputs="$2"
    ui_step "Running strict A2251 T2 & Stock macOS 25G342 preflight checks..."
    check_os_and_hardware
    check_power_and_t2_security
    check_default_boot_and_storage "$check_space"
    if [ "$check_apple_inputs" = "1" ]; then
        check_on_device_apple_inputs
    fi
}

mount_internal_esp() {
    ACTIVE_ESP_DEV="/dev/$ESP_DISK"
    ACTIVE_ESP_MNT="$(mktemp -d "${WORK_PARENT}/darwin-esp-mnt.XXXXXXXX")"
    run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" mount -mountPoint "$ACTIVE_ESP_MNT" "$ACTIVE_ESP_DEV" >/dev/null
    [ -d "$ACTIVE_ESP_MNT" ] || die "Failed to mount internal ESP $ACTIVE_ESP_DEV at $ACTIVE_ESP_MNT"
}

unmount_internal_esp() {
    sync
    if [ -n "$ACTIVE_ESP_MNT" ]; then
        run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" unmount "$ACTIVE_ESP_MNT" >/dev/null
        rmdir "$ACTIVE_ESP_MNT" >/dev/null 2>&1 || true
        ACTIVE_ESP_MNT=""
        ACTIVE_ESP_DEV=""
    fi
}

refresh_t2_safety_guards() {
    if [ "${DARWIN_REMOTE_PMSET_GUARDS:-0}" != "1" ]; then
        return 0
    fi
    ui_step "Configuring unattended lab pmset wake guards (DARWIN_REMOTE_PMSET_GUARDS=1)..."
    run_priv "$(resolve_cmd systemsetup /usr/sbin/systemsetup)" -setrestartfreeze on >/dev/null 2>&1 || true
    run_priv "$(resolve_cmd pmset /usr/bin/pmset)" -a sleep 0 displaysleep 0 disksleep 0 >/dev/null 2>&1 || true

    local offset wake_ts
    for offset in 15 30 45 60 90 120 180 240; do
        wake_ts="$(cmd_perl -MPOSIX=strftime -e 'print strftime("%m/%d/%y %H:%M:%S", localtime(time() + $ARGV[0]*60));' "$offset")"
        run_priv "$(resolve_cmd pmset /usr/bin/pmset)" schedule wakeorpoweron "$wake_ts" >/dev/null 2>&1 || true
    done
    ui_ok "Armed Restart-After-Freeze, sleep=0, and 8 rolling wakeorpoweron schedules (+15..+240m)"
}

arm_oneshot_bless_and_verify() {
    local esp_mnt="$1"
    local efi_loader="$esp_mnt/EFI/DARWIN/BOOTX64.EFI"
    [ -f "$efi_loader" ] || die "Missing $efi_loader before bless"

    local before_default after_default
    before_default="$(read_efi_boot_device)"
    [ "$before_default" = "$INITIAL_EFI_BOOT_DEVICE" ] || \
        die "NVRAM efi-boot-device changed unexpectedly before bless!"

    run_priv "$(resolve_cmd bless /usr/sbin/bless)" \
        --mount "$esp_mnt" \
        --setBoot \
        --file "$efi_loader" \
        --nextonly

    after_default="$(read_efi_boot_device)"
    if [ "$after_default" != "$INITIAL_EFI_BOOT_DEVICE" ]; then
        die "SAFETY ABORT: permanent efi-boot-device changed after bless --nextonly!" \
            "Re-select Macintosh HD in System Settings -> General -> Startup Disk immediately before rebooting."
    fi
    ui_ok "One-shot boot armed via bless --nextonly; permanent default efi-boot-device verified UNCHANGED"
}

trigger_safe_async_reboot() {
    if [ "$NO_REBOOT" -eq 1 ]; then
        printf '\n%s[READY]%s One-shot boot into Cambium is armed (--no-reboot specified).\n' "$C_GREEN" "$C_RESET"
        printf '        Reboot when ready using: %s(sleep 1; sudo reboot -q) >/dev/null 2>&1 &%s\n' "$C_BOLD" "$C_RESET"
        printf '        Any subsequent reboot automatically returns to Stock macOS 25G342.\n'
        return 0
    fi

    if [ "$ASSUME_YES" -ne 1 ]; then
        printf '\n%sReady to reboot once into Cambium (next reboot returns to Stock macOS).%s\n' "$C_BOLD" "$C_RESET"
        printf 'Proceed with one-shot reboot now? [y/N]: '
        local ans=""
        read -r ans || ans=""
        case "$ans" in
            y|Y|yes|YES) ;;
            *)
                printf 'Skipping immediate reboot. One-shot boot remains armed for your next restart.\n'
                return 0
                ;;
        esac
    fi

    ui_step "Triggering asynchronous reboot into Cambium..."
    if [ -n "$MOCK_ROOT" ] && [ -x "$MOCK_ROOT/mock-bin/reboot" ]; then
        "$MOCK_ROOT/mock-bin/reboot" -q
    else
        (sleep 1; run_priv /sbin/reboot -q) >/dev/null 2>&1 &
    fi
    ui_ok "Asynchronous reboot scheduled. See you in Cambium!"
}

# ---- Partition Lookup by PARTUUID or Device ----
find_partition_by_partuuid() {
    local target_uuid
    target_uuid="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
    local list_plist part_list p info d_uuid
    list_plist="$(cmd_diskutil list -plist "/dev/$WHOLE_DISK")"
    part_list="$(printf '%s' "$list_plist" | cmd_perl -0777 -ne '
        while (/<key>DeviceIdentifier<\/key>\s*<string>([^<]+)<\/string>/sg) {
            print "$1\n";
        }
    ')"
    for p in $part_list; do
        case "$p" in
            "${WHOLE_DISK}s"[0-9]*) ;;
            *) continue ;;
        esac
        if [ "$p" = "$WHOLE_DISK" ] || [ "$p" = "$ESP_DISK" ] || [ "$p" = "$APFS_PHYS_STORE" ]; then
            continue
        fi
        info="$(cmd_diskutil info -plist "/dev/$p" 2>/dev/null || true)"
        d_uuid="$(printf '%s' "$info" | plist_get_xml DiskUUID 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
        if [ -n "$d_uuid" ] && [ "$d_uuid" = "$target_uuid" ]; then
            printf '%s\n' "$p"
            return 0
        fi
    done
    return 1
}

resolve_reuse_partition() {
    local spec="$1"
    local part_id=""
    case "$spec" in
        /dev/disk*s*)
            part_id="${spec#/dev/}"
            ;;
        disk*s*)
            part_id="$spec"
            ;;
        PARTUUID=*|partuuid=*)
            part_id="$(find_partition_by_partuuid "${spec#*=}" || true)"
            ;;
        *-*-*-*-*)
            part_id="$(find_partition_by_partuuid "$spec" || true)"
            ;;
        *)
            die "Unrecognized --reuse-partition spec '$spec' (use /dev/disk0sN or PARTUUID)."
            ;;
    esac
    [ -n "$part_id" ] || die "Could not find GPT partition matching '$spec' on /dev/$WHOLE_DISK."
    if [ "$part_id" = "$WHOLE_DISK" ] || [ "$part_id" = "$ESP_DISK" ] || [ "$part_id" = "$APFS_PHYS_STORE" ]; then
        die "Refusing to overwrite protected Stock macOS / EFI partition /dev/$part_id!"
    fi
    local info parent_d
    info="$(cmd_diskutil info -plist "/dev/$part_id" 2>/dev/null || true)"
    parent_d="$(printf '%s' "$info" | plist_get_xml ParentWholeDisk || true)"
    [ "$parent_d" = "$WHOLE_DISK" ] || \
        die "Partition /dev/$part_id is not on internal disk /dev/$WHOLE_DISK (ParentWholeDisk='${parent_d:-none}')."
    printf '%s\n' "$part_id"
}

# ---- Bundle Resolution & Verification ----
locate_and_verify_bundle() {
    local stage_dir="$1"
    local bundle_dir=""

    if [ -n "$BUNDLE_SRC" ] && [ -n "$BUNDLE_URL" ]; then
        die "Specify either --bundle or --bundle-url, not both."
    fi

    if [ -z "$BUNDLE_SRC" ] && [ -z "$BUNDLE_URL" ]; then
        # Auto-detect when invoked directly inside an extracted OSS bundle
        if [ -f "$SCRIPT_DIR/manifest.json" ] && [ -f "$SCRIPT_DIR/SHA256SUMS" ] && [ -d "$SCRIPT_DIR/macos-bin" ]; then
            BUNDLE_SRC="$SCRIPT_DIR"
        elif [ -f "$SCRIPT_DIR/../manifest.json" ] && [ -f "$SCRIPT_DIR/../SHA256SUMS" ] && [ -d "$SCRIPT_DIR/../macos-bin" ]; then
            BUNDLE_SRC="$(cd "$SCRIPT_DIR/.." && pwd)"
        else
            die "No OSS bundle specified." \
                "Pass --bundle <path-to-bundle.tar.xz-or-dir> or --bundle-url <https-url> [--sha256 <hex>]."
        fi
    fi

    local downloaded_archive=""
    if [ -n "$BUNDLE_URL" ]; then
        ui_step "Downloading OSS bundle from $BUNDLE_URL ..."
        downloaded_archive="$stage_dir/bundle.tar.xz"
        cmd_curl -fL --retry 3 -o "$downloaded_archive" "$BUNDLE_URL" || \
            die "Failed to download bundle from $BUNDLE_URL"
        BUNDLE_SRC="$downloaded_archive"
    fi

    if [ -d "$BUNDLE_SRC" ]; then
        if [ -n "$BUNDLE_SHA256" ]; then
            local m_sha
            m_sha="$(file_sha256 "$BUNDLE_SRC/manifest.json")"
            [ "$m_sha" = "$BUNDLE_SHA256" ] || \
                die "manifest.json SHA-256 mismatch: expected $BUNDLE_SHA256, got $m_sha"
        fi
        bundle_dir="$(cd "$BUNDLE_SRC" && pwd)"
    elif [ -f "$BUNDLE_SRC" ]; then
        if [ -n "$BUNDLE_SHA256" ]; then
            local actual_sha
            actual_sha="$(file_sha256 "$BUNDLE_SRC")"
            [ "$actual_sha" = "$BUNDLE_SHA256" ] || \
                die "Bundle archive SHA-256 mismatch: expected $BUNDLE_SHA256, got $actual_sha"
            ui_ok "Archive SHA-256 verified: $actual_sha"
        fi
        ui_step "Extracting OSS bundle archive via built-in bsdtar -xJf..."
        mkdir -p "$stage_dir/unpacked"
        cmd_tar -xJf "$BUNDLE_SRC" -C "$stage_dir/unpacked"
        if [ -n "$downloaded_archive" ] && [ -f "$downloaded_archive" ]; then
            rm_stage_rf "$downloaded_archive"
        fi
        if [ -f "$stage_dir/unpacked/manifest.json" ]; then
            bundle_dir="$stage_dir/unpacked"
        else
            local sub
            for sub in "$stage_dir/unpacked"/*; do
                if [ -d "$sub" ] && [ -f "$sub/manifest.json" ]; then
                    bundle_dir="$sub"
                    break
                fi
            done
        fi
        [ -n "$bundle_dir" ] || die "Extracted archive does not contain manifest.json"
    else
        die "Bundle path not found: $BUNDLE_SRC"
    fi

    [ -f "$bundle_dir/SHA256SUMS" ] && [ -f "$bundle_dir/manifest.json" ] || \
        die "Bundle directory $bundle_dir is missing manifest.json or SHA256SUMS"

    # Verify every entry listed in SHA256SUMS and confirm core artifacts are covered
    local line want_sha rel_file got_sha count_verified=0
    local seen_manifest=0 seen_prov=0 seen_boot=0 seen_kern=0 seen_initrd=0 seen_grub=0 seen_drv=0 seen_prep=0
    while IFS= read -r line || [ -n "$line" ]; do
        [ -n "$line" ] || continue
        want_sha="$(printf '%s\n' "$line" | awk '{print tolower($1)}')"
        rel_file="$(printf '%s\n' "$line" | sed 's/^[0-9A-Fa-f]\{64\}[[:space:]][[:space:]\*]*//')"
        case "$rel_file" in
            ""|/*|*..*|SHA256SUMS)
                die "Invalid path '$rel_file' inside bundle SHA256SUMS"
                ;;
            manifest.json) seen_manifest=1 ;;
            firmware-provenance.json) seen_prov=1 ;;
            boot/BOOTX64.EFI) seen_boot=1 ;;
            boot/VMLINUZ.EFI) seen_kern=1 ;;
            boot/initramfs-base.cpio) seen_initrd=1 ;;
            boot/GRUB.CFG.in) seen_grub=1 ;;
            drivers/Drivers-base.ext4) seen_drv=1 ;;
            macos-bin/a2251-prep) seen_prep=1 ;;
        esac
        [ -f "$bundle_dir/$rel_file" ] || \
            die "Bundle is missing required artifact: $rel_file"
        got_sha="$(file_sha256 "$bundle_dir/$rel_file")"
        [ "$got_sha" = "$want_sha" ] || \
            die "SHA-256 mismatch in bundle artifact $rel_file (expected $want_sha, got $got_sha)"
        count_verified=$((count_verified + 1))
    done < "$bundle_dir/SHA256SUMS"

    [ "$count_verified" -ge 10 ] || \
        die "Bundle SHA256SUMS had too few entries ($count_verified)"
    if [ "$seen_manifest" -ne 1 ] || [ "$seen_prov" -ne 1 ] || [ "$seen_boot" -ne 1 ] || \
       [ "$seen_kern" -ne 1 ] || [ "$seen_initrd" -ne 1 ] || [ "$seen_grub" -ne 1 ] || \
       [ "$seen_drv" -ne 1 ] || [ "$seen_prep" -ne 1 ]; then
        die "Bundle SHA256SUMS is missing one or more required core artifacts"
    fi

    local target_check
    target_check="$(cmd_perl -MJSON::PP -e '
        local $/;
        open my $fh, "<", $ARGV[0] or die $!;
        my $m = decode_json(<$fh>);
        if (ref($m->{target}) eq "HASH") {
            my $t = $m->{target};
            print join("|", $t->{model}//"", $t->{board_id}//"", $t->{bridge_model}//"", $t->{macos_build}//""), "\n";
        } else {
            print "UNSPECIFIED\n";
        }
    ' "$bundle_dir/manifest.json" || true)"
    if [ "$target_check" != "UNSPECIFIED" ] && [ "$target_check" != "${EXPECTED_MODEL}|${EXPECTED_BOARD}|${EXPECTED_BRIDGE}|${EXPECTED_BUILD}" ]; then
        die "Bundle manifest.json target mismatch ($target_check)"
    fi

    local local_only_val
    local_only_val="$(json_get "$bundle_dir/firmware-provenance.json" local_only || true)"
    [ "$local_only_val" = "false" ] || \
        die "Bundle redistributability check failed: firmware-provenance.json local_only='$local_only_val'"

    ui_ok "Verified SHA-256 checksums for all $count_verified OSS bundle artifacts"
    BUNDLE_DIR="$bundle_dir"
}

# ==============================================================================
# MODE 1: --preflight
# ==============================================================================
if [ "$MODE" = "preflight" ]; then
    ui_banner
    run_full_preflight 1 1
    printf '\n%s[PREFLIGHT PASSED]%s MacBookPro16,2 (25G342) is ready for Cambium.\n' "$C_GREEN" "$C_RESET"
    exit 0
fi

# ==============================================================================
# MODE 2: --boot-once
# ==============================================================================
if [ "$MODE" = "boot-once" ]; then
    ui_banner
    run_full_preflight 0 0

    ui_step "Verifying existing Cambium ESP payload & Data partition..."
    mount_internal_esp
    RECEIPT_PATH="$ACTIVE_ESP_MNT/EFI/DARWIN/install-receipt.json"
    [ -f "$RECEIPT_PATH" ] || \
        die "No existing installation found ($RECEIPT_PATH is missing)." \
            "Run 'bash try-a2251.sh --bundle ...' first to perform initial installation."

    REC_STATE="$(json_get "$RECEIPT_PATH" state 2>/dev/null || printf 'installed\n')"
    [ "$REC_STATE" = "installed" ] || \
        die "Existing installation receipt is incomplete (state='$REC_STATE')." \
            "Run 'bash try-a2251.sh --uninstall' to clean up the partial install, then reinstall."

    REC_PARTUUID="$(json_get "$RECEIPT_PATH" data_partuuid | tr '[:upper:]' '[:lower:]')"
    REC_BOOT_SHA="$(json_get "$RECEIPT_PATH" bootx64_sha256)"
    REC_KERN_SHA="$(json_get "$RECEIPT_PATH" vmlinuz_sha256)"
    REC_INITRD_SHA="$(json_get "$RECEIPT_PATH" initrd_sha256)"
    REC_GRUB_SHA="$(json_get "$RECEIPT_PATH" grub_cfg_sha256)"

    MATCHED_PART="$(find_partition_by_partuuid "$REC_PARTUUID" || true)"
    [ -n "$MATCHED_PART" ] || \
        die "Coexistence Data partition PARTUUID=$REC_PARTUUID not found on /dev/$WHOLE_DISK."

    [ "$(file_sha256 "$ACTIVE_ESP_MNT/EFI/DARWIN/BOOTX64.EFI")" = "$REC_BOOT_SHA" ] || \
        die "ESP EFI/DARWIN/BOOTX64.EFI SHA-256 mismatch against install-receipt.json"
    [ "$(file_sha256 "$ACTIVE_ESP_MNT/EFI/DARWIN/VMLINUZ.EFI")" = "$REC_KERN_SHA" ] || \
        die "ESP EFI/DARWIN/VMLINUZ.EFI SHA-256 mismatch against install-receipt.json"
    [ "$(file_sha256 "$ACTIVE_ESP_MNT/EFI/DARWIN/INITRD.IMG")" = "$REC_INITRD_SHA" ] || \
        die "ESP EFI/DARWIN/INITRD.IMG SHA-256 mismatch against install-receipt.json"
    [ "$(file_sha256 "$ACTIVE_ESP_MNT/EFI/DARWIN/GRUB.CFG")" = "$REC_GRUB_SHA" ] || \
        die "ESP EFI/DARWIN/GRUB.CFG SHA-256 mismatch against install-receipt.json"
    grep -Fq "darwin.data=PARTUUID=$REC_PARTUUID" "$ACTIVE_ESP_MNT/EFI/DARWIN/GRUB.CFG" || \
        die "ESP GRUB.CFG does not match Data PARTUUID=$REC_PARTUUID"

    ui_ok "ESP EFI/DARWIN artifacts & Data partition (/dev/$MATCHED_PART, PARTUUID=$REC_PARTUUID) verified"

    refresh_t2_safety_guards
    arm_oneshot_bless_and_verify "$ACTIVE_ESP_MNT"
    unmount_internal_esp
    trigger_safe_async_reboot
    exit 0
fi

# ==============================================================================
# MODE 3: --uninstall
# ==============================================================================
if [ "$MODE" = "uninstall" ]; then
    ui_banner
    ui_step "Verifying Stock macOS environment before clean uninstall..."
    check_os_and_hardware
    check_default_boot_and_storage 0

    if [ "$ASSUME_YES" -ne 1 ]; then
        printf '\n%sThis will remove <ESP>/EFI/DARWIN, clear one-shot BootNext, and reclaim any%s\n' "$C_BOLD" "$C_RESET"
        printf '%sscript-created Cambium Data partition back into Stock macOS APFS.%s\n' "$C_BOLD" "$C_RESET"
        printf 'Continue with clean uninstall? [y/N]: '
        ans=""
        read -r ans || ans=""
        case "$ans" in
            y|Y|yes|YES) ;;
            *)
                printf 'Uninstall cancelled.\n'
                exit 0
                ;;
        esac
    fi

    ui_step "Clearing one-shot BootNext variables (leaving permanent efi-boot-device intact)..."
    run_priv "$(resolve_cmd nvram /usr/sbin/nvram)" -d efi-boot-next >/dev/null 2>&1 || true
    run_priv "$(resolve_cmd nvram /usr/sbin/nvram)" -d "${EFI_GLOBAL_GUID}:BootNext" >/dev/null 2>&1 || true
    POST_NV_DEFAULT="$(read_efi_boot_device)"
    [ "$POST_NV_DEFAULT" = "$INITIAL_EFI_BOOT_DEVICE" ] || \
        die "NVRAM efi-boot-device changed unexpectedly during BootNext cleanup!"
    ui_ok "Permanent default efi-boot-device confirmed pointing to Stock macOS Preboot"

    ui_step "Inspecting internal ESP ($ESP_DISK) for EFI/DARWIN receipt..."
    mount_internal_esp
    RECEIPT_PATH="$ACTIVE_ESP_MNT/EFI/DARWIN/install-receipt.json"
    CREATED_PART="false"
    REC_PARTUUID=""
    if [ -f "$RECEIPT_PATH" ]; then
        CREATED_PART="$(json_get "$RECEIPT_PATH" created_partition || printf 'false')"
        REC_PARTUUID="$(json_get "$RECEIPT_PATH" data_partuuid 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
    fi

    if [ -d "$ACTIVE_ESP_MNT/EFI/DARWIN" ]; then
        run_priv /bin/rm -rf "$ACTIVE_ESP_MNT/EFI/DARWIN"
        ui_ok "Removed <ESP>/EFI/DARWIN (EFI/APPLE and EFI/BOOT untouched)"
    else
        ui_ok "<ESP>/EFI/DARWIN already absent"
    fi
    unmount_internal_esp

    ui_step "Cleaning temporary staging directories..."
    for st_cand in "${WORK_PARENT}"/darwin-a2251-*; do
        [ -e "$st_cand" ] || [ -L "$st_cand" ] || continue
        rm_stage_rf "$st_cand"
    done
    ui_ok "Cleaned ${WORK_PARENT}/darwin-a2251-* staging files"

    if [ "$CREATED_PART" = "true" ] && [ -n "$REC_PARTUUID" ]; then
        printf '%s' "$REC_PARTUUID" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' || \
            die "Invalid data_partuuid '$REC_PARTUUID' in install-receipt.json; refusing partition erase."
        TARGET_PART="$(find_partition_by_partuuid "$REC_PARTUUID" || true)"
        if [ -n "$TARGET_PART" ]; then
            ui_step "Reclaiming coexistence partition /dev/$TARGET_PART (PARTUUID=$REC_PARTUUID) into Stock macOS APFS..."
            run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" unmount "/dev/$TARGET_PART" >/dev/null 2>&1 || true
            run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" eraseVolume "Free Space" "%noformat%" "/dev/$TARGET_PART"
            run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" apfs resizeContainer "/dev/$APFS_PHYS_STORE" 0
            ui_ok "Reclaimed /dev/$TARGET_PART into Stock macOS APFS container $APFS_CONTAINER"
        else
            ui_warn "Partition PARTUUID=$REC_PARTUUID was already absent on /dev/$WHOLE_DISK"
        fi
    elif [ -n "$REC_PARTUUID" ]; then
        ui_ok "Preserved user-supplied partition PARTUUID=$REC_PARTUUID (created_partition=false)"
    fi

    printf '\n%s[UNINSTALL COMPLETE]%s System restored cleanly to 100%% Stock macOS 25G342.\n' "$C_GREEN" "$C_RESET"
    exit 0
fi

# ==============================================================================
# MODE 4: Default One-Click Install Experience
# ==============================================================================
ui_banner
run_full_preflight 1 1

mkdir -p "$WORK_PARENT"
ACTIVE_STAGE_DIR="$(mktemp -d "${WORK_PARENT}/darwin-a2251-stage.XXXXXXXX")"

ui_step "Checking internal ESP for existing EFI/DARWIN installation..."
mount_internal_esp
if [ -f "$ACTIVE_ESP_MNT/EFI/DARWIN/install-receipt.json" ] && [ -z "$REUSE_PARTITION" ]; then
    unmount_internal_esp
    die "An existing Cambium installation receipt is already present at <ESP>/EFI/DARWIN/install-receipt.json." \
        "Run 'bash try-a2251.sh --boot-once' to boot it, or 'bash try-a2251.sh --uninstall' first before reinstalling."
fi
unmount_internal_esp

BUNDLE_DIR=""
locate_and_verify_bundle "$ACTIVE_STAGE_DIR"
TOOLS_BIN="$BUNDLE_DIR/macos-bin"
if [ -n "$MOCK_ROOT" ] && [ -d "$MOCK_ROOT/host-tools-bin" ]; then
    TOOLS_BIN="$MOCK_ROOT/host-tools-bin"
fi
export A2251_TOOL_DIR="$TOOLS_BIN"
PREP_BIN="$TOOLS_BIN/a2251-prep"
[ -x "$PREP_BIN" ] || die "Bundled helper tool is not executable: $PREP_BIN"

if [ "$ASSUME_YES" -ne 1 ]; then
    printf '\n%sInstallation Plan Summary:%s\n' "$C_BOLD" "$C_RESET"
    printf '  Target Mac        : %s (%s, macOS %s)\n' "$EXPECTED_MODEL" "$EXPECTED_BOARD" "$EXPECTED_BUILD"
    if [ -n "$REUSE_PARTITION" ]; then
        printf '  Storage Action    : Format existing partition (%s) as coexistence Data.ext4\n' "$REUSE_PARTITION"
    else
        printf '  Storage Action    : Non-destructively shrink APFS %s by %s GiB -> Data.ext4\n' "$APFS_CONTAINER" "$DATA_SIZE_GIB"
    fi
    printf '  Boot Strategy     : <ESP>/EFI/DARWIN + single-shot bless --nextonly\n'
    printf '  Default Boot      : Stock macOS 25G342 remains permanent default\n\n'
    printf 'Proceed with installation? [y/N]: '
    ans=""
    read -r ans || ans=""
    case "$ans" in
        y|Y|yes|YES) ;;
        *)
            printf 'Installation cancelled; no changes were made to your disk or NVRAM.\n'
            exit 0
            ;;
    esac
fi

if [ -z "$MOCK_ROOT" ] && [ -x /usr/bin/caffeinate ]; then
    /usr/bin/caffeinate -dims -w "$$" >/dev/null 2>&1 &
fi

# ---- Step A: Prepare or Reuse Coexistence Data Partition ----
CREATED_PARTITION="false"
DATA_PART_ID=""
if [ -n "$REUSE_PARTITION" ]; then
    DATA_PART_ID="$(resolve_reuse_partition "$REUSE_PARTITION")"
    CREATED_PARTITION="false"
    ui_step "Preparing user-supplied coexistence partition /dev/$DATA_PART_ID..."
    run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" unmount "/dev/$DATA_PART_ID" >/dev/null 2>&1 || true
else
    NEW_APFS_BYTES="$(cmd_perl -e "printf '%.0f', ($APFS_CEILING_BYTES - ($DATA_SIZE_GIB * 1024 * 1024 * 1024));")"
    BEFORE_PARTS="$(cmd_diskutil list -plist "/dev/$WHOLE_DISK" | cmd_perl -0777 -ne '
        while (/<key>DeviceIdentifier<\/key>\s*<string>([^<]+)<\/string>/sg) { print "$1\n"; }
    ')"
    BEFORE_PARTUUIDS=""
    for prev_p in $BEFORE_PARTS; do
        case "$prev_p" in
            "${WHOLE_DISK}s"[0-9]*) ;;
            *) continue ;;
        esac
        if [ "$prev_p" = "$WHOLE_DISK" ] || [ "$prev_p" = "$ESP_DISK" ] || [ "$prev_p" = "$APFS_PHYS_STORE" ]; then
            continue
        fi
        prev_info="$(cmd_diskutil info -plist "/dev/$prev_p" 2>/dev/null || true)"
        prev_uuid="$(printf '%s' "$prev_info" | plist_get_xml DiskUUID 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
        if [ -n "$prev_uuid" ]; then
            BEFORE_PARTUUIDS="${BEFORE_PARTUUIDS}${prev_uuid}
"
        fi
    done

    ui_step "Shrinking APFS container $APFS_CONTAINER online by ${DATA_SIZE_GIB} GiB and creating DARWIN_DATA..."
    run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" apfs resizeContainer \
        "/dev/$APFS_PHYS_STORE" "${NEW_APFS_BYTES}B" ExFAT DARWIN_DATA 0b

    AFTER_PARTS="$(cmd_diskutil list -plist "/dev/$WHOLE_DISK" | cmd_perl -0777 -ne '
        while (/<key>DeviceIdentifier<\/key>\s*<string>([^<]+)<\/string>/sg) { print "$1\n"; }
    ')"
    NEW_MATCH_COUNT=0
    for cand_p in $AFTER_PARTS; do
        case "$cand_p" in
            "${WHOLE_DISK}s"[0-9]*) ;;
            *) continue ;;
        esac
        if [ "$cand_p" = "$WHOLE_DISK" ] || [ "$cand_p" = "$ESP_DISK" ] || [ "$cand_p" = "$APFS_PHYS_STORE" ]; then
            continue
        fi
        cand_info="$(cmd_diskutil info -plist "/dev/$cand_p" 2>/dev/null || true)"
        cand_uuid="$(printf '%s' "$cand_info" | plist_get_xml DiskUUID 2>/dev/null | tr '[:upper:]' '[:lower:]' || true)"
        [ -n "$cand_uuid" ] || continue
        if [ -z "$BEFORE_PARTUUIDS" ] || ! printf '%s' "$BEFORE_PARTUUIDS" | grep -Fxq "$cand_uuid"; then
            DATA_PART_ID="$cand_p"
            NEW_MATCH_COUNT=$((NEW_MATCH_COUNT + 1))
        fi
    done
    [ "$NEW_MATCH_COUNT" -eq 1 ] && [ -n "$DATA_PART_ID" ] || \
        die "APFS resize succeeded, but newly created DARWIN_DATA partition could not be uniquely identified by GPT DiskUUID (matches=$NEW_MATCH_COUNT)."
    CREATED_PARTITION="true"
    run_priv "$(resolve_cmd diskutil /usr/sbin/diskutil)" unmount "/dev/$DATA_PART_ID" >/dev/null 2>&1 || true
fi

DATA_DEV_PATH="/dev/$DATA_PART_ID"
if [ -n "$MOCK_ROOT" ] && [ -f "$MOCK_ROOT/dev/$DATA_PART_ID" ]; then
    DATA_DEV_PATH="$MOCK_ROOT/dev/$DATA_PART_ID"
fi

PART_PLIST="$(cmd_diskutil info -plist "/dev/$DATA_PART_ID")"
DATA_PARTUUID="$(printf '%s' "$PART_PLIST" | plist_get_xml DiskUUID | tr '[:upper:]' '[:lower:]')"
printf '%s' "$DATA_PARTUUID" | grep -Eq '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' || \
    die "Could not read valid GPT DiskUUID (PARTUUID) for /dev/$DATA_PART_ID"
ui_ok "Coexistence partition ready: /dev/$DATA_PART_ID (PARTUUID=$DATA_PARTUUID, created_partition=$CREATED_PARTITION)"

# Record an in-progress receipt immediately so --uninstall can reclaim DARWIN_DATA if a later step fails
EARLY_RECEIPT="$ACTIVE_STAGE_DIR/install-receipt.in-progress.json"
NOW_UTC_EARLY="$(cmd_perl -MPOSIX=strftime -e 'print strftime("%Y-%m-%dT%H:%M:%SZ", gmtime());')"
cat > "$EARLY_RECEIPT" <<EOF
{
  "schema": 1,
  "state": "in_progress",
  "model": "$EXPECTED_MODEL",
  "board_id": "$EXPECTED_BOARD",
  "macos_build": "$EXPECTED_BUILD",
  "started_at_utc": "$NOW_UTC_EARLY",
  "whole_disk": "$WHOLE_DISK",
  "esp_device": "$ESP_DISK",
  "apfs_container": "$APFS_CONTAINER",
  "apfs_physical_store": "$APFS_PHYS_STORE",
  "data_device": "$DATA_PART_ID",
  "data_partuuid": "$DATA_PARTUUID",
  "created_partition": $CREATED_PARTITION,
  "size_gib": $DATA_SIZE_GIB
}
EOF
mount_internal_esp
run_priv /bin/mkdir -p "$ACTIVE_ESP_MNT/EFI/DARWIN"
run_priv /bin/cp -f "$EARLY_RECEIPT" "$ACTIVE_ESP_MNT/EFI/DARWIN/install-receipt.json"
unmount_internal_esp
rm -f "$EARLY_RECEIPT"

ROOT_FOR_PREP="/"
if [ -n "$SYS_ROOT" ]; then
    ROOT_FOR_PREP="$SYS_ROOT"
fi

# ---- Step B: Format Data.ext4 from /System/Library/Templates/Data ----
ui_step "[1/5] Formatting Data.ext4 (casefold) on $DATA_DEV_PATH from sealed Data template..."
run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" init-data \
    --root "$ROOT_FOR_PREP" \
    --dev "$DATA_DEV_PATH"
ui_ok "Initialized Data.ext4 with 19 firmlink targets and KernelExtensionManagement"

# ---- Step C: Inject On-Device Broadcom Wi-Fi Firmware & Seal Drivers.img ----
ui_step "[2/5] Injecting on-device BCM4364 B3 Wi-Fi firmware & dm-verity sealing Drivers.img..."
STAGED_DRV="$ACTIVE_STAGE_DIR/Drivers.img"
cp "$BUNDLE_DIR/drivers/Drivers-base.ext4" "$STAGED_DRV"
chmod 0644 "$STAGED_DRV"
run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" inject-wifi \
    --wifi-dir "$FOUND_WIFI_DIR" \
    --drivers-img "$STAGED_DRV"
DRV_SEAL_LINE="$(run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" verity-seal --data "$STAGED_DRV" --salt "$DRIVER_VERITY_SALT" --append)"
DRV_BLOCKS="$(printf '%s' "$DRV_SEAL_LINE" | awk '{print $1}')"
DRV_VERITY_ROOT="$(printf '%s' "$DRV_SEAL_LINE" | awk '{print $2}')"
DRV_SALT="$(printf '%s' "$DRV_SEAL_LINE" | awk '{print $3}')"
DRV_TOTAL_BYTES="$(printf '%s' "$DRV_SEAL_LINE" | awk '{print $4}')"
DRV_GEOM="$DRV_BLOCKS $DRV_VERITY_ROOT $DRV_SALT"

run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" inject-data \
    --dev "$DATA_DEV_PATH" \
    --inject "$STAGED_DRV:/.darwin-drivers.img"
rm_stage_rf "$STAGED_DRV"
ui_ok "Sealed & streamed /.darwin-drivers.img (root=$DRV_VERITY_ROOT, bytes=$DRV_TOTAL_BYTES)"

# ---- Step D: Compose & Seal Preboot.ext4 from Live Cryptexes ----
ui_step "[3/5] Composing & dm-verity sealing Preboot volume from live Preboot Cryptexes..."
STAGED_PRE="$ACTIVE_STAGE_DIR/.darwin-preboot.img"
STAGED_PRE_HASH="$ACTIVE_STAGE_DIR/.darwin-preboot.hash"
PRE_SIZE_FLAG="--size-gib"
PRE_SIZE_VAL="8"
if [ -n "$MOCK_ROOT" ] && [ -n "${DARWIN_TRY_TEST_PRE_SIZE_MIB:-}" ]; then
    PRE_SIZE_FLAG="--size-mib"
    PRE_SIZE_VAL="$DARWIN_TRY_TEST_PRE_SIZE_MIB"
fi
run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" compose-preboot \
    --cryptex-os "$FOUND_CRYPTEX_OS" \
    --cryptex-app "$FOUND_CRYPTEX_APP" \
    --out "$STAGED_PRE" \
    "$PRE_SIZE_FLAG" "$PRE_SIZE_VAL"
PRE_SEAL_LINE="$(run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" verity-seal --data "$STAGED_PRE" --salt "$DEFAULT_VERITY_SALT" --hash-out "$STAGED_PRE_HASH")"
PRE_BLOCKS="$(printf '%s' "$PRE_SEAL_LINE" | awk '{print $1}')"
PRE_VERITY_ROOT="$(printf '%s' "$PRE_SEAL_LINE" | awk '{print $2}')"
PRE_SALT="$(printf '%s' "$PRE_SEAL_LINE" | awk '{print $3}')"
PRE_GEOM="$PRE_BLOCKS $PRE_VERITY_ROOT $PRE_SALT"

run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" inject-data \
    --dev "$DATA_DEV_PATH" \
    --inject "$STAGED_PRE:/.darwin-preboot.img" \
    --inject "$STAGED_PRE_HASH:/.darwin-preboot.hash"
rm_stage_rf "$STAGED_PRE" "$STAGED_PRE_HASH"
ui_ok "Sealed & streamed /.darwin-preboot.{img,hash} (root=$PRE_VERITY_ROOT)"

# ---- Step E: Compose & Seal System.ext4 from Sealed '/' ----
ui_step "[4/5] Composing & dm-verity sealing System volume (casefold) from sealed '/'..."
STAGED_SYS="$ACTIVE_STAGE_DIR/.darwin-system.img"
STAGED_SYS_HASH="$ACTIVE_STAGE_DIR/.darwin-system.hash"
SYS_SIZE_FLAG="--size-gib"
SYS_SIZE_VAL="24"
if [ -n "$MOCK_ROOT" ] && [ -n "${DARWIN_TRY_TEST_SYS_SIZE_MIB:-}" ]; then
    SYS_SIZE_FLAG="--size-mib"
    SYS_SIZE_VAL="$DARWIN_TRY_TEST_SYS_SIZE_MIB"
fi
run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" compose-system \
    --root "$ROOT_FOR_PREP" \
    --cryptex-os "$FOUND_CRYPTEX_OS" \
    --cryptex-app "$FOUND_CRYPTEX_APP" \
    --out "$STAGED_SYS" \
    "$SYS_SIZE_FLAG" "$SYS_SIZE_VAL"
SYS_SEAL_LINE="$(run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" verity-seal --data "$STAGED_SYS" --salt "$DEFAULT_VERITY_SALT" --hash-out "$STAGED_SYS_HASH")"
SYS_BLOCKS="$(printf '%s' "$SYS_SEAL_LINE" | awk '{print $1}')"
SYS_VERITY_ROOT="$(printf '%s' "$SYS_SEAL_LINE" | awk '{print $2}')"
SYS_SALT="$(printf '%s' "$SYS_SEAL_LINE" | awk '{print $3}')"
SYS_GEOM="$SYS_BLOCKS $SYS_VERITY_ROOT $SYS_SALT"

run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" inject-data \
    --dev "$DATA_DEV_PATH" \
    --inject "$STAGED_SYS:/.darwin-system.img" \
    --inject "$STAGED_SYS_HASH:/.darwin-system.hash"
rm_stage_rf "$STAGED_SYS" "$STAGED_SYS_HASH"
ui_ok "Sealed & streamed /.darwin-system.{img,hash} (root=$SYS_VERITY_ROOT)"

# ---- Step F: Assemble Machine-Local INITRD.IMG & GRUB.CFG and Stage on ESP ----
ui_step "[5/5] Packing LoadPin/TrustCache initramfs tail & staging <ESP>/EFI/DARWIN/..."
TAIL_CPIO="$ACTIVE_STAGE_DIR/local-tail.cpio"
STAGED_INITRD="$ACTIVE_STAGE_DIR/INITRD.IMG"
STAGED_GRUB="$ACTIVE_STAGE_DIR/GRUB.CFG"
STAGED_RECEIPT="$ACTIVE_STAGE_DIR/install-receipt.json"

run_priv env A2251_TOOL_DIR="$TOOLS_BIN" "$PREP_BIN" pack-initrd-tail \
    --platform-tc "$FOUND_PLAT_TC" \
    --sys-tc "$FOUND_SYS_TC" \
    --app-tc "$FOUND_APP_TC" \
    --sys-geom "$SYS_GEOM" \
    --pre-geom "$PRE_GEOM" \
    --drv-geom "$DRV_GEOM" \
    --drv-bytes "$DRV_TOTAL_BYTES" \
    --out "$TAIL_CPIO"
run_priv /bin/chmod 0644 "$TAIL_CPIO"

cat "$BUNDLE_DIR/boot/initramfs-base.cpio" "$TAIL_CPIO" | cmd_gzip -1 -c > "$STAGED_INITRD"
rm_stage_rf "$TAIL_CPIO"

EXTRA_TOKEN=""
if [ -n "$EXTRA_CMDLINE" ]; then
    EXTRA_TOKEN=" $EXTRA_CMDLINE"
fi
A2251_PARTUUID="$DATA_PARTUUID" A2251_EXTRA="$EXTRA_TOKEN" cmd_perl -pe '
    s/\@DATA_PARTUUID\@/$ENV{A2251_PARTUUID}/g;
    s/\@EXTRA_CMDLINE\@/$ENV{A2251_EXTRA}/g;
' "$BUNDLE_DIR/boot/GRUB.CFG.in" > "$STAGED_GRUB"

WANT_BOOT_SHA="$(file_sha256 "$BUNDLE_DIR/boot/BOOTX64.EFI")"
WANT_KERN_SHA="$(file_sha256 "$BUNDLE_DIR/boot/VMLINUZ.EFI")"
WANT_INITRD_SHA="$(file_sha256 "$STAGED_INITRD")"
WANT_GRUB_SHA="$(file_sha256 "$STAGED_GRUB")"
NOW_UTC="$(cmd_perl -MPOSIX=strftime -e 'print strftime("%Y-%m-%dT%H:%M:%SZ", gmtime());')"

cat > "$STAGED_RECEIPT" <<EOF
{
  "schema": 1,
  "state": "installed",
  "model": "$EXPECTED_MODEL",
  "board_id": "$EXPECTED_BOARD",
  "macos_build": "$EXPECTED_BUILD",
  "installed_at_utc": "$NOW_UTC",
  "whole_disk": "$WHOLE_DISK",
  "esp_device": "$ESP_DISK",
  "apfs_container": "$APFS_CONTAINER",
  "apfs_physical_store": "$APFS_PHYS_STORE",
  "data_device": "$DATA_PART_ID",
  "data_partuuid": "$DATA_PARTUUID",
  "created_partition": $CREATED_PARTITION,
  "size_gib": $DATA_SIZE_GIB,
  "bootx64_sha256": "$WANT_BOOT_SHA",
  "vmlinuz_sha256": "$WANT_KERN_SHA",
  "initrd_sha256": "$WANT_INITRD_SHA",
  "grub_cfg_sha256": "$WANT_GRUB_SHA",
  "system_verity_root": "$SYS_VERITY_ROOT",
  "preboot_verity_root": "$PRE_VERITY_ROOT",
  "driver_verity_root": "$DRV_VERITY_ROOT"
}
EOF
WANT_RECEIPT_SHA="$(file_sha256 "$STAGED_RECEIPT")"

mount_internal_esp
ESP_DARWIN="$ACTIVE_ESP_MNT/EFI/DARWIN"
run_priv /bin/mkdir -p "$ESP_DARWIN"
run_priv /bin/cp -f "$BUNDLE_DIR/boot/BOOTX64.EFI" "$ESP_DARWIN/BOOTX64.EFI"
run_priv /bin/cp -f "$BUNDLE_DIR/boot/VMLINUZ.EFI" "$ESP_DARWIN/VMLINUZ.EFI"
run_priv /bin/cp -f "$STAGED_INITRD" "$ESP_DARWIN/INITRD.IMG"
run_priv /bin/cp -f "$STAGED_GRUB" "$ESP_DARWIN/GRUB.CFG"
run_priv /bin/cp -f "$STAGED_RECEIPT" "$ESP_DARWIN/install-receipt.json"
sync

# Read back & verify SHA-256 of every file written to ESP before arming bless
[ "$(file_sha256 "$ESP_DARWIN/BOOTX64.EFI")" = "$WANT_BOOT_SHA" ] || \
    die "ESP readback SHA-256 mismatch on EFI/DARWIN/BOOTX64.EFI"
[ "$(file_sha256 "$ESP_DARWIN/VMLINUZ.EFI")" = "$WANT_KERN_SHA" ] || \
    die "ESP readback SHA-256 mismatch on EFI/DARWIN/VMLINUZ.EFI"
[ "$(file_sha256 "$ESP_DARWIN/INITRD.IMG")" = "$WANT_INITRD_SHA" ] || \
    die "ESP readback SHA-256 mismatch on EFI/DARWIN/INITRD.IMG"
[ "$(file_sha256 "$ESP_DARWIN/GRUB.CFG")" = "$WANT_GRUB_SHA" ] || \
    die "ESP readback SHA-256 mismatch on EFI/DARWIN/GRUB.CFG"
[ "$(file_sha256 "$ESP_DARWIN/install-receipt.json")" = "$WANT_RECEIPT_SHA" ] || \
    die "ESP readback SHA-256 mismatch on EFI/DARWIN/install-receipt.json"
ui_ok "Staged & read-back verified all 5 files under <ESP>/EFI/DARWIN/ (EFI/APPLE untouched)"

refresh_t2_safety_guards
arm_oneshot_bless_and_verify "$ACTIVE_ESP_MNT"
unmount_internal_esp

trigger_safe_async_reboot
exit 0
