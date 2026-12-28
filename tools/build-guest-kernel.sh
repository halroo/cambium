#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
set -euo pipefail

if ! { (( $# == 2 )) || { (( $# == 3 )) && [[ "$3" =~ ^(launchd|devices|kms|uefi|baremetal|release|remote-test)$ ]]; }; }; then
    echo "Usage: $0 PATCHED_LINUX_SOURCE BUILD_DIR [launchd|devices|kms|uefi|baremetal|release|remote-test]" >&2
    exit 2
fi

profile=${3:-minimal}
layered=0
case "$profile" in
    release) layered=1; profile=uefi ;;
    remote-test) layered=1; profile=baremetal ;;
esac
modules=()
disabled=(STAGING PREEMPT_DYNAMIC PREEMPT_LAZY PREEMPT_NONE PREEMPT_VOLUNTARY)
derived=(PREEMPT_RCU)
source_dir=$(realpath "$1")
build_dir=$(realpath -m "$2")
mkdir -p "$build_dir"
kernel_make=(make -C "$source_dir" O="$build_dir" ARCH=x86_64)

if [[ ! -f "$build_dir/.config" ]]; then
    "${kernel_make[@]}" allnoconfig
fi

"$source_dir/scripts/config" --file "$build_dir/.config" \
    -e 64BIT -e BLK_DEV_INITRD -e BINFMT_ELF -e BINFMT_SCRIPT -e BINFMT_MACHO \
    -e PRINTK -e TTY -e SERIAL_8250 -e SERIAL_8250_CONSOLE \
    -e MULTIUSER -e FUTEX -e POSIX_TIMERS -e PROC_FS -e SHMEM -e TMPFS \
    -e CC_OPTIMIZE_FOR_PERFORMANCE -d CC_OPTIMIZE_FOR_SIZE \
    -e UNWINDER_ORC -d UNWINDER_FRAME_POINTER \
    -e EXPERT -d IA32_EMULATION -d X86_VSYSCALL_EMULATION

options=(SMP PREEMPT ACPI X86_MPPARSE HYPERVISOR_GUEST PARAVIRT PARAVIRT_SPINLOCKS KVM_GUEST
         SECURITY SECURITY_PATH SECURITY_DARWIN_SANDBOX
         CRYPTO_AES CRYPTO_GCM CRYPTO_SHA256 CRYPTO_SHA512 CRYPTO_HMAC CRYPTO_ECC CRYPTO_ECDH)
if [[ "$profile" != minimal ]]; then
    options+=(
        BLOCK PCI VIRTIO_MENU VIRTIO_PCI VIRTIO_BLK BLK_DEV BLK_DEV_LOOP DEVTMPFS
        MD BLK_DEV_DM DM_VERITY CRYPTO_SHA256 CRYPTO_BLOWFISH_X86_64 EXT4_FS SYSFS
        SECURITYFS SECURITY_LOADPIN SECURITY_LOADPIN_ENFORCE SECURITY_LOADPIN_VERITY
        SECURITY_NETWORK NET UNIX INET IPV6 PACKET SYSVIPC
    )
fi
if [[ "$profile" == devices || "$profile" == kms || "$profile" == uefi || "$profile" == baremetal ]]; then
    options+=(
        SWAP PM IOSCHED_BFQ FB FB_VESA INPUT INPUT_EVDEV INPUT_KEYBOARD KEYBOARD_ATKBD INPUT_MOUSE MOUSE_PS2 SERIO SERIO_I8042
        SOUND SND SND_PCI SND_INTEL8X0 SND_VIRTIO SND_OSSEMUL SND_PCM_OSS SND_MIXER_OSS
        UNICODE TMPFS_XATTR TMPFS_POSIX_ACL EXT4_FS_POSIX_ACL AUTOFS_FS OVERLAY_FS
        MSDOS_FS VFAT_FS EXFAT_FS MISC_FILESYSTEMS HFSPLUS_FS APFS_FS ZLIB_INFLATE ISO9660_FS UDF_FS FUSE_FS
        NETDEVICES TUN NETWORK_FILESYSTEMS CIFS CIFS_XATTR
        PARTITION_ADVANCED MSDOS_PARTITION EFI_PARTITION MAC_PARTITION
        SCSI SCSI_LOWLEVEL BLK_DEV_SR SCSI_VIRTIO
        CRYPTO_AES CRYPTO_GCM CRYPTO_SHA256 CRYPTO_SHA512 CRYPTO_HMAC CRYPTO_ECC CRYPTO_ECDH
        NLS_CODEPAGE_437 NLS_ISO8859_1 NLS_UTF8
    )
    "$source_dir/scripts/config" --file "$build_dir/.config" -d SYSFB_SIMPLEFB -d FRAMEBUFFER_CONSOLE
fi
if [[ "$profile" == kms || "$profile" == uefi || "$profile" == baremetal ]]; then
    options+=(
        HIGH_RES_TIMERS PCI_MSI
        LRU_GEN LRU_GEN_ENABLED
        ZSMALLOC ZRAM ZRAM_BACKEND_LZ4 ZRAM_DEF_COMP_LZ4
        SCHED_SMT SCHED_MC SYNC_FILE DMA_SHARED_BUFFER UDMABUF
        DRM DRM_KMS_HELPER DRM_CLIENT_SELECTION DRM_CLIENT_MACHO
        DRM_VIRTIO_GPU DRM_VIRTIO_GPU_KMS DRM_BOCHS
        USB_SUPPORT USB USB_XHCI_HCD USB_XHCI_PCI
        CONFIGFS_FS
        X86_PLATFORM_DEVICES MFD_MACSMC_CORE MACSMC_ACPI
        NEW_LEDS LEDS_CLASS UHID
        HID_SUPPORT HID HID_GENERIC HID_APPLE USB_HID
        IIO IIO_BUFFER IIO_KFIFO_BUF IIO_TRIGGERED_BUFFER
        HID_SENSOR_HUB HID_SENSOR_IIO_COMMON HID_SENSOR_IIO_TRIGGER HID_SENSOR_ALS ACPI_ALS
        BT BT_BREDR BT_RFCOMM BT_BNEP BT_HIDP BT_LE BT_HCIVHCI BT_HCIBTUSB BT_BCM
        MEDIA_SUPPORT MEDIA_CAMERA_SUPPORT MEDIA_USB_SUPPORT VIDEO_DEV USB_VIDEO_CLASS
        VIDEOBUF2_CORE VIDEOBUF2_V4L2 VIDEOBUF2_VMALLOC VIDEOBUF2_DMA_SG
        USB_GADGET USB_DUMMY_HCD USB_LIBCOMPOSITE USB_CONFIGFS USB_CONFIGFS_F_UVC USB_F_UVC
        SND_HDA_INTEL SND_HDA_GENERIC SND_HDA_CODEC_REALTEK
        SND_HDA_CODEC_HDMI SND_HDA_CODEC_HDMI_GENERIC SND_USB_AUDIO
        NETDEVICES VIRTIO_CONSOLE VIRTIO_NET NAMESPACES NET_NS VETH
        FW_LOADER RFKILL WIRELESS CFG80211_WEXT WLAN
        CFG80211_CERTIFICATION_ONUS
    )
    if (( ! layered )); then
        options+=(CFG80211 MAC80211)
        "$source_dir/scripts/config" --file "$build_dir/.config" -d CFG80211_REQUIRE_SIGNED_REGDB
    fi
    if [[ "$profile" == kms ]]; then
        options+=(MAC80211_HWSIM)
    fi
    "$source_dir/scripts/config" --file "$build_dir/.config" \
        -d DRM_FBDEV_EMULATION \
        -d ZRAM_DEF_COMP_LZORLE \
        -d TRANSPARENT_HUGEPAGE -d COMPACTION \
        -d ACPI_AC -d ACPI_BATTERY -d ACPI_BUTTON -d ACPI_FAN -d ACPI_THERMAL -d CPU_FREQ
fi
if [[ "$profile" == uefi || "$profile" == baremetal ]]; then
    if [[ "$profile" == baremetal ]]; then
        options+=(DARWIN_BAREMETAL_NO_POWEROFF WATCHDOG_NOWAYOUT)
    fi
    options+=(
        RD_GZIP RD_ZSTD EFIVAR_FS APPLE_PROPERTIES USB4
        WATCHDOG WATCHDOG_CORE WATCHDOG_HANDLE_BOOT_ENABLED WATCHDOG_SYSFS
        ITCO_WDT LPC_ICH P2SB MFD_MACSMC_CORE MACSMC_ACPI MACSMC_WDT
        MACSMC_POWER SENSORS_MACSMC_HWMON
        APPLE_BCE SND_PCM
        TRANSPARENT_HUGEPAGE TRANSPARENT_HUGEPAGE_MADVISE
        TRANSPARENT_HUGEPAGE_SHMEM_HUGE_WITHIN_SIZE TRANSPARENT_HUGEPAGE_TMPFS_HUGE_WITHIN_SIZE COMPACTION
        ACPI_BUTTON ACPI_AC ACPI_BATTERY
        NO_HZ_IDLE HZ_1000 CPU_IDLE ACPI_PROCESSOR CPU_IDLE_GOV_MENU CPU_IDLE_GOV_TEO INTEL_IDLE X86_MSR
        POWERCAP INTEL_RAPL
        CPU_FREQ CPU_FREQ_DEFAULT_GOV_POWERSAVE CPU_FREQ_GOV_PERFORMANCE CPU_FREQ_GOV_POWERSAVE CPU_FREQ_GOV_SCHEDUTIL
        X86_INTEL_PSTATE UCLAMP_TASK
        DEBUG_KERNEL PERF_EVENTS LOCKUP_DETECTOR
        SOFTLOCKUP_DETECTOR
        HARDLOCKUP_DETECTOR
        DETECT_HUNG_TASK
        MAGIC_SYSRQ
        HIGH_RES_TIMERS PCIEPORTBUS DMI DMIID
        IOMMU_SUPPORT INTEL_IOMMU IRQ_REMAP
        PCI_MSI EFI EFI_STUB SYSFB DRM_SIMPLEDRM
        RTC_CLASS RTC_HCTOSYS RTC_DRV_CMOS NLS_ASCII
        COMMON_CLK DMADEVICES GPIOLIB PINCTRL PINCTRL_INTEL PINCTRL_ICELAKE X86_INTEL_LPSS
        MFD_INTEL_LPSS MFD_INTEL_LPSS_PCI MFD_INTEL_LPSS_ACPI INTEL_IDMA64
        SERIAL_8250_DMA SERIAL_8250_DW SERIAL_8250_LPSS
        SERIAL_DEV_BUS SERIAL_DEV_CTRL_TTYPORT
        BT_HCIUART BT_HCIUART_SERDEV BT_HCIUART_H4 BT_HCIUART_BCM
        I2C I2C_ALGOBIT I2C_I801 I2C_DESIGNWARE_CORE I2C_DESIGNWARE_PLATFORM I2C_DESIGNWARE_PCI
        BACKLIGHT_CLASS_DEVICE HWMON POWER_SUPPLY
        ACPI_EC ACPI_SBS
        FW_LOADER_COMPRESS FW_LOADER_COMPRESS_ZSTD FW_LOADER_COMPRESS_XZ
        DRM_I915 DRM_AMDGPU DRM_NOUVEAU
        BLK_DEV_NVME ATA SATA_AHCI SCSI BLK_DEV_SD
        USB_SUPPORT USB USB_XHCI_HCD USB_XHCI_PCI USB_EHCI_HCD USB_EHCI_PCI
        USB_OHCI_HCD USB_OHCI_HCD_PCI USB_UHCI_HCD USB_STORAGE USB_UAS
        HID_SUPPORT HID HID_GENERIC HID_APPLE HID_APPLETB_BL HID_APPLETB_KBD HID_MULTITOUCH I2C_HID_ACPI USB_HID
        SND_HDA_INTEL SND_HDA_GENERIC
        SND_HDA_CODEC_REALTEK SND_HDA_CODEC_ALC269 SND_HDA_CODEC_ALC662 SND_HDA_CODEC_ALC882
        SND_HDA_CODEC_CIRRUS SND_HDA_CODEC_CS420X SND_HDA_CODEC_CS8409
        SND_HDA_CODEC_CONEXANT SND_HDA_CODEC_SIGMATEL
        SND_HDA_CODEC_HDMI SND_HDA_CODEC_HDMI_GENERIC SND_HDA_CODEC_HDMI_INTEL
        SND_HDA_CODEC_HDMI_ATI SND_HDA_CODEC_HDMI_NVIDIA
        SND_USB_AUDIO
        ETHERNET PHYLIB REALTEK_PHY MOTORCOMM_PHY ETHTOOL_NETLINK
        NET_VENDOR_INTEL E1000 E1000E IGB IGC
        NET_VENDOR_REALTEK R8169
        NET_VENDOR_BROADCOM TIGON3 BNXT
        NET_VENDOR_AQUANTIA AQTION
        USB_NET_DRIVERS USB_RTL8152 USB_USBNET USB_NET_CDCETHER USB_NET_CDC_NCM
        WLAN_VENDOR_INTEL IWLWIFI IWLMVM
        WLAN_VENDOR_REALTEK RTW88 RTW88_8822BE RTW88_8822CE RTW88_8821CE RTW88_8723DE
        RTW89 RTW89_8852AE RTW89_8852BE RTW89_8852CE
        WLAN_VENDOR_MEDIATEK MT7921E
        WLAN_VENDOR_ATH ATH9K ATH10K ATH10K_PCI ATH11K ATH11K_PCI
        WLAN_VENDOR_BROADCOM BRCMFMAC BRCMFMAC_PCIE
    )
    if [[ "$profile" == baremetal || "$layered" == 0 ]]; then options+=(BOOTPARAM_HARDLOCKUP_PANIC); fi
    if [[ "$profile" == uefi ]]; then
        "$source_dir/scripts/config" --file "$build_dir/.config" \
            -d DARWIN_BAREMETAL_NO_POWEROFF \
            -d WATCHDOG_NOWAYOUT \
            -e SYSFB_SIMPLEFB \
            -d HZ_PERIODIC -d HZ_250 \
            -d CPU_FREQ_DEFAULT_GOV_PERFORMANCE -d CPU_FREQ_DEFAULT_GOV_SCHEDUTIL \
            -d TRANSPARENT_HUGEPAGE_ALWAYS \
            -d TRANSPARENT_HUGEPAGE_SHMEM_HUGE_NEVER \
            -d TRANSPARENT_HUGEPAGE_TMPFS_HUGE_NEVER \
            -d INTEL_IOMMU_DEFAULT_ON \
            -d SUSPEND -d HIBERNATION -d SENSORS_APPLESMC \
            -d ACPI_FAN -d ACPI_THERMAL \
            --set-val WATCHDOG_OPEN_TIMEOUT 0 \
            --set-val RCU_CPU_STALL_TIMEOUT 60 \
            --set-val MAGIC_SYSRQ_DEFAULT_ENABLE 0x1
    else
        "$source_dir/scripts/config" --file "$build_dir/.config" \
            -e SYSFB_SIMPLEFB \
            -d HZ_PERIODIC -d HZ_250 \
            -d CPU_FREQ_DEFAULT_GOV_PERFORMANCE -d CPU_FREQ_DEFAULT_GOV_SCHEDUTIL \
            -d TRANSPARENT_HUGEPAGE_ALWAYS \
            -d TRANSPARENT_HUGEPAGE_SHMEM_HUGE_NEVER \
            -d TRANSPARENT_HUGEPAGE_TMPFS_HUGE_NEVER \
            -d INTEL_IOMMU_DEFAULT_ON \
            -d SUSPEND -d HIBERNATION -d SENSORS_APPLESMC \
            -d ACPI_FAN -d ACPI_THERMAL \
            --set-val WATCHDOG_OPEN_TIMEOUT 90 \
            --set-val RCU_CPU_STALL_TIMEOUT 60 \
            --set-val PANIC_TIMEOUT 5 \
            --set-val BOOTPARAM_SOFTLOCKUP_PANIC 1 \
            --set-val BOOTPARAM_HUNG_TASK_PANIC 1 \
            --set-val MAGIC_SYSRQ_DEFAULT_ENABLE 0x1
    fi
fi
if (( layered )); then
    source "$(dirname "$0")/../kernel/driver-layer.sh"
fi
# Keep livepatch and tracefs probes available on local and layered QA kernels.
# A release build may reuse a QA output directory.
debug_options=(KALLSYMS_ALL FTRACE FUNCTION_TRACER LIVEPATCH KPROBES KPROBE_EVENTS)
if (( ! layered )) || [[ ${DRIVER_TESTS:-0} == 1 ]]; then
    options+=(MODULES MODULE_UNLOAD SYSFS DEBUG_KERNEL KALLSYMS "${debug_options[@]}")
    disabled+=(TRIM_UNUSED_KSYMS)
    derived+=(KLP_BUILD KRETPROBES DYNAMIC_FTRACE)
else
    disabled+=("${debug_options[@]}")
fi
# Never reuse a previous build's custom trust anchor by accident.
if [[ -n ${DARWIN_25G342_SYSTEM_ROOT:-} ]]; then
    if [[ ! $DARWIN_25G342_SYSTEM_ROOT =~ ^[0-9a-f]{64}$ ]]; then
        echo 'Invalid DARWIN_25G342_SYSTEM_ROOT (expected a SHA-256 digest).' >&2
        exit 2
    fi
    "$source_dir/scripts/config" --file "$build_dir/.config" --set-str DARWIN_25G342_SYSTEM_ROOT "$DARWIN_25G342_SYSTEM_ROOT"
else
    "$source_dir/scripts/config" --file "$build_dir/.config" --undefine DARWIN_25G342_SYSTEM_ROOT
fi
declare -A required=()
for option in "${options[@]}"; do required[$option]=y; done
for option in "${modules[@]}"; do required[$option]=m; done
config=()
for option in "${!required[@]}"; do
    if [[ ${required[$option]} == m ]]; then
        config+=(-m "$option")
    else
        config+=(-e "$option")
    fi
done
for option in "${disabled[@]}"; do config+=(-d "$option"); done
"$source_dir/scripts/config" --file "$build_dir/.config" --keep-case "${config[@]}" --set-val NR_CPUS 64

"${kernel_make[@]}" olddefconfig
required[BINFMT_MACHO]=y
for option in "${derived[@]}"; do required[$option]=y; done
failed=0
if (( layered )); then
    if [[ "$profile" == baremetal ]]; then
        disabled+=(SUSPEND HIBERNATION DRM_I915_SELFTEST_BROKEN)
        required[WATCHDOG_OPEN_TIMEOUT]=90
        required[PANIC_TIMEOUT]=5
        required[BOOTPARAM_SOFTLOCKUP_PANIC]=1
        required[BOOTPARAM_HUNG_TASK_PANIC]=1
    else
        disabled+=(DARWIN_BAREMETAL_NO_POWEROFF WATCHDOG_NOWAYOUT HIBERNATION BOOTPARAM_HARDLOCKUP_PANIC
                   DRM_I915_SELFTEST DRM_I915_SELFTEST_BROKEN DARWIN_REMOTE_PRIME_SELFTEST)
        required[WATCHDOG_OPEN_TIMEOUT]=0
        required[PANIC_TIMEOUT]=0
        required[BOOTPARAM_SOFTLOCKUP_PANIC]=0
        required[BOOTPARAM_HUNG_TASK_PANIC]=0
    fi
fi
for option in "${disabled[@]}"; do
    if grep -q "^CONFIG_$option=" "$build_dir/.config"; then
        echo "The ${3:-minimal} profile requires CONFIG_$option to be disabled." >&2
        failed=1
    fi
done
for option in "${!required[@]}"; do
    if ! grep -qx "CONFIG_$option=${required[$option]}" "$build_dir/.config"; then
        echo "The ${3:-minimal} profile requires CONFIG_$option=${required[$option]}." >&2
        failed=1
    fi
done
(( failed == 0 )) || exit 1
# External livepatch modules need the matching Module.symvers.
[[ ${CONFIG_ONLY:-0} == 1 ]] || "${kernel_make[@]}" -j "${JOBS:-$(nproc)}" bzImage modules
