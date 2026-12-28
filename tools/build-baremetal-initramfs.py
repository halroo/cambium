#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build a bare-metal initramfs image (with trust caches, Reims GPU, networking, and Linux firmware)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

import driver_layer
from macos_platform import TRUST_CACHE_SPECS, canonical_profile, stage_caches

REPO = Path(__file__).resolve().parent.parent

DEFAULT_VERITY_SALT = "50444c61756e6368645665726974790000000000000000000000000000000000"

GPU_AND_HW_FIRMWARE_SUBDIRS = (
    "i915",
    "xe",
    "amdgpu",
    "radeon",
    "nvidia",
    "rtl_nic",
    "intel",
    "brcm",
)


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def collect_hardware_firmware(fw_root: Path) -> tuple[dict[str, Path], dict[str, str]]:
    """Collect GPU/NIC/Bluetooth firmware files and symlinks under /lib/firmware."""
    files: dict[str, Path] = {}
    symlinks: dict[str, str] = {}
    if not fw_root.is_dir():
        return files, symlinks

    for sub in GPU_AND_HW_FIRMWARE_SUBDIRS:
        base = fw_root / sub
        if not base.exists():
            continue
        for item in sorted(base.rglob("*")):
            rel = item.relative_to(fw_root)
            guest_path = f"/lib/firmware/{rel.as_posix()}"
            if any(ch.isspace() for ch in guest_path):
                continue
            if item.is_symlink():
                symlinks[guest_path] = os.readlink(item)
            elif item.is_file():
                files[guest_path] = item
    return files, symlinks


def write_cpio_component(gen_init_cpio: Path, out_cpio: Path,
                         files: dict[str, Path],
                         symlinks: dict[str, str] | None = None,
                         extra_dirs: list[tuple[str, str]] | None = None,
                         extra_nodes: list[str] | None = None) -> None:
    symlinks = symlinks or {}
    extra_dirs = extra_dirs or []
    extra_nodes = extra_nodes or []

    dirs: dict[str, str] = {}
    for dpath, mode in extra_dirs:
        dirs[dpath] = mode
    for guest in list(files.keys()) + list(symlinks.keys()):
        p = Path(guest)
        for parent in p.parents:
            ps = parent.as_posix()
            if ps != "/" and ps not in dirs:
                dirs[ps] = "0755"

    with tempfile.TemporaryDirectory(prefix="bm-cpio-") as tmp:
        work = Path(tmp)
        lines: list[str] = []
        for dpath in sorted(dirs):
            lines.append(f"dir {dpath} {dirs[dpath]} 0 0")
        lines.extend(extra_nodes)
        for idx, (guest, src) in enumerate(sorted(files.items())):
            staged = work / f"blob-{idx}"
            shutil.copyfile(src, staged)
            if guest in ("/init", "/bin/busybox", "/bin/boot-media", "/bin/desktop-devices",
                         "/bin/mount-drivers", "/bin/verity"):
                mode = "0755"
            elif guest in ("/macho-platform-helper", "/native-start"):
                mode = "0555"
            elif guest.endswith(".trustcache") or guest.endswith(".geometry") or guest == "/trusted.digests":
                mode = "0444"
            else:
                mode = "0755" if (src.stat().st_mode & 0o111) else "0644"
            lines.append(f"file {guest} {staged.name} {mode} 0 0")
        for guest, target in sorted(symlinks.items()):
            lines.append(f"slink {guest} {target} 0777 0 0")

        entries_file = work / "entries"
        entries_file.write_text("\n".join(lines) + "\n")
        with out_cpio.open("wb") as out_f:
            subprocess.run([str(gen_init_cpio), "-t", "0", "entries"],
                           cwd=work, stdout=out_f, check=True)


def build_initramfs(args: argparse.Namespace) -> dict:
    skeleton = bool(getattr(args, "skeleton", False))
    allow_local_root = bool(getattr(args, "allow_local_system_root", False))
    if not skeleton:
        missing = [flag for flag, val in (
            ("--trust-cache-dir", args.trust_cache_dir),
            ("--system-image", args.system_image),
            ("--system-verity-root", args.system_verity_root),
        ) if not val]
        if missing:
            raise ValueError(f"missing required arguments (unless --skeleton): {', '.join(missing)}")

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    kernel_build = args.kernel_build.resolve()
    layer = None
    config_path = kernel_build / ".config"
    config = set(config_path.read_text().splitlines()) if config_path.is_file() else set()
    modular_desktop = bool({"CONFIG_DRM_I915=m", "CONFIG_DRM_VIRTIO_GPU=m", "CONFIG_VIRTIO_NET=m"} & config)
    if not skeleton and args.profile == "25g342-desktop" and not allow_local_root:
        pinned = [row.partition("=")[2].strip('"') for row in config
                  if row.startswith("CONFIG_DARWIN_25G342_SYSTEM_ROOT=")]
        allowed = {*pinned, "88aaa0060827f2776fdb64d6d019a127e6e13a942232cbcbd9b0f783cffd3fef"}
        if pinned and args.system_verity_root not in allowed:
            raise ValueError("System verity root differs from the kernel build's trust anchor")
    if getattr(args, "driver_layer", None):
        layer = json.loads(args.driver_layer.read_text())
        if layer["boot_profile"] != driver_layer.boot_profile(config):
            raise ValueError("driver layer power policy differs from kernel config")
        driver_layer.checked_image(layer, kernel_build / "arch/x86/boot/bzImage")
        if layer["kernel_config_sha256"] != sha256_file(kernel_build / ".config"):
            raise ValueError("kernel config changed after driver packaging")
        if args.reims_runtime_cpio:
            raise ValueError("package Reims into the driver layer, not both images")
    elif modular_desktop and not skeleton:
        raise ValueError("this modular desktop kernel requires --driver-layer")
    gen_init_cpio = (args.gen_init_cpio or (kernel_build / "usr/gen_init_cpio")).resolve()
    if not gen_init_cpio.is_file():
        raise FileNotFoundError(f"missing gen_init_cpio: {gen_init_cpio}")

    cc = os.environ.get("CC", "cc")
    busybox = Path(args.busybox or shutil.which("busybox") or "/bin/busybox").resolve()
    if not busybox.is_file():
        raise FileNotFoundError("busybox executable not found")

    system_blocks = 0
    have_preboot = False
    preboot_blocks = 0
    if not skeleton:
        system_bytes = args.system_image.stat().st_size
        if system_bytes <= 0 or system_bytes % 4096 != 0:
            raise ValueError("System image size must be a positive multiple of 4096")
        system_blocks = system_bytes // 4096

        have_preboot = args.preboot_image is not None
        if have_preboot:
            if not args.preboot_verity_root:
                raise ValueError("--preboot-image requires --preboot-verity-root")
            preboot_bytes = args.preboot_image.stat().st_size
            if preboot_bytes <= 0 or preboot_bytes % 4096 != 0:
                raise ValueError("Preboot image size must be a positive multiple of 4096")
            preboot_blocks = preboot_bytes // 4096

    with tempfile.TemporaryDirectory(prefix="bm-initramfs-") as tmp:
        work = Path(tmp)

        verity_bin = work / "verity"
        boot_media_bin = work / "boot-media"
        mount_helper_bin = work / "macho-platform-helper"
        subprocess.run([cc, "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(REPO / "kernel/initramfs/verity.c"), "-o", str(verity_bin)], check=True)
        subprocess.run([cc, "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(REPO / "kernel/initramfs/boot-media.c"), "-o", str(boot_media_bin)], check=True)
        subprocess.run([cc, "-static", "-O2", "-Wall", "-Wextra", "-Werror",
                        str(REPO / "kernel/initramfs/mount-phase.c"), "-o", str(mount_helper_bin)], check=True)
        native_helper_sha256 = sha256_file(mount_helper_bin)

        base_files: dict[str, Path] = {
            "/bin/busybox": busybox,
            "/bin/boot-media": boot_media_bin,
            "/bin/desktop-devices": REPO / "kernel/initramfs/desktop-devices.sh",
            "/bin/verity": verity_bin,
            "/init": REPO / "kernel/initramfs/init.sh",
            "/macho-platform-helper": mount_helper_bin,
        }

        profile = canonical_profile(args.profile)
        verified_caches = {}
        skeleton_boot_profile = None
        if skeleton:
            skeleton_boot_profile = (layer["boot_profile"] if layer
                                     else driver_layer.boot_profile(config))
            if layer or modular_desktop:
                base_files["/bin/mount-drivers"] = REPO / "services/darwin-drivers/mount.sh"
            if skeleton_boot_profile == "remote-test":
                subprocess.run(["make", "-s", "-C", REPO / "services/darwin-netd"], check=True)
                base_files["/bin/darwin-netd"] = REPO / "build/darwin-netd/darwin-netd"
        else:
            trust_dir = args.trust_cache_dir.resolve()
            verified_caches = stage_caches(profile, trust_dir, work)
            for _, _, name, _, _ in TRUST_CACHE_SPECS[profile]:
                base_files[f"/{name}"] = work / name

            verity_geom = work / "verity.geometry"
            verity_geom.write_text(f"{system_blocks} {args.system_verity_root} {args.verity_salt}\n")
            base_files["/verity.geometry"] = verity_geom

            digests = [args.system_verity_root]
            if have_preboot:
                preboot_geom = work / "preboot-verity.geometry"
                preboot_geom.write_text(f"{preboot_blocks} {args.preboot_verity_root} {args.verity_salt}\n")
                base_files["/preboot-verity.geometry"] = preboot_geom
                digests.append(args.preboot_verity_root)

            if layer:
                base_files.update(driver_layer.boot_files(work, layer))
                digests.append(layer["root"])
                if layer["boot_profile"] == "remote-test":
                    subprocess.run(["make", "-s", "-C", REPO / "services/darwin-netd"], check=True)
                    base_files["/bin/darwin-netd"] = REPO / "build/darwin-netd/darwin-netd"

            trusted_digests = work / "trusted.digests"
            trusted_digests.write_text("# LOADPIN_TRUSTED_VERITY_ROOT_DIGESTS\n" + "\n".join(digests) + "\n")
            base_files["/trusted.digests"] = trusted_digests

        kc_catalog_sha256 = None
        if args.kc_catalog or skeleton:
            catalog_plist = output_dir / "kext-catalog.plist"
            catalog_receipt = output_dir / "kext-catalog.json"
            catalog_plist.unlink(missing_ok=True)
            catalog_receipt.unlink(missing_ok=True)
            with (output_dir / "kext-catalog.log").open("w") as log_f:
                subprocess.run([
                    sys.executable, str(REPO / "tools/synthetic-kext-catalog.py"),
                    str(catalog_plist),
                    "--receipt", str(catalog_receipt),
                ], stdout=log_f, check=True)
            kc_catalog_sha256 = json.loads(catalog_receipt.read_text())["catalog_sha256"]
            base_files["/macho-kext-catalog.plist"] = catalog_plist

        no_native_start = bool(getattr(args, "no_native_start", False))
        if not no_native_start and (args.reims_runtime_cpio is not None or (layer and layer["reims"]) or skeleton):
            native_start = args.native_start or (REPO / "services/reims-gpu/start-early.sh")
            base_files["/native-start"] = native_start.resolve()
        elif not no_native_start and args.native_start is not None:
            base_files["/native-start"] = args.native_start.resolve()

        base_cpio = work / "00-base.cpio"
        write_cpio_component(
            gen_init_cpio,
            base_cpio,
            base_files,
            extra_dirs=[
                ("/bin", "0755"),
                ("/dev", "0755"),
                ("/macos", "0555"),
                ("/proc", "0555"),
                ("/sys", "0555"),
            ],
            extra_nodes=["nod /dev/console 0600 0 0 c 5 1"],
        )

        cpio_parts = [base_cpio]
        firmware_dir = args.firmware_dir if skeleton else (args.firmware_dir or Path("/lib/firmware"))

        if args.reims_runtime_cpio is not None:
            reims_cpio = args.reims_runtime_cpio.resolve()
            if not reims_cpio.is_file():
                raise FileNotFoundError(f"missing Reims runtime archive: {reims_cpio}")
            cpio_parts.append(reims_cpio)

        if args.enable_net and not layer and not (skeleton and modular_desktop):
            net_cpio = work / "10-darwin-net.cpio"
            net_cmd = [
                sys.executable, str(REPO / "tools/net-stage.py"),
                str(net_cpio),
                "--gen-init-cpio", str(gen_init_cpio),
            ]
            if args.enable_wifi:
                net_cmd.append("--wifi")
                if firmware_dir and firmware_dir.is_dir():
                    net_cmd.extend(["--firmware-dir", str(firmware_dir.resolve())])
            subprocess.run(net_cmd, check=True)
            cpio_parts.append(net_cpio)

        hw_fw_count = 0
        if not layer and firmware_dir and firmware_dir.is_dir():
            fw_files, fw_links = collect_hardware_firmware(firmware_dir.resolve())
            hw_fw_count = len(fw_files) + len(fw_links)
            if hw_fw_count > 0:
                fw_cpio = work / "20-hw-firmware.cpio"
                write_cpio_component(gen_init_cpio, fw_cpio, fw_files, symlinks=fw_links)
                cpio_parts.append(fw_cpio)

        raw_concat = work / "initramfs.raw.cpio"
        with raw_concat.open("wb") as dst:
            for part in cpio_parts:
                with part.open("rb") as src:
                    shutil.copyfileobj(src, dst, length=1024 * 1024)

        if skeleton:
            out_base = output_dir / "initramfs-base.cpio"
            shutil.move(str(raw_concat), str(out_base))
            kernel_img = kernel_build / "arch/x86/boot/bzImage"
            if not kernel_img.is_file():
                raise FileNotFoundError(f"missing kernel image: {kernel_img}")
            skeleton_manifest = {
                "profile": profile,
                "boot_profile": skeleton_boot_profile,
                "kernel_sha256": sha256_file(kernel_img),
                **({"kernel_config_sha256": sha256_file(config_path)} if config_path.is_file() else {}),
                "initramfs_base_path": str(out_base),
                "initramfs_base_bytes": out_base.stat().st_size,
                "initramfs_base_sha256": sha256_file(out_base),
                "native_helper_sha256": native_helper_sha256,
                "kc_catalog_sha256": kc_catalog_sha256,
                "native_start_staged": not no_native_start,
                "hardware_firmware_entries": hw_fw_count,
            }
            (output_dir / "initramfs-skeleton.json").write_text(
                json.dumps(skeleton_manifest, indent=2) + "\n"
            )
            return skeleton_manifest

        out_img = output_dir / "initramfs.img"
        if args.compression == "zstd":
            with raw_concat.open("rb") as src, out_img.open("wb") as dst:
                subprocess.run(["zstd", "-q", "-T0", "-3", "-c"], stdin=src, stdout=dst, check=True)
        elif args.compression == "gzip":
            with raw_concat.open("rb") as src, out_img.open("wb") as dst:
                subprocess.run(["gzip", "-1", "-c"], stdin=src, stdout=dst, check=True)
        else:
            shutil.move(str(raw_concat), str(out_img))

        manifest = {
            "profile": args.profile,
            "initramfs_path": str(out_img),
            "initramfs_bytes": out_img.stat().st_size,
            "initramfs_sha256": sha256_file(out_img),
            "compression": args.compression,
            "native_helper_sha256": native_helper_sha256,
            "kc_catalog_sha256": kc_catalog_sha256,
            "system_blocks": system_blocks,
            "system_verity_root": args.system_verity_root,
            "have_preboot": have_preboot,
            "preboot_blocks": preboot_blocks,
            "preboot_verity_root": args.preboot_verity_root,
            "verity_salt": args.verity_salt,
            "trust_caches": verified_caches,
            "reims_staged": layer["reims"] if layer else args.reims_runtime_cpio is not None,
            **({"driver_layer": layer, "boot_profile": layer["boot_profile"]} if layer else {}),
            "network_staged": layer["network"] if layer else args.enable_net,
            "wifi_staged": layer["wifi"] if layer else bool(args.enable_net and args.enable_wifi),
            "hardware_firmware_entries": hw_fw_count,
        }
        (output_dir / "initramfs-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
        return manifest


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--kernel-build", type=Path, required=True)
    p.add_argument("--output-dir", type=Path, required=True)
    p.add_argument("--profile", choices=("desktop", *TRUST_CACHE_SPECS), default="desktop",
                   help="desktop is the legacy 25f71-desktop profile")
    p.add_argument("--skeleton", action="store_true",
                   help="write uncompressed OSS initramfs-base.cpio + initramfs-skeleton.json without trustcaches or verity geometries")
    p.add_argument("--allow-local-system-root", action="store_true",
                   help="allow a locally composed System dm-verity root when the kernel admits rootfs /verity.geometry")
    p.add_argument("--trust-cache-dir", type=Path)
    p.add_argument("--system-image", type=Path)
    p.add_argument("--system-verity-root")
    p.add_argument("--preboot-image", type=Path)
    p.add_argument("--preboot-verity-root")
    p.add_argument("--verity-salt", default=DEFAULT_VERITY_SALT)
    p.add_argument("--driver-layer", type=Path, help="verified driver-layer.json for this kernel")
    p.add_argument("--reims-runtime-cpio", type=Path)
    p.add_argument("--native-start", type=Path)
    p.add_argument("--no-native-start", action="store_true",
                   help="omit /native-start boot hook when building a software-display-only initramfs")
    p.add_argument("--enable-net", action="store_true", default=True)
    p.add_argument("--no-net", dest="enable_net", action="store_false")
    p.add_argument("--enable-wifi", action="store_true", default=True)
    p.add_argument("--no-wifi", dest="enable_wifi", action="store_false")
    p.add_argument("--firmware-dir", type=Path)
    p.add_argument("--kc-catalog", action="store_true")
    p.add_argument("--compression", choices=("zstd", "gzip", "none"), default="zstd")
    p.add_argument("--gen-init-cpio", type=Path)
    p.add_argument("--busybox", type=Path)
    args = p.parse_args()
    manifest = build_initramfs(args)
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
