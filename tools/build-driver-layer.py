#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Package a kernel build, device firmware and userspace as one verified driver volume."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

import driver_extension
from driver_layer import ROOT, boot_profile, seal, sha256, tool, unpack_runtime
import stage_libs


def stage_modules(kernel: Path, root: Path, release: str) -> int:
    env = {**os.environ, "PATH": os.environ["PATH"] + ":/usr/sbin:/sbin"}
    subprocess.run(["make", "-s", "-C", kernel, "ARCH=x86_64", "modules_install",
                    f"INSTALL_MOD_PATH={root}", "INSTALL_MOD_STRIP=1", "DEPMOD=true"],
                   env=env, check=True)
    base = root / "lib/modules" / release
    (base / "build").unlink(missing_ok=True)
    expected = {f"kernel/{p.removesuffix('.o')}.ko.zst"
                for p in (kernel / "modules.order").read_text().splitlines()}
    installed = {str(p.relative_to(base)) for p in base.rglob("*.ko*")}
    if not expected or expected != installed:
        raise ValueError(f"incomplete compressed module set: {sorted(expected ^ installed)[:5]}")
    return len(installed)


def index_modules(kernel: Path, root: Path, release: str) -> None:
    base = root / "lib/modules" / release
    subprocess.run([tool("depmod"), "-b", root, "-F", kernel / "System.map", release],
                   check=True)
    for name in ("modules.dep.bin", "modules.alias.bin", "modules.builtin.bin"):
        if not (base / name).stat().st_size:
            raise ValueError(f"missing depmod index: {name}")


def stage_firmware(src: Path, target: Path, work: Path) -> int:
    """Keep relative aliases, including aliases whose targets are in other vendor trees."""
    src = src.resolve(strict=True)
    target.mkdir(exist_ok=True, parents=True)
    compress = []
    links = []
    count = 0
    for item in sorted(src.rglob("*")):
        if item.is_dir() and not item.is_symlink():
            continue
        rel = item.relative_to(src)
        actual = item.resolve(strict=True)
        if not actual.is_relative_to(src) or not (actual.is_file() or actual.is_dir()):
            raise ValueError(f"firmware outside the source tree: {item}")
        dest = target / rel
        dest.parent.mkdir(exist_ok=True, parents=True)
        if actual.is_dir():
            # Several GPU families share a directory of GSP firmware. Keep
            # aliases relative even when the source is an absolute link.
            actual_dir = target / actual.relative_to(src)
            if item.is_relative_to(actual):
                raise ValueError(f"recursive firmware alias: {item}")
            actual_dir.mkdir(parents=True, exist_ok=True)
            dest.symlink_to(os.path.relpath(actual_dir, dest.parent))
        elif item.is_symlink():
            links.append((dest, target / actual.relative_to(src)))
        else:
            shutil.copyfile(item, dest)
            if dest.suffix not in (".xz", ".zst") and dest.stat().st_size >= 4096:
                compress.append(dest)
        count += 1
    if compress:
        filelist = work / "firmware.list"
        filelist.write_text("".join(f"{p}\n" for p in compress))
        subprocess.run([tool("zstd"), "-q", "-T1", "-3", "--rm", f"--filelist={filelist}"],
                       check=True)
    for dest, actual in links:
        if not actual.exists():
            actual = Path(f"{actual}.zst")
            dest = Path(f"{dest}.zst")
        if not actual.is_file():
            raise ValueError(f"missing firmware alias target: {actual}")
        dest.symlink_to(os.path.relpath(actual, dest.parent))
    return count


def check_regdb(firmware: Path) -> None:
    """Reject missing pairs and uncompressed copies shadowing the staged database."""
    for name in ("regulatory.db", "regulatory.db.p7s"):
        candidates = [firmware / (name + suffix) for suffix in ("", ".zst", ".xz")]
        files = [p for p in candidates if p.exists() or p.is_symlink()]
        if len(files) != 1 or not files[0].is_file() or not files[0].stat().st_size:
            raise ValueError(f"expected a single nonempty {name} in the driver firmware")


def stage_firmware_receipt(src: Path, root: Path, *,
                           require_redistributable: bool = False) -> str | None:
    """Carry notices and reject drift from a prepare-driver-firmware.py inventory."""
    src = src.resolve(strict=True)
    receipt = src.parent / "provenance.json"
    if src.name != "firmware" or not receipt.is_file():
        if require_redistributable:
            raise ValueError("unsealed OSS driver output requires prepare-driver-firmware.py provenance.json")
        return None
    meta = json.loads(receipt.read_text())
    if require_redistributable and meta.get("local_only") is not False:
        raise ValueError("refusing to build unsealed OSS driver output from local_only firmware")
    files = meta["files"]
    actual = {p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_symlink() or not p.is_dir()}
    if actual != files.keys():
        raise ValueError(f"firmware inventory changed: {sorted(actual ^ files.keys())[:5]}")
    for rel, item in files.items():
        path = src / rel
        if "link" in item:
            match = path.is_symlink() and os.readlink(path) == item["link"]
        else:
            match = (not path.is_symlink() and path.stat().st_size == item["bytes"]
                     and sha256(path) == item["sha256"])
        if not match:
            raise ValueError(f"firmware differs from staging inventory: {rel}")
    notices = src.parent / "licenses"
    if notices.is_symlink() or any(p.is_symlink() for p in notices.rglob("*")):
        raise ValueError("firmware notices must not be links")
    shutil.copytree(notices, root / "licenses/firmware")
    shutil.copyfile(receipt, root / "firmware-provenance.json")
    return sha256(receipt)


def stage_loader(root: Path, headers: Path | None) -> None:
    binary = root / "bin/driverd"
    binary.parent.mkdir(parents=True, exist_ok=True)
    cc = [os.environ.get("CC", "cc"), "-O2", "-Wall", "-Wextra", "-Werror"]
    if headers:
        cc.extend(["-I", headers])
    subprocess.run([*cc, ROOT / "services/darwin-drivers/driverd.c", "-l:libkmod.so.2",
                    "-o", binary], check=True)
    modprobe = root / "sbin/modprobe"
    modprobe.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(tool("kmod"), modprobe)
    for program in (binary, modprobe):
        for guest_path, source in stage_libs.dependency_map(program).items():
            dest = root / guest_path.relative_to("/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists() and sha256(dest) != sha256(source):
                raise ValueError(f"conflicting runtime dependency: {source}")
            shutil.copy2(source, dest)


def build(args: argparse.Namespace) -> dict:
    kernel = args.kernel_build.resolve(strict=True)
    release = (kernel / "include/config/kernel.release").read_text().strip()
    config = set((kernel / ".config").read_text().splitlines())
    required = {"CONFIG_MODULES=y", "CONFIG_MODULE_DECOMPRESS=y", "CONFIG_MODULE_COMPRESS_ZSTD=y",
                "CONFIG_SECURITY_LOADPIN_ENFORCE=y", "CONFIG_SECURITY_LOADPIN_VERITY=y",
                "CONFIG_FW_LOADER_COMPRESS_ZSTD=y", "CONFIG_DM_VERITY=y", "CONFIG_BLK_DEV_LOOP=y"}
    if required - config:
        raise ValueError(f"missing kernel options: {sorted(required - config)}")
    profile = boot_profile(config)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output, prefix="drivers-") as tmp:
        work = Path(tmp)
        root = work / "tree"
        root.mkdir()
        modules = stage_modules(kernel, root, release)
        if args.reims_runtime_cpio:
            unpack_runtime(args.reims_runtime_cpio, root)
            if not (root / "reims/start.sh").is_file():
                raise ValueError("missing Reims launcher")
        if args.network:
            net = work / "network.cpio"
            subprocess.run(["make", "-s", "-C", ROOT / "services/darwin-netd"], check=True)
            subprocess.run([sys.executable, ROOT / "tools/net-stage.py", net, "--gen-init-cpio",
                            kernel / "usr/gen_init_cpio", *(["--wifi", "--no-regdb"] if args.wifi else [])],
                           check=True)
            unpack_runtime(net, root)
        stage_loader(root, args.kmod_include)
        extra_free_mib = getattr(args, "extra_free_mib", 0) or 0
        if extra_free_mib < 0:
            raise ValueError("--extra-free-mib must be non-negative")
        unsealed_out = args.unsealed_output.resolve() if getattr(args, "unsealed_output", None) else None
        unsealed_only = bool(getattr(args, "unsealed_only", False))
        if unsealed_only and unsealed_out is None:
            raise ValueError("--unsealed-only requires --unsealed-output")
        inventory = stage_firmware_receipt(args.firmware_dir, root,
                                           require_redistributable=unsealed_out is not None)
        firmware = stage_firmware(args.firmware_dir, root / "lib/firmware", work)
        if "CONFIG_CFG80211_REQUIRE_SIGNED_REGDB=y" in config:
            check_regdb(root / "lib/firmware")
        extension = None
        if args.driver_extension:
            extension = driver_extension.stage(args.driver_extension, root, kernel, release)
            modules += len(extension["modules"])
        index_modules(kernel, root, release)
        image = work / "Drivers.img"
        manifest = seal(root, image, extra_free_mib=extra_free_mib,
                        unsealed_output=unsealed_out, unsealed_only=unsealed_only)
        final_path = str(unsealed_out) if unsealed_only else str(output / image.name)
        manifest.update(path=final_path, kernel_release=release,
                        kernel_sha256=sha256(kernel / "arch/x86/boot/bzImage"),
                        kernel_config_sha256=sha256(kernel / ".config"),
                        boot_profile=profile,
                        modules=modules, firmware=firmware, firmware_provenance_sha256=inventory,
                        driver_extension=extension, network=args.network,
                        wifi=args.network and args.wifi, reims=bool(args.reims_runtime_cpio),
                        icds=sorted(p.name for p in (root / "etc/vulkan/icd.d").glob("*.json")))
        receipt = work / "driver-layer.json"
        receipt.write_text(json.dumps(manifest, indent=2) + "\n")
        if not unsealed_only:
            image.replace(output / image.name)
        receipt.replace(output / receipt.name)
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel-build", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--reims-runtime-cpio", type=Path)
    parser.add_argument("--firmware-dir", type=Path, required=True)
    parser.add_argument("--driver-extension", type=Path,
                        help="kernel-matched Linux modules, firmware and Vulkan ICD inventory")
    parser.add_argument("--kmod-include", type=Path, help="directory containing libkmod.h")
    parser.add_argument("--unsealed-output", type=Path,
                        help="also write an unsealed redistributable ext4 driver base image")
    parser.add_argument("--unsealed-only", action="store_true",
                        help="write only --unsealed-output and skip host dm-verity sealing")
    parser.add_argument("--extra-free-mib", type=int, default=0,
                        help="extra free MiB (+512 extra inodes) reserved in the ext4 driver volume")
    parser.add_argument("--no-net", action="store_false", dest="network")
    parser.add_argument("--no-wifi", action="store_false", dest="wifi")
    print(json.dumps(build(parser.parse_args()), indent=2))


if __name__ == "__main__":
    main()
