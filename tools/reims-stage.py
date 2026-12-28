#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Package in-process dual-ABI Reims runtime (libm2v_unix.so, m2v-unix-host, reims-publish) and GPUBundle."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


import sys

ROOT = Path(__file__).resolve().parents[1]
if str(Path(__file__).resolve().parent) not in sys.path:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
import stage_libs

START = """#!/bin/busybox sh
set -eu
bb=/bin/busybox
root=${1:-/macos}
[ -d "$root/Library" ]
$bb mkdir -p /tmp /reims/cache
$bb chmod 1777 /reims/cache 2>/dev/null || true
$bb sh /reims/mount-bundle.sh "$root"
if [ -f /reims/metal-offscreen ]; then
    $bb mkdir -p "$root/private/var/tmp/reims-metal"
    $bb cp /reims/metal-offscreen "$root/private/var/tmp/reims-metal/"
    $bb cp -a /reims/shaders "$root/private/var/tmp/reims-metal/"
fi
if [ -z "${VK_DRIVER_FILES:-}" ]; then
    icds=""
    for icd in /etc/vulkan/icd.d/*.json; do
        [ -f "$icd" ] || continue
        icds="${icds:+$icds:}$icd"
    done
    if [ -n "$icds" ]; then
        export VK_DRIVER_FILES="$icds"
    fi
fi
cache_dir="${REIMS_CACHE_DIR:-}"
if [ -z "$cache_dir" ]; then
    if [ -d "$root/System/Volumes/Data/private/var/db" ] && [ -w "$root/System/Volumes/Data/private/var/db" ]; then
        cache_dir="$root/System/Volumes/Data/private/var/db/reims-vk.cache"
    elif [ -d "$root/private/var/db" ] && [ -w "$root/private/var/db" ]; then
        cache_dir="$root/private/var/db/reims-vk.cache"
    else
        cache_dir="/reims/cache"
    fi
fi
$bb mkdir -p "$cache_dir" 2>/dev/null || true
if [ -d "$cache_dir" ]; then
    $bb chmod 1777 "$cache_dir" 2>/dev/null || true
fi
export HOME="${HOME:-/reims}"
export REIMS_CACHE_DIR="$cache_dir"
export XDG_CACHE_HOME="$cache_dir"
export MESA_SHADER_CACHE_DISABLE=true
exec /reims/reims-publish /reims
"""


def resolve_gen_init_cpio(explicit: Path | None = None) -> Path:
    return stage_libs.resolve_gen_init_cpio(explicit)


def build_host(output: Path) -> Path:
    """Build the ELF bootstrap from the same checkout as the Unix library."""
    crates = ROOT / "reims-vgpu/crates"
    host = output / "m2v-unix-host"
    subprocess.run([
        os.environ.get("CC", "cc"), "-O2", "-fPIE", "-pie", "-Wall", "-Wextra",
        "-pthread", "-I", crates / "reims-vgpu-graphics/include",
        crates / "reims-unixlib/host/m2v-unix-host.c", "-ldl", "-o", host,
    ], check=True)
    return host


def package(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=False)

    with tempfile.TemporaryDirectory(prefix="reims-stage-") as temporary:
        temp_dir = Path(temporary)
        stripped_unixlib = temp_dir / "libm2v_unix.so"
        shutil.copy2(args.unixlib.resolve(strict=True), stripped_unixlib)
        stripped_publish = temp_dir / "reims-publish"
        shutil.copy2(args.publish.resolve(strict=True), stripped_publish)
        strip_bin = shutil.which("strip")
        if strip_bin:
            subprocess.run([strip_bin, "--strip-debug", str(stripped_unixlib), str(stripped_publish)], check=True)
        stripped_unixlib.chmod(0o755)
        stripped_publish.chmod(0o755)

        host_bin = args.host.resolve(strict=True) if args.host else build_host(output)
        setfattr_bin = Path(args.setfattr).resolve(strict=True)

        files = {
            Path("/reims/libm2v_unix.so"): stripped_unixlib,
            Path("/reims/m2v-unix-host"): host_bin,
            Path("/reims/reims-publish"): stripped_publish,
            Path("/reims/setfattr"): setfattr_bin,
            Path("/reims/mount-bundle.sh"): ROOT / "services/reims-gpu/mount-bundle.sh",
        }
        for binary in (stripped_unixlib, host_bin, stripped_publish, setfattr_bin):
            files.update(stage_libs.dependency_map(binary))

        if args.metal_probe:
            if not args.shader_directory:
                raise ValueError("--metal-probe requires --shader-directory")
            files[Path("/reims/metal-offscreen")] = args.metal_probe.resolve(strict=True)
            for name in ("render_small.metallib", "render_flat.metallib", "kernel_trunc.metallib", "argument_buffers.metallib"):
                files[Path("/reims/shaders") / name] = (args.shader_directory / name).resolve(strict=True)

        bundle = args.bundle.resolve(strict=True)
        if not (bundle / "Contents/MacOS/reims-graphics").is_file():
            raise ValueError("bundle executable is absent")
        for source in bundle.rglob("*"):
            if source.is_symlink():
                raise ValueError(f"unexpected bundle symlink: {source}")
            if source.is_file():
                files[Path("/reims/reims-graphics.bundle") / source.relative_to(bundle)] = source

        for guest, source in args.file:
            destination = Path(guest)
            if (not destination.is_absolute() or ".." in destination.parts
                    or any(character.isspace() for character in guest)):
                raise ValueError(f"invalid archive destination: {guest}")
            if destination in files:
                raise ValueError(f"duplicate archive destination: {guest}")
            files[destination] = Path(source).resolve(strict=True)

        script = temp_dir / "start.sh"
        script.write_text(START)
        script.chmod(0o755)
        if Path("/reims/start.sh") in files:
            raise ValueError("/reims/start.sh is generated by the packager")
        files[Path("/reims/start.sh")] = script

        component = temp_dir / "reims.cpio"
        hashes = stage_libs.write_archive(stage_libs.resolve_gen_init_cpio(args.gen_init_cpio), component, files)
        vk_runtime = args.vulkan_runtime
        if args.icds:
            vk_runtime = stage_libs.stage_vulkan_runtime(
                temp_dir / "vk", icds=args.icds, gen_init_cpio=args.gen_init_cpio,
            )
        with (output / "reims-runtime.cpio").open("wb") as destination:
            for archive in (vk_runtime, component):
                with archive.open("rb") as source:
                    shutil.copyfileobj(source, destination)
        (output / "sources.json").write_text(json.dumps({
            str(guest): (
                str(args.unixlib.resolve()) if source == stripped_unixlib
                else str(args.publish.resolve()) if source == stripped_publish
                else str(source.resolve())
            )
            for guest, source in sorted(files.items()) if source != script
        }, indent=2) + "\n")
        vk_label = vk_runtime.name if args.icds else str(vk_runtime.resolve())
        (output / "reims-files.sha256").write_text(hashes)
        (output / "inputs.sha256").write_text(
            f"{stage_libs.sha256(vk_runtime)}  {vk_label}\n"
            f"{stage_libs.sha256(output / 'reims-runtime.cpio')}  reims-runtime.cpio\n"
        )
    return output / "reims-runtime.cpio"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="output directory for reims-runtime.cpio")
    parser.add_argument("--unixlib", type=Path,
                        default=ROOT / "reims-vgpu/target/release/libm2v_unix.so")
    parser.add_argument("--host", type=Path,
                        help="prebuilt m2v-unix-host (default: compile the checked-out source)")
    parser.add_argument("--publish", type=Path,
                        default=ROOT / "reims-vgpu/target/release/reims-publish")
    parser.add_argument("--setfattr", type=Path,
                        default=shutil.which("setfattr") or ROOT / "build/host-tools/attr-package/root/usr/bin/setfattr",
                        help="native attr setfattr executable for installed storage-class metadata")
    parser.add_argument("--bundle", type=Path,
                        default=ROOT / "build/reims-unix-bundle/reims-graphics.bundle")
    parser.add_argument("--vulkan-runtime", type=Path,
                        default=ROOT / "build/vulkan-runtime/vulkan-runtime.cpio")
    parser.add_argument("--icds", default=None,
                        help="stage host Vulkan ICDs directly via stage_libs (e.g. intel or all)")
    parser.add_argument("--gen-init-cpio", type=Path, default=None,
                        help="gen_init_cpio executable (default: DARWIN_KERNEL_BUILD, build/guest-kernel, ~/.cache/darwin-baremetal-build, or auto-compile)")
    parser.add_argument("--metal-probe", type=Path, help="optional Darwin offscreen validation binary")
    parser.add_argument("--shader-directory", type=Path, help="matching precompiled offscreen fixtures")
    parser.add_argument("--file", nargs=2, action="append", default=[], metavar=("GUEST", "SOURCE"),
                        help="include an additional file at an absolute guest path; repeat as needed")
    args = parser.parse_args()
    try:
        print(package(args))
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
