#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Collect ELF shared-library closures, stage Vulkan ICD runtimes, and build initramfs CPIOs."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ICD_DIR = Path("/usr/share/vulkan/icd.d")
GUEST_ICD = Path("/etc/vulkan/icd.d/venus.json")
GUEST_DRIVER = Path("/lib/x86_64-linux-gnu/libvulkan_virtio.so")
VULKAN_LOADER = Path("/lib/x86_64-linux-gnu/libvulkan.so.1")
NATIVE_ICD_MAP = {
    "virtio": ("virtio_icd.json", "venus.json", "libvulkan_virtio.so"),
    "intel": ("intel_icd.json", "intel_icd.json", "libvulkan_intel.so"),
    "intel_hasvk": ("intel_hasvk_icd.json", "intel_hasvk_icd.json", "libvulkan_intel_hasvk.so"),
    "radeon": ("radeon_icd.json", "radeon_icd.json", "libvulkan_radeon.so"),
    "nouveau": ("nouveau_icd.json", "nouveau_icd.json", "libvulkan_nouveau.so"),
    "lavapipe": ("lvp_icd.json", "lvp_icd.json", "libvulkan_lvp.so"),
}


def normalize_guest_lib_path(path: Path) -> Path:
    """Normalize usrmerge /usr/lib* paths to /lib* so Drivers.img has one canonical library root."""
    parts = Path(path).parts
    if len(parts) >= 3 and parts[0] == "/" and parts[1] == "usr" and parts[2] in ("lib", "lib64"):
        return Path("/", *parts[2:])
    return Path(path)


def dependencies(binary: Path):
    """Yield host paths of shared libraries and ELF interpreter required by binary."""
    listing = subprocess.check_output(
        ["ldd", str(binary)], text=True, env={**os.environ, "LC_ALL": "C"},
    )
    for line in listing.splitlines():
        if "=> not found" in line:
            raise ValueError(f"{binary} has a missing dependency ({line.strip()})")
        entry = re.match(r"\s*(?:\S+ => )?(/.*?) \(0x[\da-f]+\)$", line)
        if entry:
            yield Path(entry[1])


def dependency_map(binary: Path) -> dict[Path, Path]:
    """Return {canonical_guest_path: host_source_path} for binary's ELF shared-library closure."""
    mapped: dict[Path, Path] = {}
    for host_path in dependencies(binary):
        guest_path = normalize_guest_lib_path(host_path)
        prev = mapped.get(guest_path)
        if prev is not None and prev != host_path and sha256(prev) != sha256(host_path):
            raise ValueError(f"conflicting library for {guest_path}: {prev} vs {host_path}")
        mapped[guest_path] = host_path
    return mapped


def sha256(path: Path) -> str:
    with Path(path).open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def resolve_gen_init_cpio(explicit: Path | None = None) -> Path:
    if explicit is not None:
        return Path(explicit).resolve(strict=True)
    candidates = []
    if kernel_build := os.environ.get("DARWIN_KERNEL_BUILD"):
        candidates.append(Path(kernel_build) / "usr/gen_init_cpio")
    candidates.extend((
        ROOT / "build/guest-kernel/usr/gen_init_cpio",
        ROOT / "build/linux-kernel/usr/gen_init_cpio",
        ROOT / "build/kernel/usr/gen_init_cpio",
        Path.home() / ".cache/darwin-baremetal-build/usr/gen_init_cpio",
        ROOT / "build/host-tools/gen_init_cpio",
    ))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    host_cpio = ROOT / "build/host-tools/gen_init_cpio"
    host_cpio.parent.mkdir(parents=True, exist_ok=True)
    tmp_cpio = host_cpio.with_name(f".gen_init_cpio.{os.getpid()}")
    subprocess.run(
        [os.environ.get("CC", "cc"), "-O2", str(ROOT / "linux/usr/gen_init_cpio.c"), "-o", str(tmp_cpio)],
        check=True,
    )
    tmp_cpio.replace(host_cpio)
    return host_cpio.resolve()


def write_archive(helper: Path, archive: Path, files: dict[Path, Path], directories=(), nodes=()) -> str:
    helper = Path(helper).resolve()
    with tempfile.TemporaryDirectory(prefix="dol-initramfs-") as temp:
        work = Path(temp)
        dir_set = set(directories)
        dir_set.update(parent for path in files for parent in path.parents if parent != Path("/"))
        entries = [f"dir {path} 0755 0 0" for path in sorted(dir_set)]
        entries.extend(nodes)
        checksums = []
        for index, (path, source) in enumerate(sorted(files.items())):
            label = f"file-{index}"
            shutil.copyfile(source, work / label)
            mode = "0755" if path == Path("/init") or Path(source).stat().st_mode & 0o111 else "0644"
            entries.append(f"file {path} {label} {mode} 0 0")
            checksums.append(f"{sha256(work / label)}  {path}\n")

        (work / "entries").write_text("\n".join(entries) + "\n")
        with Path(archive).open("wb") as stream:
            subprocess.run([helper, "-t", "0", "entries"], cwd=work, stdout=stream, check=True)
        return "".join(checksums)


def stage_vulkan_runtime(
    output: Path,
    *,
    icds: str | None = "all",
    guest_loader: Path = Path("/usr") / VULKAN_LOADER.relative_to("/"),
    guest_driver: Path = Path("/usr") / GUEST_DRIVER.relative_to("/"),
    guest_icd: Path = ICD_DIR / "virtio_icd.json",
    gen_init_cpio: Path | None = None,
) -> Path:
    """Package libvulkan.so.1, selected Mesa/Vulkan ICD drivers, and their ELF library closure."""
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    guest_loader = Path(guest_loader).resolve(strict=True)
    runtime_files: dict[Path, Path] = {VULKAN_LOADER: guest_loader}
    binaries = [guest_loader]
    icds_to_stage = []

    if icds:
        names = list(NATIVE_ICD_MAP) if icds == "all" else [x.strip() for x in icds.split(",") if x.strip()]
        for name in names:
            if name not in NATIVE_ICD_MAP:
                raise ValueError(f"unknown Vulkan ICD profile: {name}")
            src_json_name, dst_json_name, lib_name = NATIVE_ICD_MAP[name]
            src_json = ICD_DIR / src_json_name
            if not src_json.is_file():
                alt_json = ICD_DIR / src_json_name.replace(".json", ".x86_64.json")
                if alt_json.is_file():
                    src_json = alt_json
            src_lib = Path("/usr/lib/x86_64-linux-gnu") / lib_name
            dst_lib = Path("/lib/x86_64-linux-gnu") / lib_name
            if not src_json.is_file() or not src_lib.is_file():
                if icds == "all":
                    continue
                raise ValueError(f"missing host ICD {src_json} or {src_lib}")
            runtime_files[dst_lib] = src_lib
            binaries.append(src_lib)
            icds_to_stage.append((src_json, Path("/etc/vulkan/icd.d") / dst_json_name, dst_lib))
        if not icds_to_stage:
            raise ValueError(f"no requested Vulkan ICDs ({icds}) found under {ICD_DIR}")
    else:
        guest_driver = Path(guest_driver).resolve(strict=True)
        guest_icd = Path(guest_icd).resolve(strict=True)
        runtime_files[GUEST_DRIVER] = guest_driver
        binaries.append(guest_driver)
        icds_to_stage.append((guest_icd, GUEST_ICD, GUEST_DRIVER))

    for binary in binaries:
        runtime_files.update(dependency_map(binary))

    runtime = output / "vulkan-runtime.cpio"
    helper = resolve_gen_init_cpio(gen_init_cpio)
    with tempfile.TemporaryDirectory(prefix="vulkan-stage-") as temp:
        work = Path(temp)
        for idx, (src_json, dst_json, dst_lib) in enumerate(icds_to_stage):
            manifest = json.loads(src_json.read_text())
            manifest["ICD"]["library_path"] = str(dst_lib)
            icd = work / f"icd-{idx}.json"
            icd.write_text(json.dumps(manifest, indent=2) + "\n")
            runtime_files[dst_json] = icd
        hashes = write_archive(helper, runtime, runtime_files)
        (output / "vulkan-runtime-files.sha256").write_text(hashes)
    return runtime


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="output directory for vulkan-runtime.cpio")
    parser.add_argument("--icds", default="all",
                        help="comma-separated ICD set (intel,intel_hasvk,radeon,nouveau,lavapipe,virtio or all)")
    parser.add_argument("--guest-loader", type=Path, default=Path("/usr") / VULKAN_LOADER.relative_to("/"))
    parser.add_argument("--guest-driver", type=Path, default=Path("/usr") / GUEST_DRIVER.relative_to("/"))
    parser.add_argument("--guest-icd", type=Path, default=ICD_DIR / "virtio_icd.json")
    parser.add_argument("--gen-init-cpio", type=Path, default=None,
                        help="gen_init_cpio executable (default: kernel build tree or auto-compile)")
    args = parser.parse_args()
    try:
        archive = stage_vulkan_runtime(
            args.output,
            icds=args.icds,
            guest_loader=args.guest_loader,
            guest_driver=args.guest_driver,
            guest_icd=args.guest_icd,
            gen_init_cpio=args.gen_init_cpio,
        )
        print(archive)
        return 0
    except (KeyError, OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"stage_libs: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
