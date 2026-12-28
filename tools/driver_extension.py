# SPDX-License-Identifier: MIT
"""Import a pinned, kernel-matched Linux driver set before sealing Drivers.img."""
from __future__ import annotations

import json
from pathlib import Path
import re
import shutil
import subprocess

from driver_layer import sha256, tool


def stage(path: Path, root: Path, kernel: Path, release: str) -> dict:
    """Import only listed files, without executing vendor installers or hooks."""
    bundle = path.resolve(strict=True).parent
    doc = json.loads(path.read_text())
    if doc.get("schema") != 1 or doc.get("kernel_release") != release:
        raise ValueError("unsupported extension or wrong kernel release")
    if doc["kernel_sha256"] != sha256(kernel / "arch/x86/boot/bzImage"):
        raise ValueError("extension kernel image mismatch")
    files = doc["files"]
    if not isinstance(files, dict) or not files:
        raise ValueError("empty driver extension")
    module_dir = f"lib/modules/{release}/updates/"
    installed = root / "lib/modules" / release
    modules = {p.name.removesuffix(".ko.zst").replace("-", "_")
               for p in installed.rglob("*.ko.zst")}
    suppress = doc.get("blacklist", [])
    if not isinstance(suppress, list) or not all(
            isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-]+", name)
            and name.replace("-", "_") in modules for name in suppress):
        raise ValueError("blacklist entry is not a packaged module")
    expected = next(installed.rglob("*.ko.zst"))
    def vermagic(p):
        return subprocess.check_output([tool("modinfo"), "-F", "vermagic", p], text=True).strip()
    expected_abi = vermagic(expected)
    if not expected_abi or expected_abi.split()[0] != release:
        raise ValueError("no matching baseline module ABI")
    extra = set()
    for rel, digest in files.items():
        p = Path(rel)
        if (p.is_absolute() or ".." in p.parts or p.as_posix() != rel
                or not re.fullmatch(r"[a-zA-Z0-9_./+@,-]+", rel)):
            raise ValueError(f"invalid driver path: {rel}")
        src = bundle / p
        dst = root / p
        if (src.is_symlink() or not src.is_file() or not src.resolve().is_relative_to(bundle)
                or dst.exists() or dst.is_symlink() or dst.resolve() != root.resolve() / p):
            raise ValueError(f"invalid driver file or collision: {rel}")
        if sha256(src) != digest:
            raise ValueError(f"driver checksum mismatch: {rel}")
        if rel.startswith(module_dir) and rel.endswith(".ko.zst"):
            name = p.name.removesuffix(".ko.zst").replace("-", "_")
            module_name = subprocess.check_output([tool("modinfo"), "-F", "name", src], text=True).strip()
            if (not name or name in modules or name in extra or module_name.replace("-", "_") != name
                    or vermagic(src) != expected_abi):
                raise ValueError(f"conflicting module or incompatible ABI: {rel}")
            extra.add(name)
        elif rel.startswith("etc/vulkan/icd.d/") and rel.endswith(".json") and len(p.parts) == 4:
            lib = json.loads(src.read_text())["ICD"]["library_path"]
            if not lib.startswith("/lib/x86_64-linux-gnu/") or lib[1:] not in files:
                raise ValueError("extension Vulkan library must be in the same inventory")
        elif not (re.fullmatch(r"lib/x86_64-linux-gnu/lib[^/]+\.so(?:\.[^/]+)?", rel)
                  or rel.startswith(("lib/firmware/", "licenses/"))):
            raise ValueError(f"unsupported extension path: {rel}")
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dst)
        if sha256(dst) != digest:
            raise ValueError(f"driver input changed during staging: {rel}")
    if suppress:
        if not extra:
            raise ValueError("a blacklist requires a replacement module")
        config = root / "etc/modprobe.d/driver-extension.conf"
        config.parent.mkdir(parents=True, exist_ok=True)
        config.write_text("".join(f"blacklist {name}\n" for name in suppress))
    return {"manifest_sha256": sha256(path), "modules": sorted(extra),
            "blacklist": suppress, "files": len(files)}
