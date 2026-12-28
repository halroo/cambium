# SPDX-License-Identifier: MIT
"""Shared packaging and boot checks for the verified driver image."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BLOCK = 4096
SALT = hashlib.sha256(b"darwin-on-linux driver volume v1").hexdigest()


def boot_profile(config: set[str]) -> str:
    """Fail closed if a profile has only some of its required safeguards."""
    remote = "CONFIG_DARWIN_BAREMETAL_NO_POWEROFF=y" in config
    if remote:
        required = {"WATCHDOG_NOWAYOUT=y", "MACSMC_WDT=y", "WATCHDOG_OPEN_TIMEOUT=90",
                    "BOOTPARAM_HARDLOCKUP_PANIC=y", "BOOTPARAM_SOFTLOCKUP_PANIC=1",
                    "BOOTPARAM_HUNG_TASK_PANIC=1", "PANIC_TIMEOUT=5", "USB_RTL8152=y",
                    "USB_NET_CDCETHER=y", "USB_NET_CDC_NCM=y", "DRM_I915_SELFTEST=y",
                    "DARWIN_REMOTE_PRIME_SELFTEST=y"}
        forbidden = {"SUSPEND=y", "HIBERNATION=y", "DRM_I915_SELFTEST_BROKEN=y"}
    else:
        required = {"SUSPEND=y", "PANIC_TIMEOUT=0"}
        forbidden = {"WATCHDOG_NOWAYOUT=y", "BOOTPARAM_HARDLOCKUP_PANIC=y", "DRM_I915_SELFTEST=y",
                     "DRM_I915_SELFTEST_BROKEN=y", "DARWIN_REMOTE_PRIME_SELFTEST=y"}
    enabled = {line.removeprefix("CONFIG_") for line in config if line.startswith("CONFIG_")}
    if required - enabled or forbidden & enabled:
        raise ValueError(f"inconsistent boot profile configuration: {sorted((required - enabled) | (forbidden & enabled))}")
    return "remote-test" if remote else "release"


def check_boot_payload(manifest: dict, kernel: Path) -> Path:
    layer = manifest["driver_layer"]
    if (manifest.get("boot_profile") != layer.get("boot_profile")
            or layer.get("boot_profile") not in ("release", "remote-test")):
        raise ValueError("driver and initramfs boot profiles differ")
    if sha256(Path(manifest["initramfs_path"])) != manifest["initramfs_sha256"]:
        raise ValueError("initramfs checksum mismatch")
    return checked_image(layer, kernel)


def sha256(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verity_tree_bytes(blocks: int) -> int:
    """Size of a headerless 4 KiB SHA-256 tree, excluding any appended image."""
    if blocks <= 0:
        raise ValueError("invalid System block count")
    size = 0
    while blocks > 1:
        blocks = (blocks + BLOCK // 32 - 1) // (BLOCK // 32)
        size += blocks * BLOCK
    return size


def checked_image(layer: dict, kernel: Path | None = None) -> Path:
    path = Path(layer["path"])
    length = path.stat().st_size
    if (length != layer["bytes"] or length % BLOCK or not 0 < layer["blocks"] < length // BLOCK
            or not re.fullmatch("[0-9a-f]{64}", layer["root"]) or layer["salt"] != SALT
            or sha256(path) != layer["sha256"]):
        raise ValueError("driver volume geometry or checksum mismatch")
    if kernel is not None and sha256(kernel) != layer["kernel_sha256"]:
        raise ValueError("driver volume was built for a different kernel")
    return path


def boot_files(work: Path, layer: dict) -> dict[str, Path]:
    geom = work / "driver.geometry"
    geom.write_text(f"{layer['blocks']} {layer['root']} {layer['salt']}\n")
    length = work / "driver.bytes"
    length.write_text(f"{layer['bytes']}\n")
    return {
        "/driver.geometry": geom,
        "/driver.bytes": length,
        "/bin/mount-drivers": ROOT / "services/darwin-drivers/mount.sh",
    }


def unpack_runtime(archive: Path, root: Path) -> None:
    """Read concatenated gen_init_cpio newc components, regular files and dirs only."""
    directories = {}
    with archive.open("rb") as src:
        while src.tell() < archive.stat().st_size:
            header = src.read(110)
            if len(header) != 110 or header[:6] != b"070701":
                raise ValueError(f"invalid newc header in {archive}")
            fields = [int(header[i:i+8], 16) for i in range(6, 110, 8)]
            mode, size, count = fields[1], fields[6], fields[11]
            if not 1 < count <= 4096:
                raise ValueError("invalid runtime name length")
            name = src.read(count)
            if not name.endswith(b"\0") or b"\0" in name[:-1]:
                raise ValueError("invalid runtime path")
            src.seek((-src.tell()) % 4, os.SEEK_CUR)
            if name == b"TRAILER!!!\0":
                if size:
                    raise ValueError("invalid newc trailer")
                src.seek((-src.tell()) % 512, os.SEEK_CUR)
                continue
            rel = Path(os.fsdecode(name[:-1]).lstrip("/"))
            if not rel.parts or ".." in rel.parts or rel.parts[0] not in {
                "lib", "lib64", "usr", "bin", "sbin", "etc", "darwin-net", "reims"
            }:
                raise ValueError(f"invalid runtime path {rel}")
            dest = root / rel
            if not dest.resolve().is_relative_to(root.resolve()) or dest.is_symlink():
                raise ValueError(f"runtime path escapes staging: {rel}")
            if stat.S_ISDIR(mode) and not size:
                dest.mkdir(parents=True, exist_ok=True)
                directories[dest] = mode & 0o755
            elif stat.S_ISREG(mode):
                data = src.read(size)
                if len(data) != size:
                    raise ValueError(f"truncated runtime file {rel}")
                if dest.exists() and sha256(dest) != hashlib.sha256(data).hexdigest():
                    raise ValueError(f"runtime file collision: {rel}")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                dest.chmod(mode & 0o755)
            else:
                raise ValueError(f"unsupported runtime entry {rel}")
            src.seek((-src.tell()) % 4, os.SEEK_CUR)

    # Preserve directory traversal for desktop clients regardless of the
    # builder's umask. Populate children before making a parent read-only.
    for path in sorted(directories, key=lambda p: len(p.parts), reverse=True):
        path.chmod(directories[path])


def tool(name: str) -> str:
    path = shutil.which(name, path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if not path:
        raise FileNotFoundError(f"missing host tool {name}")
    return path


def format_ext4(root: Path, output: Path, *, extra_free_mib: int = 0,
                extra_inodes: int = 0) -> int:
    """Create an unsealed ext4 payload from root and return its 4 KiB block count."""
    if extra_free_mib < 0 or extra_inodes < 0:
        raise ValueError("extra free space and inode headroom must be non-negative")
    entries = list(root.rglob("*"))
    blocks = sum((p.lstat().st_size + BLOCK - 1) // BLOCK for p in entries)
    # Reserve inode tables, extents, group descriptors and directory entries.
    blocks += max(4096, blocks // 20, len(entries) // 2)
    blocks += (extra_free_mib * 1024 * 1024) // BLOCK
    auto_extra_inodes = max(2048, extra_free_mib * 64) if (extra_free_mib > 0 and extra_inodes == 0) else extra_inodes
    inodes = len(entries) + 512 + auto_extra_inodes
    subprocess.run([tool("mke2fs"), "-q", "-t", "ext4", "-O", "^has_journal",
                    "-m", "0", "-b", str(BLOCK), "-N", str(inodes),
                    "-d", root, "-F", output, str(blocks)], check=True)
    size = output.stat().st_size
    if size <= 0 or size % BLOCK != 0:
        raise RuntimeError(f"unexpected ext4 byte length: {size}")
    return size // BLOCK


def seal(root: Path, output: Path, *, extra_free_mib: int = 0,
         unsealed_output: Path | None = None,
         unsealed_only: bool = False) -> dict:
    """Create an ext4 payload followed by its own headerless dm-verity tree (unless unsealed_only)."""
    if unsealed_only and unsealed_output is None:
        raise ValueError("unsealed_only requires unsealed_output")
    target = Path(unsealed_output).resolve() if unsealed_only else output
    if unsealed_only:
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, prefix=f".{target.name}.",
                                         delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            blocks = format_ext4(root, tmp_path, extra_free_mib=extra_free_mib)
            tmp_path.chmod(0o644)
            tmp_path.replace(target)
        finally:
            tmp_path.unlink(missing_ok=True)
        digest = sha256(target)
        return {
            "blocks": blocks,
            "bytes": blocks * BLOCK,
            "root": None,
            "salt": SALT,
            "sha256": digest,
            "unsealed_only": True,
            "unsealed_path": str(target),
            "unsealed_blocks": blocks,
            "unsealed_bytes": blocks * BLOCK,
            "unsealed_sha256": digest,
        }
    blocks = format_ext4(root, output, extra_free_mib=extra_free_mib)
    unsealed_meta: dict[str, object] = {}
    if unsealed_output is not None:
        unsealed = Path(unsealed_output).resolve()
        unsealed.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=unsealed.parent, prefix=f".{unsealed.name}.",
                                         delete=False) as tmp:
            tmp_path = Path(tmp.name)
        try:
            shutil.copyfile(output, tmp_path)
            tmp_path.chmod(0o644)
            tmp_path.replace(unsealed)
        finally:
            tmp_path.unlink(missing_ok=True)
        unsealed_meta = {
            "unsealed_path": str(unsealed),
            "unsealed_blocks": blocks,
            "unsealed_bytes": blocks * BLOCK,
            "unsealed_sha256": sha256(unsealed),
        }
    options = ["--no-superblock", "--hash=sha256", f"--salt={SALT}",
               "--data-block-size=4096", "--hash-block-size=4096",
               f"--data-blocks={blocks}", f"--hash-offset={blocks * BLOCK}"]
    cmd = tool("veritysetup")
    result = subprocess.check_output([cmd, "format", *options, output, output],
                                     text=True, env={**os.environ, "LC_ALL": "C"})
    match = re.search(r"^Root hash:\s*([0-9a-f]{64})$", result, re.M)
    if not match:
        raise RuntimeError(f"missing verity root: {result}")
    digest = match[1]
    subprocess.run([cmd, "verify", *options, output, output, digest], check=True)
    return {"blocks": blocks, "bytes": output.stat().st_size, "root": digest,
            "salt": SALT, "sha256": sha256(output), **unsealed_meta}
