#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Prepare a driver-layer firmware tree and a byte-level source receipt."""

import argparse
from contextlib import contextmanager, ExitStack
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from xml.parsers.expat import ExpatError


LOCK = Path(__file__).with_name("driver-firmware-debian.json")
ROOT = LOCK.resolve().parents[1]
T2_COMMIT = "11fc0a8d8cfb61affd0cb9d1ac245c1b6c16d3cd"
T2_URL = f"https://raw.githubusercontent.com/t2linux/wiki/{T2_COMMIT}/docs/tools/firmware.sh"
T2_BYTES = 31831
T2_SHA = "c1c1d8aa25bb5f089e46ccd0d9738fc13bfbd784f499aa924466c690f059961e"
MOUNTINFO = Path("/proc/self/mountinfo")
SYS_BLOCK = Path("/sys/dev/block")
SYSTEM_VERSION = Path("System/Library/CoreServices/SystemVersion.plist")
WIFI_ROOT = "/usr/share/firmware/wifi"
# Chip directories supported by the pinned upstream T2 converter.
WIFI_DIRS = {"C-4355__s-C1": "4355c1", "C-4364__s-B2": "4364b2",
             "C-4364__s-B3": "4364b3", "C-4377__s-B3": "4377b3"}
# Upstream maps <platform>[-<antenna>].trx to the corresponding Apple board.
RUNTIME = re.compile(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)?\.trx")
CALIBRATION = re.compile(r"[A-Za-z0-9_.-]+\.(?:txt|clmb|txcb)")
RENAMED = re.compile(r"brcmfmac[0-9a-z]+-pcie\.apple(?:,[A-Za-z0-9_.-]+)?\.(?:txt|clm_blob|txcap_blob)")


def digest(path):
    with path.open("rb") as data:
        return hashlib.file_digest(data, "sha256").hexdigest()


def checked(path, length, sha):
    if path.stat().st_size != length or digest(path) != sha:
        raise ValueError(f"size or SHA-256 mismatch: {path}")
    return path


def cached(path, url, length, sha, offline):
    if path.exists():
        return checked(path, length, sha)
    if offline:
        raise FileNotFoundError(f"offline cache missing {path.name}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=path.parent) as tmp:
        download = Path(tmp) / "download"
        print(f"Fetching {url}", file=sys.stderr)
        with urllib.request.urlopen(url, timeout=120) as response, download.open("wb") as dst:
            shutil.copyfileobj(response, dst)
        checked(download, length, sha).replace(path)
    return path


def install_file(src, root, rel, owner, files):
    target = root / rel
    if src.is_symlink():
        link = os.readlink(src)
        if os.path.isabs(link):
            raise ValueError(f"absolute firmware alias: {rel}")
        entry = {"link": link}
    elif src.is_file():
        entry = {"sha256": digest(src), "bytes": src.stat().st_size}
    else:
        raise ValueError(f"unexpected firmware member type: {src}")
    previous = files.get(rel)
    if previous:
        if entry != {k: v for k, v in previous.items() if k != "sources"}:
            raise ValueError(f"conflicting firmware from {previous['sources']} and {owner}: {rel}")
        previous["sources"].append(owner)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    if "link" in entry:
        target.symlink_to(entry["link"])
    else:
        shutil.copyfile(src, target)
    files[rel] = dict(entry, sources=[owner])


def stage_deb(pkg, repository, cache, offline, dest, files):
    url = repository + "/" + pkg["filename"]
    deb = cached(cache / Path(pkg["filename"]).name, url, pkg["bytes"], pkg["sha256"], offline)
    name = pkg["name"]
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        unpacked = Path(tmp)
        subprocess.run(["dpkg-deb", "-x", deb, unpacked], check=True)
        root = unpacked / "usr/lib/firmware"
        if not root.is_dir():
            root = unpacked / "lib/firmware"
        if not root.is_dir():
            raise ValueError(f"{name}: firmware tree missing")
        if "firmware_members" in pkg:
            for member, rel in pkg["firmware_members"].items():
                src = root / member
                if src.is_symlink() or not src.is_file():
                    raise ValueError(f"{name}: expected regular firmware member: {member}")
                install_file(src, dest / "firmware", rel, name, files)
        else:
            for src in sorted(root.rglob("*")):
                if src.is_symlink() or not src.is_dir():
                    install_file(src, dest / "firmware", src.relative_to(root).as_posix(), name, files)
        notice = f"licenses/{name}/copyright"
        target = dest / notice
        target.parent.mkdir(parents=True)
        shutil.copyfile(unpacked / f"usr/share/doc/{name}/copyright", target)
    return dict(pkg, url=url, license_file=notice, license_sha256=digest(target))


def image_dir(debugfs, image, inode):
    # Directory listing by inode avoids following a symlink at any path component.
    listing = subprocess.check_output([debugfs, "-R", f"ls -p <{inode}>", image],
                                      stderr=subprocess.DEVNULL, encoding="utf-8", errors="replace")
    entries = {}
    for line in listing.splitlines():
        if line.startswith("/"):
            ino, mode, _, _, name, size, _ = line[1:].split("/")
            if int(ino) and name not in (".", ".."):
                entries[name] = (int(ino), int(mode, 8), int(size or 0))
    return entries


def materialize_aliases(work, inputs, aliases):
    # Only resolve names in our inventory, never paths on the source filesystem.
    # Some boards share a runtime via two hops (antenna -> board -> real file).
    for rel, name in aliases.items():
        seen = {rel}
        target = rel
        while target in aliases:
            link = aliases[target]
            if not RUNTIME.fullmatch(link):
                break
            target = str(Path(target).with_name(link))
            if target in seen:
                break
            seen.add(target)
        else:
            if target in inputs:
                os.link(work / target, work / rel)
                inputs[rel] = dict(inputs[target], link=name)


def image_alias(debugfs, image, inode, size):
    # Fast symlinks are stored in the inode. Query only that inode, never let
    # debugfs resolve a pathname. Leave long or malformed links unselected.
    if not 0 < size < 60:
        return None
    info = subprocess.check_output([debugfs, "-R", f"stat <{inode}>", image],
                                   stderr=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
    match = re.search(rb'^Fast link dest: "([a-zA-Z0-9.-]+)"$', info, re.MULTILINE)
    if match and len(match[1]) == size:
        return match[1].decode("ascii")
    return None


def export_wifi(image, work, *, runtime):
    debugfs = shutil.which("debugfs") or "/usr/sbin/debugfs"
    inode = 2  # ext4 root
    for component in Path(WIFI_ROOT).parts[1:]:
        selected = image_dir(debugfs, image, inode).get(component)
        if selected is None or not stat.S_ISDIR(selected[1]):
            raise ValueError(f"missing regular directory along {WIFI_ROOT}: {component}")
        inode = selected[0]
    inputs = {}
    aliases = {}
    dumps = []
    for chip, (ino, mode, _) in sorted(image_dir(debugfs, image, inode).items()):
        if not stat.S_ISDIR(mode) or chip not in WIFI_DIRS:
            continue
        target = work / "wifi" / chip
        target.mkdir(parents=True)
        for name, (fileino, mode, size) in sorted(image_dir(debugfs, image, ino).items()):
            rel = f"wifi/{chip}/{name}"
            if runtime and RUNTIME.fullmatch(name):
                if stat.S_ISLNK(mode):
                    link = image_alias(debugfs, image, fileino, size)
                    if link:
                        aliases[rel] = link
            elif not CALIBRATION.fullmatch(name):
                continue
            if not stat.S_ISREG(mode):
                continue
            dumps.append(f"dump <{fileino}> {rel}\n")
            inputs[rel] = {"bytes": size}
    if not dumps:
        raise ValueError(f"no supported Wi-Fi records in {WIFI_ROOT}")
    subprocess.run([debugfs, "-f", "-", image], input="".join(dumps), text=True,
                   stdout=subprocess.DEVNULL, check=True, cwd=work)
    for rel, entry in inputs.items():
        path = work / rel
        if path.stat().st_size != entry["bytes"]:
            raise ValueError(f"incomplete debugfs dump: {rel}")
        entry["sha256"] = digest(path)
    materialize_aliases(work, inputs, aliases)
    return inputs


def target_disk(target):
    info = target.stat()
    if not stat.S_ISBLK(info.st_mode):
        raise ValueError(f"expected a target block device: {target}")
    dev = f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    disk = (SYS_BLOCK / dev).resolve(strict=True)
    if (disk / "partition").exists() or "virtual" in disk.parts:
        raise ValueError(f"expected a whole, non-virtual target disk: {target}")
    return disk


def system_mounts(request, disk):
    # A mount source string can be chosen by userspace. Only use the kernel's
    # superblock device number and direct sysfs partition relationship as proof.
    for line in MOUNTINFO.read_text(errors="surrogateescape").rstrip("\n").split("\n"):
        if not line:
            continue
        before, after = line.split(" - ", 1)
        mid, _, dev, root, point, flags, *_ = before.split(" ")
        fs = after.split()[0]
        point = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), point))
        if request != "auto" and point != Path(request).absolute():
            continue
        if root != "/" or "ro" not in flags.split(","):
            continue
        if fs not in ("apfs", "hfsplus", "fuse.apfs-fuse", "fuse.apfs", "fuse"):
            continue
        if disk is not None:
            device = (SYS_BLOCK / dev).resolve()
            if fs.startswith("fuse") or not (device / "partition").is_file() or device.parent != disk:
                continue
        yield mid, point, fs, dev


def mount_id(fd):
    for line in Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines():
        if line.startswith("mnt_id:"):
            return line.split()[1]
    raise ValueError("kernel did not report mount ID")


@contextmanager
def mounted_path(mid, path, parent=None, *, regular=False, allow_alias=False):
    # Pin each component without following links, including the leaf. Reject
    # nested mounts (even bind mounts of the same filesystem) before reading.
    with ExitStack() as stack:
        parts = (path,) if parent is None else path.parts
        for i, part in enumerate(parts):
            leaf = regular and i == len(parts) - 1
            flags = os.O_PATH if leaf else os.O_RDONLY | os.O_DIRECTORY
            parent = os.open(part, flags | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, parent)
            if mount_id(parent) != mid:
                raise ValueError(f"mount changed or nested mount at {path}")
        if regular:
            mode = os.fstat(parent).st_mode
            if stat.S_ISREG(mode):
                yield stack.enter_context(open(f"/proc/self/fd/{parent}", "rb"))
            elif allow_alias and stat.S_ISLNK(mode):
                yield os.readlink("", dir_fd=parent)
            else:
                yield None
        else:
            yield parent


def mounted_wifi(request, target, work, *, runtime):
    disk = target_disk(target) if target else None
    if request == "auto" and disk is None:
        raise ValueError("automatic macOS discovery requires --target")
    candidates = []
    with ExitStack() as stack:
        for mid, point, fs, dev in system_mounts(request, disk):
            volume = stack.enter_context(mounted_path(mid, point))
            # apfs-fuse can expose the volume contents under a synthetic root.
            prefixes = (Path("."), Path("root")) if fs.startswith("fuse") else (Path("."),)
            for prefix in prefixes:
                try:
                    with mounted_path(mid, prefix / SYSTEM_VERSION, volume, regular=True) as src:
                        if src is None:
                            continue
                        version = plistlib.load(src)
                except (FileNotFoundError, NotADirectoryError):
                    continue
                except (ValueError, ExpatError) as exc:
                    raise ValueError(f"cannot read SystemVersion.plist at {point}: {exc}") from exc
                if not isinstance(version, dict) or version.get("ProductName") not in ("macOS", "Mac OS X"):
                    continue
                build = version.get("ProductBuildVersion")
                if not isinstance(build, str) or not re.fullmatch(r"[0-9]+[A-Z][0-9]+[a-z]?", build):
                    raise ValueError(f"invalid ProductBuildVersion at {point}")
                candidates.append((mid, volume, prefix, build, fs, dev))
        if len(candidates) != 1:
            raise ValueError(f"found {len(candidates)} eligible read-only macOS System volumes; "
                             "select one mount point and check the target disk relationship")
        mid, volume, prefix, build, fs, dev = candidates[0]
        inputs = {}
        aliases = {}
        for chip in sorted(WIFI_DIRS):
            directory = prefix / WIFI_ROOT.lstrip("/") / chip
            try:
                source = stack.enter_context(mounted_path(mid, directory, volume))
            except (FileNotFoundError, NotADirectoryError):
                continue
            for name in sorted(os.listdir(source)):
                trx = runtime and bool(RUNTIME.fullmatch(name))
                if not trx and not CALIBRATION.fullmatch(name):
                    continue
                with mounted_path(mid, Path(name), source, regular=True, allow_alias=trx) as src:
                    if src is None:
                        continue
                    rel = f"wifi/{chip}/{name}"
                    if isinstance(src, str):
                        aliases[rel] = src
                        continue
                    output = work / rel
                    output.parent.mkdir(parents=True, exist_ok=True)
                    with output.open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                    inputs[rel] = {"bytes": output.stat().st_size, "sha256": digest(output)}
    if not inputs:
        raise ValueError(f"no supported Wi-Fi records in {WIFI_ROOT}")
    materialize_aliases(work, inputs, aliases)
    evidence = {"filesystem": fs, "device": dev, "same_disk_verified": disk is not None}
    if disk is not None:
        evidence["target_disk"] = disk.name
    return inputs, build, evidence


def stage_apple(args, dest, files):
    owner = "apple-stock-wifi"
    with tempfile.TemporaryDirectory(dir=dest.parent) as tmp:
        work = Path(tmp)
        runtime = not args.calibration_only
        source = {"mode": "full" if runtime else "calibration-only"}
        if args.macos_system_mount:
            inputs, build, source["mount"] = mounted_wifi(args.macos_system_mount, args.target,
                                                          work, runtime=runtime)
        else:
            inputs = export_wifi(args.macos_system_ext4.resolve(strict=True), work, runtime=runtime)
            build = args.macos_build
        # A runtime must retain its chip stepping, board identity and bytes.
        # Never manufacture a chip-wide fallback from a single platform's TRX.
        binaries = {}
        for rel, entry in inputs.items():
            _, chip, name = rel.split("/")
            if RUNTIME.fullmatch(name):
                output = f"brcmfmac{WIFI_DIRS[chip]}-pcie.apple,{Path(name).stem}.bin"
                binaries[output] = entry["sha256"]
        if runtime and not binaries:
            raise ValueError("no supported Wi-Fi runtime found; use --calibration-only for calibration data")
        converter = (checked(args.converter_file, T2_BYTES, T2_SHA) if args.converter_file else
                     cached(args.cache / f"t2linux-firmware-{T2_COMMIT}.sh", T2_URL,
                            T2_BYTES, T2_SHA, args.offline))
        script = converter.read_text()
        # Run upstream's rename_only Python body. Its host installer also probes
        # /lib/firmware and contains unrelated EFI/package-manager operations.
        begin = "rename_firmware () {\npython3 - \"$@\" <<'EOF'\n"
        body = script.split(begin, 1)[1].split("\nEOF\n}", 1)[0]
        archive = work / "renamed.tar"
        subprocess.run([sys.executable, "-I", "-", work, archive], input=body, text=True, check=True)
        with tarfile.open(archive, "r:") as tar:
            renamed = work / "renamed"
            renamed.mkdir()
            runtime_count = 0
            for member in tar:
                binary = member.name in binaries
                if not binary and not RENAMED.fullmatch(member.name):
                    raise ValueError(f"unexpected converter output: {member.name}")
                output = renamed / member.name
                if member.islnk():
                    if member.linkname not in binaries and not RENAMED.fullmatch(member.linkname):
                        raise ValueError(f"invalid converter hardlink: {member.linkname}")
                    original = renamed / member.linkname
                    if not stat.S_ISREG(original.lstat().st_mode):
                        raise ValueError(f"invalid converter hardlink target: {member.linkname}")
                    if binary:
                        # Keep shared runtime bytes shared through layer compression.
                        output.symlink_to(member.linkname)
                    else:
                        os.link(original, output)
                elif member.isfile():
                    with tar.extractfile(member) as src, output.open("xb") as dst:
                        shutil.copyfileobj(src, dst)
                else:
                    raise ValueError(f"unsupported converter member: {member.name}")
                if binary:
                    if digest(output) != binaries[member.name]:
                        raise ValueError(f"runtime differs from stock input: {member.name}")
                    runtime_count += 1
                install_file(output, dest / "firmware", f"brcm/{member.name}", owner, files)
            if runtime and not runtime_count:
                raise ValueError("converter produced no Wi-Fi runtime files")
            if not any(renamed.iterdir()):
                raise ValueError("converter produced no calibration files")
        license_path = "licenses/t2linux/converter-license.txt"
        (dest / license_path).parent.mkdir(parents=True)
        (dest / license_path).write_text(script.split(begin)[0])
    return {"source": owner, "build": build, "directory": WIFI_ROOT, "local_only": True,
            "license": "Original macOS data; no redistribution grant supplied by the converter.",
            "converter": {"url": T2_URL, "sha256": T2_SHA, "license": "MIT", "notice": license_path},
            "inputs": inputs, **source}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new output directory")
    parser.add_argument("--cache", type=Path, default=ROOT / "build/layered/packages",
                        help="verified .deb and converter download cache")
    parser.add_argument("--offline", action="store_true", help="require all selected inputs locally")
    sources = parser.add_mutually_exclusive_group()
    sources.add_argument("--macos-system-mount", metavar="auto|PATH",
                         help="import from a read-only macOS mount; auto requires --target")
    parser.add_argument("--target", type=Path, help="verify the System partition is on this whole disk")
    sources.add_argument("--macos-system-ext4", type=Path, help="import local stock T2 Wi-Fi firmware")
    parser.add_argument("--calibration-only", action="store_true",
                        help="skip stock Wi-Fi runtime files and import only calibration data")
    parser.add_argument("--macos-build", help="source macOS build for --macos-system-ext4")
    parser.add_argument("--converter-file", type=Path, help="use a local copy of the pinned T2 converter")
    args = parser.parse_args()
    if args.macos_system_mount == "":
        parser.error("--macos-system-mount requires auto or a mount point")
    if args.target and not args.macos_system_mount:
        parser.error("--target requires --macos-system-mount")
    if args.macos_system_mount == "auto" and not args.target:
        parser.error("--macos-system-mount auto requires --target")
    if (args.converter_file or args.calibration_only) and not (args.macos_system_mount or args.macos_system_ext4):
        parser.error("--converter-file and --calibration-only require a macOS source")
    if bool(args.macos_system_ext4) != bool(args.macos_build):
        parser.error("supply --macos-system-ext4 and --macos-build together for Wi-Fi firmware")
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        parser.error(f"choose a new output directory: {output}")
    output.parent.mkdir(parents=True, exist_ok=True)
    lock = json.loads(LOCK.read_text())
    files = {}
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        dest = Path(tmp) / "stage"
        dest.mkdir()
        receipt = {"schema": 2, "distribution": lock["distribution"],
                   "local_only": bool(args.macos_system_ext4 or args.macos_system_mount),
                   "lock_sha256": digest(LOCK), "files": files}
        # Reject invalid or ambiguous local sources before fetching or unpacking packages.
        if args.macos_system_ext4 or args.macos_system_mount:
            receipt["calibration"] = stage_apple(args, dest, files)
        packages = [stage_deb(pkg, lock["repository"], args.cache, args.offline, dest, files)
                    for pkg in lock["packages"]]
        receipt["packages"] = packages
        root = dest / "firmware"
        for rel, entry in files.items():
            if "link" in entry and not (root / rel).resolve(strict=True).is_relative_to(root):
                raise ValueError(f"firmware alias escapes tree: {rel}")
        (dest / "provenance.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
        # Normalize staging metadata as well as content across host time and umask.
        for path in [*dest.rglob("*"), dest]:
            if not path.is_symlink():
                path.chmod(0o755 if path.is_dir() else 0o644)
            os.utime(path, (0, 0), follow_symlinks=False)
        dest.rename(output)
    print(f"{output}/firmware ({len(packages)} packages, {len(files)} file and alias paths)")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
