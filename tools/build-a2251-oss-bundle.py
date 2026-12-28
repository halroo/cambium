#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and audit the redistributable MacBookPro16,2 (A2251) OSS try bundle."""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
from pathlib import Path
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

TOOLS = Path(__file__).resolve().parent
REPO = TOOLS.parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

import darwin_dev  # noqa: E402

E2FSPROGS_VERSION = "1.47.2"
E2FSPROGS_TARBALL = f"e2fsprogs_{E2FSPROGS_VERSION}.orig.tar.gz"
E2FSPROGS_BYTES = 9996725
E2FSPROGS_SHA256 = "6dcd67ff9d8b13274ba3f088e4318be4f5b71412cd863524423fc49d39a6371f"
E2FSPROGS_URLS = (
    f"https://deb.debian.org/debian/pool/main/e/e2fsprogs/{E2FSPROGS_TARBALL}",
    f"https://mirrors.edge.kernel.org/pub/linux/kernel/people/tytso/e2fsprogs/v{E2FSPROGS_VERSION}/e2fsprogs-{E2FSPROGS_VERSION}.tar.gz",
    f"https://mirrors.nju.edu.cn/debian/pool/main/e/e2fsprogs/{E2FSPROGS_TARBALL}",
)

MACOS_BINARIES = (
    "mke2fs",
    "e2fsck",
    "tune2fs",
    "ext4-casefold",
    "a2251-prep",
)

MH_MAGIC = 0xFEEDFACE
MH_CIGAM = 0xCEFAEDFE
MH_MAGIC_64 = 0xFEEDFACF
MH_CIGAM_64 = 0xCFFAEDFE
FAT_MAGIC = 0xCAFEBABE
FAT_CIGAM = 0xBEBAFECA
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

CPU_TYPE_X86_64 = 0x01000007
MH_EXECUTE = 2

LC_LOAD_DYLIB = 0x0C
LC_CODE_SIGNATURE = 0x1D
LC_LAZY_LOAD_DYLIB = 0x20
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_LOAD_UPWARD_DYLIB = 0x80000023
DYLIB_LOAD_CMDS = {
    LC_LOAD_DYLIB,
    LC_LAZY_LOAD_DYLIB,
    LC_LOAD_WEAK_DYLIB,
    LC_REEXPORT_DYLIB,
    LC_LOAD_UPWARD_DYLIB,
}

_KEXT_EXT = "." + "KEXT".lower()
_KC_NAME = "bootkernel" + "extensions.kc"
_KDK_NAME = "apple-" + "kdk"
FORBIDDEN_BUNDLE_PATH_RE = re.compile(
    r"(?i)(?:^|/)(?:[^/]*"
    + re.escape(_KEXT_EXT)
    + r"|"
    + re.escape(_KC_NAME)
    + r"|kernelcache|"
    + re.escape(_KDK_NAME)
    + r"|\.git)(?:/|$)"
)
_PRIV_KEY_HDR = ("-----BEGIN " + "(?:OPENSSH |RSA |EC |DSA )?PRIVATE KEY-----").encode("ascii")
PRIVATE_TEXT_RE = re.compile(
    rb"(?:"
    rb"/(?:home/(?!(?:u|someone|runner)\b)|Users/(?!(?:Shared|darwin|test|guest)\b))[A-Za-z0-9_.-]+(?:/|\b)|"
    rb"192\.168\.\d{1,3}\.\d{1,3}|"
    rb"\b172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b|"
    rb"\b100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d{1,3}\.\d{1,3}\b|"
    rb"\b10\.(?!(?:0\.2|99\.77?|254\.211)\.)\d{1,3}\.\d{1,3}\.\d{1,3}\b|"
    rb"\b[\w.-]+@[\w.-]+\.(?:local|lan|internal|home\.arpa)\b|"
    rb"ssh-(?:ed25519|rsa|dss|ecdsa-sha2-nistp\d+)\s+AAAA[A-Za-z0-9+/=]{20,}|"
    + _PRIV_KEY_HDR
    + rb"|"
    rb"\b(?:gh[pousr]_[A-Za-z0-9]{32,}|github_pat_[A-Za-z0-9_]{32,}|AKIA[A-Z0-9]{16})\b"
    rb")"
)
OSK_MARKERS = (
    "_".join(("dsmos", "fallback", "osk", "key")).encode("ascii"),
    "_".join(("BM", "SMC", "OSK")).encode("ascii"),
    ("isa-applesmc," + "osk=").encode("ascii"),
)
BANNED_APPLE_FILE_RE = re.compile(
    r"(?i)(?:"
    r"\.trustcache$|"
    r"(?:^|/)OSLaunchPolicyData$|"
    r"brcmfmac[0-9a-z]+-pcie\.apple|"
    r"\.(?:trx|clmb|txcb)(?:\.zst|\.xz)?$|"
    r"(?:^|/)(?:System|Preboot|Data)\.ext4$"
    r")"
)


def sha256_file(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def find_llvm_ar_ranlib(llvm_bin: Path) -> tuple[str, str]:
    for cand_ar, cand_rl in (
        (str(llvm_bin / "llvm-ar"), str(llvm_bin / "llvm-ranlib")),
        (shutil.which("llvm-ar-19") or "", shutil.which("llvm-ranlib-19") or ""),
        (shutil.which("llvm-ar") or "", shutil.which("llvm-ranlib") or ""),
    ):
        if cand_ar and os.path.isfile(cand_ar) and os.access(cand_ar, os.X_OK):
            if cand_rl and os.path.isfile(cand_rl) and os.access(cand_rl, os.X_OK):
                return cand_ar, cand_rl
            return cand_ar, f"{cand_ar} -s"
    raise FileNotFoundError("llvm-ar is required to cross-compile static Mach-O archives")


def ensure_e2fsprogs_source(cache_dir: Path, offline: bool = False) -> Path:
    src_root = cache_dir / "src"
    src_root.mkdir(parents=True, exist_ok=True)
    tarball = src_root / E2FSPROGS_TARBALL
    if tarball.is_file():
        if tarball.stat().st_size != E2FSPROGS_BYTES or sha256_file(tarball) != E2FSPROGS_SHA256:
            raise ValueError(f"Cached {tarball} failed size/SHA-256 verification")
    else:
        if offline:
            raise FileNotFoundError(f"Offline mode: missing cached {tarball}")
        last_err: Exception | None = None
        for url in E2FSPROGS_URLS:
            try:
                with tempfile.NamedTemporaryFile(dir=src_root, delete=False) as tmp:
                    tmp_path = Path(tmp.name)
                with urllib.request.urlopen(url, timeout=120) as resp, tmp_path.open("wb") as dst:
                    shutil.copyfileobj(resp, dst)
                if tmp_path.stat().st_size != E2FSPROGS_BYTES or sha256_file(tmp_path) != E2FSPROGS_SHA256:
                    tmp_path.unlink(missing_ok=True)
                    raise ValueError(f"Downloaded {url} failed SHA-256 check")
                tmp_path.replace(tarball)
                last_err = None
                break
            except Exception as exc:
                last_err = exc
        if last_err is not None:
            raise RuntimeError(f"Failed to download verified e2fsprogs {E2FSPROGS_VERSION}: {last_err}")

    extracted = src_root / f"e2fsprogs-{E2FSPROGS_VERSION}"
    if not (extracted / "configure").is_file():
        with tarfile.open(tarball, "r:gz") as tf:
            tf.extractall(src_root, filter="data")
    return extracted


def build_macos_tools(cache_dir: Path, offline: bool = False) -> tuple[Path, Path]:
    """Cross-compile & ad-hoc sign self-contained macOS x86_64 binaries under cache_dir/macos-bin."""
    tpaths = darwin_dev.tool_paths()
    llvm_bin = tpaths["LLVM"]
    sdk = tpaths["SDK"]
    rcodesign = tpaths["RCODESIGN"]

    clang = llvm_bin / "clang"
    linker = llvm_bin / "ld64.lld"
    llvm_nm = llvm_bin / "llvm-nm"
    for req in (clang, linker, llvm_nm, rcodesign):
        if not req.is_file():
            raise FileNotFoundError(f"Missing macOS cross-toolchain binary: {req}")
    if not sdk.is_dir():
        raise FileNotFoundError(f"Missing macOS SDK directory: {sdk}")

    ar_bin, ranlib_bin = find_llvm_ar_ranlib(llvm_bin)
    e2_src = ensure_e2fsprogs_source(cache_dir, offline=offline)

    mac_cc_list = [
        str(clang),
        "--target=x86_64-apple-macos11.0",
        "-isysroot", str(sdk),
        f"--ld-path={linker}",
        "-mlinker-version=609",
        "-Wl,-no_adhoc_codesign",
    ]
    mac_cc = shlex.join(mac_cc_list)

    build_macos = cache_dir / "build-macos"
    build_macos.mkdir(parents=True, exist_ok=True)
    jobs = str(max(1, os.cpu_count() or 4))

    built_e2_bins = {
        "mke2fs": build_macos / "misc/mke2fs",
        "tune2fs": build_macos / "misc/tune2fs",
        "e2fsck": build_macos / "e2fsck/e2fsck",
    }
    libext2fs_a = build_macos / "lib/libext2fs.a"
    libcom_err_a = build_macos / "lib/libcom_err.a"

    if not (all(p.is_file() for p in built_e2_bins.values()) and libext2fs_a.is_file() and libcom_err_a.is_file()):
        if not (build_macos / "Makefile").is_file():
            subprocess.run([
                str(e2_src / "configure"),
                "--host=x86_64-apple-darwin20",
                "--build=x86_64-pc-linux-gnu",
                "--disable-nls",
                "--disable-elf-shlibs",
                "--disable-bsd-shlibs",
                "--disable-profile",
                "--disable-jbd-debug",
                "--disable-blkid-debug",
                "--disable-testio-debug",
                "--disable-fuse2fs",
                "--disable-e2initrd-helper",
                "--disable-uuidd",
                "--disable-fsck",
                "--enable-libuuid",
                "--enable-libblkid",
                "PKG_CONFIG=/bin/false",
                f"CC={mac_cc}",
                "BUILD_CC=cc",
                f"AR={ar_bin}",
                f"RANLIB={ranlib_bin}",
                f"NM={llvm_nm}",
                "CFLAGS=-O2",
                "ac_cv_func_llseek=no",
            ], cwd=build_macos, check=True)
        subprocess.run(["make", f"-j{jobs}", "libs"], cwd=build_macos, check=True)
        subprocess.run(["make", f"-j{jobs}", "-C", "misc", "mke2fs", "tune2fs"], cwd=build_macos, check=True)
        subprocess.run(["make", f"-j{jobs}", "-C", "e2fsck", "e2fsck"], cwd=build_macos, check=True)

    macos_bin_dir = cache_dir / "macos-bin"
    macos_bin_dir.mkdir(parents=True, exist_ok=True)
    for name, src_bin in built_e2_bins.items():
        dst_bin = macos_bin_dir / name
        shutil.copy2(src_bin, dst_bin)
        dst_bin.chmod(0o755)

    e2_inc = f"-I{build_macos / 'lib'} -I{e2_src / 'lib'}"
    e2_libs = f"{libext2fs_a} {libcom_err_a}"

    # Cross-compile services/a2251-try/a2251-prep
    subprocess.run([
        "make", "-C", str(REPO / "services/a2251-try"),
        f"BUILD_DIR={macos_bin_dir}",
        f"CC={mac_cc}",
        f"E2FSPROGS_INC={e2_inc}",
        f"E2FSPROGS_LIB={e2_libs}",
    ], check=True)

    # Cross-compile tools/ext4-casefold.c against CommonCrypto shim + libext2fs.a
    subprocess.run([
        *mac_cc_list,
        "-O2", "-Wall", "-Wextra", "-Werror",
        f"-I{build_macos / 'lib'}",
        f"-I{e2_src / 'lib'}",
        f"-I{REPO / 'services/a2251-try/shim'}",
        str(TOOLS / "ext4-casefold.c"),
        "-o", str(macos_bin_dir / "ext4-casefold"),
        str(libext2fs_a),
        str(libcom_err_a),
    ], check=True)

    for name in MACOS_BINARIES:
        target = macos_bin_dir / name
        target.chmod(0o755)
        subprocess.run([str(rcodesign), "sign", str(target)],
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    return macos_bin_dir, e2_src


def render_grub_cfg_template(
    native_helper_sha256: str,
    kc_catalog_sha256: str,
    *,
    boot_profile: str = "release",
    reims_enabled: bool = True,
) -> str:
    if not re.fullmatch(r"[0-9a-f]{64}", native_helper_sha256):
        raise ValueError(f"Invalid native_helper_sha256: {native_helper_sha256}")
    if not re.fullmatch(r"[0-9a-f]{64}", kc_catalog_sha256):
        raise ValueError(f"Invalid kc_catalog_sha256: {kc_catalog_sha256}")
    if boot_profile not in ("release", "remote-test"):
        raise ValueError(f"Unsupported boot_profile: {boot_profile!r}")

    reims_opt = "reims.optional=1 " if reims_enabled else ""
    primary_title = (
        "macOS 26.7.3 (Cambium Bare-Metal KMS + Metal)"
        if reims_enabled
        else "macOS 26.7.3 (Cambium Bare-Metal KMS - Software Display)"
    )
    if boot_profile == "remote-test":
        panic_policy = (
            "rcupdate.rcu_cpu_stall_panic=1 panic=5 oops=panic hardlockup_panic=1 "
            "softlockup_panic=1 hung_task_panic=1 nmi_watchdog=1"
        )
    else:
        panic_policy = "panic=10"

    common = (
        "clocksource=tsc lsm=loadpin,capability,darwin_sandbox loadpin.enforce=1 "
        "macho.platform_profile=25g342-desktop macho.platform_uuid=dmi "
        "macho.nvram_prev_lang_kbd=efi:en-US:0 "
        f"macho.native_helper_sha256={native_helper_sha256} "
        "macho.darwin_bootargs=ignition_level=1 "
        "macho.debug_sandbox_queries=0 macho.debug_sandbox_profiles=0 "
        "macho.recovery_service_compat=1 "
        "darwin.layout=coexist darwin.data=PARTUUID=@DATA_PARTUUID@ "
        f"{reims_opt}sysrq_always_enabled=1 "
        f"macho.kc_catalog_sha256={kc_catalog_sha256} "
        "udmabuf.list_limit=262144 dummy_hcd.num=0"
    )
    tail_guard = (
        "usbcore.autosuspend=-1 nvme_core.default_ps_max_latency_us=0 pcie_aspm=off "
        f"{panic_policy}@EXTRA_CMDLINE@"
    )

    return (
        "insmod part_gpt\n"
        "insmod fat\n"
        "insmod efi_gop\n"
        "insmod all_video\n"
        "set default=0\n"
        "set timeout=0\n\n"
        f"menuentry '{primary_title}' {{\n"
        f"    linux /EFI/DARWIN/VMLINUZ.EFI {common} drm_macho_client.prefer_external=1 quiet {tail_guard}\n"
        "    initrd /EFI/DARWIN/INITRD.IMG\n"
        "}\n\n"
        "menuentry 'macOS 26.7.3 (Safe Display - UEFI GOP SimpleDRM)' {\n"
        f"    linux /EFI/DARWIN/VMLINUZ.EFI {common} nomodeset reims.disable=1 quiet {tail_guard}\n"
        "    initrd /EFI/DARWIN/INITRD.IMG\n"
        "}\n\n"
        "menuentry 'macOS 26.7.3 (Verbose Serial & Earlycon Diagnostics)' {\n"
        "    insmod serial\n"
        "    serial --unit=0 --speed=115200\n"
        "    terminal_output console serial\n"
        f"    linux /EFI/DARWIN/VMLINUZ.EFI {common} drm_macho_client.prefer_external=1 earlycon=uart8250,io,0x3f8,115200n8 loglevel=7 {tail_guard}\n"
        "    initrd /EFI/DARWIN/INITRD.IMG\n"
        "}\n"
    )


def build_grub_bootx64(out_efi: Path) -> str:
    grub_mk = shutil.which("grub-mkstandalone") or "/usr/bin/grub-mkstandalone"
    if not os.path.isfile(grub_mk):
        raise FileNotFoundError("grub-mkstandalone is required to build BOOTX64.EFI")
    early_cfg = REPO / "kernel/grub-early.cfg"
    if not early_cfg.is_file():
        raise FileNotFoundError(f"Missing GRUB early config: {early_cfg}")
    subprocess.run([
        grub_mk,
        "-O", "x86_64-efi",
        "-o", str(out_efi),
        f"boot/grub/grub.cfg={early_cfg}",
    ], check=True)
    ver_line = subprocess.check_output(
        [grub_mk, "--version"], text=True, env={**os.environ, "LC_ALL": "C"}
    ).strip().splitlines()[0]
    dpkg_q = shutil.which("dpkg-query")
    if dpkg_q:
        proc = subprocess.run(
            [dpkg_q, "-W", "-f=${Package} ${Version}", "grub-efi-amd64-bin"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return f"{ver_line} ({proc.stdout.strip()}, GPL-3.0-or-later)"
    return f"{ver_line} (GPL-3.0-or-later)"


def ensure_reims_runtime_cpio(
    work: Path,
    *,
    icds: str,
    gen_init_cpio: Path,
    force_build: bool = False,
    allow_dirty: bool = False,
) -> Path:
    cargo_cfg = work / "m2v-patch.toml"
    prep_cmd = [
        sys.executable, str(TOOLS / "prepare-reims.py"),
        "--cargo-config", str(cargo_cfg),
    ]
    if allow_dirty:
        prep_cmd.append("--allow-dirty")
    prep_info = json.loads(subprocess.check_output(prep_cmd, text=True))

    unixlib = REPO / "reims-vgpu/target/release/libm2v_unix.so"
    publish = REPO / "reims-vgpu/target/release/reims-publish"
    if force_build or not (unixlib.is_file() and publish.is_file()):
        cargo_bin = shutil.which("cargo")
        if not cargo_bin:
            raise FileNotFoundError("cargo is required to build reims-unixlib")
        subprocess.run(
            [cargo_bin, "--config", str(cargo_cfg), "build", "--release", "-p", "reims-unixlib"],
            cwd=REPO / "reims-vgpu",
            check=True,
        )

    bundle = REPO / "build/reims-unix-bundle/reims-graphics.bundle"
    if force_build or not (bundle / "Contents/MacOS/reims-graphics").is_file():
        if bundle.exists():
            shutil.rmtree(bundle)
        bundle_cmd = [
            sys.executable, str(TOOLS / "reims-bundle-build.py"),
            str(REPO / "reims-vgpu"),
            str(bundle.parent),
        ]
        if allow_dirty and prep_info.get("reims", {}).get("dirty"):
            bundle_cmd.extend(["--commit", "WORKTREE"])
        subprocess.run(bundle_cmd, check=True)

    reims_out = work / "reims-runtime"
    subprocess.run([
        sys.executable, str(TOOLS / "reims-stage.py"),
        str(reims_out),
        "--unixlib", str(unixlib),
        "--publish", str(publish),
        "--bundle", str(bundle),
        "--icds", icds,
        "--gen-init-cpio", str(gen_init_cpio),
    ], check=True)
    return (reims_out / "reims-runtime.cpio").resolve(strict=True)


def parse_macho_64(data: bytes, label: str) -> dict:
    if len(data) < 32:
        raise ValueError(f"{label}: truncated Mach-O header")
    magic, cputype, _cpusubtype, filetype, ncmds, sizeofcmds, _flags, _reserved = struct.unpack_from(
        "<IIIIIIII", data, 0
    )
    if magic != MH_MAGIC_64:
        raise ValueError(f"{label}: expected 64-bit Mach-O MH_MAGIC_64, got {magic:#x}")
    if cputype != CPU_TYPE_X86_64:
        raise ValueError(f"{label}: expected CPU_TYPE_X86_64, got {cputype:#x}")
    if filetype != MH_EXECUTE:
        raise ValueError(f"{label}: expected MH_EXECUTE, got {filetype:#x}")
    if 32 + sizeofcmds > len(data):
        raise ValueError(f"{label}: load commands exceed file size")

    dylibs: list[str] = []
    has_codesig = False
    off = 32
    for _ in range(ncmds):
        if off + 8 > 32 + sizeofcmds:
            raise ValueError(f"{label}: malformed Mach-O load command bounds")
        cmd, cmdsize = struct.unpack_from("<II", data, off)
        if cmdsize < 8 or off + cmdsize > 32 + sizeofcmds:
            raise ValueError(f"{label}: invalid cmdsize {cmdsize}")
        if cmd in DYLIB_LOAD_CMDS:
            if cmdsize < 24:
                raise ValueError(f"{label}: truncated dylib command")
            str_off = struct.unpack_from("<I", data, off + 8)[0]
            if str_off >= cmdsize:
                raise ValueError(f"{label}: invalid dylib name offset")
            raw_name = data[off + str_off: off + cmdsize]
            nul = raw_name.find(b"\x00")
            if nul >= 0:
                raw_name = raw_name[:nul]
            dylibs.append(raw_name.decode("utf-8", errors="replace"))
        elif cmd == LC_CODE_SIGNATURE:
            has_codesig = True
        off += cmdsize

    return {"dylibs": dylibs, "has_codesig": has_codesig}


def is_macho_magic(header4: bytes) -> bool:
    if len(header4) < 4:
        return False
    val = struct.unpack("<I", header4)[0]
    if val in (MH_MAGIC, MH_CIGAM, MH_MAGIC_64, MH_CIGAM_64):
        return True
    if val in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64) and len(header4) >= 4:
        return True
    return False


def list_newc_cpio_names(archive: Path) -> list[str]:
    names: list[str] = []
    size_total = archive.stat().st_size
    with archive.open("rb") as f:
        while f.tell() < size_total:
            pos = f.tell()
            hdr = f.read(110)
            if not hdr:
                break
            if hdr == b"\x00" * len(hdr):
                # Trailing zero padding block
                rest = f.read(4096)
                if any(rest):
                    raise ValueError(f"Unexpected non-zero bytes after CPIO padding at {pos}")
                continue
            if len(hdr) != 110 or hdr[:6] != b"070701":
                raise ValueError(f"Invalid newc CPIO header in {archive} at {pos}")
            filesize = int(hdr[54:62], 16)
            namesize = int(hdr[94:102], 16)
            raw_name = f.read(namesize)
            if len(raw_name) != namesize or not raw_name.endswith(b"\x00"):
                raise ValueError(f"Invalid CPIO entry name in {archive}")
            pad1 = (4 - ((110 + namesize) % 4)) % 4
            if pad1:
                f.seek(pad1, os.SEEK_CUR)
            name = raw_name[:-1].decode("utf-8", errors="replace")
            if name == "TRAILER!!!":
                rem512 = (512 - (f.tell() % 512)) % 512
                if rem512:
                    f.seek(rem512, os.SEEK_CUR)
                continue
            names.append(name)
            if filesize:
                f.seek(filesize, os.SEEK_CUR)
                pad2 = (4 - (filesize % 4)) % 4
                if pad2:
                    f.seek(pad2, os.SEEK_CUR)
    return names


def find_host_debugfs() -> str:
    debugfs = shutil.which("debugfs", path=os.environ.get("PATH", "") + ":/usr/sbin:/sbin")
    if not debugfs or not os.path.isfile(debugfs):
        raise FileNotFoundError("Bundle audit requires e2fsprogs 'debugfs' on the host")
    return debugfs


def list_ext4_paths(image: Path) -> list[str]:
    debugfs = find_host_debugfs()
    paths: list[str] = []

    def walk_ino(ino: int, prefix: str) -> None:
        out = subprocess.check_output(
            [debugfs, "-R", f"ls -p <{ino}>", str(image)],
            stderr=subprocess.DEVNULL,
            encoding="utf-8",
            errors="replace",
        )
        for line in out.splitlines():
            if not line.startswith("/"):
                continue
            parts = line[1:].split("/")
            if len(parts) < 6:
                continue
            c_ino = int(parts[0] or "0")
            c_mode = int(parts[1] or "0", 8)
            c_name = parts[4]
            if not c_ino or c_name in (".", ".."):
                continue
            rel = f"{prefix}/{c_name}" if prefix else c_name
            paths.append(rel)
            if (c_mode & 0o170000) == 0o040000:
                walk_ino(c_ino, rel)

    walk_ino(2, "")
    if not paths:
        raise ValueError(f"Bundle audit failed: debugfs listed zero entries in {image}")
    return paths


def extract_ext4_firmware_licenses(image: Path, dst_dir: Path) -> None:
    debugfs = find_host_debugfs()
    dst_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [debugfs, "-R", f"rdump /licenses/firmware {dst_dir}", str(image)],
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    nested = dst_dir / "firmware"
    if nested.is_dir():
        for child in list(nested.iterdir()):
            shutil.move(str(child), str(dst_dir / child.name))
        nested.rmdir()


def _dpkg_owners_for_path(dpkg_query: str, host_path: Path) -> set[str]:
    candidates: list[str] = []
    resolved = host_path.resolve() if host_path.exists() else host_path
    for p in (host_path, resolved):
        s = str(p)
        candidates.append(s)
        if s.startswith("/usr/"):
            candidates.append(s[4:])
        elif s.startswith(("/bin/", "/sbin/", "/lib/", "/lib64/")):
            candidates.append("/usr" + s)
    deduped: list[str] = []
    for c in candidates:
        if c not in deduped:
            deduped.append(c)
    owners: set[str] = set()
    for c in deduped:
        proc = subprocess.run(
            [dpkg_query, "-S", c],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                lhs = line.split(":", 1)[0]
                for pkg in lhs.split(","):
                    pkg = pkg.strip()
                    if pkg and not pkg.startswith("diversion "):
                        owners.add(pkg)
            if owners:
                break
    return owners


def stage_host_package_licenses(
    stage_dir: Path,
    *,
    used_grub_host: bool,
    explicit_dir: Path | None = None,
) -> None:
    """Collect copyright notices & exact source-package provenance for bundled host binaries/libs."""
    out_dir = stage_dir / "LICENSES/host-packages"
    if explicit_dir is not None:
        src_dir = explicit_dir.resolve(strict=True)
        if not (src_dir / "SOURCE-PACKAGES.json").is_file():
            raise FileNotFoundError(f"--host-package-licenses missing SOURCE-PACKAGES.json: {src_dir}")
        shutil.copytree(src_dir, out_dir)
        return

    dpkg_query = shutil.which("dpkg-query")
    if not dpkg_query:
        raise FileNotFoundError(
            "dpkg-query is required to collect copyright & source-package metadata for bundled host "
            "binaries/libraries (or pass --host-package-licenses <dir> on non-dpkg hosts)"
        )

    cpio_members = list_newc_cpio_names(stage_dir / "boot/initramfs-base.cpio")
    ext4_members = list_ext4_paths(stage_dir / "drivers/Drivers-base.ext4")

    host_candidates: dict[str, Path] = {}
    if any(m.lstrip("/") == "bin/busybox" for m in cpio_members):
        bb = Path(shutil.which("busybox") or "/bin/busybox")
        if bb.is_file():
            host_candidates["initramfs:/bin/busybox"] = bb

    if used_grub_host:
        for gp in (
            Path(shutil.which("grub-mkstandalone") or "/usr/bin/grub-mkstandalone"),
            Path("/usr/lib/grub/x86_64-efi/modinfo.sh"),
        ):
            if gp.is_file():
                host_candidates[f"host:{gp}"] = gp

    sbin_tool_map = {
        "sbin/modprobe": ("kmod", "modprobe"),
        "sbin/wpa_supplicant": ("wpa_supplicant",),
        "sbin/wpa_cli": ("wpa_cli",),
        "sbin/iw": ("iw",),
        "sbin/rfkill": ("rfkill",),
        "reims/setfattr": ("setfattr",),
    }
    search_path = os.environ.get("PATH", "") + ":/usr/sbin:/sbin:/usr/bin:/bin"
    for em in ext4_members:
        if em in sbin_tool_map:
            for cand_name in sbin_tool_map[em]:
                found = shutil.which(cand_name, path=search_path)
                if found and os.path.isfile(found):
                    host_candidates[f"drivers:/{em}"] = Path(found)
                    break
        elif em.startswith(("lib/x86_64-linux-gnu/", "lib64/")):
            for prefix in ("/", "/usr/"):
                cand_lib = Path(prefix + em)
                if cand_lib.is_file():
                    host_candidates[f"drivers:/{em}"] = cand_lib
                    break

    pkg_to_files: dict[str, list[str]] = {}
    unresolved: list[str] = []
    for guest_tag, host_p in sorted(host_candidates.items()):
        owners = _dpkg_owners_for_path(dpkg_query, host_p)
        if not owners:
            unresolved.append(f"{guest_tag} ({host_p})")
            continue
        for pk in sorted(owners):
            pkg_to_files.setdefault(pk, []).append(guest_tag)

    if unresolved:
        raise ValueError(
            f"Could not determine Debian/Ubuntu package ownership for bundled host binaries: {unresolved}"
        )
    if not pkg_to_files:
        raise ValueError("No host packages resolved for bundled initramfs/driver binaries")

    out_dir.mkdir(parents=True, exist_ok=True)
    common_lic_refs: set[str] = set()
    packages_meta: dict[str, dict] = {}

    for pk in sorted(pkg_to_files):
        raw_meta = subprocess.check_output(
            [dpkg_query, "-W", "-f=${Package}\t${Version}\t${Source}\t${Architecture}\n", pk],
            text=True,
            env={**os.environ, "LC_ALL": "C"},
        ).strip()
        pkg_name, pkg_ver, src_field, pkg_arch = (raw_meta.split("\t") + ["", "", "", ""])[:4]
        base_pkg = pkg_name.split(":", 1)[0]
        src_name = base_pkg
        src_ver = pkg_ver
        if src_field.strip():
            parts = src_field.strip().split(None, 1)
            src_name = parts[0]
            if len(parts) == 2 and parts[1].startswith("(") and parts[1].endswith(")"):
                src_ver = parts[1][1:-1]

        copyright_src = Path(f"/usr/share/doc/{base_pkg}/copyright")
        if not copyright_src.is_file():
            raise FileNotFoundError(f"Missing /usr/share/doc/{base_pkg}/copyright for bundled package {pk}")
        dst_name = f"{base_pkg}.copyright"
        shutil.copy2(copyright_src, out_dir / dst_name)
        c_text = copyright_src.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"/usr/share/common-licenses/([A-Za-z0-9_.+-]+)", c_text):
            common_lic_refs.add(m.group(1))

        packages_meta[pk] = {
            "binary_package": pkg_name,
            "binary_version": pkg_ver,
            "architecture": pkg_arch,
            "source_package": src_name,
            "source_version": src_ver,
            "copyright_file": f"LICENSES/host-packages/{dst_name}",
            "bundled_members": sorted(pkg_to_files[pk]),
        }

    copied_common: list[str] = []
    if common_lic_refs:
        common_dir = stage_dir / "LICENSES/common-licenses"
        common_dir.mkdir(parents=True, exist_ok=True)
        for cname in sorted(common_lic_refs):
            csrc = Path("/usr/share/common-licenses") / cname
            if csrc.is_file():
                shutil.copy2(csrc.resolve(), common_dir / cname)
                copied_common.append(f"LICENSES/common-licenses/{cname}")

    os_release: dict[str, str] = {}
    os_rel_path = Path("/etc/os-release")
    if os_rel_path.is_file():
        for line in os_rel_path.read_text(encoding="utf-8", errors="replace").splitlines():
            k, sep, v = line.partition("=")
            if sep and k in ("ID", "VERSION_ID", "PRETTY_NAME"):
                os_release[k] = v.strip().strip('"')

    (out_dir / "SOURCE-PACKAGES.json").write_text(
        json.dumps({
            "schema": 1,
            "host_distribution": os_release,
            "corresponding_source_notice": (
                "Exact Debian/Ubuntu source packages (.dsc, .orig.tar.*, .debian.tar.*) matching each "
                "source_package and source_version listed below are available from https://snapshot.debian.org/package/ "
                "and https://launchpad.net/ubuntu/+source/ (or via `apt-get source <source_package>=<source_version>`). "
                "Distributors publishing prebuilt binary bundles under GPL-2.0 / GPL-3.0 / LGPL must archive and "
                "accompany or offer these exact corresponding source packages alongside the binary release."
            ),
            "common_licenses": copied_common,
            "packages": packages_meta,
        }, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


def audit_oss_bundle(bundle_dir: Path, *, reims_enabled: bool = True) -> dict:
    """Strict OSS redistributability & license audit on an assembled bundle directory."""
    prov_path = bundle_dir / "firmware-provenance.json"
    if not prov_path.is_file():
        raise ValueError("Bundle audit failed: missing firmware-provenance.json")
    prov = json.loads(prov_path.read_text(encoding="utf-8"))
    if prov.get("local_only") is not False:
        raise ValueError(f"Bundle audit failed: firmware-provenance.json local_only={prov.get('local_only')!r}")
    if "calibration" in prov:
        raise ValueError("Bundle audit failed: firmware-provenance.json contains Apple calibration block")
    for rel_fw, meta_fw in prov.get("files", {}).items():
        if "apple-stock-wifi" in meta_fw.get("sources", []):
            raise ValueError(f"Bundle audit failed: Apple Wi-Fi source in provenance ({rel_fw})")

    # Check every file inside bundle_dir
    all_files = sorted(p for p in bundle_dir.rglob("*") if p.is_symlink() or not p.is_dir())
    if not all_files:
        raise ValueError("Bundle audit failed: bundle directory is empty")

    for p in all_files:
        if p.is_symlink():
            raise ValueError(f"Bundle audit failed: unexpected symlink in bundle: {p}")
        rel = p.relative_to(bundle_dir).as_posix()
        if FORBIDDEN_BUNDLE_PATH_RE.search(rel):
            raise ValueError(f"Bundle audit failed: forbidden path segment in {rel}")
        if BANNED_APPLE_FILE_RE.search(rel):
            raise ValueError(f"Bundle audit failed: prohibited Apple/local artifact {rel}")

        with p.open("rb") as f:
            head8 = f.read(8)

        # Mach-O binaries are permitted ONLY inside macos-bin/
        if is_macho_magic(head8[:4]):
            if not rel.startswith("macos-bin/"):
                raise ValueError(f"Bundle audit failed: unexpected Mach-O binary outside macos-bin/: {rel}")

        # Scan text & binary payloads <= 32 MiB for private/OSK markers
        if p.stat().st_size <= 32 * 1024 * 1024:
            raw = p.read_bytes()
            for marker in OSK_MARKERS:
                if marker in raw:
                    raise ValueError(f"Bundle audit failed: OSK marker found in {rel}")
            if rel.endswith((".json", ".env", ".sh", ".in", ".md", ".txt", "SHA256SUMS")):
                if not rel.startswith("LICENSES/debian-firmware/"):
                    if PRIVATE_TEXT_RE.search(raw):
                        raise ValueError(f"Bundle audit failed: private host data in {rel}")

    required_licenses = [
        "LICENSES/GPL-2.0.txt",
        "LICENSES/GPL-3.0.txt",
        "LICENSES/NOTICE.txt",
        "LICENSES/e2fsprogs-NOTICE.txt",
        "LICENSES/e2fsprogs-SOURCE.json",
        "LICENSES/grub2-NOTICE.txt",
        "LICENSES/host-packages/SOURCE-PACKAGES.json",
    ]
    if reims_enabled:
        required_licenses.extend([
            "LICENSES/reims-vgpu/LICENSE",
            "LICENSES/reims-vgpu/LICENSES/GPL-2.0-or-later.txt",
            "LICENSES/reims-vgpu/LICENSES/LGPL-3.0-or-later.txt",
            "LICENSES/reims-vgpu/LICENSES/GPL-3.0-or-later.txt",
            "LICENSES/metal2vulkan/LICENSE",
            "LICENSES/metal2vulkan/LICENSE-GPL-2.0",
            "LICENSES/metal2vulkan/LICENSE-LGPL-3.0",
            "LICENSES/metal2vulkan/LICENSE-GPL-3.0",
        ])
    for req_lic in required_licenses:
        if not (bundle_dir / req_lic).is_file():
            raise ValueError(f"Bundle audit failed: missing required license file {req_lic}")
    deb_fw_lic_dir = bundle_dir / "LICENSES/debian-firmware"
    if not deb_fw_lic_dir.is_dir() or not any(p.is_file() for p in deb_fw_lic_dir.rglob("*")):
        raise ValueError("Bundle audit failed: missing LICENSES/debian-firmware notices")
    host_pkg_lic_dir = bundle_dir / "LICENSES/host-packages"
    if not host_pkg_lic_dir.is_dir() or not any(p.is_file() for p in host_pkg_lic_dir.glob("*.copyright")):
        raise ValueError("Bundle audit failed: missing LICENSES/host-packages/*.copyright notices")

    # Inspect initramfs-base.cpio internal member paths
    initrd_base = bundle_dir / "boot/initramfs-base.cpio"
    if not initrd_base.is_file():
        raise ValueError("Bundle audit failed: missing boot/initramfs-base.cpio")
    cpio_members = list_newc_cpio_names(initrd_base)
    banned_initrd_members = {
        "macho-platform.trustcache",
        "macho-cryptex-system.trustcache",
        "macho-cryptex-app.trustcache",
        "verity.geometry",
        "preboot-verity.geometry",
        "driver.geometry",
        "driver.bytes",
        "trusted.digests",
    }
    for cm in cpio_members:
        norm_cm = cm.lstrip("/")
        if norm_cm in banned_initrd_members or BANNED_APPLE_FILE_RE.search(norm_cm):
            raise ValueError(f"Bundle audit failed: prohibited member '{cm}' inside initramfs-base.cpio")
    has_native_start = any(cm.lstrip("/") == "native-start" for cm in cpio_members)
    if reims_enabled and not has_native_start:
        raise ValueError("Bundle audit failed: Reims bundle is missing /native-start in initramfs-base.cpio")
    if not reims_enabled and has_native_start:
        raise ValueError("Bundle audit failed: --no-reims bundle unexpectedly contains /native-start")

    # Inspect Drivers-base.ext4 internal paths
    drivers_base = bundle_dir / "drivers/Drivers-base.ext4"
    if not drivers_base.is_file():
        raise ValueError("Bundle audit failed: missing drivers/Drivers-base.ext4")
    ext4_members = list_ext4_paths(drivers_base)
    ext4_set = set(ext4_members)
    for em in ext4_members:
        if BANNED_APPLE_FILE_RE.search(em) or FORBIDDEN_BUNDLE_PATH_RE.search(em):
            raise ValueError(f"Bundle audit failed: prohibited member '{em}' inside Drivers-base.ext4")
        if em == "usr/lib" or em.startswith(("usr/lib/", "usr/lib64/")):
            raise ValueError(f"Bundle audit failed: unnormalized usrmerge library path '{em}' in Drivers-base.ext4")
        if em.endswith(".bundle") or ".bundle/" in em:
            if not (reims_enabled and (em == "reims/reims-graphics.bundle" or em.startswith("reims/reims-graphics.bundle/"))):
                raise ValueError(f"Bundle audit failed: unexpected bundle '{em}' inside Drivers-base.ext4")
    if reims_enabled:
        for req_reims in ("reims/start.sh", "reims/reims-graphics.bundle/Contents/MacOS/reims-graphics"):
            if req_reims not in ext4_set:
                raise ValueError(f"Bundle audit failed: Reims bundle missing '{req_reims}' in Drivers-base.ext4")
    else:
        if any(em == "reims" or em.startswith("reims/") for em in ext4_members):
            raise ValueError("Bundle audit failed: --no-reims bundle unexpectedly contains /reims in Drivers-base.ext4")

    # Audit every Mach-O binary in macos-bin/
    tpaths = darwin_dev.tool_paths()
    objdump = tpaths["LLVM"] / "llvm-objdump"
    if not objdump.is_file():
        fallback_objdump = shutil.which("llvm-objdump")
        if fallback_objdump:
            objdump = Path(fallback_objdump)
    if not objdump.is_file():
        raise FileNotFoundError(f"Bundle audit failed: llvm-objdump is required ({tpaths['LLVM'] / 'llvm-objdump'})")
    checked_machos: dict[str, list[str]] = {}
    for name in MACOS_BINARIES:
        mpath = bundle_dir / "macos-bin" / name
        if not mpath.is_file():
            raise ValueError(f"Bundle audit failed: missing macos-bin/{name}")
        info = parse_macho_64(mpath.read_bytes(), f"macos-bin/{name}")
        if not info["has_codesig"]:
            raise ValueError(f"Bundle audit failed: macos-bin/{name} is missing ad-hoc code signature")
        if info["dylibs"] != ["/usr/lib/libSystem.B.dylib"]:
            raise ValueError(
                f"Bundle audit failed: macos-bin/{name} links prohibited dylibs: {info['dylibs']}"
            )
        out = subprocess.check_output(
            [str(objdump), "--macho", "--dylibs-used", str(mpath)],
            text=True,
            env={**os.environ, "LC_ALL": "C"},
        )
        used = [
            line.strip().split(" (", 1)[0]
            for line in out.splitlines()[1:]
            if line.strip()
        ]
        if used != ["/usr/lib/libSystem.B.dylib"]:
            raise ValueError(
                f"Bundle audit failed: llvm-objdump reported unexpected dylibs for {name}: {used}"
            )
        checked_machos[name] = info["dylibs"]

    return {
        "local_only": False,
        "files_audited": len(all_files),
        "cpio_members_audited": len(cpio_members),
        "drivers_ext4_members_audited": len(ext4_members),
        "macos_binaries": checked_machos,
    }


def write_deterministic_tar_xz(source_dir: Path, archive_path: Path) -> str:
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    root_name = source_dir.name
    rel_files = sorted(
        p.relative_to(source_dir)
        for p in source_dir.rglob("*")
        if not p.is_dir()
    )
    rel_dirs = sorted(
        p.relative_to(source_dir)
        for p in source_dir.rglob("*")
        if p.is_dir()
    )

    tmp_archive = archive_path.with_suffix(f".tmp.{os.getpid()}.tar.xz")
    try:
        with lzma.open(tmp_archive, "wb", preset=3) as xz_stream:
            with tarfile.open(fileobj=xz_stream, mode="w|") as tf:
                top_ti = tarfile.TarInfo(root_name)
                top_ti.type = tarfile.DIRTYPE
                top_ti.mode = 0o755
                top_ti.uid = top_ti.gid = 0
                top_ti.uname = top_ti.gname = "root"
                top_ti.mtime = 0
                tf.addfile(top_ti)

                for drel in rel_dirs:
                    ti = tarfile.TarInfo(f"{root_name}/{drel.as_posix()}")
                    ti.type = tarfile.DIRTYPE
                    ti.mode = 0o755
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = "root"
                    ti.mtime = 0
                    tf.addfile(ti)

                for frel in rel_files:
                    full = source_dir / frel
                    st = full.stat()
                    ti = tarfile.TarInfo(f"{root_name}/{frel.as_posix()}")
                    ti.type = tarfile.REGTYPE
                    ti.size = st.st_size
                    ti.mode = 0o755 if (st.st_mode & 0o111) else 0o644
                    ti.uid = ti.gid = 0
                    ti.uname = ti.gname = "root"
                    ti.mtime = 0
                    with full.open("rb") as src_f:
                        tf.addfile(ti, src_f)
        tmp_archive.replace(archive_path)
    finally:
        tmp_archive.unlink(missing_ok=True)
    return sha256_file(archive_path)


def build_bundle(args: argparse.Namespace) -> dict:
    output_dir = args.output_dir.resolve()
    if output_dir.exists():
        if not args.overwrite:
            raise FileExistsError(f"Output directory already exists: {output_dir} (pass --overwrite to replace)")
        shutil.rmtree(output_dir)
    output_dir.parent.mkdir(parents=True, exist_ok=True)

    cache_dir = args.macos_tools_cache.resolve()
    macos_bin_src, e2_src = build_macos_tools(cache_dir, offline=args.offline)
    reims_enabled = not bool(getattr(args, "no_reims", False))
    if not reims_enabled and args.reims_runtime_cpio:
        raise ValueError("Cannot combine --no-reims with --reims-runtime-cpio")

    with tempfile.TemporaryDirectory(dir=output_dir.parent, prefix=".a2251-oss-bundle-") as tmp:
        work = Path(tmp)
        stage = work / output_dir.name
        (stage / "boot").mkdir(parents=True)
        (stage / "drivers").mkdir(parents=True)
        (stage / "macos-bin").mkdir(parents=True)
        (stage / "LICENSES").mkdir(parents=True)

        # 1. Stage try-a2251.sh
        shutil.copy2(TOOLS / "try-a2251.sh", stage / "try-a2251.sh")
        (stage / "try-a2251.sh").chmod(0o755)

        # 2. Stage macos-bin/*
        for name in MACOS_BINARIES:
            dst = stage / "macos-bin" / name
            shutil.copy2(macos_bin_src / name, dst)
            dst.chmod(0o755)

        # 3. Stage BOOTX64.EFI
        if args.bootx64_efi:
            shutil.copy2(args.bootx64_efi.resolve(strict=True), stage / "boot/BOOTX64.EFI")
            grub_provenance = "prebuilt GNU GRUB 2 standalone EFI image (--bootx64-efi, GPL-3.0-or-later)"
        else:
            grub_provenance = build_grub_bootx64(stage / "boot/BOOTX64.EFI")
        (stage / "boot/BOOTX64.EFI").chmod(0o644)

        # 4. Stage VMLINUZ.EFI & initramfs-base.cpio + helper/catalog SHA-256 pins
        if getattr(args, "build_kernel", None):
            kb_target = (args.kernel_build or (REPO / "build" / f"kernel-{args.build_kernel}")).resolve()
            subprocess.run([
                str(TOOLS / "build-guest-kernel.sh"),
                str(REPO / "linux"),
                str(kb_target),
                args.build_kernel,
            ], check=True)
            kernel_build = kb_target.resolve(strict=True)
        else:
            kernel_build = args.kernel_build.resolve(strict=True) if args.kernel_build else None
        if args.kernel_image:
            kernel_img = args.kernel_image.resolve(strict=True)
        elif kernel_build:
            kernel_img = (kernel_build / "arch/x86/boot/bzImage").resolve(strict=True)
        else:
            raise ValueError("Provide --build-kernel [release|remote-test], --kernel-build, or --kernel-image")
        shutil.copy2(kernel_img, stage / "boot/VMLINUZ.EFI")
        (stage / "boot/VMLINUZ.EFI").chmod(0o644)

        if args.initramfs_base:
            shutil.copy2(args.initramfs_base.resolve(strict=True), stage / "boot/initramfs-base.cpio")
            if args.skeleton_json:
                skel_meta = json.loads(args.skeleton_json.resolve(strict=True).read_text(encoding="utf-8"))
                native_helper_sha = skel_meta["native_helper_sha256"]
                kc_catalog_sha = skel_meta["kc_catalog_sha256"]
                boot_prof = skel_meta.get("boot_profile")
                if boot_prof not in ("release", "remote-test"):
                    raise ValueError(f"Invalid boot_profile in {args.skeleton_json}: {boot_prof!r}")
                if args.boot_profile and args.boot_profile != boot_prof:
                    raise ValueError(
                        f"--boot-profile {args.boot_profile} conflicts with skeleton boot_profile {boot_prof}"
                    )
            else:
                if not args.native_helper_sha256 or not args.kc_catalog_sha256 or not args.boot_profile:
                    raise ValueError(
                        "--initramfs-base without --skeleton-json requires --boot-profile, "
                        "--native-helper-sha256, and --kc-catalog-sha256"
                    )
                native_helper_sha = args.native_helper_sha256
                kc_catalog_sha = args.kc_catalog_sha256
                boot_prof = args.boot_profile
        else:
            if not kernel_build:
                raise ValueError("Building initramfs-base.cpio requires --kernel-build or --build-kernel")
            skel_out = work / "initrd-skel"
            skel_cmd = [
                sys.executable, str(TOOLS / "build-baremetal-initramfs.py"),
                "--kernel-build", str(kernel_build),
                "--output-dir", str(skel_out),
                "--profile", "25g342-desktop",
                "--skeleton",
                "--kc-catalog",
            ]
            if not reims_enabled:
                skel_cmd.append("--no-native-start")
            subprocess.run(skel_cmd, check=True)
            skel_meta = json.loads((skel_out / "initramfs-skeleton.json").read_text(encoding="utf-8"))
            shutil.copy2(skel_out / "initramfs-base.cpio", stage / "boot/initramfs-base.cpio")
            native_helper_sha = skel_meta["native_helper_sha256"]
            kc_catalog_sha = skel_meta["kc_catalog_sha256"]
            boot_prof = skel_meta["boot_profile"]
            if args.boot_profile and args.boot_profile != boot_prof:
                raise ValueError(
                    f"--boot-profile {args.boot_profile} conflicts with kernel build profile {boot_prof}"
                )
        (stage / "boot/initramfs-base.cpio").chmod(0o644)

        # 5. Stage GRUB.CFG.in
        (stage / "boot/GRUB.CFG.in").write_text(
            render_grub_cfg_template(
                native_helper_sha,
                kc_catalog_sha,
                boot_profile=boot_prof,
                reims_enabled=reims_enabled,
            ),
            encoding="utf-8",
        )

        # 6. Stage Drivers-base.ext4 & firmware-provenance.json (strictly local_only=false)
        fw_notices_dir: Path | None = None
        if args.drivers_base:
            if not args.firmware_provenance:
                raise ValueError("--drivers-base requires --firmware-provenance <provenance.json>")
            shutil.copy2(args.drivers_base.resolve(strict=True), stage / "drivers/Drivers-base.ext4")
            shutil.copy2(args.firmware_provenance.resolve(strict=True), stage / "firmware-provenance.json")
            if args.firmware_licenses:
                fw_notices_dir = args.firmware_licenses.resolve(strict=True)
        else:
            if not kernel_build:
                raise ValueError("Building Drivers-base.ext4 requires --kernel-build or --build-kernel")
            oss_fw_stage = work / "oss-firmware"
            fw_cmd = [
                sys.executable, str(TOOLS / "prepare-driver-firmware.py"),
                str(oss_fw_stage),
                "--cache", str(args.firmware_cache.resolve()),
            ]
            if args.offline:
                fw_cmd.append("--offline")
            subprocess.run(fw_cmd, check=True)
            shutil.copy2(oss_fw_stage / "provenance.json", stage / "firmware-provenance.json")
            fw_notices_dir = oss_fw_stage / "licenses"

            drv_out = work / "driver-build"
            drv_cmd = [
                sys.executable, str(TOOLS / "build-driver-layer.py"),
                "--kernel-build", str(kernel_build),
                "--output-dir", str(drv_out),
                "--firmware-dir", str(oss_fw_stage / "firmware"),
                "--unsealed-output", str(stage / "drivers/Drivers-base.ext4"),
                "--unsealed-only",
                "--extra-free-mib", str(args.extra_free_mib),
            ]
            reims_cpio: Path | None = None
            if reims_enabled:
                if args.reims_runtime_cpio:
                    reims_cpio = args.reims_runtime_cpio.resolve(strict=True)
                else:
                    reims_cpio = ensure_reims_runtime_cpio(
                        work,
                        icds=args.reims_icds,
                        gen_init_cpio=kernel_build / "usr/gen_init_cpio",
                        force_build=bool(getattr(args, "build_reims", False)),
                        allow_dirty=bool(getattr(args, "allow_dirty_reims", False)),
                    )
            if reims_cpio:
                drv_cmd.extend(["--reims-runtime-cpio", str(reims_cpio)])
            if args.kmod_include:
                drv_cmd.extend(["--kmod-include", str(args.kmod_include.resolve(strict=True))])
            subprocess.run(drv_cmd, check=True)
        (stage / "drivers/Drivers-base.ext4").chmod(0o644)

        # 7. Stage LICENSES & GPLv2 / GPLv3 / LGPLv3 / e2fsprogs / Debian firmware provenance notices
        shutil.copy2(REPO / "LICENSE", stage / "LICENSES/GPL-2.0.txt")
        shutil.copy2(REPO / "NOTICE", stage / "LICENSES/NOTICE.txt")
        gpl3_src = (REPO / "metal2vulkan/LICENSE-GPL-3.0").resolve(strict=True)
        shutil.copy2(gpl3_src, stage / "LICENSES/GPL-3.0.txt")

        e2_notice = e2_src / "NOTICE"
        if not e2_notice.is_file():
            raise FileNotFoundError(f"Missing upstream e2fsprogs NOTICE in {e2_src}")
        shutil.copy2(e2_notice, stage / "LICENSES/e2fsprogs-NOTICE.txt")
        (stage / "LICENSES/e2fsprogs-SOURCE.json").write_text(
            json.dumps({
                "package": "e2fsprogs",
                "version": E2FSPROGS_VERSION,
                "license": "GPL-2.0 AND LGPL-2.0 AND BSD-3-Clause AND MIT (see e2fsprogs-NOTICE.txt)",
                "tarball": E2FSPROGS_TARBALL,
                "tarball_bytes": E2FSPROGS_BYTES,
                "tarball_sha256": E2FSPROGS_SHA256,
                "upstream_urls": list(E2FSPROGS_URLS),
                "target": "x86_64-apple-macos11.0",
                "configure_flags": [
                    "--host=x86_64-apple-darwin20",
                    "--disable-nls",
                    "--disable-elf-shlibs",
                    "--disable-bsd-shlibs",
                    "--enable-libuuid",
                    "--enable-libblkid",
                ],
                "linked_dylibs": ["/usr/lib/libSystem.B.dylib"],
            }, indent=2) + "\n",
            encoding="utf-8",
        )
        (stage / "LICENSES/grub2-NOTICE.txt").write_text(
            f"BOOTX64.EFI provenance: {grub_provenance}\n"
            "Embedded early configuration: kernel/grub-early.cfg (GPL-2.0-or-later).\n"
            "License text: LICENSES/GPL-3.0.txt (and host package copyright + exact source package version in "
            "LICENSES/host-packages/SOURCE-PACKAGES.json).\n"
            "Upstream source: https://www.gnu.org/software/grub/\n",
            encoding="utf-8",
        )
        if reims_enabled:
            reims_lic_dst = stage / "LICENSES/reims-vgpu/LICENSES"
            reims_lic_dst.mkdir(parents=True, exist_ok=True)
            shutil.copy2((REPO / "reims-vgpu/LICENSE").resolve(strict=True),
                         stage / "LICENSES/reims-vgpu/LICENSE")
            for rname in ("GPL-2.0-or-later.txt", "LGPL-3.0-or-later.txt", "GPL-3.0-or-later.txt"):
                shutil.copy2((REPO / "reims-vgpu/LICENSES" / rname).resolve(strict=True),
                             reims_lic_dst / rname)

            m2v_lic_dst = stage / "LICENSES/metal2vulkan"
            m2v_lic_dst.mkdir(parents=True, exist_ok=True)
            for mname in ("LICENSE", "LICENSE-GPL-2.0", "LICENSE-LGPL-3.0", "LICENSE-GPL-3.0"):
                shutil.copy2((REPO / "metal2vulkan" / mname).resolve(strict=True),
                             m2v_lic_dst / mname)
        if fw_notices_dir and fw_notices_dir.is_dir():
            shutil.copytree(fw_notices_dir, stage / "LICENSES/debian-firmware")
        else:
            extract_ext4_firmware_licenses(
                stage / "drivers/Drivers-base.ext4",
                stage / "LICENSES/debian-firmware",
            )
        stage_host_package_licenses(
            stage,
            used_grub_host=not bool(args.bootx64_efi),
            explicit_dir=getattr(args, "host_package_licenses", None),
        )

        # 8. Write manifest.json & SHA256SUMS
        artifacts_inventory = {}
        for p in sorted(stage.rglob("*")):
            if p.is_file():
                rel = p.relative_to(stage).as_posix()
                artifacts_inventory[rel] = {
                    "bytes": p.stat().st_size,
                    "sha256": sha256_file(p),
                }

        manifest = {
            "schema": 1,
            "name": "cambium-a2251-try-oss",
            "local_only": False,
            "target": {
                "model": "MacBookPro16,2",
                "board_id": "Mac-5F9802EFE386AA28",
                "bridge_model": "J214kAP",
                "macos_build": "25G342",
            },
            "boot_profile": boot_prof,
            "reims_enabled": reims_enabled,
            "native_helper_sha256": native_helper_sha,
            "kc_catalog_sha256": kc_catalog_sha,
            "artifacts": artifacts_inventory,
        }
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

        sums_lines: list[str] = []
        for p in sorted(stage.rglob("*")):
            if p.is_file() and p.name != "SHA256SUMS":
                rel = p.relative_to(stage).as_posix()
                sums_lines.append(f"{sha256_file(p)}  {rel}")
        (stage / "SHA256SUMS").write_text("\n".join(sums_lines) + "\n", encoding="utf-8")

        # 9. Automated redistributability & Mach-O audit BEFORE publishing!
        audit_report = audit_oss_bundle(stage, reims_enabled=reims_enabled)
        stage.rename(output_dir)

    archive_sha = None
    archive_out = None
    if not args.no_archive:
        archive_out = (args.archive or output_dir.with_name(output_dir.name + ".tar.xz")).resolve()
        archive_sha = write_deterministic_tar_xz(output_dir, archive_out)

    return {
        "bundle_dir": str(output_dir),
        "archive": str(archive_out) if archive_out else None,
        "archive_sha256": archive_sha,
        "manifest_sha256": sha256_file(output_dir / "manifest.json"),
        "audit": audit_report,
    }


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output-dir", type=Path, required=True,
                   help="output directory for the OSS bundle")
    p.add_argument("--archive", type=Path,
                   help="output .tar.xz path (default: <output-dir>.tar.xz)")
    p.add_argument("--no-archive", action="store_true",
                   help="skip creating the .tar.xz archive")
    p.add_argument("--overwrite", action="store_true",
                   help="replace --output-dir if it already exists")
    p.add_argument("--build-kernel", nargs="?", const="release", choices=("release", "remote-test"),
                   help="automatically compile linux submodule before bundling (default profile: release)")
    p.add_argument("--boot-profile", choices=("release", "remote-test"),
                   help="explicit boot profile when using --initramfs-base without --skeleton-json")
    p.add_argument("--kernel-build", type=Path,
                   help="built kernel output directory (e.g. build/kernel-release)")
    p.add_argument("--kernel-image", type=Path,
                   help="explicit bzImage path when not using --kernel-build")
    p.add_argument("--reims-runtime-cpio", type=Path,
                   help="prebuilt Reims Dual-ABI Metal->Vulkan runtime cpio for Drivers-base.ext4")
    p.add_argument("--no-reims", action="store_true",
                   help="build a software-display KMS-only bundle without Reims Metal/Vulkan runtime")
    p.add_argument("--build-reims", action="store_true",
                   help="force rebuilding Reims Rust unixlib and Mach-O GPUBundle before staging")
    p.add_argument("--allow-dirty-reims", action="store_true",
                   help="allow uncommitted changes in reims-vgpu / metal2vulkan during local dev builds")
    p.add_argument("--stage-reims", action="store_true", help=argparse.SUPPRESS)
    p.add_argument("--reims-icds", default="intel",
                   help="host Vulkan ICD set packaged for Reims (default: intel)")
    p.add_argument("--kmod-include", type=Path,
                   help="optional directory containing libkmod.h")
    p.add_argument("--extra-free-mib", type=int, default=64,
                   help="free space reserved in Drivers-base.ext4 for on-Mac Wi-Fi firmware (default: 64)")
    p.add_argument("--firmware-cache", type=Path, default=REPO / "build/layered/packages",
                   help="Debian redistributable firmware .deb cache")
    p.add_argument("--macos-tools-cache", type=Path, default=REPO / "build/a2251-macos-tools",
                   help="cache directory for cross-compiled macOS x86_64 e2fsprogs & helpers")
    p.add_argument("--bootx64-efi", type=Path,
                   help="optional prebuilt GRUB BOOTX64.EFI")
    p.add_argument("--initramfs-base", type=Path,
                   help="optional prebuilt uncompressed initramfs-base.cpio")
    p.add_argument("--skeleton-json", type=Path,
                   help="initramfs-skeleton.json companion for --initramfs-base")
    p.add_argument("--native-helper-sha256",
                   help="explicit macho-platform-helper SHA-256 when --skeleton-json is omitted")
    p.add_argument("--kc-catalog-sha256",
                   help="explicit macho-kext-catalog.plist SHA-256 when --skeleton-json is omitted")
    p.add_argument("--drivers-base", type=Path,
                   help="optional prebuilt unsealed Drivers-base.ext4")
    p.add_argument("--firmware-provenance", type=Path,
                   help="provenance.json (local_only=false) companion for --drivers-base")
    p.add_argument("--firmware-licenses", type=Path,
                   help="optional licenses/ directory companion for --drivers-base")
    p.add_argument("--host-package-licenses", type=Path,
                   help="optional pre-collected host-packages/ license directory for non-dpkg hosts")
    p.add_argument("--offline", action="store_true",
                   help="require all source tarballs and .deb caches locally")
    args = p.parse_args()
    result = build_bundle(args)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
