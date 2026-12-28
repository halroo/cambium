#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Build and ad-hoc sign an x86_64 Reims Metal bundle on Linux."""

import argparse
import hashlib
import lzma
import os
from pathlib import Path
import plistlib
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile


TOOLS = Path(__file__).resolve().parent
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))
import darwin_dev  # noqa: E402
WIRE_HEADER = Path("crates/reims-vgpu-graphics/include/reims_graphics_wire.h")
UNIX_FFI_HEADER = Path("crates/reims-unixlib/include/m2v_unix_ffi.h")
SDK_SHA256 = "1eb5196e069ad6e0abde1d750d967b7ea58f5b97f179dbf07aee2d00ca6c813e"
SDK_DIRECTORY = Path("Library/Developer/CommandLineTools/SDKs/MacOSX27.2.sdk")
BUNDLE = "reims-graphics.bundle"
EXECUTABLE = "reims-graphics"
HELPER = "reims-mtl-compiler"
IOGPU = b"/System/Library/PrivateFrameworks/IOGPU.framework/Versions/A/IOGPU"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha256(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def output(*args):
    return subprocess.check_output(args, text=True, env={**os.environ, "LC_ALL": "C"}).strip()


def check_toolchain(llvm_bin, rcodesign):
    clang, linker, nm = (llvm_bin / name for name in ("clang++", "ld64.lld", "llvm-nm"))
    for command, version in (
        (clang, r"clang version 23\.1\.6\b"),
        (linker, r"LLD 23\.1\.6\b"),
        (nm, r"LLVM version 23\.1\.6\b"),
        (rcodesign, r"apple-codesign 0\.29\.0\b"),
    ):
        reported = output(command, "--version")
        require(re.search(version, reported), f"unexpected version from {command}: {reported}")
    return clang, linker, nm


def unpack_sdk(package, work):
    require(sha256(package) == SDK_SHA256, "unexpected macOS 27.2 SDK package SHA-256")
    subprocess.run(["bsdtar", "-xf", package, "-C", work, "Payload"], check=True)
    sdk_root = work / "sdk"
    sdk_root.mkdir()
    with (work / "Payload").open("rb") as payload:
        require(payload.read(4) == b"pbzx", "expected an Apple pbzx SDK payload")
        chunk_limit, = struct.unpack(">Q", payload.read(8))
        with subprocess.Popen(["bsdtar", "-xf", "-", "-C", sdk_root],
                              stdin=subprocess.PIPE) as archive:
            with archive.stdin as archive_input:
                while header := payload.read(16):
                    uncompressed_size, encoded_size = struct.unpack(">QQ", header)
                    require(0 < encoded_size <= uncompressed_size <= chunk_limit,
                            "invalid pbzx chunk size")
                    chunk = payload.read(encoded_size)
                    require(len(chunk) == encoded_size, "truncated pbzx chunk")
                    if encoded_size != uncompressed_size:
                        chunk = lzma.decompress(chunk)
                    require(len(chunk) == uncompressed_size, "wrong decoded pbzx chunk size")
                    archive_input.write(chunk)
            require(archive.wait() == 0, "could not extract the macOS SDK")
    sdk = sdk_root / SDK_DIRECTORY
    require(sdk.is_dir(), f"missing SDK directory {sdk}")
    return sdk


def freeze_source(checkout, commit, work):
    source = work / "source"
    source.mkdir()
    if commit == "WORKTREE":
        for rel in (Path("guest/bundle"), WIRE_HEADER, UNIX_FFI_HEADER):
            src_path = checkout / rel
            dst_path = source / rel
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            if src_path.is_dir():
                shutil.copytree(src_path, dst_path,
                                ignore=shutil.ignore_patterns("build", "*.o"))
            else:
                shutil.copy2(src_path, dst_path)
        return source
    archive = work / "source.tar"
    subprocess.run(["git", "-C", checkout, "archive", "--output", archive, commit,
                    "guest/bundle", WIRE_HEADER, UNIX_FFI_HEADER], check=True)
    subprocess.run(["bsdtar", "-xf", archive, "-C", source], check=True)
    return source


def compile_bundle(source, sdk, clang, linker, jobs, *, qa_draw_labels=False):
    project = source / "guest/bundle"
    environment = os.environ.copy()
    for variable in ("CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH",
                     "MAKEFLAGS", "MFLAGS", "MAKEFILES"):
        environment.pop(variable, None)
    environment["LC_ALL"] = "C"
    compiler = [str(clang), "--target=x86_64-apple-macos11.0"]
    if qa_draw_labels:
        compiler.append("-DREIMS_QA_DRAW_LABELS=1")
    subprocess.run([
        "make", "-C", project, f"-j{jobs}", "bundle", "ARCH=x86_64",
        f"SDK={os.path.relpath(sdk, project)}",
        f"CXX={shlex.join(compiler)}",
        f"BUNDLE_LDFLAGS={shlex.quote(f'--ld-path={linker}')} -mlinker-version=609 "
        "-Wl,-no_adhoc_codesign",
    ], check=True, env=environment)
    return project / "build" / BUNDLE, project / "build" / HELPER


def package_bundle(source, binary, helper_binary, rcodesign, work):
    wire_header = (source / WIRE_HEADER).read_text()
    wire_version = re.search(r"^#define[ \t]+RGFX_VERSION[ \t]+([0-9]+)[ \t]*$",
                             wire_header, re.MULTILINE)
    require(wire_version, "missing numeric RGFX_VERSION in the frozen wire header")
    bundle = work / BUNDLE
    contents = bundle / "Contents"
    (contents / "MacOS").mkdir(parents=True)
    (contents / "Resources").mkdir()
    info = contents / "Info.plist"
    shutil.copyfile(source / "guest/bundle/Info.plist", info)
    with info.open("rb") as stream:
        properties = plistlib.load(stream)
    require(properties.get("CFBundleExecutable") == EXECUTABLE
            and properties.get("CFBundlePackageType") == "BNDL",
            "Info.plist has the wrong bundle type or executable")
    executable = contents / "MacOS" / EXECUTABLE
    shutil.copyfile(binary, executable)
    executable.chmod(0o755)
    helper = contents / "MacOS" / HELPER
    if helper_binary.is_file():
        shutil.copyfile(helper_binary, helper)
        helper.chmod(0o755)
        subprocess.run([rcodesign, "sign", "-C", "/dev/null", helper], check=True)
    marker = contents / "Resources" / f"wire-version-{wire_version[1]}"
    marker.touch()
    subprocess.run([rcodesign, "sign", "-C", "/dev/null", bundle], check=True)
    for path in bundle.rglob("*"):
        path.chmod(0o755 if path.is_dir() or path in (executable, helper) else 0o644)
    bundle.chmod(0o755)
    return bundle, marker



_CD_HASHES = {1: ("sha1", 20), 2: ("sha256", 32), 3: ("sha256", 20), 4: ("sha384", 48)}


def verify_macho_code_pages(path: Path) -> None:
    """Verify embedded Mach-O LC_CODE_SIGNATURE CodeDirectory page digests."""
    raw = path.read_bytes()
    require(len(raw) >= 32 and raw[:4] == b"\xcf\xfa\xed\xfe", f"{path}: invalid 64-bit Mach-O header")
    commands, cmd_bytes = struct.unpack_from("<II", raw, 16)
    require(32 + cmd_bytes <= len(raw), f"{path}: load commands exceed Mach-O slice")
    pos = 32
    sig_range = None
    for _ in range(commands):
        require(pos + 8 <= 32 + cmd_bytes, f"{path}: truncated load command")
        cmd, cmd_size = struct.unpack_from("<II", raw, pos)
        require(8 <= cmd_size <= 32 + cmd_bytes - pos, f"{path}: invalid load command size")
        if cmd == 0x1D:
            require(cmd_size == 16 and sig_range is None, f"{path}: invalid LC_CODE_SIGNATURE")
            sig_range = struct.unpack_from("<II", raw, pos + 8)
        pos += cmd_size
    require(pos == 32 + cmd_bytes and sig_range is not None, f"{path}: missing code signature")
    offset, size = sig_range
    require(size >= 12 and offset >= pos and offset + size <= len(raw), f"{path}: invalid signature range")
    signature = memoryview(raw)[offset:offset + size]
    code = memoryview(raw)[:offset]
    magic, length, count = struct.unpack_from(">III", signature)
    require(magic == 0xFADE0CC0 and 12 + count * 8 <= length <= size, f"{path}: invalid SuperBlob")
    total_pages = 0
    seen_slots = set()
    for idx in range(count):
        slot, rel = struct.unpack_from(">II", signature, 12 + idx * 8)
        if slot != 0 and not 0x1000 <= slot < 0x1005:
            continue
        require(slot not in seen_slots and 12 + count * 8 <= rel <= length - 44, f"{path}: bad CodeDirectory slot")
        seen_slots.add(slot)
        directory = signature[rel:length]
        cd_magic, cd_size, version, _, hash_offset, _, _, nslots, code_limit = struct.unpack_from(">9I", directory)
        require(cd_magic == 0xFADE0C02 and 44 <= cd_size <= len(directory), f"{path}: bad CodeDirectory bounds")
        hash_size, hash_type, _, page_shift = struct.unpack_from("4B", directory, 36)
        require(hash_type in _CD_HASHES and _CD_HASHES[hash_type][1] == hash_size, f"{path}: unsupported CD hash")
        hash_name, _ = _CD_HASHES[hash_type]
        if version >= 0x20100:
            require(cd_size >= 48 and not struct.unpack_from(">I", directory, 44)[0], f"{path}: unsupported scatter")
        if version >= 0x20300:
            require(cd_size >= 64, f"{path}: truncated 64-bit CodeDirectory")
            code_limit = struct.unpack_from(">Q", directory, 56)[0] or code_limit
        require(0 <= page_shift <= 20 and 0 < code_limit <= len(code), f"{path}: bad code page bounds")
        page_size = 1 << page_shift if page_shift else code_limit
        require((code_limit + page_size - 1) // page_size == nslots and
                44 <= hash_offset <= cd_size and nslots * hash_size <= cd_size - hash_offset,
                f"{path}: CodeDirectory hash table overflow")
        for page in range(nslots):
            begin = page * page_size
            digest = hashlib.new(hash_name, code[begin:min(begin + page_size, code_limit)]).digest()[:hash_size]
            stored = hash_offset + page * hash_size
            if digest != bytes(directory[stored:stored + hash_size]):
                raise ValueError(f"{path}: page hash mismatch at {begin:#x}")
        total_pages += nslots
    require(seen_slots and total_pages > 0, f"{path}: no verified CodeDirectory pages")


def verify_bundle(bundle, marker, nm):
    contents = bundle / "Contents"
    executable = contents / "MacOS" / EXECUTABLE
    verify_macho_code_pages(executable)
    helper = contents / "MacOS" / HELPER
    if helper.is_file():
        verify_macho_code_pages(helper)
    data = executable.read_bytes()
    magic, cpu, _, kind, commands, _, flags, _ = struct.unpack_from("<8I", data)
    require((magic, cpu, kind) == (0xfeedfacf, 0x01000007, 8) and flags & 0x80,
            "expected an x86_64 MH_BUNDLE with a two-level namespace")
    signature = None
    strong_iogpu = False
    build_version = None
    position = 32
    for _ in range(commands):
        command, size = struct.unpack_from("<II", data, position)
        if command == 0xc:  # LC_LOAD_DYLIB, a strong dependency
            name_offset, = struct.unpack_from("<I", data, position + 8)
            name = data[position + name_offset:position + size].split(b"\0", 1)[0]
            strong_iogpu |= name == IOGPU
        if command == 0x1d:  # LC_CODE_SIGNATURE
            signature, = struct.unpack_from("<I", data, position + 8)
        if command == 0x32:  # LC_BUILD_VERSION
            build_version = struct.unpack_from("<III", data, position + 8)
        position += size
    require(build_version == (1, 0x0b0000, 0x1b0200),
            "expected macOS deployment target 11.0 and SDK 27.2")
    require(strong_iogpu, "missing strong IOGPU load command")
    imports = output(nm, "-m", "-u", executable).splitlines()
    for kind in ("CLASS", "METACLASS"):
        expected = f"(undefined) external _OBJC_{kind}_$_IOGPUMetalDevice (from IOGPU)"
        require(any(line.strip() == expected for line in imports), f"missing strong import: {expected}")

    code_resources = contents / "_CodeSignature" / "CodeResources"
    with code_resources.open("rb") as stream:
        resources = plistlib.load(stream)
    sealed = resources["files2"][marker.relative_to(contents).as_posix()]["hash2"]
    require(sealed == hashlib.sha256(marker.read_bytes()).digest(), "wire marker seal mismatch")

    require(signature is not None, "missing embedded code signature")
    count, = struct.unpack_from(">I", data, signature + 8)
    for index in range(count):
        slot, relative = struct.unpack_from(">II", data, signature + 12 + index * 8)
        if slot != 0:  # The primary CodeDirectory.
            continue
        directory = signature + relative
        _, size, _, flags, hash_offset, _, special_slots = struct.unpack_from(">7I", data, directory)
        hash_size, hash_type = struct.unpack_from("2B", data, directory + 36)
        require(flags & 0x2 and (hash_size, hash_type) == (32, 2) and special_slots >= 3,
                "expected an ad-hoc SHA-256 CodeDirectory with bundle special slots")
        for special_slot, file in ((1, contents / "Info.plist"), (3, code_resources)):
            start = directory + hash_offset - special_slot * hash_size
            require(data[start:start + hash_size].hex() == sha256(file),
                    f"CodeDirectory seal mismatch for {file.name}")
        return hashlib.sha256(data[directory:directory + size]).hexdigest()[:40]
    raise ValueError("missing primary CodeDirectory")


def build(checkout, destination, package, sdk_dir, llvm_bin, rcodesign, revision, jobs, *, qa_draw_labels=False):
    checkout = checkout.resolve(strict=True)
    if revision == "WORKTREE":
        commit = "WORKTREE"
        tree = output("git", "-C", checkout, "rev-parse", "HEAD^{tree}") + "+dirty"
    else:
        commit = output("git", "-C", checkout, "rev-parse", "--verify", "--end-of-options",
                        f"{revision}^{{commit}}")
        tree = output("git", "-C", checkout, "rev-parse", f"{commit}^{{tree}}")
    clang, linker, nm = check_toolchain(llvm_bin, rcodesign)
    require(not os.path.lexists(destination), f"staged bundle already exists: {destination}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    print(f"Reims source commit {commit}, tree {tree}", flush=True)
    with tempfile.TemporaryDirectory(prefix=".reims-build-", dir=destination.parent) as path:
        work = Path(path).resolve()
        if sdk_dir is not None:
            sdk = sdk_dir.resolve(strict=True)
            require(sdk.is_dir(), f"missing SDK directory {sdk}")
        else:
            sdk = unpack_sdk(package, work)
        source = freeze_source(checkout, commit, work)
        if qa_draw_labels:
            print("Building a diagnostic bundle with optional draw labels", flush=True)
        binary, helper_binary = compile_bundle(source, sdk, clang, linker, jobs, qa_draw_labels=qa_draw_labels)
        bundle, marker = package_bundle(source, binary, helper_binary, rcodesign, work)
        cdhash = verify_bundle(bundle, marker, nm)
        executable_hash = sha256(bundle / "Contents" / "MacOS" / EXECUTABLE)
        bundle.rename(destination)
    print(f"Executable SHA-256 {executable_hash}, CDHash {cdhash}")
    print(destination)


def main():
    tpaths = darwin_dev.tool_paths()
    default_rcodesign = str(tpaths["RCODESIGN"]) if tpaths["RCODESIGN"].is_file() else "rcodesign"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("checkout", type=Path, help="Reims Git checkout containing the source commit")
    parser.add_argument("output", type=Path, help="staging directory for reims-graphics.bundle")
    parser.add_argument("--sdk-package", type=Path, default=None,
                        help="Apple Command Line Tools 27.2 CLTools_macOSNMOS_SDK.pkg")
    parser.add_argument("--sdk-dir", type=Path, default=None,
                        help="Pre-extracted MacOSX27.2.sdk directory (default: DARWIN_SDK via darwin_dev)")
    parser.add_argument("--llvm-bin", type=Path, default=tpaths["LLVM"],
                        help="LLVM 23.1.6 bin directory (default: DARWIN_LLVM via darwin_dev)")
    parser.add_argument("--rcodesign", default=default_rcodesign,
                        help="rcodesign 0.29.0 executable (default: DARWIN_RCODESIGN or PATH)")
    parser.add_argument("--commit", default="HEAD", help="Reims revision to build (default: the checkout's HEAD)")
    parser.add_argument("--qa-draw-labels", action="store_true",
                        help="compile optional REIMS_QA_DRAW_LABELS diagnostics into a QA bundle")
    parser.add_argument("-j", "--jobs", type=int, default=os.cpu_count() or 1)
    args = parser.parse_args()
    if args.jobs < 1:
        parser.error("--jobs must be positive")
    sdk_dir = args.sdk_dir
    if sdk_dir is None and args.sdk_package is None and tpaths["SDK"].is_dir():
        sdk_dir = tpaths["SDK"]
    if sdk_dir is None and args.sdk_package is None:
        parser.error("either --sdk-package or --sdk-dir is required (or set DARWIN_SDK)")
    try:
        commit = args.commit
        pkg = args.sdk_package.resolve(strict=True) if args.sdk_package is not None else None
        build(args.checkout, args.output / BUNDLE, pkg, sdk_dir,
              args.llvm_bin.resolve(strict=True), args.rcodesign, commit, args.jobs,
              qa_draw_labels=args.qa_draw_labels)
    except (OSError, ValueError, KeyError, lzma.LZMAError, struct.error,
            subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")


if __name__ == "__main__":
    main()
