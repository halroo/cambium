# SPDX-License-Identifier: MIT
"""Read optional host defaults as data. Never source shell code or export secrets."""
import argparse
from functools import lru_cache
import os
from pathlib import Path
import shlex
import stat


@lru_cache(maxsize=1)
def settings():
    path = Path.home() / ".config/darwin-dev.env"
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return {}
    result = {}
    with os.fdopen(fd, encoding="utf-8") as f:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077):
            raise PermissionError(f"{path} must be a private file owned by the current user (0600)")
        for lineno, line in enumerate(f, 1):
            words = shlex.split(line, comments=True)
            if not words:
                continue
            if words[0] == "export":
                words.pop(0)
            key, sep, value = words[0].partition("=") if len(words) == 1 else ("", "", "")
            if not sep or not key.startswith("DARWIN_") or not key.isidentifier():
                raise ValueError(f"{path}:{lineno}: expected DARWIN_NAME=value")
            result[key] = value
    return result


def get(key, default=None):
    name = "DARWIN_" + key
    if name in os.environ:
        return os.environ[name]
    return settings().get(name, default)


def path(key, default):
    return Path(get(key, default)).expanduser()


def tool_paths():
    root = path("TOOLS_ROOT", Path.home() / ".cache/darwin-reims-bundle-tools")
    return {
        "LLVM": path("LLVM", root / "LLVM-23.1.6-Linux-X64/bin"),
        "SDK": path("SDK", root / "sdk-27.2/sdk/Library/Developer/CommandLineTools/SDKs/MacOSX27.2.sdk"),
        "RCODESIGN": path("RCODESIGN", Path.home() / ".cache/apple-codesign-0.29.0-x86_64-unknown-linux-musl/rcodesign"),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("tool", choices=("LLVM", "SDK", "RCODESIGN"))
    print(tool_paths()[parser.parse_args().tool])
