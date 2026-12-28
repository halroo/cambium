#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Check the Reims and metal2vulkan fork submodules and write the runtime Cargo overrides.

Both GPU sources are project forks tracked as Git submodules (`reims-vgpu`, `metal2vulkan`),
like `linux`. Their upstream repositories are the `upstream` remotes; the manifest records the
upstream commits the forks are based on. Adaptations are ordinary commits on the forks.
"""

import argparse
import json
from pathlib import Path
import subprocess
import tomllib


ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "sources/reims-gpu.json"
RUNTIME_CRATES = ("metal2vulkan", "metal2vulkan-air", "metal2vulkan-runtime")


def git(path, *args):
    return subprocess.run(["git", "--no-optional-locks", "-C", str(path), *args], check=True,
                          stdout=subprocess.PIPE, text=True).stdout.strip()


def describe(path, source, *, allow_dirty):
    """The checkout's commit and tree; it must descend from the recorded source base."""
    if not (path / ".git").exists():
        raise ValueError(f"not a Git checkout (run `git submodule update --init {source['path']}`): {path}")
    base = source.get("snapshot_base", source["upstream_base"])
    if subprocess.run(["git", "--no-optional-locks", "-C", str(path), "merge-base", "--is-ancestor", base, "HEAD"],
                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode:
        raise ValueError(f"{path} does not descend from source base {base}")
    dirty = bool(git(path, "status", "--porcelain", "--untracked-files=no"))
    if dirty and not allow_dirty:
        raise ValueError(f"checkout has uncommitted changes: {path}")
    return {"path": str(path), "commit": git(path, "rev-parse", "HEAD"),
            "tree": git(path, "rev-parse", "HEAD^{tree}"), "dirty": dirty}


def runtime_cargo_config(path, runtime, url):
    """Keep all three workspace crates on the same runtime checkout."""
    entries = [f"[patch.{json.dumps(url.removesuffix('.git'))}]"]
    for name in RUNTIME_CRATES:
        crate = runtime / "crates" / name
        package = tomllib.loads((crate / "Cargo.toml").read_text())["package"]
        if package["name"] != name:
            raise ValueError(f"unexpected runtime crate: {crate}")
        entries.append(f"{name} = {{ path = {json.dumps(str(crate))} }}")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(entries) + "\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reims-directory", type=Path, default=None,
                        help="Reims checkout (default: the reims-vgpu submodule; a worktree of it for A/B builds)")
    parser.add_argument("--runtime-directory", type=Path, default=None,
                        help="metal2vulkan checkout (default: the metal2vulkan submodule)")
    parser.add_argument("--cargo-config", type=Path,
                        help="write the runtime's Cargo path overrides outside both source trees")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="accept uncommitted changes (development builds only)")
    args = parser.parse_args()
    manifest = json.loads(MANIFEST.read_text())
    reims_source, runtime_source = manifest["reims"], manifest["metal2vulkan"]
    reims = (args.reims_directory or ROOT / reims_source["path"]).resolve()
    runtime = (args.runtime_directory or ROOT / runtime_source["path"]).resolve()
    try:
        result = {"reims": describe(reims, reims_source, allow_dirty=args.allow_dirty),
                  "metal2vulkan": describe(runtime, runtime_source, allow_dirty=args.allow_dirty)}
        cargo = tomllib.loads((reims / "Cargo.toml").read_text())
        dependencies = cargo["workspace"]["dependencies"]
        for name in ("metal2vulkan", "metal2vulkan-runtime"):
            if dependencies[name]["rev"] != runtime_source["upstream_base"]:
                raise ValueError(f"Reims dependency pin differs for {name}")
        toolchain = tomllib.loads((reims / "rust-toolchain.toml").read_text())
        if toolchain["toolchain"]["channel"] != manifest["rust_toolchain"]:
            raise ValueError("Reims Rust toolchain differs from integration pin")
        if args.cargo_config:
            config = args.cargo_config.resolve()
            if any(config.is_relative_to(tree) for tree in (reims, runtime)):
                raise ValueError("Cargo config must be outside the source trees")
            runtime_cargo_config(config, runtime, runtime_source["upstream"])
            result["cargo_config"] = str(config)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
