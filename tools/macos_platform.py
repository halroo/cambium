# SPDX-License-Identifier: MIT
"""Pinned platform inputs for bare-metal image builders."""

import argparse
import hashlib
import os
from pathlib import Path

TRUST_CACHE_SPECS = {
    "25f71-desktop": [
        ("platform", "094-56453-087.dmg.aea.x86.trustcache", "macho-platform.trustcache",
         363865, "b1878affaf4a990e937fd9829367771b15524418506a0be64fbfce4ff4d1a5bb"),
        ("cryptex_system", "094-56170-093.dmg.trustcache", "macho-cryptex-system.trustcache",
         4703, "2b9237b9af6b5ab054138189805075843f5d4c92f18e2d59547a3cb20601654e"),
        ("cryptex_app", "094-56385-096.dmg.trustcache", "macho-cryptex-app.trustcache",
         2039, "62fe1bc46fd71ce003b17040425cdeb491c6ab7a3ca7bf273d4979040808a803"),
    ],
    "25g342-desktop": [
        ("platform", "141-67932-041.dmg.aea.x86.trustcache", "macho-platform.trustcache",
         364105, "da1a3b5064eb48a2610126609240cc435d36029d5ea4674b6aa5192df107a687"),
        ("cryptex_system", "141-67801-042.dmg.trustcache", "macho-cryptex-system.trustcache",
         3719, "93fe9e9381a497b0ac5f0af654a1db83a373f55e19263b7d26499f2081e94da3"),
        ("cryptex_app", "141-67924-042.dmg.trustcache", "macho-cryptex-app.trustcache",
         1415, "6a6e3e02ed46e98e77af4d453e7c83495afe891eaba1204392d6f83b0c5affc7"),
    ],
    "recovery": [
        ("recovery", "BaseSystem.dmg.x86.trustcache", "macho-recovery.trustcache",
         48095, "1ef49efd2f107ee81b1cdd052f81e08d9debaec05f6923b8cc13af0392308bb3"),
    ],
}

TRUST_CACHE_ALTERNATES = {
    ("25g342-desktop", "platform"): (
        ("OSLaunchPolicyData", 364105,
         "3a4626d8442dacf3cc9db0f95c6638fbe135ce8e0497fae323e327ef32a1c61d"),
    ),
    ("25g342-desktop", "cryptex_system"): (
        ("os.dmg.trustcache", 3719,
         "93fe9e9381a497b0ac5f0af654a1db83a373f55e19263b7d26499f2081e94da3"),
    ),
    ("25g342-desktop", "cryptex_app"): (
        ("app.dmg.trustcache", 1415,
         "6a6e3e02ed46e98e77af4d453e7c83495afe891eaba1204392d6f83b0c5affc7"),
    ),
}

DESKTOP_PROFILES = tuple(name for name in TRUST_CACHE_SPECS if name.endswith("-desktop"))
DESKTOP_INPUTS = {
    "platform": ("MACOS_TRUST_CACHE", "Intel static"),
    "cryptex_system": ("MACOS_CRYPTEX_SYSTEM_TRUST_CACHE", "Cryptex System"),
    "cryptex_app": ("MACOS_CRYPTEX_APP_TRUST_CACHE", "Cryptex App"),
}


def canonical_profile(name):
    if name == "desktop":  # Historical bare-metal manifests.
        return "25f71-desktop"
    if name not in TRUST_CACHE_SPECS:
        raise ValueError(f"unknown platform profile {name!r}")
    return name


def accepted_trust_caches(profile, key):
    """Return accepted (size, sha256) pairs for a profile trust-cache slot."""
    profile = canonical_profile(profile)
    allowed = set()
    for slot_key, _, _, size, sha in TRUST_CACHE_SPECS[profile]:
        if slot_key == key:
            allowed.add((size, sha))
    for _, alt_size, alt_sha in TRUST_CACHE_ALTERNATES.get((profile, key), ()):
        allowed.add((alt_size, alt_sha))
    return allowed


def stage_caches(profile, directory, work, overrides=None):
    """Pin the bytes that will enter the initramfs, including path overrides."""
    profile = canonical_profile(profile)
    verified = {}
    for key, filename, target, size, sha in TRUST_CACHE_SPECS[profile]:
        alts = TRUST_CACHE_ALTERNATES.get((profile, key), ())
        allowed_pairs = {(size, sha), *((alt_size, alt_sha) for _, alt_size, alt_sha in alts)}
        allowed_sizes = {pair[0] for pair in allowed_pairs}
        override = (overrides or {}).get(key)
        if override:
            candidate = Path(override)
        else:
            candidates = [
                directory / filename,
                *(directory / alt_name for alt_name, _, _ in alts),
                directory / target,
            ]
            candidate = next((p for p in candidates if p.exists()), directory / filename)
        path = candidate.resolve(strict=True)
        if not path.is_file() or path.stat().st_size not in allowed_sizes:
            raise ValueError(f"wrong {profile} trust cache size for {path}")
        data = path.read_bytes()
        actual_sha = hashlib.sha256(data).hexdigest()
        if (len(data), actual_sha) not in allowed_pairs:
            raise ValueError(f"wrong {profile} trust cache digest for {path}")
        (work / target).write_bytes(data)
        verified[key] = {"path": str(path), "sha256": actual_sha}
    return verified


def main():
    parser = argparse.ArgumentParser(description="Verify and stage desktop trust caches for initramfs builders")
    parser.add_argument("profile", choices=DESKTOP_PROFILES)
    parser.add_argument("work", type=Path)
    args = parser.parse_args()
    overrides = {k: os.environ.get(env) for k, (env, _) in DESKTOP_INPUTS.items()}
    if not overrides["platform"]:
        parser.error("set MACOS_TRUST_CACHE to the Intel StaticTrustCache")
    try:
        verified = stage_caches(args.profile, Path(overrides["platform"]).parent, args.work, overrides)
        with (args.work / "caches.sha256").open("w") as hashes, (args.work / "caches.log").open("w") as log:
            for key, item in verified.items():
                path, sha = item["path"], item["sha256"]
                print(f"{sha}  {path}", file=hashes)
                print(f"{DESKTOP_INPUTS[key][1]} trust cache: {path} (SHA-256 {sha})", file=log)
    except (OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")


if __name__ == "__main__":
    main()
