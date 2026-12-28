#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Synthesize a deterministic XNU KPI and compatibility family catalog."""

from __future__ import annotations

import argparse
import base64
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import plistlib
import uuid
from xml.sax.saxutils import escape

CATALOG_NAMESPACE = uuid.UUID("70e22794-b41c-58c8-b701-5dc529f59827")
PACKAGE_TYPE_KEXT = "KEXT"
BUNDLE_SUFFIX = "." + PACKAGE_TYPE_KEXT.lower()

EXT_ROOT = "/System/Library/Extensions"
APPLE_EXT_ROOT = "/Library/Apple/System/Library/Extensions"
SYS_ROOT = f"{EXT_ROOT}/System{BUNDLE_SUFFIX}"
PLUGINS = f"{SYS_ROOT}/PlugIns"

KPI_LIBRARIES: dict[str, str] = {
    "com.apple.kpi.bsd": "25.5.0",
    "com.apple.kpi.iokit": "25.5.0",
    "com.apple.kpi.libkern": "25.5.0",
}

STORAGE_KPI_LIBRARIES: dict[str, str] = {
    **KPI_LIBRARIES,
    "com.apple.iokit.IOStorageFamily": "2.1",
}


@dataclass(frozen=True)
class MemberSpec:
    bundle_id: str
    bundle_name: str
    bundle_version: str
    bundle_path: str
    bundle_required: str
    allow_user_load: bool
    compatible_version: str | None = None
    executable_path: str | None = None
    libraries: dict[str, str] | None = None


PRIMARY_SPECS: tuple[MemberSpec, ...] = (
    MemberSpec(
        bundle_id="com.apple.kernel",
        bundle_name="System Resource Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="25.5.0",
        bundle_path=SYS_ROOT,
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.bsd",
        bundle_name="BSD Kernel Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="8.0.0b1",
        bundle_path=f"{PLUGINS}/BSDKernel{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/BSDKernel{BUNDLE_SUFFIX}/BSDKernel",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.dsep",
        bundle_name="MAC Framework Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="8.0.0b1",
        bundle_path=f"{PLUGINS}/MACFramework{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/MACFramework{BUNDLE_SUFFIX}/MACFramework",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.iokit",
        bundle_name="I/O Kit Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="7.0",
        bundle_path=f"{PLUGINS}/IOKit{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/IOKit{BUNDLE_SUFFIX}/IOKit",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.libkern",
        bundle_name="Libkern Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="8.0.0d0",
        bundle_path=f"{PLUGINS}/Libkern{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/Libkern{BUNDLE_SUFFIX}/Libkern",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.mach",
        bundle_name="Mach Kernel Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="8.0.0d0",
        bundle_path=f"{PLUGINS}/Mach{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/Mach{BUNDLE_SUFFIX}/Mach",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.private",
        bundle_name="Private Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="8.0.0b1",
        bundle_path=f"{PLUGINS}/Private{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/Private{BUNDLE_SUFFIX}/Private",
        bundle_required="Root",
        allow_user_load=False,
    ),
    MemberSpec(
        bundle_id="com.apple.kpi.unsupported",
        bundle_name="Unsupported Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="8.0.0b1",
        bundle_path=f"{PLUGINS}/Unsupported{BUNDLE_SUFFIX}",
        executable_path=f"{PLUGINS}/Unsupported{BUNDLE_SUFFIX}/Unsupported",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.driver.AppleNMI",
        bundle_name="AppleNMI Pseudoextension",
        bundle_version="25.5.0",
        bundle_path=f"{PLUGINS}/AppleNMI{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=False,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.ApplePlatformFamily",
        bundle_name="Apple Platform Family Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="1.0",
        bundle_path=f"{PLUGINS}/ApplePlatformFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IONVRAMFamily",
        bundle_name="NVRAM Family Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="1.1",
        bundle_path=f"{PLUGINS}/IONVRAMFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOSystemManagementFamily",
        bundle_name="System Management Pseudoextension",
        bundle_version="25.5.0",
        compatible_version="1.0.0b1",
        bundle_path=f"{PLUGINS}/IOSystemManagement{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=True,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOStorageFamily",
        bundle_name="IOStorageFamily",
        bundle_version="2.1",
        compatible_version="2.1",
        bundle_path=f"{EXT_ROOT}/IOStorageFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOPCIFamily",
        bundle_name="IOPCIFamily",
        bundle_version="2.9",
        compatible_version="2.9",
        bundle_path=f"{EXT_ROOT}/IOPCIFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=False,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOACPIFamily",
        bundle_name="IOACPIFamily",
        bundle_version="1.4",
        compatible_version="1.0.0d1",
        bundle_path=f"{EXT_ROOT}/IOACPIFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=False,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.driver.AppleACPIPlatform",
        bundle_name="AppleACPIPlatform",
        bundle_version="6.1",
        compatible_version="1.5",
        bundle_path=f"{EXT_ROOT}/AppleACPIPlatform{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=False,
        libraries={**KPI_LIBRARIES, "com.apple.iokit.IOACPIFamily": "1.0.0d1", "com.apple.iokit.IOPCIFamily": "2.9"},
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOSCSIArchitectureModelFamily",
        bundle_name="IOSCSIArchitectureModelFamily",
        bundle_version="4.8",
        compatible_version="1.0.0",
        bundle_path=f"{EXT_ROOT}/IOSCSIArchitectureModelFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOUSBHostFamily",
        bundle_name="IOUSBHostFamily",
        bundle_version="1.2",
        compatible_version="1.2",
        bundle_path=f"{EXT_ROOT}/IOUSBHostFamily{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOHIDFamily",
        bundle_name="IOHIDFamily",
        bundle_version="2.0.0",
        compatible_version="2.0.0",
        bundle_path=f"{EXT_ROOT}/IOHIDFamily{BUNDLE_SUFFIX}",
        bundle_required="Console",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.filesystems.apfs",
        bundle_name="apfs",
        bundle_version="25.5.0",
        bundle_path=f"{EXT_ROOT}/apfs{BUNDLE_SUFFIX}",
        bundle_required="Root",
        allow_user_load=False,
        libraries=KPI_LIBRARIES,
    ),
)

SYSTEM_SPECS: tuple[MemberSpec, ...] = (
    MemberSpec(
        bundle_id="com.apple.iokit.IOCDStorageFamily",
        bundle_name="IOCDStorageFamily",
        bundle_version="1.8",
        compatible_version="1.5",
        bundle_path=f"{EXT_ROOT}/IOCDStorageFamily{BUNDLE_SUFFIX}",
        bundle_required="Local-Root",
        allow_user_load=True,
        libraries=STORAGE_KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IODVDStorageFamily",
        bundle_name="IODVDStorageFamily",
        bundle_version="1.8",
        compatible_version="1.5",
        bundle_path=f"{EXT_ROOT}/IODVDStorageFamily{BUNDLE_SUFFIX}",
        bundle_required="Local-Root",
        allow_user_load=True,
        libraries=STORAGE_KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOBDStorageFamily",
        bundle_name="IOBDStorageFamily",
        bundle_version="1.8",
        compatible_version="1.5",
        bundle_path=f"{EXT_ROOT}/IOBDStorageFamily{BUNDLE_SUFFIX}",
        bundle_required="Local-Root",
        allow_user_load=True,
        libraries=STORAGE_KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOSurface",
        bundle_name="IOSurface",
        bundle_version="372.0.0",
        compatible_version="1.0.0",
        bundle_path=f"{EXT_ROOT}/IOSurface{BUNDLE_SUFFIX}",
        bundle_required="Console",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOGraphicsFamily",
        bundle_name="IOGraphicsFamily",
        bundle_version="598.0.0",
        compatible_version="2.0",
        bundle_path=f"{EXT_ROOT}/IOGraphicsFamily{BUNDLE_SUFFIX}",
        bundle_required="Console",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IONetworkingFamily",
        bundle_name="IONetworkingFamily",
        bundle_version="3.4",
        compatible_version="3.4",
        bundle_path=f"{EXT_ROOT}/IONetworkingFamily{BUNDLE_SUFFIX}",
        bundle_required="Network-Root",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.iokit.IOAudioFamily",
        bundle_name="IOAudioFamily",
        bundle_version="540.0.0",
        compatible_version="1.8",
        bundle_path=f"{EXT_ROOT}/IOAudioFamily{BUNDLE_SUFFIX}",
        bundle_required="Safe Boot",
        allow_user_load=True,
        libraries=KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.driver.DiskImages",
        bundle_name="DiskImages",
        bundle_version="493.0.0",
        compatible_version="1.0.0",
        bundle_path=f"{EXT_ROOT}/DiskImages{BUNDLE_SUFFIX}",
        bundle_required="Safe Boot",
        allow_user_load=True,
        libraries=STORAGE_KPI_LIBRARIES,
    ),
    MemberSpec(
        bundle_id="com.apple.driver.KextExcludeList",
        bundle_name="AppleKextExcludeList",
        bundle_version="25.5.0",
        bundle_path=f"{APPLE_EXT_ROOT}/AppleKextExcludeList{BUNDLE_SUFFIX}",
        bundle_required="Safe Boot",
        allow_user_load=False,
    ),
)


def synthesize_info_plist_digest(spec: MemberSpec) -> bytes:
    canonical_info = {
        "CFBundleIdentifier": spec.bundle_id,
        "CFBundleName": spec.bundle_name,
        "CFBundlePackageType": PACKAGE_TYPE_KEXT,
        "CFBundleVersion": spec.bundle_version,
    }
    canonical_bytes = plistlib.dumps(canonical_info, fmt=plistlib.FMT_XML, sort_keys=True)
    return hashlib.sha256(canonical_bytes).digest()


def build_member_dict(spec: MemberSpec, collection_type: str) -> dict[str, object]:
    bundle_uuid = uuid.uuid5(CATALOG_NAMESPACE, f"bundle-uuid:{spec.bundle_id}").bytes
    if not any(bundle_uuid):
        raise ValueError(f"derived zero UUID for {spec.bundle_id}")

    entry: dict[str, object] = {
        "CFBundleIdentifier": spec.bundle_id,
        "CFBundleName": spec.bundle_name,
        "CFBundlePackageType": PACKAGE_TYPE_KEXT,
        "CFBundleVersion": spec.bundle_version,
        "OSBundleAllowUserLoad": spec.allow_user_load,
        "OSBundlePath": spec.bundle_path,
        "OSBundleRequired": spec.bundle_required,
        "OSBundleUUID": bundle_uuid,
        "_BundleCollectionType": collection_type,
        "_InfoPlistDigest": synthesize_info_plist_digest(spec),
    }
    if spec.compatible_version is not None:
        entry["OSBundleCompatibleVersion"] = spec.compatible_version
    if spec.executable_path is not None:
        entry["OSBundleExecutablePath"] = spec.executable_path
    if spec.libraries is not None:
        entry["OSBundleLibraries"] = dict(sorted(spec.libraries.items()))
    return entry


def build_members(specs: tuple[MemberSpec, ...], collection_type: str) -> dict[str, dict[str, object]]:
    members: dict[str, dict[str, object]] = {}
    for spec in sorted(specs, key=lambda item: item.bundle_id):
        if spec.bundle_id in members:
            raise ValueError(f"duplicate bundle identifier in {collection_type}: {spec.bundle_id}")
        members[spec.bundle_id] = build_member_dict(spec, collection_type)
    return members


def emit_xml_value(value: object, indent: str, lines: list[str]) -> None:
    if isinstance(value, bool):
        lines.append(f"{indent}<{'true' if value else 'false'}/>")
    elif isinstance(value, int):
        lines.append(f"{indent}<integer>{value}</integer>")
    elif isinstance(value, str):
        lines.append(f"{indent}<string>{escape(value)}</string>")
    elif isinstance(value, bytes):
        encoded = base64.b64encode(value).decode("ascii")
        lines.append(f"{indent}<data>{encoded}</data>")
    elif isinstance(value, list):
        if not value:
            lines.append(f"{indent}<array/>")
            return
        lines.append(f"{indent}<array>")
        child_indent = indent + "\t"
        for item in value:
            emit_xml_value(item, child_indent, lines)
        lines.append(f"{indent}</array>")
    elif isinstance(value, dict):
        if not value:
            lines.append(f"{indent}<dict/>")
            return
        lines.append(f"{indent}<dict>")
        child_indent = indent + "\t"
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError(f"plist dictionary key must be str, got {type(key)!r}")
            lines.append(f"{child_indent}<key>{escape(key)}</key>")
            emit_xml_value(item, child_indent, lines)
        lines.append(f"{indent}</dict>")
    else:
        raise TypeError(f"unsupported plist value type: {type(value)!r}")


def render_plist_xml(root: dict[str, object]) -> bytes:
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        '"http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
    ]
    emit_xml_value(root, "", lines)
    lines.append("</plist>")
    return ("\n".join(lines) + "\n").encode("utf-8")


def synthesize_catalog() -> tuple[bytes, dict[str, object]]:
    primary_uuid = uuid.uuid5(CATALOG_NAMESPACE, "collection:Primary")
    system_uuid = uuid.uuid5(CATALOG_NAMESPACE, "collection:System")
    if primary_uuid == system_uuid or not any(primary_uuid.bytes) or not any(system_uuid.bytes):
        raise ValueError("invalid collection UUID derivation")

    primary_members = build_members(PRIMARY_SPECS, "Primary")
    system_members = build_members(SYSTEM_SPECS, "System")
    overlap = set(primary_members) & set(system_members)
    if overlap:
        raise ValueError(f"overlapping Primary and System identifiers: {sorted(overlap)}")

    primary_sorted = {
        bundle_id: dict(sorted(fields.items()))
        for bundle_id, fields in sorted(primary_members.items())
    }
    system_sorted = {
        bundle_id: dict(sorted(fields.items()))
        for bundle_id, fields in sorted(system_members.items())
    }

    catalog_root: dict[str, object] = {
        "FormatVersion": 1,
        "Collections": [
            {
                "Type": "Primary",
                "UUID": primary_uuid.bytes,
                "Members": primary_sorted,
            },
            {
                "Type": "System",
                "UUID": system_uuid.bytes,
                "BootUUID": primary_uuid.bytes,
                "Members": system_sorted,
            },
        ],
    }

    xml_bytes = render_plist_xml(catalog_root)
    parsed = plistlib.loads(xml_bytes)
    if parsed != catalog_root:
        raise AssertionError("serialized XML plist round-trip mismatch")

    catalog_sha256 = hashlib.sha256(xml_bytes).hexdigest()
    receipt: dict[str, object] = {
        "format_version": 1,
        "catalog_sha256": catalog_sha256,
        "bytes": len(xml_bytes),
        "primary_count": len(primary_sorted),
        "system_count": len(system_sorted),
        "auxiliary_count": 0,
        "primary_uuid": str(primary_uuid),
        "system_uuid": str(system_uuid),
        "provenance": (
            "Deterministic synthetic XNU pseudo-bundle and compatibility "
            "driver metadata catalog; zero image or collection reads."
        ),
        "execution_state": "none; metadata only",
    }
    return xml_bytes, receipt


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "output_plist",
        type=Path,
        help="Destination path for the synthesized UTF-8 XML property list.",
    )
    parser.add_argument(
        "--receipt",
        type=Path,
        help="Optional destination path for the JSON receipt.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    xml_bytes, receipt = synthesize_catalog()

    args.output_plist.parent.mkdir(parents=True, exist_ok=True)
    args.output_plist.write_bytes(xml_bytes)

    if args.receipt is not None:
        args.receipt.parent.mkdir(parents=True, exist_ok=True)
        args.receipt.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    print(
        f"synthetic-kext-catalog: primary={receipt['primary_count']} "
        f"system={receipt['system_count']} bytes={receipt['bytes']} "
        f"sha256={receipt['catalog_sha256']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
