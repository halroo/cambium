# Cambium

[简体中文](README.zh-CN.md) | [A2251 Reproduction Guide](docs/a2251.md)

**Cambium provides a more modern, higher-performance Linux kernel and driver foundation for macOS userspace.**

Instead of running macOS inside a virtual machine or translating binaries through a userspace emulation daemon, Cambium boots an `x86_64` Linux 7.3.5 kernel (`cambium-kernel`) that executes unmodified stock macOS Mach-O binaries, `dyld` shared caches, system daemons (`launchd`, `WindowServer`, `loginwindow`, CoreAudio, CoreWLAN, Safari), and desktop applications directly on bare-metal hardware.

![Cambium running stock macOS 26.7.3 (25G342) and Blender 4.5.18 LTS (EEVEE Next Metal) natively on Linux 7.3.5+ on MacBookPro16,2 (A2251)](docs/assets/a2251-desktop.png)

---

## Measured Bare-Metal Performance (`MacBookPro16,2` / `A2251`)

Same hardware, same unmodified macOS binaries — measured on the same physical `MacBookPro16,2` (`A2251`, Intel Core i7-1068NG7, Iris Plus Graphics G7, AC power, external `1920×1080@60 Hz` display, macOS `26.7.3` / `25G342` userspace, zero thermal throttling):

- **−39.8% idle package power** (`1.17 W` vs `1.95 W`, `98.1%` CPU C6–C10 deep residency, `0 RPM` fan)
- **1.5×–7.8× faster kernel & I/O primitives** (`VFS` reopen `7.81×`, Mach IPC `3.04×`, `kqueue` RPC `2.66×`, SQLite WAL `1.82×`, `posix_spawn` `1.49×`)
- **2.4×–5.0× faster Metal-on-Vulkan GPU workloads** (Blender 4.5 LTS EEVEE Next Metal `5.01×`, indirect command buffers `3.02×`, compute)
- **Desktop & browser workloads matching or exceeding stock XNU** (Safari & Chrome Speedometer 3.1, Apple Clang multi-core builds, 4K60 HEVC `0` jank)

| Category | Workload (unmodified macOS `x86_64` binaries) | Stock XNU (`25G342`) | Cambium (`Linux 7.3.5+`) | Result |
| :--- | :--- | ---: | ---: | :--- |
| **Power** | Desktop idle CPU package power (10 s avg) | `1.950 W` | `1.174 W` | **−39.8% power** (`98.1%` C6–C10) |
| **Process & IPC** | `posix_spawn` latency | `2,120 µs` | `1,422 µs` | **1.49× faster** (−32.9%) |
| **Process & IPC** | Mach IPC inline 64 B round-trip | `1,504 ns` | `495 ns` | **3.04× faster** (−67.1%) |
| **VFS & Database** | VFS file reopen / `kqueue` RPC | `8,291 ns` / `4,055 ns` | `1,062 ns` / `1,524 ns` | **7.81× / 2.66× faster** |
| **VFS & Database** | SQLite WAL OLTP | `16.81 µs/op` | `9.22 µs/op` | **1.82× faster** (−45.1%) |
| **Code Compilation** | Apple Clang 21 (73-TU `-j8` full / incremental) | `5.59 s` / `2.10 s` | `4.98 s` / `1.83 s` | **12%–15% faster**, −7.9% energy |
| **3D & Metal GPU** | Blender 4.5 LTS — EEVEE Next (Metal GPU) | `10.61 s` (`131.3 J`) | `2.12 s` (`69.1 J`) | **5.01× faster**, −47.4% energy |
| **3D & Metal GPU** | Metal gameload (render + compute ICB) | `15.45 FPS` | `46.71 FPS` | **3.02× FPS** |
| **4K60 Media** | 4K60 HEVC playback (60 fps VBlank / peak decode) | `59.97 FPS` (`188.7` peak) | `60.00 FPS` (`317.0` peak) | **0 dropped / 0 jank**, −41% CPU |
| **Web Browsers** | Speedometer 3.1 (Safari 26.6 / Chrome 159) | `18.17` / `20.79` | `18.74` / `21.04` | **+3.1% / +1.2%** over stock XNU |

---

## Architecture

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│          Unmodified Stock macOS 26.7.3 (25G342) Userspace (Mach-O)           │
│   launchd · WindowServer · Safari · Blender · Clang · CoreAudio · CoreWLAN   │
├───────────────────────────────────┬──────────────────────────────────────────┤
│   Darwin BSD / Mach / IOKit ABI   │   Same-Process Dual-ABI Graphics Stack   │
│  Mach Traps & MIG · BSD Syscalls  │   Metal.framework -> reims-graphics      │
│  kqueue · psynch/ulock · sysctl   │          (Mach-O)  ↕  core/unixlib       │
│  dyld Shared Region · FSEvents    │   libm2v_unix.so + metal2vulkan (ELF)    │
│                                   │          ↓ Mesa Vulkan ICD (Intel ANV)   │
├───────────────────────────────────┴──────────────────────────────────────────┤
│                     cambium-kernel (Linux 7.3.5 + darwin/)                   │
│  binfmt_macho & TrustCache · Seatbelt Sandbox LSM · IOSurface DMA-BUF / KMS  │
│  EEVDF Scheduler · MGLRU VM · dm-verity + LoadPin · ext4 (casefold) · apfs   │
│  Apple T2 Hardware Drivers (apple-bce · macsmc · brcmfmac · apple_bl · HDA)  │
└──────────────────────────────────────────────────────────────────────────────┘
```

- **In-Kernel Darwin / Mach-O Personality (`linux/darwin/`)**
  Implements an `x86_64` Mach-O loader (`CONFIG_BINFMT_MACHO`), `dyld` shared region mapping, BSD/Mach system call dispatch, Mach ports/MIG IPC, `pthread` workqueues, `ulock`/`psynch`, `kqueue`, `/dev/fsevents`, and IOKit/IORegistry transport. Darwin's Seatbelt sandbox bytecode engine runs as a Linux Security Module (`CONFIG_SECURITY_DARWIN_SANDBOX`) directly over Linux scheduling (EEVDF), memory management (MGLRU), VFS, and networking.
- **Same-Process Dual-ABI Metal-over-Vulkan Graphics (`cambium-reims-graphics` + `cambium-metal2vulkan`)**
  Loads the Linux ELF runtime (`libm2v_unix.so`) into the Mach-O process alongside `reims-graphics.bundle` via `core/unixlib.c`, translating Apple AIR / `.metallib` shaders to SPIR-V (`metal2vulkan`) and driving Mesa Vulkan (`ANV`) without IPC or VM hops. `IOSurface` buffers share backing pages through `udmabuf` / PRIME DMA-BUF with an in-kernel DRM KMS client (`CONFIG_DRM_CLIENT_MACHO`) handling atomic page-flips, hardware VBlank, and cursor planes.
- **Boot & Volume Integrity**
  Verifies `System`, `Preboot`, and `Drivers` volumes through SHA-256 `dm-verity` Merkle trees, enforces Linux LoadPin (`CONFIG_SECURITY_LOADPIN_VERITY`) on kernel modules and firmware, and checks Mach-O binaries against on-device Apple static and Cryptex TrustCaches (`macho_identity.c`).
- **Zero-Proprietary-Redistribution Coexistence on T2 Hardware**
  Neither the source repositories nor the built bundle contain Apple binaries, `.trustcache` payloads, or proprietary Broadcom Wi-Fi firmware (`local_only: false`). On the target Mac, [`tools/try-a2251.sh`](tools/try-a2251.sh) shrinks APFS online, composes and `dm-verity`-seals the running stock macOS volumes in place, leaves stock macOS as the **only permanent default startup disk**, and arms single-shot boot via `bless --nextonly`.

---

## Subsystem Capability Matrix (v0.1)

Initial release target: **`MacBookPro16,2` (`A2251`, 2020 13-inch Intel Ice Lake + Apple T2 `J214kAP`)** running **stock macOS `26.7.3` (`25G342`)**.

| Subsystem | Implementation | Status on `MacBookPro16,2` (`A2251`) |
| :--- | :--- | :--- |
| **Mach-O Loader & Trust** | `binfmt_macho`, `dyld` shared cache, code-signature page hashes, static & Cryptex TrustCache, LWCR | Boots unmodified `25G342` `launchd` → full Aqua desktop |
| **Process, Threads & IPC** | Mach ports/messages, `kqueue`, BSD `psynch`/`ulock`, `pthread` workqueues, coalitions, personas, `sysctl` | Multi-user GUI session, Grand Central Dispatch, XPC services |
| **Seatbelt Sandbox** | `SECURITY_DARWIN_SANDBOX` LSM, profile bytecode engine, HMAC extension tickets | Enforces system daemon and WebKit/Safari sandboxes |
| **Virtual Memory** | Mach VM traps, memory pressure notifications, `MADV_FREE_REUSABLE`, shared PMD, Linux MGLRU + zram | Mach VM semantics backed by Linux 7.3.5 MM |
| **Storage & Filesystems** | `dm-verity` `System`/`Preboot`/`Drivers`, case-folded `ext4` `Data` with firmlinks, `fs/apfs`, `/dev/fsevents`, `xattr`/ACLs | Read-only sealed OS + writable `Data.ext4` coexistence partition |
| **Graphics & Display** | Reims Dual-ABI Metal→Vulkan (`libm2v_unix.so` + `reims-graphics.bundle`), `metal2vulkan`, `IOSurface` DMA-BUF, `drm_macho_client` (`i915`) | Hardware-accelerated `WindowServer`, Quartz/CoreAnimation, Safari rendering on Intel Iris Plus (`ICL GT2`) |
| **T2 Platform & Input** | `apple-bce` (VHCI + Buffer DMA), `macsmc` (ACPI/core/power/hwmon/GPIO/watchdog), `apple_bl`, `macho-hid` | Built-in SPI/VHCI keyboard & trackpad, backlight, battery/AC, SMC thermal sensors & watchdog |
| **Wi-Fi & Networking** | `brcmfmac` + on-device BCM4364 B3 firmware injection, `darwin-netd`, `macho_wifi`, `macho_necp`, BSD sockets | 2.4/5 GHz WPA2/WPA3 Wi-Fi (`en2`), DHCP/DNS, NECP policy routing |
| **Bluetooth** | Linux `Bluetooth` (`btbcm` / `hci_uart`), `darwin-btd`, `macho_bluetooth` | Built-in controller initialization and HCI transport bridge |
| **Audio** | `apple-bce` audio + `snd_hda_intel`, `macho_audio` IOKit audio engine | CoreAudio PCM playback/capture bridge |
| **Power Management** | `intel_idle`, `intel_pstate`, T2 safe reboot & hardware watchdog recovery | Active CPU frequency/idle scaling; S3/S4 system sleep deferred in v0.1 |

### Current Scope & Known Limitations (v0.1)

- **Single Verified Hardware/OS Target**: v0.1 is validated strictly on **`MacBookPro16,2` (`A2251`, Intel Ice Lake + Apple T2 `J214kAP`)** with **stock macOS `26.7.3` (`25G342`)** (`System` `dm-verity` root and TrustCache digests are pinned to `25G342`).
- **System Sleep Deferred**: Runtime CPU/GPU power management (`intel_idle` C6–C10, `intel_pstate`, i915 RC6) is active; S3/S4 system suspend and hibernation are disabled in v0.1.
- **No FileVault Inside Cambium**: Do not enable FileVault inside Cambium (`Data` runs on a Linux `ext4` coexistence partition rather than APFS); FileVault on your stock macOS `Macintosh HD` APFS container remains unaffected.
- **Peripherals, Media & Stubbed Selectors**: Built-in T2 camera, Thunderbolt hotplug, and hardware VideoToolbox media encode/decode are not yet wired to hardware drivers (video playback uses software decode with Metal-on-Vulkan presentation), and some secondary kernel/IOKit interfaces currently use explicit temporary stubs.

---

## Repository Layout

Cambium is organized as a superproject tracking three Git submodules (pinned in [`.gitmodules`](.gitmodules) and [`sources/reims-gpu.json`](sources/reims-gpu.json)):

| Repository | Path in Superproject | Role |
| :--- | :--- | :--- |
| **`cambium`** | `/` (root) | Build & packaging scripts (`tools/`), early boot `initramfs` (`kernel/`), Linux companion daemons (`services/darwin-netd`, `services/darwin-btd`), and the macOS coexistence installer (`tools/try-a2251.sh`, `services/a2251-try/`) |
| **`cambium-kernel`** | [`linux/`](linux) | Linux `v7.3.5` kernel with the `linux/darwin/` compatibility subsystem, `linux/fs/apfs/`, and Apple T2 x86 drivers (`apple-bce`, `macsmc*`, `apple_bl`) |
| **`cambium-reims-graphics`** | [`reims-vgpu/`](reims-vgpu) | Same-kernel Dual-ABI Metal-over-Vulkan runtime (`crates/reims-unixlib`, `libm2v_unix.so`, `reims-publish`, `m2v-unix-host`) and Mach-O `reims-graphics.bundle` / `reims-mtl-compiler` (`guest/bundle`) |
| **`cambium-metal2vulkan`** | [`metal2vulkan/`](metal2vulkan) | Apple AIR / `.metallib` to Vulkan SPIR-V shader compiler and runtime translation crates used by `cambium-reims-graphics` |

Top-level directory layout of `cambium`:

```text
cambium/
├── kernel/              # Early GRUB config & static initramfs utilities (verity, boot-media, mount-phase)
├── services/
│   ├── a2251-try/       # Self-contained Mach-O x86_64 volume composer & dm-verity sealer (a2251-prep)
│   ├── darwin-btd/      # Linux BlueZ/HCI companion daemon for Darwin Bluetooth IOKit
│   ├── darwin-drivers/  # LoadPin-verified driver layer mount scripts
│   ├── darwin-netd/     # Linux cfg80211/wpa_supplicant/DHCP daemon bridging Darwin networking & Wi-Fi
│   └── reims-gpu/       # Early Reims GPU runtime & GPUBundle mount hooks
├── sources/             # Submodule toolchain and upstream baseline manifest (reims-gpu.json)
├── tools/               # Kernel, Reims, driver-layer, bundle builder & try-a2251.sh scripts
├── docs/                # End-to-end Linux build & A2251 coexistence manuals (a2251.md / a2251.zh-CN.md)
├── linux/               # Submodule: cambium-kernel
├── reims-vgpu/          # Submodule: cambium-reims-graphics
└── metal2vulkan/        # Submodule: cambium-metal2vulkan
```

---

## Reproducing on `MacBookPro16,2` (`A2251`)

> [!WARNING]
> **Early-Stage Experimental Software — Not for Daily Use**: Cambium `v0.1` is an early experimental release intended for technical evaluation and research, **not as a daily-driver OS**. Although the installer is designed for non-destructive coexistence and one-shot booting, online APFS resizing, EFI/NVRAM operations, and running an experimental kernel on bare-metal hardware carry inherent risk. **Back up all important data before testing and proceed at your own risk.**

Cambium v0.1 is distributed as **source code only**. Reproducing the desktop environment takes two steps — see [**`docs/a2251.md`**](docs/a2251.md) for host dependencies, toolchain paths, T2 Recovery settings, and CLI flags:

1. **Build the Redistributable Bundle on a Linux `x86_64` Host**
   Compile the kernel, Reims Metal-over-Vulkan runtime, redistributable driver volume, and cross-compiled Mach-O `x86_64` utilities into a `.tar.xz` bundle (`audit_oss_bundle()` verifies license completeness and zero proprietary files before output):
   ```sh
   git clone --recurse-submodules https://github.com/halroo/cambium.git cambium
   cd cambium
   python3 tools/build-a2251-oss-bundle.py \
     --build-kernel release \
     --build-reims \
     --output-dir build/cambium-a2251-try
   ```
2. **Run Non-Destructive Coexistence Install on `MacBookPro16,2` (`25G342`)**
   Copy `build/cambium-a2251-try.tar.xz` to an A2251 booted into stock macOS `26.7.3` (`25G342`) — no Xcode, Command Line Tools, or Homebrew required — and run:
   ```sh
   tar -xJf cambium-a2251-try.tar.xz
   cd cambium-a2251-try
   bash try-a2251.sh --preflight
   bash try-a2251.sh --bundle .
   ```
   Every normal restart returns automatically to stock macOS `25G342`. Boot into Cambium again with `bash try-a2251.sh --boot-once`, or remove the coexistence install and reclaim the partition back into stock macOS APFS with `bash try-a2251.sh --uninstall`.

---

## Licensing, Disclaimer & Trademarks

- **License**: Original top-level code in `cambium` is distributed under the **`MIT`** License unless an individual file states otherwise (see [`LICENSE`](LICENSE)). Submodules (`linux/`, `reims-vgpu/`, `metal2vulkan/`), upstream code, and third-party components retain their respective licenses (`GPL-2.0-only OR MIT` for original `linux/darwin/` code, `GPL-2.0-only`, `GPL-2.0-or-later OR LGPL-3.0-or-later`, `MIT` for `crates/reims-unixlib/`, `GPL-3.0-or-later`, `BSD-3-Clause`, etc.); see [`NOTICE`](NOTICE) for upstream attribution.
- **Disclaimer**: This software is provided "AS IS", without warranty of any kind, express or implied, including but not limited to the warranties of merchantability, fitness for a particular purpose, and noninfringement. In no event shall the authors or contributors be liable for any data loss, system damage, hardware malfunction, or other claim arising from the use of this software.
- **Trademarks**: Apple, Mac, MacBook Pro, macOS, Darwin, XNU, Aqua, Metal, IOKit, and Safari are trademarks of Apple Inc., registered in the U.S. and other countries. Linux is the registered trademark of Linus Torvalds. Vulkan is a registered trademark of The Khronos Group Inc. Cambium is an independent open-source project and is not affiliated with, endorsed by, or sponsored by Apple Inc.
