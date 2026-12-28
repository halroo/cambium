# Cambium

[English](README.md) | [A2251 构建与复现指南](docs/a2251.zh-CN.md)

**Cambium 为 macOS 用户态提供更现代、更高性能的 Linux 内核与驱动底座。**

Cambium 不依赖虚拟机运行 macOS，也不通过用户态进程转译二进制，而是在裸金属硬件上直接引导 `x86_64` Linux 7.3.5 内核（`cambium-kernel`），原生加载并运行未经修改的原版 macOS Mach-O 二进制、`dyld` 共享缓存、系统守护进程（`launchd`、`WindowServer`、`loginwindow`、CoreAudio、CoreWLAN、Safari）与桌面应用。

![MacBookPro16,2 (A2251) 真机在 Linux 7.3.5+ 内核上原生运行原版 macOS 26.7.3 (25G342) 桌面与 Blender 4.5.18 LTS (EEVEE Next Metal)](docs/assets/a2251-desktop.png)

---

## 同机裸金属实测表现（`MacBookPro16,2` / `A2251`）

同一台物理机、同一套未经修改的原版 macOS 用户态二进制——在同一台 `MacBookPro16,2`（`A2251`，Intel Core i7-1068NG7，Iris Plus Graphics G7，交流供电，外接 `1920×1080@60 Hz` 显示器，macOS `26.7.3` / `25G342` 用户态，全程零温控降频）上对比测试：

- **桌面静置 CPU 封装功耗降低 39.8%**（`1.17 W` vs `1.95 W`，CPU C6–C10 深睡眠驻留率 `98.1%`，风扇 `0 RPM`）
- **内核与存储原语提速 1.5×–7.8×**（VFS 文件重开 `7.81×`、Mach IPC `3.04×`、`kqueue` RPC `2.66×`、SQLite WAL `1.82×`、`posix_spawn` `1.49×`）
- **Metal-on-Vulkan GPU 负载提速 2.4×–5.0×**（Blender 4.5 LTS EEVEE Next Metal `5.01×`、间接命令缓冲区 ICB `3.02×`、通用计算）
- **桌面与浏览器工作负载持平并略优于原版 XNU**（Safari 与 Chrome Speedometer 3.1、Apple Clang 多核并发编译、4K60 HEVC 播放 `0` 掉帧 `0` 卡顿）

| 类别 | 工作负载（未修改的原版 macOS `x86_64` 二进制） | 原版 XNU (`25G342`) | Cambium (`Linux 7.3.5+`) | 对比结果 |
| :--- | :--- | ---: | ---: | :--- |
| **能效** | 桌面静置 CPU 封装功耗（10 秒均值） | `1.950 W` | `1.174 W` | **功耗 −39.8%**（`98.1%` C6–C10） |
| **进程与 IPC** | `posix_spawn` 进程派生延迟 | `2,120 µs` | `1,422 µs` | **提速 1.49×**（−32.9%） |
| **进程与 IPC** | Mach IPC 内联 64 B 往返延迟 | `1,504 ns` | `495 ns` | **提速 3.04×**（−67.1%） |
| **VFS 与数据库** | VFS 文件重开 / `kqueue` RPC | `8,291 ns` / `4,055 ns` | `1,062 ns` / `1,524 ns` | **提速 7.81× / 2.66×** |
| **VFS 与数据库** | SQLite WAL OLTP 事务 | `16.81 µs/op` | `9.22 µs/op` | **提速 1.82×**（−45.1%） |
| **代码编译** | Apple Clang 21（73 TU `-j8` 全量 / 增量） | `5.59 s` / `2.10 s` | `4.98 s` / `1.83 s` | **提速 12%–15%**，能耗 −7.9% |
| **3D 与 Metal GPU** | Blender 4.5 LTS — EEVEE Next（Metal GPU） | `10.61 s` (`131.3 J`) | `2.12 s` (`69.1 J`) | **提速 5.01×**，能耗 −47.4% |
| **3D 与 Metal GPU** | Metal gameload（渲染 + 计算 ICB） | `15.45 FPS` | `46.71 FPS` | **帧率 3.02×** |
| **4K60 媒体播放** | 4K60 HEVC 播放（60 fps VBlank / 峰值解码） | `59.97 FPS`（峰值 `188.7`） | `60.00 FPS`（峰值 `317.0`） | **0 掉帧 / 0 卡顿**，CPU 占用 −41% |
| **Web 浏览器** | Speedometer 3.1（Safari 26.6 / Chrome 159） | `18.17` / `20.79` | `18.74` / `21.04` | 较原版 XNU **+3.1% / +1.2%** |

---

## 系统架构

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│            未经修改的原版 macOS 26.7.3 (25G342) 用户态 (Mach-O)              │
│   launchd · WindowServer · Safari · Blender · Clang · CoreAudio · CoreWLAN   │
├───────────────────────────────────┬──────────────────────────────────────────┤
│   Darwin BSD / Mach / IOKit ABI   │     同进程双 ABI Metal-over-Vulkan 栈    │
│  Mach 陷阱与 MIG · BSD 系统调用   │   Metal.framework -> reims-graphics      │
│  kqueue · psynch/ulock · sysctl   │          (Mach-O)  ↕  core/unixlib       │
│  dyld 共享缓存区 · /dev/fsevents  │   libm2v_unix.so + metal2vulkan (ELF)    │
│                                   │          ↓ Mesa Vulkan 驱动 (Intel ANV)  │
├───────────────────────────────────┴──────────────────────────────────────────┤
│                     cambium-kernel (Linux 7.3.5 + darwin/)                   │
│  binfmt_macho 与 TrustCache · Seatbelt 沙盒 LSM · IOSurface DMA-BUF / KMS    │
│  EEVDF 调度器 · MGLRU MM · dm-verity + LoadPin · ext4 (casefold) · fs/apfs   │
│  Apple T2 硬件驱动栈 (apple-bce · macsmc · brcmfmac · apple_bl · HDA 音频)   │
└──────────────────────────────────────────────────────────────────────────────┘
```

- **内核态 Darwin / Mach-O 兼容子系统（`linux/darwin/`）**
  在内核中直接实现 `x86_64` Mach-O 加载器（`CONFIG_BINFMT_MACHO`）、`dyld` 共享区域映射、BSD/Mach 双系统调用分发、Mach 端口/MIG IPC、`pthread` 工作队列、`ulock`/`psynch`、`kqueue`、`/dev/fsevents` 与 IOKit/IORegistry 传输。Darwin Seatbelt 沙盒字节码引擎作为 Linux 安全模块（`CONFIG_SECURITY_DARWIN_SANDBOX`）运行，底层直接复用 Linux 7.3.5 的 EEVDF 调度器、MGLRU 内存管理、VFS 与网络栈。
- **同进程双 ABI Metal-over-Vulkan 图形栈（`cambium-reims-graphics` + `cambium-metal2vulkan`）**
  通过内核 `core/unixlib.c` 在同一进程地址空间内同时加载 macOS Mach-O `reims-graphics.bundle` 与 Linux ELF `libm2v_unix.so`，由 `metal2vulkan` 将 Apple AIR / `.metallib` 着色器编译为 Vulkan SPIR-V 并直连 Mesa Vulkan（`ANV`），无跨进程或跨虚拟机转发开销。`IOSurface` 显存页经 `udmabuf` / PRIME DMA-BUF 零拷贝共享，由内核 DRM KMS 客户端（`CONFIG_DRM_CLIENT_MACHO`）负责原子翻页、硬件 VBlank 与硬件光标平面。
- **启动与卷完整性校验**
  `System`、`Preboot` 与 `Drivers` 卷均受 SHA-256 `dm-verity` Merkle 树保护，内核模块与固件加载由 Linux LoadPin（`CONFIG_SECURITY_LOADPIN_VERITY`）约束，Mach-O 可执行文件签名在内核内对照本机 Apple 静态与 Cryptex TrustCache 校验（`macho_identity.c`）。
- **零专有文件分发的 T2 无损共存安装**
  源码仓库及构建生成的引导包均不包含任何 Apple 系统二进制、`.trustcache` 或专有 Broadcom Wi-Fi 固件（`local_only: false`）。在目标 Mac 上，[`tools/try-a2251.sh`](tools/try-a2251.sh) 在线缩容 APFS，就地读取本机运行中的原版 macOS 完成卷合成与 `dm-verity` 签名；全程保持原版 macOS 为**唯一永久默认启动项**，仅通过 `bless --nextonly` 设置单次引导。

---

## 子系统能力矩阵（v0.1）

当前版本目标硬件与系统：**`MacBookPro16,2`（`A2251`，2020 款 13 英寸四雷雳 3 接口，Intel Ice Lake + Apple T2 `J214kAP`）**，运行 **原版 macOS `26.7.3`（`25G342`）**。

| 子系统 | 实现组件 | `MacBookPro16,2` (`A2251`) 状态 |
| :--- | :--- | :--- |
| **Mach-O 加载与信任校验** | `binfmt_macho`、`dyld` 共享缓存、代码签名页哈希、静态与 Cryptex TrustCache、LWCR | 引导未修改的 `25G342` `launchd` → 完整 Aqua 桌面 |
| **进程、线程与 IPC** | Mach 端口/消息、`kqueue`、BSD `psynch`/`ulock`、`pthread` 工作队列、Coalition、Persona、`sysctl` | 多进程 GUI 会话、Grand Central Dispatch、XPC 服务 |
| **Seatbelt 沙盒** | `SECURITY_DARWIN_SANDBOX` LSM、沙盒字节码引擎、HMAC 扩展凭据 | 执行系统守护进程与 WebKit/Safari 沙盒策略 |
| **虚拟内存** | Mach VM 陷阱、内存压力通知、`MADV_FREE_REUSABLE`、共享 PMD、Linux MGLRU + zram | 由 Linux 7.3.5 内存管理承载 Mach VM 语义 |
| **存储与文件系统** | `dm-verity` `System`/`Preboot`/`Drivers`、大小写不敏感 `ext4` `Data` 卷与 firmlinks、`fs/apfs`、`/dev/fsevents`、`xattr`/ACL | 只读校验系统卷 + 可写 `Data.ext4` 共存分区 |
| **图形与显示** | Reims 双 ABI Metal→Vulkan（`libm2v_unix.so` + `reims-graphics.bundle`）、`metal2vulkan`、`IOSurface` DMA-BUF、`drm_macho_client` (`i915`) | Intel Iris Plus (`ICL GT2`) 硬件加速驱动 `WindowServer`、CoreAnimation 与 Safari 渲染 |
| **T2 平台与输入** | `apple-bce`（VHCI + Buffer DMA）、`macsmc`（ACPI/核心/电源/传感器/GPIO/看门狗）、`apple_bl`、`macho-hid` | 内置键盘与触控板、屏幕背光、电池/交流电状态、SMC 温度传感器与硬件看门狗 |
| **Wi-Fi 与网络** | `brcmfmac` + 本机 BCM4364 B3 固件就地注入、`darwin-netd`、`macho_wifi`、`macho_necp`、BSD Socket | 2.4/5 GHz WPA2/WPA3 Wi-Fi (`en2`)、自动重连、DHCP/DNS 与 NECP 策略路由 |
| **蓝牙** | Linux `Bluetooth` (`btbcm` / `hci_uart`)、`darwin-btd`、`macho_bluetooth` | 内置蓝牙控制器初始化与 HCI 传输桥接 |
| **音频** | `apple-bce` 音频 + `snd_hda_intel`、`macho_audio` IOKit 音频引擎 | CoreAudio PCM 播放与采集桥接 |
| **电源管理** | `intel_idle`、`intel_pstate`、T2 安全复位与硬件看门狗回退保护 | CPU 频率与空闲深睡调节已启用；S3/S4 系统睡眠在 v0.1 暂未启用 |

### v0.1 适用范围与已知限制

- **单一验证机型与系统版本**：v0.1 仅针对 **`MacBookPro16,2`（`A2251`，Intel Ice Lake + Apple T2 `J214kAP`）** 与 **原版 macOS `26.7.3`（`25G342`）** 验证（内核固定的 `System` `dm-verity` 根哈希与 TrustCache 摘要绑定 `25G342`）。
- **暂不支持系统睡眠（S3 / S4）**：运行态 CPU/GPU 电源管理（`intel_idle` C6–C10、`intel_pstate`、i915 RC6）已启用，挂起至内存（S3）与休眠（S4）在 v0.1 暂未开启。
- **不支持在 Cambium 内启用 FileVault**：请勿在 Cambium 系统设置中开启文件保险箱（Cambium 的 `Data` 分区为 Linux `ext4` 而非 APFS）；原版 macOS `Macintosh HD` APFS 容器原有的 FileVault 状态不受影响。
- **外设、硬编解码与未完成接口**：内置 T2 摄像头、雷雳热插拔及 VideoToolbox 硬件视频编解码尚未接入硬件驱动（当前视频播放使用软解 + Metal-on-Vulkan 硬件呈现）；部分次要内核与 IOKit 接口目前仍为临时 stub。

---

## 仓库结构

Cambium 由顶层主仓库与三个 Git 子模块组成（版本固定于 [`.gitmodules`](.gitmodules) 与 [`sources/reims-gpu.json`](sources/reims-gpu.json)）：

| 仓库名称 | 子模块路径 | 职责说明 |
| :--- | :--- | :--- |
| **`cambium`** | `/`（主仓库） | 构建与打包脚本（`tools/`）、早期 `initramfs` 引导工具（`kernel/`）、Linux 侧守护进程（`services/darwin-netd`、`services/darwin-btd`）及 macOS 无损共存安装脚本（`tools/try-a2251.sh`、`services/a2251-try/`） |
| **`cambium-kernel`** | [`linux/`](linux) | 基于 Linux `v7.3.5` 的内核分支，包含 `linux/darwin/` 兼容子系统、`linux/fs/apfs/` 及 Apple T2 x86 驱动（`apple-bce`、`macsmc*`、`apple_bl`） |
| **`cambium-reims-graphics`** | [`reims-vgpu/`](reims-vgpu) | 同内核双 ABI Metal-over-Vulkan 运行时（`crates/reims-unixlib`、`libm2v_unix.so`、`reims-publish`、`m2v-unix-host`）与 Mach-O `reims-graphics.bundle` / `reims-mtl-compiler`（`guest/bundle`） |
| **`cambium-metal2vulkan`** | [`metal2vulkan/`](metal2vulkan) | 供 `cambium-reims-graphics` 调用的 Apple AIR / `.metallib` 到 Vulkan SPIR-V 着色器编译器与运行时转换组件 |

`cambium` 顶层目录：

```text
cambium/
├── kernel/              # GRUB 早期引导配置与静态 initramfs 工具 (verity, boot-media, mount-phase)
├── services/
│   ├── a2251-try/       # 自包含 Mach-O x86_64 卷合成与 dm-verity 封装工具 (a2251-prep)
│   ├── darwin-btd/      # 对接 Darwin 蓝牙 IOKit 的 Linux HCI 伴随守护进程
│   ├── darwin-drivers/  # 受 LoadPin 保护的驱动层挂载脚本
│   ├── darwin-netd/     # 桥接 Darwin 网络与 Wi-Fi 控制面的 Linux cfg80211/wpa_supplicant/DHCP 守护进程
│   └── reims-gpu/       # Reims GPU 运行时与 GPUBundle 早期挂载脚本
├── sources/             # 子模块工具链与上游基线清单 (reims-gpu.json)
├── tools/               # 内核、Reims、驱动层、引导包构建器与 try-a2251.sh 脚本
├── docs/                # Linux 源码构建与 A2251 无损共存复现手册 (a2251.zh-CN.md / a2251.md)
├── linux/               # 子模块：cambium-kernel
├── reims-vgpu/          # 子模块：cambium-reims-graphics
└── metal2vulkan/        # 子模块：cambium-metal2vulkan
```

---

## 在 `MacBookPro16,2` (`A2251`) 上复现

> [!WARNING]
> **早期实验性项目（不建议日常主力使用）**：Cambium `v0.1` 处于早期开发阶段，仅面向系统开发者做技术评估与复现，**不适合作为日常工作环境**（存在未完备的系统接口、功耗管理与外设边界）。尽管安装脚本采用无损共存与单次引导设计，但在线调整 APFS 分区、修改 EFI/NVRAM 及在裸机上运行实验性内核仍存在固有风险——**操作前请务必备份 Mac 上的重要数据，风险自担**。

Cambium v0.1 **仅以源码形式发布**。完整构建与真机复现分两步，宿主机依赖、交叉工具链路径、T2 恢复模式设置与脚本参数详见 [**`docs/a2251.zh-CN.md`**](docs/a2251.zh-CN.md)：

1. **在 Linux `x86_64` 主机上从源码构建引导包**
   编译内核、Reims Metal-over-Vulkan 运行时、可再分发驱动卷与交叉编译的 Mach-O `x86_64` 工具（输出前由 `audit_oss_bundle()` 自动核验许可证文件与零专有文件混入）：
   ```sh
   git clone --recurse-submodules https://github.com/halroo/cambium.git cambium
   cd cambium
   python3 tools/build-a2251-oss-bundle.py \
     --build-kernel release \
     --build-reims \
     --output-dir build/cambium-a2251-try
   ```
2. **在运行原版 macOS `26.7.3`（`25G342`）的 `MacBookPro16,2` 上无损共存安装**
   将生成的 `build/cambium-a2251-try.tar.xz` 拷贝至 A2251（无需安装 Xcode、Command Line Tools 或 Homebrew），在 `Terminal.app` 中执行：
   ```sh
   tar -xJf cambium-a2251-try.tar.xz
   cd cambium-a2251-try
   bash try-a2251.sh --preflight
   bash try-a2251.sh --bundle .
   ```
   单次引导进入 Cambium 后，任意常规重启都会自动回到原版 macOS `25G342`；后续再次启动进入 Cambium 执行 `bash try-a2251.sh --boot-once`，卸载并将共存分区空间归还原版 macOS APFS 容器执行 `bash try-a2251.sh --uninstall`。

---

## 开源许可、免责与商标声明

- **开源许可证**：除文件另有声明外，`cambium` 顶层原创代码按 **`MIT`** 许可证发布（详见 [`LICENSE`](LICENSE)）。各子模块（`linux/`、`reims-vgpu/`、`metal2vulkan/`）、上游代码与第三方组件保留其各自许可证条款（`linux/darwin/` 原创代码为 `GPL-2.0-only OR MIT`、`crates/reims-unixlib/` 源码为 `MIT`，其余分别为 `GPL-2.0-only`、`GPL-2.0-or-later OR LGPL-3.0-or-later`、`GPL-3.0-or-later`、`BSD-3-Clause` 等），上游署名与衍生说明见 [`NOTICE`](NOTICE)。
- **免责声明**：本项目按“原样（AS IS）”提供，不附带任何明示或暗示的担保（包括但不限于适销性、特定用途适用性及稳定性担保）。在任何情况下，作者或贡献者均不对因使用本项目（包括分区调整、引导配置或裸机内核运行）所直接或间接导致的任何数据丢失、系统损坏或设备故障承担责任。
- **商标声明**：Apple、Mac、MacBook Pro、macOS、Darwin、XNU、Aqua、Metal、IOKit 与 Safari 是 Apple Inc. 在美国及其他国家和地区的注册商标；Linux 是 Linus Torvalds 的注册商标；Vulkan 是 The Khronos Group Inc. 的注册商标。Cambium 是独立的开源项目，与 Apple Inc. 不存在任何隶属、认可或赞助关系。
