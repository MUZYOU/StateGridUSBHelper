# 国网U盘助手（macOS 原生版）

一款基于 **SwiftUI + 纯 C11** 双架构原生编译（Apple Silicon `arm64` + Intel `x86_64`）的 macOS 轻量桌面应用，用于在 Mac 上免虚拟机直接识别、解锁并在访达（Finder）中读写国网安全 U 盘（北信源 VRV EdpEDisk）的**交换区**。

> **安全边界声明**：本软件仅在用户输入正确交换区密码并通过原厂 `PwdCRC` 与 `FileKeyCRC` 校验后，为本人持有设备提供跨平台交换区兼容读写能力；不包含任何密码破解、权限绕过或保密区访问功能；全程纯本地离线运行，不联网、不上传任何数据。

---

## 核心特性

- **双架构原生编译（Universal）**：单包原生支持 Apple Silicon（M1–M5）与 Intel Mac（macOS 14.0+），体积仅约 2 MB，零虚拟机、零第三方动态库依赖。
- **原生访达读写**：通过本地回环块镜像 + Apple 原生 `hdiutil` 挂载机制直接挂载到 `/Volumes/交换区`，支持常规拖放、编辑与保存。
- **加密算法完整兼容**：内置零依赖 C11 引擎，支持 `EdpEDisk v0x0206 / v0x0202` 元数据解析、SM4-ECB（GM/T 0002-2012）、AES-128-ECB 及 EdpEDisk 偏移微调 AES-128。
- **智能只读保护**：自动识别交换区文件系统（exFAT / NTFS / FAT）；当交换区为 NTFS 且本机未安装第三方 NTFS 写入驱动时，自动以安全只读模式打开，保护原盘数据。
- **安全退出与落盘保护**：退出前自动清理 macOS 隐藏痕迹文件（`.DS_Store`、`._*`、`.Spotlight-V100` 等），在加密写回前二次校验物理 U 盘硬件标识，并通过 `F_FULLFSYNC` 确保完整落盘；用完如需再次使用，免拔插可直接重新解锁。
- **本机硬件加密记住密码**：基于 macOS Keychain（`WhenUnlockedThisDeviceOnly`）+ CryptoKit AES-256-GCM 加密保存按设备指纹绑定的密码。
- **一键导出脱敏诊断包**：自动对 U 盘序列号做 SHA-256 脱敏，不含密码与用户文件名，方便排查特殊批次 U 盘问题。

---

## 目录结构

```text
.
├── Makefile                        # 一键编译 Universal CLI 与 .app 应用包
├── core/                           # 零依赖纯 C11 核心加密与块设备引擎
│   ├── include/                    # edp_crypto / edp_disk / edp_http_server / edp_shadow
│   ├── src/
│   │   ├── edp_crypto.c            # CRC32 / MD5 / AES-128 / Tweaked-AES / SM4-ECB
│   │   ├── edp_disk.c              # Sector 4/11/12 元数据解析、密码验证、VBR 识别
│   │   ├── edp_http_server.c       # 127.0.0.1 带随机令牌的 HTTP Range 解密服务
│   │   ├── edp_shadow.c            # Apple shdw v4 增量日志解析与加密回写引擎
│   │   ├── edp_probe_main.c        # 严格只读验证 CLI（edp-probe）
│   │   └── edp_helper_main.c       # 提权后台挂载/落盘服务（edp-helper）
│   └── tests/test_edp_core.c       # 密码学测试向量与合成盘单元测试
├── app/                            # macOS 14+ 原生 SwiftUI 桌面端
│   ├── Resources/
│   │   ├── Info.plist
│   │   └── AppIcon.icns
│   └── Sources/
│       ├── StateGridUSBHelperApp.swift
│       ├── Models/USBModels.swift
│       ├── Services/               # IOKit 设备监听、Keychain 密码保险库、Helper 桥接、诊断导出
│       └── Views/                  # 主窗口四步流程 UI 与状态卡片组件
└── scripts/make_icon.swift         # CoreGraphics 矢量图标生成脚本
```

---

## 编译与测试

环境要求：macOS 14.0+，已安装 Xcode（并执行过 `sudo xcodebuild -license accept`）。

```bash
# 编译全部产物（build/edp-probe、build/edp-helper、build/国网U盘助手.app）
make all

# 运行 C 核心单元测试（NIST AES-128、GM/T 0002-2012 SM4、EdpEDisk v0x0206 流程）
make test

# 清理构建产物
make clean
```

---

## 使用说明

> **首次使用权限提示**：macOS 要求访问外部 U 盘底层扇区的应用开启 **「系统设置 → 隐私与安全性 → 完全磁盘访问权限」**。首次解锁如遇拦截，直接点击界面红色提示中的「打开完全磁盘访问权限设置」按钮添加并开启 **国网U盘助手** 即可（只需授权一次）。

1. **接入 U 盘**：插入国网安全 U 盘（若部分 Type-C 转接头直接插 Mac C 口无法枚举，建议经稳定拓展坞的 USB-A 口接入），双击打开 `build/国网U盘助手.app`（可拖入「应用程序」文件夹长期使用）。
2. **输入密码解锁**：应用自动识别设备及「启动区」；输入交换区密码，点击 **「解锁并打开」** 并在系统弹窗中确认管理员授权。
3. **访达操作**：解锁成功后自动弹出 `/Volumes/交换区` 窗口；主界面实时显示总容量、可用空间、文件系统模式及本次已写入量。
4. **安全退出**：使用完毕后务必点击橙色 **「安全退出」**，等待系统自动清理隐藏文件并完成同步落盘，待界面提示 **「可以安全拔出 U 盘」** 后再拔盘。

### 关于 NTFS 交换区只读/可写说明

- macOS 系统原生仅支持 **NTFS 只读**。如果 U 盘交换区格式为 **NTFS** 且本机未安装第三方 NTFS 驱动，本软件会自动以**只读模式**安全打开（可自由浏览与拷贝文件到 Mac）。
- 如需在 Mac 上直接向交换区写入文件，有两种方案：
  1. 在 Windows 电脑上解锁交换区，备份数据后将交换区格式化为 **exFAT**（macOS 与 Windows 原生双向高速读写，永久免费、零第三方驱动，推荐）；
  2. 或在 Mac 上安装 NTFS 可写驱动：macOS 15.4+ 原生 FSKit 扩展（如 Mac App Store 版 **NTFSTool**，免降级系统安全策略）或商业驱动（**Paragon NTFS** / **Tuxera NTFS**），本软件均会自动识别并切换为可读写模式。

### 其他 U 盘型号 / 加密方案适配说明

- 本项目当前主要适配常见的北信源 `EdpEDisk v0x0206 / v0x0202` 交换区结构。
- 如果你的 U 盘属于其他批次、历史版本或不同的加密方案导致无法识别或无法解锁，可以直接基于本仓库源码，使用 **WorkBuddy** 等 AI 编程助手结合应用内置的「导出诊断包」和只读工具 `edp-probe` 分析差异，修改核心引擎代码（主要位于 `core/src/edp_disk.c`、`core/src/edp_crypto.c`、`core/src/edp_helper_main.c`）后，直接运行 `make all` 重新编译打包即可。

---

## 致谢与参考

- 本项目的核心创意与技术方案参考自小红书博主 **zero9fd** 的分享：[告别 UTM 虚拟机！Mac 原生读写国网U盘 🚀 - zero9fd | 小红书](https://www.xiaohongshu.com/discovery/item/6b231aab000000002601242c?source=webshare&xhsshare=pc_web&xsec_token=CBWGSvykhyul4PRMmi99KDEnShuE0g69ar27PS8FxiRoU=&xsec_source=pc_share)

---

## 开源协议

- 本项目采用 [GNU General Public License v3.0 (GPL-3.0)](LICENSE) 开源协议发布。
- 你可以自由使用、学习、修改与重新编译本软件；如基于本项目修改并对外分发，须继续遵循 GPL-3.0 协议开源修改后的源代码。
- 本软件按“现状”（AS IS）提供，不附带任何明示或暗示的担保；涉及底层加密分区读写前，请务必做好重要文件备份。
