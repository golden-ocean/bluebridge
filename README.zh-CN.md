# BlueBridge

在 **Windows 11** 与 **Debian** 双系统共用同一块蓝牙适配器（同一 MAC）时，同步蓝牙配对密钥。
没有这类工具的话，在任一系统里重新配对键盘、鼠标或耳机，都会让另一个系统保存的密钥失效，
于是每次切换系统都要重新配对。

- 单个自包含可执行文件（图形界面基于 [egui](https://github.com/emilk/egui) / `eframe`，不依赖 WebView），
  另附一个极薄的命令行，仅用于测试与调试。
- 双向同步：Windows → Linux 与 Linux → Windows。
- **不联网、不遥测。** 数据通过共享分区上的文件（或手动选择的文件，例如 U 盘）传递。
- GUI 以普通权限运行；涉及系统数据的读写由特权帮助进程完成，且只在需要的那几秒拉起。

[English README](README.md)

---

## 项目状态 —— 请先读这一节

**这是 pre-alpha 软件，尚未在真机上验证。**

| 部分 | 状态 |
| --- | --- |
| 数据模型、导出格式 v1、`age` 口令加密 | 已实现，有单元测试 |
| BlueZ `info` 解析与写入、备份、原子写入、回滚、dry-run | 已实现，用临时目录测试 |
| Windows 注册表抽象、转换、写入计划、回滚、dry-run | 已实现，通过 `FakeRegistry` 测试 |
| Windows 真实注册表后端（`bb-windows/src/real.rs`，`winreg`） | 已在 Linux 上完成类型检查、clippy，并交叉链接出 `.exe`；运行时行为仍需真机 Windows |
| **Windows 提权（UAC）与 IPC** | **未实现。** 目前 Windows 侧无法通过 GUI 读写 `BTHPORT` |
| 图形外壳（`bb-gui/src/view.rs`，`eframe` 0.38） | 已在 Linux 上编译、链接并通过 `clippy -D warnings`；**尚未在真机上运行** |
| BLE 字节序（ERand / EDIV / IRK / CSRK） | **未验证** —— 由显式策略开关挡住；用 `bluebridge-cli probe` 判定 |
| 地址漂移（±1） | **未验证** —— 只支持手动映射，绝不自动映射 |
| `bluetoothd` 写入时机 | **未验证** —— 目前是直接写入 + 写入后复核 + 不一致则回滚 |
| macOS | 未实现（仅编译检查） |
| `cargo deny check` | 已实际运行并通过（advisories / bans / licenses / sources 四项 ok，零告警） |

所有未验证项记录在 [`docs/formats.md`](docs/formats.md) 第 6 节（V1–V12）与
[`docs/compat.md`](docs/compat.md)。**未验证的行为绝不臆测**：代码要么要求显式策略，
要么返回 `NeedsVerification` 错误。

---

## 工作原理

```
        Windows 11                                  Debian
 ┌──────────────────────┐                  ┌──────────────────────┐
 │ BTHPORT\Parameters\   │                  │ /var/lib/bluetooth/  │
 │   Keys\<适配器>\...    │                  │   <适配器>/<设备>/info │
 └──────────┬───────────┘                  └──────────┬───────────┘
            │ bb-windows                              │ bb-bluez
            └──────────────► bb-core ◄────────────────┘
                       （数据模型、转换、
                         导出格式、加密）
                               │
                        bb-transfer（Transport）
                               │
              ┌────────────────┴────────────────┐
              │  共享 NTFS 分区 / U 盘          │
              │  bluebridge-<MAC>-<时间戳>.bbexp │
              └─────────────────────────────────┘
```

| crate | 职责 |
| --- | --- |
| `bb-core` | 平台无关的数据模型、十六进制/字节/十进制转换、导出文件格式、`age` 加密、手动地址映射、密钥指纹。必须能在任意平台编译与测试。 |
| `bb-bluez` | BlueZ `info` 的无损解析与写入、备份、原子写入、restore、dry-run（Linux）。 |
| `bb-windows` | 注册表读写 trait、`FakeRegistry`、布局、转换、写入计划、回滚、dry-run、快速启动检测。`real.rs` 仅 `cfg(windows)`。 |
| `bb-transfer` | `Transport` trait 与 `SharedFileTransport` / `ManualFileTransport`；文件名白名单；用于 TOCTOU 复核的指纹。 |
| `bb-helper` | 特权帮助程序协议（6 个最小操作）。以**同一个可执行文件**的 `--helper` 子命令运行；密钥走 stdin/stdout 管道，不落盘。 |
| `bb-gui` | 向导状态机（可无界面测试）、中英文、字体探测、`egui` 外壳。 |
| `bb-cli` | 薄命令行：`probe` 与 `--helper`。 |

---

## 环境要求

- Rust **1.99.1**（由 `rust-toolchain.toml` 锁定；MSRV 1.99，edition 2024）。
- **Linux**：BlueZ（`/var/lib/bluetooth`）、`pkexec`（polkit，用于提权），以及 `eframe` 需要的常规 X11/Wayland 库。
- **Windows**：无额外运行时依赖。读写 `BTHPORT` 需要管理员 / SYSTEM 权限 —— 见上表的限制。
- 一个两个系统都能读写的分区（默认假设 NTFS），用于存放导出文件。

## 构建

```bash
cargo build --release
# 产出：target/release/bluebridge        （图形界面）
#       target/release/bluebridge-cli    （命令行）
```

### 在 Linux 上交叉编译 Windows 版本

`cargo check` / `clippy` 不需要链接器，但产出 `.exe` 需要。装好 mingw-w64 后：

```bash
rustup target add x86_64-pc-windows-gnu
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
RUSTFLAGS="-C target-feature=+crt-static" \
cargo build --release --target x86_64-pc-windows-gnu -p bb-gui -p bb-cli
```

`+crt-static` 会把 mingw 运行库静态链接进去，产出的 `.exe` **只依赖 Windows 系统 DLL**，
不需要额外携带 `libgcc_s_seh-1.dll` / `libwinpthread-1.dll`。产物未签名，首次运行会被 SmartScreen 拦截。

### 在 UAC 提权实现之前如何在 Windows 上实测

Windows 侧提权 + 命名管道 IPC 尚未实现，因此 GUI 默认启动时环境检查会直接失败。
目前要跑通真实读写路径，请**以管理员身份**打开终端，然后运行
`bluebridge.exe --no-elevation` —— 此时帮助程序以你当前的（已提权）权限运行。
`bluebridge-cli.exe probe` 同理，需要在管理员终端里执行。

开发检查（与 CI 一致）：

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

---

## 使用

### 图形界面

向导共七步：

1. **环境检查** —— 权限、适配器 MAC、Windows 快速启动、BitLocker、NTFS 是否被休眠锁定、
   `bluetoothd` 状态。发现问题只给警告与指引，不会直接中止。
2. **选择方向** —— 从本系统导出，或导入到本系统。
3. **选择设备** —— 勾选要迁移的设备。导入方向还可以选择导出文件、可选设置口令、
   添加显式地址映射、计算密钥指纹。
4. **预览（dry-run）** —— 精确列出将要改动的注册表值 / `info` 键。dry-run **零写入**：
   不建备份、不写临时文件、不改 mtime。
5. **确认**。
6. **执行** —— 先备份、原子写入、复核，失败自动回滚。
7. **下一步指引** —— 告诉用户回到另一个系统后该做什么。

Windows → Linux 的典型流程：

1. 在 Windows 中导出到共享分区上的文件（可加口令）。
2. 重启到 Debian，选择"导入到本系统"，选中该文件，预览，确认。
3. 若文件中的适配器 MAC 与本机不一致，导入会被直接拒绝。

导出文件名形如 `bluebridge-<适配器 MAC>-<YYYYmmdd>T<HHMMSS>Z[-N].bbexp`，
创建即 `0600` 权限，且不会覆盖已有文件。

### 命令行

```bash
# 密钥指纹（不可逆，不含密钥内容）。
# 在两个系统各跑一次，逐行比对以确定字节序策略（V3）。
pkexec bluebridge-cli probe              # Debian
bluebridge-cli probe                     # Windows（需在提权 shell 中）

# 特权帮助程序模式（通常由 GUI 调起，调试时可直接使用）。
printf '%s' "$REQUEST_JSON" | pkexec bluebridge-cli --helper
```

指纹不是密钥，但仍属敏感信息：它足以确认两把密钥是否相同。请勿贴到公开 issue。

---

## 安全模型

- **密钥绝不出现在日志、错误信息、`Debug` 输出、panic 与测试快照中。** 密钥类型在析构时擦除内存，
  `Debug` 恒定脱敏。
- **路径与注册表键名只由通过校验的 MAC 构造。** 设备名等自由文本永不参与路径拼接；
  导出文件名做白名单校验。
- **特权帮助进程不接受任何路径** —— 只有 MAC、导出数据与转换策略。注册表路径与 BlueZ 目录
  由它按固定布局自行构造；写入前强制校验导出文件（结构 + 摘要 + 适配器 MAC），一次请求后即退出。
- **只读操作与写入不共享代码路径。** 注册表侧的预览在类型层面就拿不到写入能力；
  BlueZ 侧的 dry-run 用递归目录快照比对测试验证。
- **备份、原子写入、复核、回滚。** 每个写步骤都登记逆操作，失败时逆序回滚，
  报告区分"已回滚"与"回滚失败"。
- **导入数据一律视为不可信**：`deny_unknown_fields`、范围校验、文本清洗、`kind` 与密钥自洽、
  重复设备检测、格式版本上限、payload 摘要。
- 导出文件中的摘要用于发现截断与意外改动，**不是认证** —— 能改文件的人同样能重算摘要。
- 工作区禁止 `unsafe`（`unsafe_code = "deny"`）；库 crate 在测试之外禁止 `unwrap`/`expect`。

完整硬规则见 [`AGENTS.md`](AGENTS.md)，格式与字段映射见 [`docs/formats.md`](docs/formats.md)。

---

## 兼容性

真机验证结果记录在 [`docs/compat.md`](docs/compat.md)。目前它仍是模板 —— 还没有任何设备通过验证。

## 许可证

BlueBridge 采用 [MIT 许可证](LICENSE)。

第三方声明：图形界面链接了 `eframe`/`egui`，其内嵌默认字体的许可证为
`(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`。分发二进制时必须保留字体的署名与许可证文本 ——
发布工作流会把每个依赖的许可证文件收集到压缩包内的 `third-party-licenses/` 目录。

`age` 当前版本为 0.13，其文档声明 **1.0 之前的版本仅供测试用途**。这是选择 `age` 的已知风险；
升级到 1.0 需要单独评估，因为可能影响 API 与文件格式兼容性。
