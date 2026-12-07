# 变更记录

本文件遵循 [Keep a Changelog 1.1.0](https://keepachangelog.com/zh-CN/1.1.0/)，
版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

首个版本计划为 `0.1.0`。
**在完成真机验证（见 `docs/compat.md`）之前不建议发布。**

### 新增

- **M0 · 格式调研**：`docs/formats.md` 草稿——导出文件格式 v1、Windows 注册表 ↔ 导出文件 ↔
  BlueZ `info` 三方字段映射、字节序争议分析、待真机验证清单 V1–V12 及每条的验证步骤。
- **M1 · 骨架**：Cargo 工作区（resolver 3 / edition 2024 / MSRV 1.99）、`rust-toolchain.toml`
  锁定 1.99.1、`deny.toml`、MIT `LICENSE`、`AGENTS.md`、CI 矩阵（windows / ubuntu 全量检查，
  macOS 仅编译检查，独立 cargo-deny job）、7 个 crate 空壳与占位测试。
- **M2 · `bb-core`**：数据模型、严格十六进制与 MAC 解析、密钥类型（析构擦除 + `Debug` 脱敏 +
  常数时间比较）、导出文件 v1（`deny_unknown_fields`、范围与文本校验、payload SHA-256 摘要）、
  `age` 口令加解密（写出二进制、读入兼容 armor，口令最短 12 字符）、proptest 可逆性测试。
- **M3 · `bb-bluez`**：无损 INI 模型（未改动内容逐字节保留：注释、空行、未知节、重复键、BOM、
  CRLF、末尾换行）、`ConversionPolicy` 显式策略、带时间戳 `.bak` 备份、临时文件 + 原子重命名、
  写入后复核、失败逆序回滚（区分"已回滚"与"回滚失败"）、dry-run 零写入、bluetoothd 只读探测。
- **M4 · `bb-windows`**：`RegistryReader` / `RegistryWriter` trait 与 `FakeRegistry`、可配置布局、
  转换与写入计划、快速启动只读检测、脱敏结构探测；`real.rs` 基于 `winreg`，不使用 `unsafe`。
- **M5 · `bb-transfer` / `bb-helper`**：`Transport` trait 与共享文件 / 手动文件两种实现、
  文件名白名单、TOCTOU 复核用指纹；特权帮助程序协议（stdin/stdout 管道，密钥不落盘，
  **不接受任何路径**）。
- **M6 · `bb-gui`**：七步向导状态机（可完全无界面测试）、中英文文案、运行时 CJK 字体探测、
  `egui` 外壳与 `bluebridge` 可执行文件。
- **M7 · 反向与 BLE 完整**：反向链路（Linux → Windows）库层实现、`BleKeys.ltk` 改为可选
  （只有 IRK/CSRK 的设备如实导出）、手动地址映射 `AddressMap`、漂移候选提示、
  两侧密钥指纹探测 `probe`（不可逆，不含密钥）、`bluebridge-cli probe` 子命令。
- **M8 · 发布物料**：中英 README、`docs/compat.md` 真机兼容矩阵模板、发布工作流、本文件。

### 修复

- 首次真实编译与测试暴露的 8 个缺陷，包括一个安全关键问题：`HelperResponse::failure`
  曾用 `..Self::ok()` 展开，导致所有失败响应都被标成成功。
- `bb-helper` 缺失 `thiserror` 依赖声明（此前完全无法编译）。
- `bb-gui/src/view.rs` 三处编译错误：`egui` 未直接依赖（改用 `use eframe::egui;`，
  保证与 `eframe` 同一个 egui 实例）、`render_env_check` 在持有 `inspection()` 借用时
  可变借用向导（先拷成自有数据）、`render_apply` 的 `match` 各分支类型不一致（统一为 `()`）。
- `bluebridge-cli` 的用法说明此前打印包名 `bb-cli`，改为 `CARGO_BIN_NAME`（`bluebridge-cli`）。
- 工作区内部依赖此前只写 `path`，被 `cargo deny` 的 `wildcards = "deny"` 判为通配依赖；
  已为 5 个内部 crate 补上 `version = "0.1.0"`（`Cargo.lock` 不变）。
- 新增调试开关 `bluebridge --no-elevation`：不通过 `pkexec` / UAC 提权，直接以当前权限调起
  `--helper`。这是 Windows 侧提权尚未实现时**唯一**能在 Windows 上端到端跑通读写的方式
  （前提是自行以管理员权限运行整个程序）。
- `bb-windows/src/real.rs`：winreg 0.56 的 `HKLM` 等是 `&RegKey` 常量且 `RegKey` 没有 `Clone`，
  原先 `split_root` 返回 `(RegKey, String)` 无法成立（E0308）；改为返回原始 `HKEY`，
  调用方用 `RegKey::predef(hive)` 取 owned 句柄。该错误此前只在 Windows 目标下才会暴露，
  现在通过交叉检查发现并修复。
- `bb-bluez` 的 `set()` 非穷尽匹配、`list_backups` 与 `SharedFileTransport::new` 的移动顺序错误。
- 23 处 clippy 警告清零。

### 安全

- 密钥永不出现在日志、错误信息、`Debug`、panic 与测试快照中（有对应测试）。
- 路径与注册表键名只由通过校验的 MAC 构造；导出文件名白名单校验。
- 特权帮助进程不接受路径；写入前强制校验导出结构、摘要与适配器 MAC。
- 预览在类型层面无法获得写入能力（泛型约束不含 `RegistryWriter`）。
- 工作区禁止 `unsafe`；库 crate 在测试之外禁止 `unwrap` / `expect` / `print_stdout`；
  全局禁止 `dbg!`。
- `.gitignore` 排除 `*.bbexp` 与 `*.bak`，防止真实密钥误入仓库；fixture 只含伪造数据。

### 已知限制

- **Windows 提权（UAC）+ 管道 IPC 未实现**：提权后的进程无法继承 stdin/stdout，需要命名管道；
  改用临时文件会让密钥落盘，因此 `Elevation::WindowsRunas` 显式返回 `Unsupported`。
  Windows 侧目前只能以不提权的调试方式访问注册表。
- **全部真机行为未验证**：V1–V12 处于"未验证"状态，代码中以显式策略或 `NeedsVerification`
  挡住，不会臆测。
- Windows 目标目前只做到**交叉类型检查 + clippy**（在 Linux 上 `--target x86_64-pc-windows-msvc`），
  尚未在真机 Windows 上链接与运行；`bb-gui/src/view.rs` 已在 Linux 上编译、链接并通过 clippy。
- `cargo deny check` 已实际运行并通过（cargo-deny 0.22.3，四项 ok、零告警）；
  19 个传递依赖的重复版本已逐条列入 `[bans] skip` 并注明理由。
- macOS 本期不实现，仅保证编译通过。
- `age` 当前为 0.13，其文档声明 1.0 之前仅供测试用途；升级需单独评估。
- 不自动映射地址、不自动重命名 BlueZ 目录或注册表键（重命名会丢弃其他状态）。
- 不联网、不遥测；网盘与"短码 + 加密中转"只预留接口，本期不实现。
