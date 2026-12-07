# AGENTS.md — BlueBridge 协作与编码约定

本文件是本仓库对所有贡献者（含 AI 代理）的硬性约定。**违反其中"安全硬规则"的改动一律不予合并。**

## 项目一句话

在 Windows 11 与 Debian 双系统之间同步蓝牙配对密钥（同一块蓝牙适配器、同一 MAC），
让键盘、鼠标、耳机无需反复重新配对。

## 阶段流程（M0–M8）

每个阶段完成后必须停下，等待 Ocean 确认后再进入下一阶段。阶段结束时需列出：
本阶段完成了什么、如何验证、剩余风险、需要 Ocean 做的真机验证。
阶段结束时还要以**安全审计员**视角自查：密钥泄露、路径注入、TOCTOU、
回滚是否覆盖所有失败路径、dry-run 是否真的零写入。

| 阶段 | 内容 |
| --- | --- |
| M0 | `docs/formats.md` 草稿（字段映射、字节序、待验证清单） |
| M1 | 工作区骨架、CI、rust-toolchain、deny.toml、各 crate 空壳与占位测试 |
| M2 | bb-core：数据模型、转换、导出格式与加密、脱敏测试、proptest |
| M3 | bb-bluez：INI 往返保真、备份、原子写入、restore、dry-run |
| M4 | bb-windows：Registry trait + FakeRegistry、真实读写、快速启动检测 |
| M5 | bb-transfer 与 bb-helper：传输实现、特权帮助程序最小接口 |
| M6 | bb-gui：向导状态机、中英文、字体；打通 Windows → Linux |
| M7 | 反向同步与 BLE 完整：EDIV/ERand/IRK、地址漂移、irk-probe |
| M8 | README（中英）、docs/compat.md、release 工作流、CHANGELOG |

阶段状态：M0–M8 的代码与文档均已交付，但**全部真机行为仍未验证**（V1–V12）。
后续工作以 `docs/compat.md` 的回填为主；回填结论必须同步修正 `docs/formats.md`
与代码中的策略默认值。

## 已确认决策（不要再向 Ocean 确认）

1. 许可：单一 MIT。
2. 口令加密：使用 `age`（其口令 KDF 为 scrypt，不是 argon2）。
3. 冲突语义：逐设备记录 + 时间戳；导入按设备合并并提示冲突，不做整份快照覆盖。
4. 特权帮助程序：**同一个可执行文件**的 `--helper` 子命令；IPC 走管道，密钥不落盘。
   - 主产品可执行文件（bb-gui 产出的 `bluebridge`）与 `bluebridge-cli` 都提供该入口，
     逻辑统一放在 `bb-helper` 库中，避免两份实现。
5. 提权：GUI 以普通权限运行；需要读写系统蓝牙数据时由 `pkexec`（Linux）/
   UAC（Windows）拉起 `--helper`。**不采用"直接以管理员运行 GUI"**。
6. 界面语言：前期英文，中文后置；i18n 抽象先预留。egui 采用稳定版本（M6 锁定）。
7. 完整性提示：导出文件带 `exported_at` / `source_os` / 逐设备 `paired_at` 与 payload 摘要。
8. 传输：默认共享文件（Windows NTFS 分区），同时支持手动选择文件；不联网、不遥测。

## 安全硬规则

1. **密钥永不出现在日志、错误信息、Debug、panic、测试快照中**。
   密钥类型实现 `Zeroize` / `ZeroizeOnDrop`，`Debug` 输出必须脱敏。
2. fixture 只用伪造数据；**绝不提交真实 MAC 与密钥**（`.gitignore` 已排除 `*.bbexp`）。
3. 路径拼接必须防止由设备名、适配器名注入 `../`。
   约定：**路径与注册表键名只由通过校验的 MAC 构造**，`name` 等自由文本永不参与拼接。
4. 先备份、可回滚、失败自动回滚；写入前展示差异并要求确认（`--yes` 才可跳过）。
5. 不复制其他项目（bt-dualboot、Dualtooth 等）的代码；只依据公开格式文档与
   `docs/formats.md` 自行实现。
6. 库 crate 禁止 `unwrap`/`expect`（测试除外）；库用 `thiserror`，应用用 `anyhow`。
7. 平台相关代码用 `cfg` 隔离；`bb-core` 必须能在任意平台编译和测试。
8. 依赖引入要说明理由，并通过 `cargo-deny` 检查许可证。
9. dry-run 必须对系统文件与注册表**零写入**（不创建备份、不写临时文件、不改 mtime）。

## 编码与命名约定

- 地道 Rust 风格：**禁止** Java/OOP 式命名——不要 `Impl` 后缀、`I` 前缀、`Abstract`、
  `DTO`、`VO`、`Manager`、`Helper`（`bb-helper` 是 crate 名，不受影响）之类命名。
- 类型用名词，函数用动词；错误枚举按"发生了什么"命名，不按"谁抛出的"命名。
- 注释与文档使用中文；标识符、命令、诊断、API 名保留英文。
- 公开 API 写 rustdoc；涉及安全约束（权限、零写入、路径来源）必须在文档注释里写明。
- 不使用 `unsafe`（工作区 `unsafe_code = "deny"`）。若将来 Windows 侧必须走 FFI，
  需在具体位置 `#[allow(unsafe_code)]` 并写 `SAFETY` 契约，同时更新本文件。
- 不引入 async runtime：本项目是同步的桌面工具。
- 依赖版本统一放在根 `Cargo.toml` 的 `[workspace.dependencies]`，各 crate 用 `workspace = true`。

## 依赖引入（当前清单与理由）

| 依赖 | 用途 | 引入阶段 | 许可证 |
| --- | --- | --- | --- |
| `serde` + `serde_json` | 数据模型与导出文件（JSON v1）的序列化 | M1/M2 | MIT OR Apache-2.0 |
| `thiserror` | 库 crate 的错误类型 | M1/M2 | MIT OR Apache-2.0 |
| `zeroize` | 密钥内存擦除（仅用 `alloc` feature：手写 `Drop` + `ZeroizeOnDrop` 标记） | M1/M2 | MIT OR Apache-2.0 |
| `age` | 口令加密（scrypt recipient）。`default-features = false, features = ["armor"]` | M2 | MIT OR Apache-2.0 |
| `sha2` | 导出文件 payload 摘要（M2）与密钥指纹（M7），均为 SHA-256 | M2/M7 | MIT OR Apache-2.0 |
| `time` | RFC3339 时间戳解析与格式化（`formatting` + `parsing`） | M2 | MIT OR Apache-2.0 |
| `proptest` | 十六进制 / MAC / 密钥的可逆性性质测试（dev 依赖） | M2 | MIT OR Apache-2.0 |
| `tempfile` | 临时目录：bb-bluez 用它模拟 `/var/lib/bluetooth` 做写入 / 回滚 / dry-run 测试（dev 依赖） | M3 | MIT OR Apache-2.0 |
| `winreg` | Windows 注册表访问（安全封装，不引入 `unsafe`）。仅 `bb-windows` 在 `cfg(windows)` 目标下引用 | M4 | MIT |
| `anyhow` | 应用层错误（`bb-cli` / `bb-gui`） | M5 | MIT OR Apache-2.0 |
| `eframe` | 图形界面（egui/eframe 0.38，默认 wgpu 后端，不依赖 WebView）。仅 `bb-gui` 引用 | M6 | MIT OR Apache-2.0 |

关于 `eframe` 的许可证义务：egui 内嵌的默认字体（`epaint_default_fonts`）许可证为
`(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`。字体随二进制分发，
发布时必须在 README / 发布说明中保留其署名与许可证文本。
`deny.toml` 已放行 `OFL-1.1` 与 `Ubuntu-font-1.0`，理由同上。

关于 `age`：当前版本 0.13，其文档声明 **1.0 之前仅供测试用途**。这是已知风险，
若后续有 1.0 稳定版，应在单独阶段评估升级（涉及 API 与文件格式兼容性）。

后续阶段计划引入（引入时必须补齐本表并跑 `cargo deny check`）：
无（M6 已引入 eframe/eframe 0.38）。

## 发布约定

- Release 由 `.github/workflows/release.yml` 创建，且**一律为草稿**，必须人工复核后再发布。
- 不发布到 crates.io（工作区 `publish = false`）。
- 压缩包内必须包含 `third-party-licenses/`（工作流用 `cargo vendor` 收集每个依赖的许可证文件）。
  egui 内嵌默认字体的许可证为 `(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`，
  再分发时必须保留署名与许可证文本。
- 发布说明必须包含"尚未真机验证"与"Windows 提权未实现"的警告，以及 `SHA256SUMS` 的校验方法。
- 未完成 `docs/compat.md` 的真机验证前，不得发布正式版本。

## 跨平台验证约定

- 本项目在 Linux 上开发，但 Windows 分支的代码**必须**用交叉检查覆盖，不允许"等真机再说"：
  ```bash
  rustup target add x86_64-pc-windows-msvc
  cargo check  --workspace --all-targets --target x86_64-pc-windows-msvc
  cargo clippy --workspace --all-targets --target x86_64-pc-windows-msvc -- -D warnings
  ```
  `cargo check` / `clippy` 不需要链接器，因此**不需要 Windows 也不需要 mingw**；
  WSL2 同样可用（它就是 Linux）。只有"链接成 exe"和"运行时行为"才需要真机 Windows。
- 交叉检查能抓到类型、借用、trait 实现、cfg 分支缺失等问题；**抓不到**链接错误、
  Windows API 的运行时语义、ACL / 权限问题。后者仍属 `docs/formats.md` 的待验证项。
- 需要产出 `.exe` 时用 mingw-w64 交叉链接（`cargo check` 之外的额外一步）：
  ```bash
  CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
  RUSTFLAGS="-C target-feature=+crt-static" \
  cargo build --release --target x86_64-pc-windows-gnu -p bb-gui -p bb-cli
  ```
  `+crt-static` 必须加：否则产物会依赖 `libgcc_s_seh-1.dll` / `libwinpthread-1.dll`，
  复制到 Windows 时容易漏掉。产物未签名，SmartScreen 会拦截。

## 不确定项的处理（重要）

`docs/formats.md` 第 6 节列出了 V1–V12 待真机验证项。规则：
- 未验证的内容**不得臆测**；在代码中标注"待真机验证"，
  并体现为可配置策略或显式 `NeedsVerification` 错误；
- 遇到这类情况先停下来问 Ocean，或先给出可执行的验证方案；
- 验证结果回填到 `docs/formats.md` 与 `docs/compat.md`。

## 输出格式约定（面向 AI 代理的回答）

1. 先给结论，再展开说明。
2. 新建或大改的文件：给出完整文件内容，并说明文件路径；代码内使用中文行内注释，
   并附可运行的测试。
3. 小改动：只给需要修改的片段与位置（哪个文件、哪个函数、改哪几行），不重写整个文件。
4. 每个阶段结束时列出：完成了什么、如何验证、剩余风险、需要 Ocean 做的真机验证。
