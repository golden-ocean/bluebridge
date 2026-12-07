# BlueBridge 格式与字段映射（草稿 · M0）

> 状态：**草稿，未经真机验证**。本文档中所有标记为 ⚠️ / ❓ 的内容都不得在代码里硬编码成单一假设。
> 本文档只依据公开格式资料与公开博客/维基的线索整理，**未复制任何第三方项目代码**；所有实现由本项目自行编写。
> 编写日期：2026-12-06。开发基准：Debian（真机验证在 MVP 之后由 Ocean 执行）。

## 0. 置信度约定

| 标记 | 含义 | 代码处理要求 |
| --- | --- | --- |
| ✅ | 多份公开资料一致，结构可信 | 可按此实现，但仍需本项目真机确认一次 |
| ⚠️ | 公开资料互相冲突，或依赖设备/系统版本 | 必须做成"每设备可覆盖的策略"，禁止硬编码 |
| ❓ | 无可靠依据 | 代码中禁止出现假设；只能留 TODO 并在 GUI 提示 |

## 1. 已确认的项目决策（来自 Ocean 的答复）

| # | 议题 | 决定 |
| --- | --- | --- |
| 1 | 许可 | 单一 MIT |
| 2 | 口令加密 | 使用 `age`（不再自建 argon2+chacha20poly1305） |
| 3 | 冲突语义 | 逐设备记录 + 时间戳，导入时按设备合并并提示冲突（不做整份快照覆盖） |
| 4 | 特权帮助程序 | **同一个可执行文件**的 `--helper` 子命令；IPC 走管道（密钥不落盘） |
| 5 | dry-run 权限 | 方案 A：dry-run 也走 helper，但请求为只读类型 |
| 6 | 界面语言 | 前期英文界面 + 中文后置；i18n 抽象先预留；egui 采用稳定版本（具体版本在 M1 核实并锁定） |
| 7 | 完整性提示 | 导出文件带 `exported_at` / `source_os` / 逐设备 `paired_at`，并提示文件新旧与来源 |
| 8 | 开发与验证 | 现阶段在 Debian 开发；有 MVP 后由 Ocean 做真机验证 |

### 关于第 5 条的补充建议（需你确认）

不建议"直接以管理员身份运行 GUI"。理由：GUI 会解析不可信的导入文件并做渲染，长期以管理员/SYSTEM 身份运行会放大攻击面。方案 A 的做法是：GUI 始终普通权限，只在真正需要读写系统蓝牙数据的那几秒通过 `pkexec`（Linux）/ UAC（Windows）拉起 `--helper`，且 helper 的接口最小化——**只读请求在 helper 代码层面就不可能触发任何写操作**（不共享写路径的函数）。

## 2. 导出文件格式 v1

### 2.1 封装与扩展名

- 扩展名统一 `.bbexp`，内容自描述：
  - 以 `age-encryption.org/v1` 开头（二进制 age）或以 `-----BEGIN AGE ENCRYPTED FILE-----` 开头（ASCII armor）→ age 加密文件（口令保护）。
  - 否则视为 UTF-8 JSON（明文）。
- 加密方式：age 的**口令（passphrase）recipient**。注意 age 的口令 KDF 是 **scrypt**，不是 argon2——这是选择 age 的必然结果，在此明确记录，避免后续文档与实现不一致。
- **M2 已定**：写出时使用**二进制** age 密文（体积更小、依赖更少）；读入时**同时接受**二进制与 ASCII armor（便于用户用 `age` 命令行工具手工处理）。
- 口令策略：最短 12 个字符（`MIN_PASSPHRASE_LEN`）。age 的 scrypt 能提高穷举成本，但弱口令仍是主要风险，GUI 需提示用户。
- age 版本说明：当前使用 `age 0.13`（`default-features = false, features = ["armor"]`）。其文档声明 **1.0 之前的版本仅供测试用途**，这一点在选择依赖时已知悉并记录在此。

### 2.2 顶层结构

```json
{
  "format": "bluebridge-export",
  "version": 1,
  "exported_at": "2026-12-06T12:34:56Z",
  "source_os": "windows",
  "tool_version": "0.1.0",
  "adapter": {
    "mac": "AA:BB:CC:DD:EE:FF",
    "name": "Intel Wireless Bluetooth"
  },
  "devices": [ /* 见 2.3 */ ],
  "integrity": {
    "algorithm": "sha256",
    "payload_digest": "<64 位十六进制>"
  },
  "notes": "optional free text"
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `format` | string | 是 | 固定 `bluebridge-export`，用于识别文件类型 |
| `version` | u32 | 是 | 格式版本，当前为 1；导入时遇到更高版本必须拒绝并提示升级 |
| `exported_at` | RFC3339 string | 是 | 导出时刻（UTC） |
| `source_os` | enum | 是 | `windows` / `linux`；用于 GUI 提示"这份文件来自哪一侧" |
| `tool_version` | string | 是 | 生成该文件的 BlueBridge 版本 |
| `adapter.mac` | MAC string | 是 | 适配器 MAC，**导入前必须与本机适配器 MAC 一致，否则拒绝** |
| `adapter.name` | string | 否 | 仅展示用，长度与字符集需校验 |
| `devices` | array | 是 | 设备列表，可为空数组 |
| `integrity.payload_digest` | hex string | 是 | 对"除 `integrity` 外的全部内容按规范化 JSON 序列化"求 SHA-256 |
| `notes` | string | 否 | 自由文本，仅展示 |

`integrity` 的定位：**只用于发现截断/损坏/意外改动，不是认证**。任何能改文件的人都能同时改 payload 与摘要，因此它不能替代加密，也不能作为"文件可信"的依据。

**M2 已定的规范化定义**（实现见 `bb-core::export::compute_digest`）：

1. 取除 `integrity` 外的全部字段（`format`、`version`、`exported_at`、`source_os`、`tool_version`、`adapter`、`devices`、`notes`）；
2. 序列化为 `serde_json::Value`，再重新序列化为紧凑字符串。serde_json 默认不保留对象插入顺序，**键按字典序**排列，因此结果与结构体字段声明顺序无关；
3. 对该 UTF-8 字符串求 SHA-256，输出**大写十六进制**（64 个字符）；
4. 校验时重新计算并与 `payload_digest` 比较，不匹配即拒绝（`DigestMismatch`）。

### 2.3 设备条目

```json
{
  "mac": "11:22:33:44:55:66",
  "name": "Fake Mouse",
  "kind": "ble",
  "address_type": "public",
  "alias_macs": ["11:22:33:44:55:67"],
  "paired_at": "2026-12-01T08:00:00Z",
  "classic": null,
  "ble": {
    "ltk": "00112233445566778899AABBCCDDEEFF",
    "irk": "FFEEDDCCBBAA99887766554433221100",
    "csrk": null,
    "ediv": 0,
    "erand": "0000000000000000",
    "enc_size": 16,
    "authenticated": false
  },
  "extra": {
    "bluetooth_version_hint": "5.1"
  }
}
```

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `mac` | MAC string | 是 | 设备"身份地址"（identity address）。⚠️ 与 Windows 子键名 / BlueZ 目录名的关系见第 5 节 |
| `name` | string | 否 | 仅展示用。**绝不参与任何路径或注册表键名拼接** |
| `kind` | enum | 是 | `classic` / `ble` / `dual`（同时有 LinkKey 与 LTK）/ `unknown` |
| `address_type` | enum | 否 | `public` / `random` / `unknown` |
| `alias_macs` | array\<MAC\> | 否 | 手动地址映射：同一设备在另一系统出现的其他地址（如 ±1 漂移）。导入时用于匹配目标系统已有条目 |
| `paired_at` | RFC3339 string | 否 | 该设备最近配对时间；来源与可靠性 ⚠️（见 V9）。缺失时冲突判定退化为"提示用户选择" |
| `classic` | object / null | 否 | 经典蓝牙密钥，见下 |
| `ble` | object / null | 否 | BLE 密钥，见下 |
| `extra` | object | 否 | 诊断信息，**不得包含任何密钥**；导入时整体忽略 |

`classic` 对象：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `link_key` | 32 位十六进制 | 16 字节 LinkKey，大写、无分隔符 |
| `key_type` | u8 | BlueZ `Type`（⚠️ Windows 侧是否有对应值未知，见 V1/V2） |
| `pin_length` | u8 | BlueZ `PINLength` |

`ble` 对象：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `ltk` | 32 位十六进制 | 16 字节 LTK |
| `irk` | 32 位十六进制 / null | 16 字节 IRK，可缺失 |
| `csrk` | 32 位十六进制 / null | 16 字节 CSRK，可缺失 |
| `ediv` | u16 | 0..=65535 |
| `erand` | 16 位十六进制 | 8 字节 ERand，**以字节序列原样保存，不做隐式反转** |
| `enc_size` | u8 | 0..=16（BlueZ `EncSize` / Windows `KeyLength`） |
| `authenticated` | bool | 配对是否经过 MITM 保护 |

关键约定：**导出文件里的所有密钥一律是"字节序列的十六进制原样表示"，字节序反转只发生在"导入目标系统"这一侧，并且是可配置策略**。这样导出文件本身不会因为某个设备的字节序假设不同而失真。

### 2.4 合并与冲突语义（对应决策 3）

- 设备身份 = (`adapter.mac`, `mac`)。`alias_macs` 只用于在目标系统里找到"同一设备的另一地址"，不改变身份。
- 导入时逐设备比较：
  - 目标系统无此设备 → 标记"新增"。
  - 目标系统有此设备且所有密钥字段相同 → 标记"无变化"，跳过。
  - 目标系统有此设备但密钥不同 → 标记"冲突"，展示两侧字段级差异（**只展示"哪些字段不同"与长度，不展示密钥值**），由用户选择覆盖 / 保留 / 跳过。
- 时间戳（`paired_at` / `exported_at`）只用于**提示**"哪一侧可能更新"，不做自动裁决。
- 从不静默覆盖；`--yes` 只跳过确认，不改变冲突需要显式策略的事实（冲突策略本身需在 CLI 显式给出）。

## 3. 三方字段映射

### 3.1 Windows 注册表（全部 ⚠️，需 V1/V2 验证）

公开资料一致指向的根路径（⚠️ 需确认 Windows 11 当前版本是否一致）：

```
HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys
  └─ <适配器 MAC，12 位十六进制，无分隔符>            ← 适配器键
       ├─ (值) <设备 MAC，12 位十六进制> : REG_BINARY, 16 字节   ← 经典蓝牙 LinkKey
       └─ (子键) <设备 MAC，12 位十六进制>                       ← BLE 设备
            ├─ LTK       : REG_BINARY, 16 字节
            ├─ IRK       : REG_BINARY, 16 字节
            ├─ CSRK      : REG_BINARY, 16 字节
            ├─ ERand     : REG_BINARY(8) 或 REG_QWORD(8)   ← ⚠️ 类型不统一
            ├─ EDIV      : REG_DWORD
            ├─ KeyLength : REG_DWORD
            ├─ Address   : REG_BINARY / REG_SZ            ← ⚠️ 真实 identity address（单一来源）
            └─ 可能存在未命名值（默认值）                   ← ⚠️ 语义未知
```

其他可能相关路径（❓/⚠️）：
- `HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices\<设备 MAC>` —— 设备名等展示信息（⚠️ 单一来源）。
- `...\Services\BTHLE\Parameters\...` —— 是否存在 BLE 专用键 ❓。
- `CurrentControlSet` 与 `ControlSet00X` 的选择 ❓（必须用 `CurrentControlSet` 语义，或通过 `Select` 值确定当前 control set）。
- 访问权限：该子树通常**只有 SYSTEM 可读**（⚠️，需 V4 验证 ACL）。

### 3.2 BlueZ `info` 文件（结构 ✅，细节 ⚠️）

路径：`/var/lib/bluetooth/<适配器 MAC>/<设备 MAC>/info`，INI 风格。公开资料中出现的节与键：

| 节 | 键 | 示例值 | 说明 |
| --- | --- | --- | --- |
| `[General]` | `Name` | `M585/M590` | 设备名 |
| | `Class` | | 经典设备类别 |
| | `Appearance` | | BLE 外观 |
| | `AddressType` | `public` / `static` / `random` | ⚠️ 取值集合待确认 |
| | `SupportedTechnologies` | `LE;` / `BR/EDR;` | ✅ 可用于区分经典与 BLE（版本相关，⚠️） |
| | `Trusted` / `Blocked` / `WakeAllowed` | `true`/`false` | |
| | `Services` | | |
| `[LinkKey]` | `Key` | 32 位十六进制 | 经典 LinkKey |
| | `Type` | `4` | ⚠️ 语义与取值范围待确认 |
| | `PINLength` | `0` | |
| `[LongTermKey]` | `Key` | 32 位十六进制 | LTK |
| | `Authenticated` | `0`/`1` | |
| | `EncSize` | `16` | |
| | `EDiv` | 十进制 | |
| | `Rand` | 十进制（uint64） | 对应 Windows ERand |
| `[PeripheralLongTermKey]` | `Key` | | ⚠️ 部分设备需要（Logitech 等） |
| `[SlaveLongTermKey]` | `Key` | | ⚠️ 同上 |
| `[IdentityResolvingKey]` | `Key` | 32 位十六进制 | IRK |
| `[LocalSignatureKey]` | `Key` / `Counter` / `Authenticated` | | CSRK（本地） |
| `[RemoteSignatureKey]` | `Key` / `Counter` / `Authenticated` | | CSRK（远端） |
| `[ConnectionParameters]` | `MinInterval`/`MaxInterval`/`Latency`/`Timeout` | | 非密钥，原样保留 |
| `[DeviceID]` | `Source`/`Vendor`/`Product`/`Version` | | 非密钥，原样保留 |

注意事项：
- BlueZ 版本敏感（Debian 12 常见 BlueZ 5.66；不同版本节集合不同）→ 解析器必须**保留未知节与未知键原样**（M3 的往返保真要求）。
- 目录名大小写：公开样例中适配器与设备目录多为大写带冒号，⚠️ 需 V11 确认；实现上必须大小写不敏感地匹配、且写入时遵循本机既有风格。
- 老版本 BlueZ 可能使用 `/var/lib/bluetooth/<adapter>/linkkeys` 单一文件（⚠️，本项目只支持 info 目录结构，遇到旧格式给出明确错误）。

### 3.3 Windows → 导出 → BlueZ 映射（每行含置信度）

| 导出字段 | Windows 来源 | BlueZ 目标 | 转换 | 置信度 |
| --- | --- | --- | --- | --- |
| `adapter.mac` | 适配器键名 | 目录名 | 12 位十六进制 ↔ `AA:BB:CC:DD:EE:FF` | ⚠️ 大小写/分隔符 |
| `classic.link_key` | 适配器键下以设备 MAC 命名的 REG_BINARY(16) | `[LinkKey] Key` | 字节原样 → 32 位大写十六进制 | ⚠️ V1 |
| `classic.key_type` | ❓ 未发现对应值 | `[LinkKey] Type` | 导入 BlueZ 时若未知则保留目标侧原值 | ❓ |
| `classic.pin_length` | ❓ | `[LinkKey] PINLength` | 同上 | ❓ |
| `ble.ltk` | BLE 子键 `LTK` REG_BINARY(16) | `[LongTermKey] Key`（必要时同时写 `[PeripheralLongTermKey]`/`[SlaveLongTermKey]`） | 字节原样 → 大写十六进制 | ⚠️ V2/V3；写哪些节与设备相关 |
| `ble.irk` | BLE 子键 `IRK` REG_BINARY(16) | `[IdentityResolvingKey] Key` | **是否字节反转 ⚠️ 冲突** | ⚠️ V3 |
| `ble.csrk` | BLE 子键 `CSRK` REG_BINARY(16) | `[LocalSignatureKey] Key` | 是否反转 ⚠️ | ⚠️ V3 |
| `ble.ediv` | BLE 子键 `EDIV` REG_DWORD | `[LongTermKey] EDiv` | 十六进制 → 十进制；**是否反转 ⚠️ 冲突** | ⚠️ V3 |
| `ble.erand` | BLE 子键 `ERand` REG_BINARY(8)/REG_QWORD | `[LongTermKey] Rand` | 8 字节 → uint64 十进制；**多数资料要求先反转字节，少数不反转 ⚠️** | ⚠️ V3 |
| `ble.enc_size` | BLE 子键 `KeyLength` REG_DWORD | `[LongTermKey] EncSize` | 直接映射；⚠️ 有资料称某些设备需把 12 改成 0 | ⚠️ V3 |
| `ble.authenticated` | ❓ | `[LongTermKey] Authenticated` | 未知时保留目标侧原值 | ❓ |
| `mac` | BLE 子键名 / 经典值名；真实身份地址可能来自子键内 `Address` | 设备目录名 | 见第 5 节 | ⚠️ V8 |
| `name` | `Parameters\Devices\<mac>`（⚠️） | `[General] Name` | 仅展示；不参与路径 | ⚠️ V9 |

### 3.4 BlueZ → 导出 → Windows（反向）

| 导出字段 | BlueZ 来源 | Windows 目标 | 转换 | 置信度 |
| --- | --- | --- | --- | --- |
| `classic.link_key` | `[LinkKey] Key` | 适配器键下设备 MAC 命名的 REG_BINARY(16) | 十六进制 → 16 字节原样 | ⚠️ V1 |
| `ble.ltk` | `[LongTermKey] Key`（及 Peripheral/Slave 变体，若存在则需确认取哪一个 ⚠️） | BLE 子键 `LTK` | 十六进制 → 16 字节 | ⚠️ V2 |
| `ble.irk` | `[IdentityResolvingKey] Key` | BLE 子键 `IRK` | 是否反转 ⚠️ | ⚠️ V3 |
| `ble.csrk` | `[LocalSignatureKey] Key` | BLE 子键 `CSRK` | 是否反转 ⚠️ | ⚠️ V3 |
| `ble.ediv` | `[LongTermKey] EDiv` | BLE 子键 `EDIV` REG_DWORD | 十进制 → DWORD；是否反转 ⚠️ | ⚠️ V3 |
| `ble.erand` | `[LongTermKey] Rand` | BLE 子键 `ERand` | uint64 → 8 字节；是否反转 ⚠️；写入类型（BINARY/QWORD）⚠️ | ⚠️ V2/V3 |
| `ble.enc_size` | `[LongTermKey] EncSize` | BLE 子键 `KeyLength` | 直接映射 | ⚠️ |
| 经典设备的 BLE 侧 | BlueZ 中若同时存在 `[LinkKey]` 与 LTK 节 → `kind = dual` | Windows 侧可能需要同时写值与子键 | ⚠️ 结构待验证 | ⚠️ V1/V2 |

### 3.5 M3 实现约定（`bb-bluez` 已落地）

以下约定已在 `bb-bluez` 实现，属于"实现选择"而非格式事实，一并记录以便回溯：

| 主题 | 约定 |
| --- | --- |
| 往返保真 | 未改动的行逐字节保留：注释、空行、未知节与未知键、重复键、行内空白、BOM、LF/CRLF 混用、末尾有无换行。只有被显式写入的键会被重写为 `Key=Value` 规范形式 |
| 备份 | 与原文件同目录：`info.<YYYYmmdd>T<HHMMSS>Z[-N].bak`，以 `create_new` + `0600` 创建（不覆盖已有备份）。同目录保证回滚时能原子替换 |
| 写入 | 临时文件 `.info.bb-tmp-N`（`create_new` + `0600`）→ `fsync` → 设定原文件权限位 → `rename` → `fsync` 目录 → 复核磁盘字节与预期一致 |
| dry-run | 只读：不解包写盘、不创建目录、不创建备份、不写临时文件、不改 mtime（测试用目录快照比对验证） |
| 回滚 | 每个写步骤都登记逆操作，失败时**逆序**执行；报告区分"已回滚"与"回滚失败（需人工介入）"。备份文件不会被自动删除，作为人工兜底 |
| 目录匹配 | 按解析后的 MAC 匹配已有目录（大小写与分隔符不敏感），**不做任何重命名**；`alias_macs` 只用于查找已有目录 |
| 设备名 | 已存在的 `info` **不覆盖** `[General] Name`；仅在新建文件时写入 |
| 未验证转换 | `erand` / `irk` / `csrk` / LTK 额外节 / CSRK 目标节都必须由 `ConversionPolicy` 显式指定，否则返回 `NeedsVerification`（绝不猜测） |
| bluetoothd | **不启停服务**（V5 待验证）；`bb-bluez` 只提供只读状态探测 |
| 已知限制 | 无法保留原文件属主（不引入 libc / 不使用 `unsafe`）；helper 以 root 运行时新建文件属主为 root。`Trusted` / `Blocked` / `Class` 等非密钥字段一律不写入 |

### 3.6 M4 实现约定（`bb-windows` 已落地）

| 主题 | 约定 |
| --- | --- |
| 抽象 | `RegistryReader` / `RegistryWriter` 两个 trait；`FakeRegistry` 内存实现模拟"键名与值名大小写不敏感"并记录写日志，供任意平台测试 |
| 真实实现 | 仅 `cfg(windows)` 编译，基于 `winreg`（安全封装，本项目不使用 `unsafe`）；读取只走 `enum_keys` / `enum_values`，写入只走 `set_raw_value`（显式类型码与字节），不做隐式类型转换 |
| 路径 | 键路径 = 布局根键 + 由 `Mac` 渲染的键名；自由文本永不参与路径拼接 |
| dry-run | `preview` 的泛型约束**不含** `RegistryWriter`，在类型层面无法写注册表 |
| 备份与回滚 | 写前读出原值登记撤销步骤（覆盖回原值 / 删除新增值 / 删除新建键），失败时逆序回滚；回滚失败会列出路径与原因，提示人工介入 |
| 复核 | 写入后逐个读回并比对，防止其他进程并发改写 |
| 字节序分工 | 导出文件保存**源系统字节序列原样**：从 Windows 读 `REG_BINARY` 不做任何反转；反转/字节序只在写入目标系统时由目标侧策略决定。`ediv`（`u16` ↔ `REG_DWORD`）与 `REG_QWORD` 形态的 `ERand` 必须由 `WindowsPolicy` 显式指定，否则 `NeedsVerification` |
| 设备名 | 默认**不读取**（V9 未验证）；布局里显式开启后才读 `Parameters\Devices\<mac>` 下的值名 |
| 地址 | `Address` 值只记录到 `extra`，**不做自动映射**（第 5 节） |
| 快速启动 | 只读 `Session Manager\Power\HiberbootEnabled`，任何失败都返回 `Unknown`（只给警告与指引，不报错） |
| 结构探测 | `probe_structure` / `render_structure` 输出键路径、值名、类型、长度，**不含任何值**，用于回填 V1/V2 |
| 已知限制 | 无法在不提权的情况下读 `BTHPORT\Parameters\Keys`；`delete_key` 要求键为空（回滚失败时需人工清理）；不做键重命名（留到 M7） |

### 3.7 M5 实现约定（`bb-transfer` / `bb-helper` 已落地）

| 主题 | 约定 |
| --- | --- |
| 传输抽象 | `Transport` trait；本期实现 `SharedFileTransport`（共享分区目录）与 `ManualFileTransport`（用户选定的单个文件）。`RemoteTransport`（短码 + 加密中转）只固定接口形状，**不实现** |
| 文件名 | `bluebridge-<适配器 MAC 12 位大写十六进制>-<YYYYmmdd>T<HHMMSS>Z[-N].bbexp`，白名单校验（只允许 `[0-9A-Za-z._-]`、长度上限、结构必须匹配），因此不可能拼出目录之外的路径 |
| 写盘 | 创建即 `0600`（Unix）+ 临时文件 + 原子重命名；`put` **不覆盖**已有文件，覆盖只能显式调用 `ManualFileTransport::replace` |
| TOCTOU | 读到的内容附带指纹（长度 + SHA-256 + mtime）；"预览 → 执行"之间必须用 `ensure_unchanged` 复核，不一致即作废预览结果 |
| helper 形态 | 同一个可执行文件的 `--helper` 子命令（Linux 由 `pkexec` 调起、Windows 由 UAC 提权）；一次请求、一次响应、随即退出，特权进程不常驻 |
| helper 接口 | 只有 6 个操作：`inspect` / `read_state` / `write_state`（`dry_run` 时只读）/ `restore_backup` / `probe_structure` / `probe_keys`（M7 新增，只返回指纹）。请求与响应经 stdin / stdout 管道交换，**密钥不落盘** |
| 路径隔离 | 特权进程**不接受调用方传来的任何路径**：注册表键路径与 BlueZ 目录都由它按固定布局 + 已校验 MAC 自行构造 |
| 校验 | `write_state` 必须先做结构校验 + 摘要校验，并确认适配器 MAC 与本机一致，否则拒绝 |
| 策略 | 请求里的转换策略开启 `deny_unknown_fields`，避免"看起来设置了、实际被忽略" |
| 回滚 | Linux 侧 `restore_backup` 只接受设备 MAC，由特权进程自己挑最近一次备份，不接受路径 |
| 已知限制 | Windows 上 `0600` 语义不适用，共享分区导出文件依赖分区自身 ACL（待验证）；`dry_run` 预览仍需提权（读系统状态本身需要权限） |

### 3.8 M6 实现约定（`bb-gui` 向导与后端抽象已落地）

| 主题 | 约定 |
| --- | --- |
| 状态机 | `flow::Wizard` 七步（环境检查 → 方向 → 设备 → 预览 → 确认 → 执行 → 下一步指引），只依赖 `Backend` trait，可完全无界面测试 |
| 环境检查 | 只给警告与指引，不因环境问题直接失败；多适配器时停在当前步骤要求用户显式选择 |
| 适配器一致性 | 导入时导出文件的适配器 MAC 必须与本机一致，否则拒绝（不询问、不覆盖） |
| 预览 | 只有导入方向需要预览；预览与执行都基于"按所选设备重建并重新计算摘要"的导出文件，未选中的设备不会进入写入流程 |
| 导出 | 执行步骤写共享分区文件（创建即 0600、不覆盖），文件名由 `bb-transfer` 生成 |
| 提权 | `SubprocessHelper` 用 `pkexec`（Linux）调起同一可执行文件的 `--helper`，请求经管道传输；**Windows UAC 提权 + 管道 IPC 本期未实现**（需要命名管道，避免让密钥落盘） |
| 语言 | `i18n::Msg` 枚举索引全部文案，英文与中文同时提供；界面代码不得硬编码字符串 |
| 字体 | 运行时探测系统 CJK 字体（白名单路径 + 大小上限），不内嵌子集；找不到则回退英文并提示 |
| 未验证提示 | 环境检视结果与下一步指引都会带上"未经真机验证"提示（V1/V2/V5/V10/V11/V12） |

### 3.9 M7 实现约定（反向链路、BLE 完整、地址映射、指纹探测）

| 主题 | 约定 |
| --- | --- |
| 反向（Linux → Windows） | 与正向对称：Linux 侧 `read_device` 导出 → Windows 侧 `device_plan_for` + `apply` 写入注册表。`bb-helper` 的 Windows `imp` 已有完整实现；**唯一缺口是 UAC 提权 + 管道 IPC**（需要命名管道，见 3.8） |
| 无 LTK 的 BLE 设备 | `BleKeys.ltk` 改为 `Option`；约束是 `ltk`/`irk`/`csrk` **至少有一个**（`BleKeys::has_any_key` + `ExportFile::validate` 强制）。导入时**不写** `[LongTermKey]` 及其附属的 `EncSize`/`EDiv`/`Rand`；目标侧已有 LTK 时**绝不删除**（只警告） |
| 手动地址映射 | `bb_core::AddressMap`（`file_mac` → `local_mac`）。**只接受用户显式输入，绝不自动映射**。校验拒绝自映射、重复目标、链式映射（两个方向都拦）。查找顺序：映射 → 自身 `mac` → `alias_macs` |
| 不做重命名 | 即使通过映射 / 别名命中了已存在的 BlueZ 目录或注册表键，也**只写那个位置，不改名**。目录 / 键重命名会丢弃其中的其他状态，属破坏性操作，需用户手工处理 |
| 漂移候选 | `bb_core::drift_candidates` 给出"整体 ±1"与"末字节 ±1"两组候选，**仅写入 `extra.*.drift_candidates` 供人工判断**，从不进入 `alias_macs` |
| 指纹（V3 判定工具） | `bb_core::probe`：`SHA-256(域前缀 ‖ 字段标签 ‖ 字节)` 取前 8 字节 → 16 位大写十六进制。**摘要输入不含"候选解释"标签**——否则 A 侧 `as_is` 与 B 侧 `reversed` 永远不可比，跨系统比对就失效了 |
| 指纹用法 | 在两个系统各跑 `bluebridge-cli probe`，逐行比对；值相等的那一对即该设备所需的策略。指纹**不可逆但仍属敏感**（足以确认两把密钥是否相同），只用于用户自己比对，不要贴到公开 issue |
| probe 不需要策略 | 两侧的 `probe` 都把所有候选解释各算一个指纹，**不依赖** `ConversionPolicy` / `WindowsPolicy`——策略正是它要帮忙确定的东西 |
| probe 零写入 | 只用 `RegistryReader` / `read_info_doc`；`bb-helper` 的 `ProbeKeys` 是独立只读操作 |
| 协议 | `Operation::ProbeKeys`（响应只含 `DeviceProbeSummary`）；`HelperRequest.mapping`（`AddressMap`，`deny_unknown_fields`）。特权进程收到映射后先 `validate()` 再使用 |

## 4. 字节序与数值转换规则

记号约定：**"字节序列原样"** 指按存储/显示顺序逐字节转十六进制，不做任何反转。

| 密钥 | 长度 | 导出文件表示 | 已知冲突点 |
| --- | --- | --- | --- |
| LinkKey | 16 字节 | 32 位大写十六进制 | 未见反转争议（✅ 相对可信） |
| LTK | 16 字节 | 32 位大写十六进制 | 未见反转争议（✅ 相对可信） |
| IRK | 16 字节 | 32 位大写十六进制 | ⚠️ 有资料要求反转（macOS↔Windows 场景、部分鼠标），也有设备不反转 |
| CSRK | 16 字节 | 32 位大写十六进制 | ⚠️ 同 IRK |
| ERand | 8 字节 | 16 位十六进制（原样） | ⚠️ Windows 侧类型可能是 REG_BINARY 或 REG_QWORD；转 BlueZ `Rand` 十进制时多数资料要求先反转字节，少数称不需反转 |
| EDIV | 2 字节 / DWORD | u16 | ⚠️ 多数资料称十六进制直接转十进制；也有资料称需反转 |

数值范围（导入时必须校验，超界即拒绝）：
- `ediv`: 0..=65535
- `erand`: 0..=2^64-1（BlueZ `Rand` 为无符号十进制）
- `enc_size`: 0..=16
- `pin_length`: 0..=16
- 所有十六进制字段：长度固定、仅 `[0-9A-Fa-f]`、解析后字节数必须与上表一致

**设计结论（重要）**：字节序不是"全局常量"，而是**每个密钥类型 × 每台设备**都可能不同的策略。因此：
1. 导出文件永不隐式反转（见 2.3）。
2. 导入侧使用 `ConversionPolicy`，默认策略待 V3 验证；允许按设备（`mac`）覆盖，策略本身记录在导入报告里，便于复现与排错。
3. M7 提供 `irk-probe`：对同一设备用"反转 / 不反转"两种策略各算一个**不可逆指纹**（如 HMAC-SHA256(key, 固定域分隔串) 的截断），只输出指纹与"是否与目标系统已有值一致"，**绝不输出密钥本身**。这样可以在不知道密钥的前提下判断哪套策略正确。

## 5. 设备类型判定与地址漂移

### 5.1 经典 vs BLE 判定

| 系统 | 判据 | 置信度 |
| --- | --- | --- |
| BlueZ | `[General] SupportedTechnologies` 含 `BR/EDR` / `LE`；或存在 `[LinkKey]` vs `[LongTermKey]` | ✅/⚠️ 版本相关 |
| Windows | 适配器键下"以设备 MAC 命名的值"= 经典；"以设备 MAC 命名的子键"= BLE | ⚠️ V1 |
| 导出文件 | 由上述两侧判据推导；两侧判据冲突时标记 `kind = unknown` 并在 GUI 提示 | — |

### 5.2 地址漂移（±1）与手动映射

公开资料中的现象（⚠️ 单一或少量来源，需 V8 验证）：
- BLE 设备在两个系统中显示的地址可能不同，常见差异是**最后一字节相差 1**（部分鼠标/键盘）。
- Windows 侧 BLE 子键名可能不等于真实 identity address；子键内的 `Address` 值可能是真实地址（⚠️ 单一来源）。
- 某些设备每次配对使用随机地址，需要"最后一次配对时记录的地址"作为基准。

本项目处理方式：
1. 导出时同时记录 `mac`（身份地址）与 `alias_macs`（在另一系统观察到的地址），不猜测漂移规律。
2. 导入时按 `mac` + `alias_macs` 在目标系统里查找匹配项；找不到则作为新增。
3. GUI 提供**手动地址映射**入口：用户显式指定"目标系统中的哪个地址对应此设备"，映射关系写入导出文件/配置，不做自动 ±1 推断（自动推断列为可选功能，默认关闭，⚠️ 需 V8 数据支撑）。
4. 涉及"重命名 BlueZ 设备目录"或"重命名 Windows 子键"的操作属于**破坏性写操作**，必须纳入备份与回滚（见第 8 节）。

## 6. 待真机验证清单

每条包含：问题 → 为何重要 → 验证步骤 → 需要回填的结论。
**所有命令输出在贴回给我之前必须脱敏：MAC 可保留（它是地址不是密钥），密钥一律替换为 `<REDACTED>` 或只保留长度与类型。**

### V1 · Windows 键路径与经典/BLE 的存储形态

- 为何重要：决定 `bb-windows` 的读取与写入结构；也决定 `kind` 判定。
- 步骤（Windows 11，以 SYSTEM 权限运行）：
  1. 用 PsExec 或等效方式取得 SYSTEM 权限的 shell：`psexec.exe -s -i powershell`。
  2. `reg query "HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys" /s`（输出较大，可只导出结构）。
  3. 或：`Get-ChildItem "HKLM:\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys" -Recurse | Select-Object Name, Property`。
  4. 记录：适配器键名格式；经典设备是"值"还是"子键"；值名与值类型、字节长度。
- 回填：适配器键名格式；经典设备存储形态；是否存在 `ControlSet00X` 与 `CurrentControlSet` 的差异。

### V2 · BLE 子键内的值清单与类型

- 为何重要：决定读取/写入哪些值，以及 ERand 的类型（BINARY vs QWORD）。
- 步骤：进入某个 BLE 设备子键，`Get-ItemProperty .` 与 `reg query <子键>`，记录每个值的**名称、类型、字节长度**（值内容脱敏）。
- 回填：值名清单（LTK/IRK/CSRK/ERand/EDIV/KeyLength/Address/其他）；每项类型与长度；是否存在未命名值。

### V3 · ERand / EDIV / IRK / CSRK 的字节序（按设备记录）

- 为何重要：这是最容易出错、且**因设备而异**的部分。
- 步骤：
  1. 选 1~2 台 BLE 设备（鼠标、键盘各一），分别在 Windows 与 Debian 完成配对。
  2. Windows 侧按 V2 记录 ERand/EDIV/IRK 的**原始字节序列**（脱敏：只保留"字节序列的长度与前后各 2 字节"，或用 `Format-Hex` 后自行替换中间字节）。
  3. Debian 侧 `cat /var/lib/bluetooth/<adapter>/<device>/info`，记录 `[LongTermKey]` 的 `EDiv`/`Rand` 与 `[IdentityResolvingKey] Key`（同样脱敏）。
  4. 判断：BlueZ `Rand` 的十进制是否等于 Windows ERand 的"反转后"大端整数；`EDiv` 是否需要反转；IRK 是否需要反转。
- 回填：每台设备的正确策略；是否存在"某些设备反转、某些不反转"的规律。
- 注意：**不需要也不应该把真实密钥贴给我**；只需回答"反转 / 不反转 / 无法确定"以及长度是否一致。

### V4 · 以 SYSTEM 权限读写 BTHPORT 键的最稳妥方式

- 为何重要：决定 `--helper` 在 Windows 侧的提权实现与回滚可行性。
- 步骤：
  1. 记录 `BTHPORT\Parameters\Keys` 及其子键的 ACL：`icacls` / `Get-Acl`（SYSTEM、Administrators、Users 各自的权限）。
  2. 分别验证：普通管理员进程能否读？`psexec -s` 能否读？以 SYSTEM 运行的计划任务能否读？
  3. 验证写入：先导出整键备份（`reg export` 或 `reg save`），再写入一个测试值，确认是否需要额外权限；然后恢复。
  4. 记录 `reg save`/`reg restore` 是否可用于回滚，以及是否需要独占访问。
- 回填：推荐的提权路径；ACL 是否需要临时修改（若需要，如何备份与恢复）；回滚手段。

### V5 · BlueZ 写入时机与 bluetoothd 是否覆盖 `info`

- 为何重要：决定写入流程是否必须先停服务，以及失败回滚路径。
- 步骤（Debian，root）：
  1. `systemctl status bluetooth`、`bluetoothctl --version`、`dpkg -l | grep bluez`。
  2. 备份某设备 `info`；`systemctl stop bluetooth`；手工改动一个**非密钥字段**（如 `Name`）写回；`systemctl start bluetooth`；再观察 `info` 是否被改回/覆盖。
  3. 重复一次，但**不停服务**直接写，观察是否被覆盖、是否需要 `systemctl restart bluetooth` 才生效。
  4. 记录设备是否能立即连接，还是必须重启服务/系统。
- 回填：是否必须 stop → write → start；生效条件；bluetoothd 退出时是否会重写 `info`。

### V6 · BlueZ `info` 往返保真

- 为何重要：M3 要求"未改动内容原样保留"。
- 步骤：对一个真实 `info` 文件，记录节/键顺序、是否有注释、空行、重复键、行尾风格（LF/CRLF）、文件末尾是否有换行；用本项目解析器往返后 `diff`。
- 回填：需要保真的语法特性清单（是否允许注释、是否允许重复键、键值分隔符两侧空格等）。

### V7 · 经典 vs BLE 判定（BlueZ 侧）

- 为何重要：`kind` 判定与写哪些节。
- 步骤：对若干设备记录 `[General] SupportedTechnologies`、`AddressType`、存在哪些密钥节；对照 `bluetoothctl info <mac>` 的输出（`BR/EDR` / `LE` 相关行）。
- 回填：`SupportedTechnologies` 的取值集合与版本；能否作为唯一判据。

### V8 · 地址漂移规律与 `Address` 值

- 为何重要：决定 `mac` / `alias_macs` 与手动映射的设计。
- 步骤：同一台设备在两侧分别配对，记录两侧显示的地址（`bluetoothctl info`、`Get-PnpDevice`/设备属性）；记录 Windows BLE 子键名与子键内 `Address` 值（若存在，脱敏后可保留地址本身）。
- 回填：子键名与真实地址的关系；±1 是否为普遍规律；`Address` 的类型与格式。

### V9 · 设备名与配对时间的来源

- 为何重要：`name` 展示与 `paired_at` 冲突提示。
- 步骤：Windows 侧查 `BTHPORT\Parameters\Devices\<mac>` 与设备属性中的"首次安装时间/上次连接时间"；BlueZ 侧查 `[General] Name` 与文件 mtime（`stat`）。
- 回填：可靠的名字来源；`paired_at` 能取到什么粒度（没有就明确"不可用"，冲突判定退化为人工选择）。

### V10 · 共享 NTFS 分区的可写性与休眠/快速启动/BitLocker 影响

- 为何重要：默认传输方式依赖它。
- 步骤：
  1. Windows：确认"快速启动"是否开启（`powercfg /a`、`reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled`）。
  2. Windows：确认 BitLocker 状态（`manage-bde -status`）。
  3. Debian：`lsblk -f`、`findmnt` 确认挂载参数（`ntfs3` / `ntfs-3g`、是否 `ro`）；尝试在目标目录创建文件。
  4. 记录 Windows 完全关机 vs 重启后，Linux 侧是否出现只读或脏日志提示。
- 回填：环境检查项的判定方法（快速启动、BitLocker、NTFS 锁定）与对应提示文案。

### V11 · BlueZ 目录名大小写与格式

- 为何重要：路径拼接与匹配。
- 步骤：`ls -1 /var/lib/bluetooth/` 与其下设备目录，记录大小写与分隔符。
- 回填：写入新目录时应采用的命名风格。

### V12 · 导入后生效条件

- 为何重要：GUI 的"下一步指引"文案。
- 步骤：导入后分别尝试：直接使用设备 / `systemctl restart bluetooth` / 重启系统，记录哪种必需。
- 回填：两侧的生效条件。

## 7. 明确不臆测的事项（代码中禁止硬编码）

1. Windows 注册表中经典与 BLE 密钥的确切位置、值名与值类型（V1/V2）。
2. ERand / EDIV / IRK / CSRK 的字节序与十进制/十六进制转换（V3）。
3. 以 SYSTEM 权限读写 BTHPORT 键的最稳妥方式与 ACL 处理（V4）。
4. BlueZ 写入时机与 bluetoothd 是否覆盖 `info`（V5）。
5. BLE 设备在两系统间的地址对应关系与漂移规律（V8）。
6. 经典与 BLE 的判定依据（V1/V7）。
7. `[LinkKey] Type`、`PINLength`、`Authenticated` 在 Windows 侧的对应值（❓）。
8. `[PeripheralLongTermKey]` / `[SlaveLongTermKey]` 的写入条件（V3/V7）。

在对应验证完成前，这些位置在代码里必须体现为 `ConversionPolicy` 的可配置项或显式 `Unsupported`/`NeedsVerification` 错误，并在 GUI 中提示"该字段未经真机验证"。

## 8. 与格式相关的安全设计要点

1. **路径只由已校验的 MAC 构造**。`adapter.mac` 与 `device.mac` 必须通过严格正则（`^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`）校验并规范化；`name`、`notes`、`extra` 等自由文本**永不**参与路径或注册表键名拼接，从根上消除 `../` 注入。
2. **导入数据全字段校验**：类型、长度、字符集、数值范围、`version` 上限、未知字段处理（默认忽略并记录，不报错但也不信任）。
3. **适配器 MAC 不一致必须拒绝**，不做"仅警告"。
4. **age 口令保护**：口令经 scrypt 派生；明文导出文件必须在创建时就以"仅当前用户可读"的权限创建（Linux `0600`，Windows 需显式收紧 ACL —— ⚠️ 具体做法待 M5 验证），**不能先写后改权限**（存在窗口期）。
5. **共享分区上的 TOCTOU**：导出文件可能被另一个系统修改。导入流程在"预览（dry-run）"与"执行"之间必须重新读取并复核 `integrity.payload_digest` 与文件大小/mtime；若发生变化，丢弃预览结果并要求重新预览。
6. **digest 不是认证**：不得据此判断文件"可信"，只用于发现意外改动。
7. **重命名类操作（地址漂移）纳入回滚**：BlueZ 设备目录重命名、Windows 子键重命名都必须先备份原状，回滚时恢复原名。
8. **失败自动回滚覆盖所有失败路径**：备份失败、写入失败、重命名失败、服务启停失败、校验失败，任一失败都必须回到"操作前状态"，并在报告中区分"已回滚"与"回滚失败"（后者需要人工介入指引）。

## 9. 参考线索（仅作线索，未作为实现依据）

以下公开资料仅用于形成假设，**本项目不复制其代码**；所有实现依据本文档与公开协议/格式说明自行编写。

- ArchWiki「Bluetooth」章节（BT 5.1 keys、Logitech 地址 +1 现象、ERand/EDIV/IRK 反转的设备差异）。
- BlueZ `info` 文件样例（公开 gist，含 `[General] SupportedTechnologies`、`[IdentityResolvingKey]`、`[LongTermKey]`、`[LinkKey]`）。
- 若干个人博客（Windows↔Linux 手工迁移步骤；BTHPORT 键路径；`ERand`/`EDIV` 反转争议）。
- `age` 项目（口令 recipient 使用 scrypt + ChaCha20-Poly1305）。
- 第三方工具的公开 README 中关于"BLE 子键名与真实 identity address 可能不一致"的描述（仅作为漂移假设来源）。

## 10. 变更记录

| 日期 | 变更 |
| --- | --- |
| 2026-12-06 | M0 初稿：格式 v1 草案、字段映射、字节序争议、待验证清单 V1–V12 |
| 2026-12-07 | M2 定稿：加密封装（写出二进制 age、读入兼容 armor、口令最短 12 字符）、摘要规范化定义（大写十六进制 SHA-256）；实现见 `bb-core` |
| 2026-12-07 | M3：`bb-bluez` 落地——无损 INI 模型、备份 / 原子写入 / 回滚 / dry-run、`ConversionPolicy` 显式策略；实现约定见 3.5 |
| 2026-12-07 | M4：`bb-windows` 落地——注册表抽象 + `FakeRegistry`、布局、转换、写入计划 / 回滚 / dry-run、快速启动检测、脱敏结构探测；实现约定见 3.6 |
| 2026-12-07 | M5：`bb-transfer`（文件名规则、指纹、共享文件 / 手动文件传输）与 `bb-helper`（最小接口的特权帮助程序协议）；实现约定见 3.7 |
| 2026-12-07 | M6（1/2）：`bb-gui` 向导状态机、中英文、字体方案、后端抽象与 `pkexec` 提权调用；实现约定见 3.8 |
| 2026-12-07 | M7：反向链路、BLE 完整（可选 LTK）、手动地址映射、密钥指纹探测（`probe`）；实现约定见 3.9 |
