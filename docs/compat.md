# BlueBridge 真机兼容矩阵

本文件记录**真实硬件**上的验证结果。`docs/formats.md` 第 6 节（V1–V12）提出问题，
本文件给出答案；两者必须保持一致。

> **当前状态：模板，尚未填写。** 本项目还没有在任何真实设备上验证过。

## 0. 填写规则（务必遵守）

1. **绝不写入真实密钥。** MAC 地址可以保留（它是地址，不是密钥）；任何密钥、
   ERand、EDIV、IRK、CSRK、LinkKey 一律不记录，需要描述时只写长度与类型。
2. **指纹也请谨慎。** `bluebridge-cli probe` 输出的指纹不可逆、不含密钥，
   但足以确认两把密钥是否相同。可以在私有记录里保留，**不要贴到公开 issue**。
3. 每条结论都要写清"怎么得到的"：命令、BlueBridge 版本、提交哈希。
4. 结论与 `docs/formats.md` 冲突时，**以本文件为准**，并同步修正 `docs/formats.md`
   与代码中的策略默认值。
5. 失败也要记录。失败信息往往比成功更有价值。

---

## 1. 环境矩阵

每台参与验证的机器一行。

| 编号 | 系统 | 版本 | 蓝牙适配器（型号 / 驱动） | 适配器 MAC | BlueZ / 驱动版本 | 文件系统 | 备注 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| A | Windows 11 |  |  | `AA:BB:CC:DD:EE:FF`（示例） |  | NTFS | 快速启动：开/关；BitLocker：开/关 |
| B | Debian |  |  |  | `bluetoothctl --version` | ext4 | 挂载 NTFS 的方式：`ntfs3` / `ntfs-3g` |

记录用命令：

```bash
# Debian
uname -r; cat /etc/os-release | head -3
bluetoothctl --version; dpkg -l | grep -E "bluez|bluez-firmware"
ls -1 /var/lib/bluetooth/
findmnt | grep -i ntfs

# Windows（管理员 / SYSTEM 权限的 shell）
ver; systeminfo | Select-String "OS Version"
Get-PnpDevice -Class Bluetooth | Select-Object FriendlyName, InstanceId
powercfg /a
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power" /v HiberbootEnabled
manage-bde -status
```

---

## 2. 流程验证矩阵

| 方向 | 设备类型 | 结果 | 是否需要重启服务/系统 | 是否出现回滚 | 备注 |
| --- | --- | --- | --- | --- | --- |
| Windows → Linux | 经典（BR/EDR） | 未验证 |  |  |  |
| Windows → Linux | BLE | 未验证 |  |  |  |
| Linux → Windows | 经典（BR/EDR） | 未验证 |  |  |  |
| Linux → Windows | BLE | 未验证 |  |  |  |
| 导出加密（口令） | — | 未验证 | — | — |  |
| 导入时适配器 MAC 不一致 | — | 未验证（预期：直接拒绝） | — | — |  |
| dry-run 零写入 | — | 未验证 | — | — |  |
| 回滚（人为制造失败） | — | 未验证 | — |  |  |

---

## 3. 设备矩阵

每台设备一行。**同一台设备在两个系统里的地址都要记**（用于 V8）。

| 设备 | 类型 | Windows 地址 | Linux 地址 | 是否漂移 | Windows 侧密钥 | Linux 侧密钥节 | 所需字节序策略 | probe 是否比对成功 | 备注 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 示例键盘 | 经典 | `11:22:33:44:55:66` | `11:22:33:44:55:66` | 否 | LinkKey（16 字节） | `[LinkKey]` | 不涉及 | — | 示例行，请替换 |
| 示例鼠标 | BLE | `11:22:33:44:55:67` | `11:22:33:44:55:68` | 是（+1） | LTK / IRK / ERand / EDIV | `[LongTermKey]` `[IdentityResolvingKey]` | ERand：?；EDIV：?；IRK：? | 未验证 | 示例行，请替换 |

"所需字节序策略"填写 `as_is` / `reversed` / `big_endian` / `little_endian` / `swapped16` / `无法确定`。

---

## 4. V1–V12 回填表

问题描述见 `docs/formats.md` 第 6 节。

| 编号 | 问题 | 状态 | 结论 | 证据（命令 / 输出摘要） | 影响的代码 |
| --- | --- | --- | --- | --- | --- |
| V1 | Windows 键路径与经典/BLE 存储形态 | 未验证 |  |  | `bb-windows/src/layout.rs`（`Layout::unverified_default`） |
| V2 | BLE 子键内的值清单与类型 | 未验证 |  |  | `layout.rs` 的 `BleValueNames`、`WindowsPolicy::erand_write_kind` |
| V3 | ERand / EDIV / IRK / CSRK 字节序 | 未验证 |  |  | `bb-bluez::ConversionPolicy`、`bb-windows::WindowsPolicy` |
| V4 | 以 SYSTEM 权限读写 BTHPORT 的最稳妥方式 | 未验证 |  |  | Windows 提权实现（本期未实现） |
| V5 | BlueZ 写入时机与 bluetoothd 是否覆盖 `info` | 未验证 |  |  | `bb-bluez/src/write.rs`、`service.rs` |
| V6 | BlueZ `info` 往返保真 | 未验证 |  |  | `bb-bluez/src/ini.rs` |
| V7 | 经典 vs BLE 判定（BlueZ 侧） | 未验证 |  |  | `bb-bluez/src/convert.rs` |
| V8 | 地址漂移规律与 `Address` 值 | 未验证 |  |  | `bb-core/src/mapping.rs`（`drift_candidates`） |
| V9 | 设备名与配对时间的来源 | 未验证 |  |  | `bb-core/src/model.rs`（`paired_at`） |
| V10 | 共享 NTFS 分区的可写性与休眠/快速启动/BitLocker | 未验证 |  |  | `bb-gui` 环境检查、`bb-windows/src/faststart.rs` |
| V11 | BlueZ 目录名大小写与格式 | 未验证 |  |  | `bb-bluez/src/store.rs` |
| V12 | 导入后生效条件 | 未验证 |  |  | `bb-gui` 的"下一步指引"文案 |

---

## 5. 已知不工作 / 明确不支持

| 项目 | 说明 |
| --- | --- |
| Windows 提权（UAC）+ 管道 IPC | **未实现**。提权后的进程无法继承我们的 stdin/stdout，需要命名管道；改用临时文件会让密钥落盘，因此 `Elevation::WindowsRunas` 显式返回 `Unsupported`。 |
| macOS | 本期不实现，仅保证编译通过。 |
| 离线改写 Windows 注册表 hive | 明确禁止。Windows 侧写入只能由 Windows 自己在高权限下完成。 |
| 网盘 / 短码中转 | 本期不做，只预留接口。 |
| 自动地址映射 | 明确不做。漂移规律未验证，自动猜测会把密钥写到错误的设备上。 |
| 自动重命名 BlueZ 目录或注册表键 | 明确不做。重命名会丢弃其中的其他状态。 |

---

## 6. 一次验证的记录模板

复制以下内容，填好后追加到本文件对应小节。

```markdown
### <日期> · <方向> · <设备名>

- BlueBridge 版本 / 提交：`0.1.0` / `<commit>`
- 环境：Windows 11 <版本> ↔ Debian <版本>，适配器 <型号> `<MAC>`
- 导出：成功 / 失败；是否加密：是 / 否；文件名：`<name>.bbexp`
- 预览：列出了 N 项改动；dry-run 后目录快照是否变化：是 / 否
- 执行：成功 / 失败；是否回滚：是 / 否；回滚是否完全成功：是 / 否
- 生效条件：直接可用 / 需重启 bluetoothd / 需重启系统 / 其他
- probe 比对：<字段> Windows `<指纹>` ↔ Linux `<指纹>` → 结论
- 遇到的问题：
- 备注：
```

---

## 7. 签署

| 日期 | 验证人 | 范围 | 结论 |
| --- | --- | --- | --- |
|  |  |  |  |
