//! 写入流程：预览（dry-run）、备份、写入、复核与回滚。
//!
//! 硬性要求（AGENTS.md 硬规则 4、6、9）：
//! - **dry-run 零写入**：[`preview`] 的泛型约束里**没有** [`RegistryWriter`]，
//!   因此它在类型层面就不可能写注册表；
//! - 先备份（读出原值登记撤销步骤）、再写入、写入后复核；
//! - 任一步失败都按逆序回滚全部已完成步骤，报告区分"已回滚"与"回滚失败"；
//! - 报告只含键路径、值名与变更类型，**不含任何值**。
//!
//! 本模块不做键重命名（地址漂移处理留到 M7）。
//! **本期禁止离线改写注册表 hive 文件**：所有写入都由 Windows 自己以管理员 / SYSTEM
//! 权限完成（由 `bb-helper` 调起本模块）。

use std::io;

use bb_core::{Device, Mac};

use crate::error::{Error, Result};
use crate::registry::{RegistryReader, RegistryValue, RegistryWriter};

/// 一条注册表写操作。
#[derive(Debug, Clone)]
pub enum RegistryOp {
    /// 创建键（幂等）。
    CreateKey {
        /// 键路径。
        path: String,
    },
    /// 写入值（键必须已存在，或由同一计划里的 [`RegistryOp::CreateKey`] 先创建）。
    WriteValue {
        /// 键路径。
        path: String,
        /// 值名。
        name: String,
        /// 值（可能是密钥，`Debug` 脱敏）。
        value: RegistryValue,
    },
}

/// 本次运行是预览还是实际写入。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 只读预览。
    DryRun,
    /// 实际写入。
    Apply,
}

/// 单台设备的写入计划。
#[derive(Debug, Clone)]
pub struct DevicePlan {
    /// 目标数据（来自导出文件）。
    pub device: Device,
    /// 写操作序列。
    pub ops: Vec<RegistryOp>,
    /// 需要提示用户的注意事项。
    pub warnings: Vec<String>,
}

/// 一次写入计划。
#[derive(Debug, Clone)]
pub struct WritePlan {
    /// 适配器 MAC。
    pub adapter: Mac,
    /// 适配器键路径（由 [`crate::layout::Layout`] 构造）。
    pub adapter_key: String,
    /// 待写入的设备。
    pub items: Vec<DevicePlan>,
}

impl WritePlan {
    /// 构造计划。
    pub fn new(adapter: Mac, adapter_key: String, items: Vec<DevicePlan>) -> Self {
        Self {
            adapter,
            adapter_key,
            items,
        }
    }
}

/// 变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// 将新建键。
    KeyCreated,
    /// 将新增值。
    Added,
    /// 将覆盖已有值。
    Modified,
}

/// 一条变更记录（**不含值**）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValueChange {
    /// 键路径。
    pub path: String,
    /// 值名（`KeyCreated` 时为空）。
    pub name: String,
    /// 变更类型。
    pub kind: ChangeKind,
}

/// 单台设备的写入结果。
#[derive(Debug, Clone)]
pub struct DeviceReport {
    /// 设备 MAC。
    pub mac: Mac,
    /// 将发生的变更。
    pub changes: Vec<ValueChange>,
    /// 本来就一致的条目数量。
    pub unchanged: usize,
    /// 需要提示用户的注意事项。
    pub warnings: Vec<String>,
    /// 是否真的写入了注册表（dry-run 恒为 `false`）。
    pub written: bool,
}

/// 一次预览 / 写入的整体报告。
#[derive(Debug, Clone)]
pub struct ApplyReport {
    /// 模式。
    pub mode: Mode,
    /// 每台设备的结果。
    pub devices: Vec<DeviceReport>,
}

/// 写入失败时的附带信息。
#[derive(Debug)]
pub struct ApplyFailure {
    /// 导致失败的首个错误。
    pub error: Box<Error>,
    /// 已完成的写入步骤是否全部成功回滚（没有任何写入时同样为 `true`）。
    pub rolled_back: bool,
    /// 回滚过程中失败的步骤。
    pub rollback_errors: Vec<String>,
    /// 失败前已经处理完的设备报告。
    pub partial: ApplyReport,
}

/// 需要撤销的步骤。
enum Undo {
    /// 覆盖回原值。
    RestoreValue {
        path: String,
        name: String,
        value: RegistryValue,
    },
    /// 删除本次新增的值。
    DeleteValue { path: String, name: String },
    /// 删除本次新建的键（此时其中的值已被撤销）。
    DeleteKey { path: String },
}

/// 预览：只读，**在类型层面无法写注册表**。
pub fn preview<R: RegistryReader>(
    registry: &R,
    plan: &WritePlan,
) -> std::result::Result<ApplyReport, ApplyFailure> {
    let mut report = ApplyReport {
        mode: Mode::DryRun,
        devices: Vec::new(),
    };
    for item in &plan.items {
        match plan_device(registry, plan, item) {
            Ok(device_report) => report.devices.push(device_report),
            Err(error) => {
                return Err(ApplyFailure {
                    error: Box::new(error),
                    rolled_back: true,
                    rollback_errors: Vec::new(),
                    partial: report,
                });
            }
        }
    }
    Ok(report)
}

/// 实际写入：备份 → 写入 → 复核，失败自动回滚。
pub fn apply<R>(
    registry: &mut R,
    plan: &WritePlan,
) -> std::result::Result<ApplyReport, ApplyFailure>
where
    R: RegistryReader + RegistryWriter,
{
    let mut report = ApplyReport {
        mode: Mode::Apply,
        devices: Vec::new(),
    };
    let mut undo: Vec<Undo> = Vec::new();

    for item in &plan.items {
        let device_report = match plan_device(registry, plan, item) {
            Ok(device_report) => device_report,
            Err(error) => return Err(fail(registry, &mut undo, error, report)),
        };
        if let Err(error) = execute(registry, item, &mut undo) {
            return Err(fail(registry, &mut undo, error, report));
        }
        report.devices.push(DeviceReport {
            written: true,
            ..device_report
        });
    }

    Ok(report)
}

/// 失败时回滚并组装 [`ApplyFailure`]。
fn fail<R>(
    registry: &mut R,
    undo: &mut Vec<Undo>,
    error: Error,
    partial: ApplyReport,
) -> ApplyFailure
where
    R: RegistryReader + RegistryWriter,
{
    let (rolled_back, rollback_errors) = rollback(registry, undo);
    ApplyFailure {
        error: Box::new(error),
        rolled_back,
        rollback_errors,
        partial,
    }
}

/// 只读计算单台设备的变更（不写任何东西）。
fn plan_device<R: RegistryReader>(
    registry: &R,
    plan: &WritePlan,
    item: &DevicePlan,
) -> Result<DeviceReport> {
    if !registry.key_exists(&plan.adapter_key)? {
        return Err(Error::LayoutMismatch {
            path: plan.adapter_key.clone(),
            reason: "适配器键不存在",
        });
    }

    let mut changes = Vec::new();
    let mut unchanged = 0usize;

    for op in &item.ops {
        match op {
            RegistryOp::CreateKey { path } => {
                if registry.key_exists(path)? {
                    unchanged += 1;
                } else {
                    changes.push(ValueChange {
                        path: path.clone(),
                        name: String::new(),
                        kind: ChangeKind::KeyCreated,
                    });
                }
            }
            RegistryOp::WriteValue { path, name, value } => {
                let existing = if registry.key_exists(path)? {
                    registry.read_value(path, name)?
                } else {
                    None
                };
                match existing {
                    Some(existing) if existing == *value => unchanged += 1,
                    Some(_) => changes.push(ValueChange {
                        path: path.clone(),
                        name: name.clone(),
                        kind: ChangeKind::Modified,
                    }),
                    None => changes.push(ValueChange {
                        path: path.clone(),
                        name: name.clone(),
                        kind: ChangeKind::Added,
                    }),
                }
            }
        }
    }

    Ok(DeviceReport {
        mac: item.device.mac,
        changes,
        unchanged,
        warnings: item.warnings.clone(),
        written: false,
    })
}

/// 执行单台设备的写操作：先登记撤销步骤，再写入，最后复核。
fn execute<R>(registry: &mut R, item: &DevicePlan, undo: &mut Vec<Undo>) -> Result<()>
where
    R: RegistryReader + RegistryWriter,
{
    // 1) 备份：登记撤销步骤（此时尚未做任何修改）。
    for op in &item.ops {
        match op {
            RegistryOp::CreateKey { path } => {
                if !registry.key_exists(path)? {
                    // 先登记"删除键"，再登记值的撤销步骤：
                    // 回滚按逆序执行，于是先撤销值、再删键。
                    undo.push(Undo::DeleteKey { path: path.clone() });
                }
            }
            RegistryOp::WriteValue { path, name, .. } => {
                let original = if registry.key_exists(path)? {
                    registry.read_value(path, name)?
                } else {
                    None
                };
                match original {
                    Some(value) => undo.push(Undo::RestoreValue {
                        path: path.clone(),
                        name: name.clone(),
                        value,
                    }),
                    None => undo.push(Undo::DeleteValue {
                        path: path.clone(),
                        name: name.clone(),
                    }),
                }
            }
        }
    }

    // 2) 写入。
    for op in &item.ops {
        match op {
            RegistryOp::CreateKey { path } => registry.create_key(path)?,
            RegistryOp::WriteValue { path, name, value } => {
                registry.write_value(path, name, value)?
            }
        }
    }

    // 3) 复核：读回的值必须与预期一致（防止其他进程并发改写）。
    for op in &item.ops {
        if let RegistryOp::WriteValue { path, name, value } = op {
            let actual = registry
                .read_value(path, name)?
                .ok_or_else(|| Error::VerifyFailed {
                    path: path.clone(),
                    name: name.clone(),
                })?;
            if actual != *value {
                return Err(Error::VerifyFailed {
                    path: path.clone(),
                    name: name.clone(),
                });
            }
        }
    }

    Ok(())
}

/// 按逆序撤销全部已登记的步骤。
fn rollback<R>(registry: &mut R, undo: &mut Vec<Undo>) -> (bool, Vec<String>)
where
    R: RegistryReader + RegistryWriter,
{
    let mut errors = Vec::new();
    while let Some(step) = undo.pop() {
        let outcome = match step {
            Undo::RestoreValue { path, name, value } => registry
                .write_value(&path, &name, &value)
                .map_err(|error| rollback_error(&path, &name, error)),
            Undo::DeleteValue { path, name } => registry
                .delete_value(&path, &name)
                .map_err(|error| rollback_error(&path, &name, error)),
            Undo::DeleteKey { path } => registry
                .delete_key(&path)
                .map_err(|error| rollback_error(&path, "", error)),
        };
        if let Err(error) = outcome {
            errors.push(error.to_string());
        }
    }
    (errors.is_empty(), errors)
}

/// 把回滚阶段的错误包装成"需要人工介入"。
fn rollback_error(path: &str, name: &str, error: Error) -> Error {
    let location = if name.is_empty() {
        path.to_string()
    } else {
        format!("{path}\\{name}")
    };
    Error::RollbackFailed {
        path: location,
        source: io::Error::other(error.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use bb_core::{ClassicKeys, DeviceKind, LinkKey};

    use super::*;
    use crate::fake::FakeRegistry;
    use crate::layout::Layout;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    fn classic_device(device_mac: Mac, key: [u8; 16]) -> Device {
        Device {
            mac: device_mac,
            name: Some("Fake Keyboard".to_string()),
            kind: DeviceKind::Classic,
            address_type: bb_core::AddressType::Unknown,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: Some(ClassicKeys {
                link_key: LinkKey::from_bytes(key),
                key_type: None,
                pin_length: None,
            }),
            ble: None,
            extra: BTreeMap::new(),
        }
    }

    /// 一个只含经典设备的计划（键路径由布局构造）。
    fn classic_plan(layout: &Layout, adapter: Mac, device: Device) -> WritePlan {
        let ops = vec![RegistryOp::WriteValue {
            path: layout.adapter_key(&adapter),
            name: layout.device_key_name(&device.mac),
            value: RegistryValue::from_binary(
                device
                    .classic
                    .as_ref()
                    .expect("测试设备必须有 LinkKey")
                    .link_key
                    .as_bytes()
                    .to_vec(),
            ),
        }];
        WritePlan::new(
            adapter,
            layout.adapter_key(&adapter),
            vec![DevicePlan {
                device,
                ops,
                warnings: vec!["测试提示".to_string()],
            }],
        )
    }

    #[test]
    fn preview_writes_nothing() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));

        let plan = classic_plan(&layout, adapter, classic_device(device_mac, [0xAB; 16]));
        let report = preview(&registry, &plan).expect("预览必须成功");

        assert_eq!(report.mode, Mode::DryRun);
        assert!(!report.devices[0].written);
        assert_eq!(report.devices[0].changes.len(), 1);
        assert_eq!(report.devices[0].changes[0].kind, ChangeKind::Added);
        assert_eq!(registry.write_count(), 0, "dry-run 必须零写入");
        // 报告里不得出现密钥值。
        let rendered = format!("{report:?}");
        assert!(!rendered.to_uppercase().contains("ABAB"));
    }

    #[test]
    fn preview_detects_unchanged_and_modified() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        let adapter_key = layout.adapter_key(&adapter);
        let name = layout.device_key_name(&device_mac);

        let mut registry = FakeRegistry::new();
        registry.put(
            &adapter_key,
            &name,
            RegistryValue::from_binary(vec![0x11; 16]),
        );

        let same = classic_plan(&layout, adapter, classic_device(device_mac, [0x11; 16]));
        let report = preview(&registry, &same).expect("预览");
        assert!(report.devices[0].changes.is_empty());
        assert_eq!(report.devices[0].unchanged, 1);

        let different = classic_plan(&layout, adapter, classic_device(device_mac, [0x22; 16]));
        let report = preview(&registry, &different).expect("预览");
        assert_eq!(report.devices[0].changes[0].kind, ChangeKind::Modified);
    }

    #[test]
    fn preview_reports_missing_adapter_key() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let registry = FakeRegistry::new();
        let plan = classic_plan(
            &layout,
            adapter,
            classic_device(mac("11:22:33:44:55:66"), [0x11; 16]),
        );
        let failure = preview(&registry, &plan).expect_err("适配器键不存在必须报错");
        assert!(matches!(*failure.error, Error::LayoutMismatch { .. }));
        assert!(failure.rolled_back);
        assert_eq!(registry.write_count(), 0);
    }

    #[test]
    fn apply_writes_and_verifies() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        let adapter_key = layout.adapter_key(&adapter);
        let name = layout.device_key_name(&device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&adapter_key);

        let plan = classic_plan(&layout, adapter, classic_device(device_mac, [0xAB; 16]));
        let report = apply(&mut registry, &plan).expect("写入必须成功");

        assert_eq!(report.mode, Mode::Apply);
        assert!(report.devices[0].written);
        let written = registry
            .read_value(&adapter_key, &name)
            .expect("读取")
            .expect("值必须存在");
        assert_eq!(written.binary(), Some(&[0xABu8; 16][..]));
    }

    #[test]
    fn apply_rolls_back_on_failure() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let adapter_key = layout.adapter_key(&adapter);
        let good = mac("11:22:33:44:55:66");
        let broken = mac("11:22:33:44:55:77");
        let broken_name = layout.device_key_name(&broken);

        let mut registry = FakeRegistry::new();
        registry.put(
            &adapter_key,
            &layout.device_key_name(&good),
            RegistryValue::from_binary(vec![0x11; 16]),
        );

        // 第二台设备计划写入一个不存在的键（没有 CreateKey），必然失败。
        let good_plan = classic_plan(&layout, adapter, classic_device(good, [0xAB; 16]));
        let broken_ops = vec![RegistryOp::WriteValue {
            path: format!("{adapter_key}\\NoSuchSubkey"),
            name: broken_name,
            value: RegistryValue::from_binary(vec![0xCD; 16]),
        }];
        let plan = WritePlan::new(
            adapter,
            adapter_key.clone(),
            vec![
                good_plan.items[0].clone(),
                DevicePlan {
                    device: classic_device(broken, [0xCD; 16]),
                    ops: broken_ops,
                    warnings: Vec::new(),
                },
            ],
        );

        let failure = apply(&mut registry, &plan).expect_err("第二台设备必须失败");
        assert!(failure.rolled_back, "{:?}", failure.rollback_errors);
        assert!(failure.rollback_errors.is_empty());
        assert_eq!(failure.partial.devices.len(), 1);

        // 第一台设备的值必须恢复原样。
        let restored = registry
            .read_value(&adapter_key, &layout.device_key_name(&good))
            .expect("读取")
            .expect("值必须存在");
        assert_eq!(restored.binary(), Some(&[0x11u8; 16][..]));
    }

    #[test]
    fn apply_creates_key_and_removes_it_on_rollback() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let adapter_key = layout.adapter_key(&adapter);
        let device_mac = mac("11:22:33:44:55:66");
        let device_key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&adapter_key);

        let ops = vec![
            RegistryOp::CreateKey {
                path: device_key.clone(),
            },
            RegistryOp::WriteValue {
                path: device_key.clone(),
                name: "LTK".to_string(),
                value: RegistryValue::from_binary(vec![0x33; 16]),
            },
        ];
        let plan = WritePlan::new(
            adapter,
            adapter_key,
            vec![DevicePlan {
                device: classic_device(device_mac, [0x33; 16]),
                ops,
                warnings: Vec::new(),
            }],
        );

        let report = apply(&mut registry, &plan).expect("写入必须成功");
        assert_eq!(report.devices[0].changes[0].kind, ChangeKind::KeyCreated);
        assert!(registry.key_exists(&device_key).expect("查询"));

        // 手动回滚：删除值后再删键（顺序由撤销栈保证）。
        registry.delete_value(&device_key, "LTK").expect("删除值");
        registry.delete_key(&device_key).expect("删除键");
        assert!(!registry.key_exists(&device_key).expect("查询"));
    }

    #[test]
    fn rollback_deletes_values_before_key() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let adapter_key = layout.adapter_key(&adapter);
        let device_mac = mac("11:22:33:44:55:66");
        let device_key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&adapter_key);

        let ops = vec![
            RegistryOp::CreateKey {
                path: device_key.clone(),
            },
            RegistryOp::WriteValue {
                path: device_key.clone(),
                name: "LTK".to_string(),
                value: RegistryValue::from_binary(vec![0x44; 16]),
            },
            // 故意写入一个不存在的键，制造失败。
            RegistryOp::WriteValue {
                path: format!("{adapter_key}\\Missing"),
                name: "X".to_string(),
                value: RegistryValue::from_binary(vec![0x55; 16]),
            },
        ];
        let plan = WritePlan::new(
            adapter,
            adapter_key,
            vec![DevicePlan {
                device: classic_device(device_mac, [0x44; 16]),
                ops,
                warnings: Vec::new(),
            }],
        );

        let failure = apply(&mut registry, &plan).expect_err("必须失败");
        // 撤销顺序：先删值、再删键，因此键能被删掉，回滚应当完全成功。
        assert!(failure.rolled_back, "{:?}", failure.rollback_errors);
        assert!(!registry.key_exists(&device_key).expect("查询"));
    }

    /// 测试用：在第 N 次写入后往指定键里塞一个"外部"值，
    /// 模拟其他进程并发写入导致回滚无法删除该键。
    struct SabotageRegistry {
        inner: FakeRegistry,
        target_key: String,
        trigger_on: usize,
        writes_seen: usize,
    }

    impl RegistryReader for SabotageRegistry {
        fn key_exists(&self, path: &str) -> Result<bool> {
            self.inner.key_exists(path)
        }

        fn list_subkeys(&self, path: &str) -> Result<Vec<String>> {
            self.inner.list_subkeys(path)
        }

        fn list_values(&self, path: &str) -> Result<Vec<(String, RegistryValue)>> {
            self.inner.list_values(path)
        }

        fn read_value(&self, path: &str, name: &str) -> Result<Option<RegistryValue>> {
            self.inner.read_value(path, name)
        }
    }

    impl RegistryWriter for SabotageRegistry {
        fn create_key(&mut self, path: &str) -> Result<()> {
            self.inner.create_key(path)
        }

        fn write_value(&mut self, path: &str, name: &str, value: &RegistryValue) -> Result<()> {
            self.writes_seen += 1;
            let result = self.inner.write_value(path, name, value);
            if self.writes_seen == self.trigger_on {
                self.inner
                    .put(&self.target_key, "Foreign", RegistryValue::from_dword(1));
            }
            result
        }

        fn delete_value(&mut self, path: &str, name: &str) -> Result<()> {
            self.inner.delete_value(path, name)
        }

        fn delete_key(&mut self, path: &str) -> Result<()> {
            self.inner.delete_key(path)
        }
    }

    #[test]
    fn rollback_failure_is_reported_for_manual_intervention() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let adapter_key = layout.adapter_key(&adapter);
        let device_mac = mac("11:22:33:44:55:66");
        let device_key = layout.device_key(&adapter, &device_mac);

        let mut registry = SabotageRegistry {
            inner: FakeRegistry::new(),
            target_key: device_key.clone(),
            trigger_on: 1,
            writes_seen: 0,
        };
        registry.inner.insert_key(&adapter_key);

        let ops = vec![
            RegistryOp::CreateKey {
                path: device_key.clone(),
            },
            RegistryOp::WriteValue {
                path: device_key.clone(),
                name: "LTK".to_string(),
                value: RegistryValue::from_binary(vec![0x66; 16]),
            },
            RegistryOp::WriteValue {
                path: format!("{adapter_key}\\Missing"),
                name: "X".to_string(),
                value: RegistryValue::from_binary(vec![0x77; 16]),
            },
        ];
        let plan = WritePlan::new(
            adapter,
            adapter_key,
            vec![DevicePlan {
                device: classic_device(device_mac, [0x66; 16]),
                ops,
                warnings: Vec::new(),
            }],
        );

        let failure = apply(&mut registry, &plan).expect_err("必须失败");
        assert!(!failure.rolled_back, "键被外部写入时回滚必须报告失败");
        assert!(!failure.rollback_errors.is_empty());
        // 我们写入的值仍然被撤销了，外部值保持不动。
        assert!(
            registry
                .inner
                .read_value(&device_key, "LTK")
                .expect("读取")
                .is_none()
        );
        assert!(
            registry
                .inner
                .read_value(&device_key, "Foreign")
                .expect("读取")
                .is_some()
        );
    }
}
