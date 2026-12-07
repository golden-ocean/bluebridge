//! 平台实现：Linux（BlueZ）/ Windows（注册表）/ 其他（不支持）。
//!
//! 三份实现暴露**完全相同的函数签名**，由 `cfg` 选择；
//! 这样 `lib.rs` 的分发逻辑与平台无关，跨平台单测也能覆盖到不支持的平台。
//!
//! 安全要点：
//! - 特权进程**不接受调用方传来的任何路径**：注册表键路径与 BlueZ 目录
//!   都由本进程按固定布局 + 已校验的 MAC 构造；
//! - 写入前必须校验导出数据（结构 + 摘要）并确认适配器 MAC 与本机一致；
//! - 只读操作（`Inspect` / `ReadState` / `ProbeStructure` / `dry_run`）走的是
//!   与写入完全不同的函数，不共享写路径。

use crate::protocol::WriteSummary;

/// 一次写入 / 预览的结果：汇总 + 可选错误。
///
/// `Debug` 可安全派生：`WriteSummary` 只含位置、名称与变更类型，不含任何值。
#[derive(Debug)]
pub struct WriteOutcome {
    /// 汇总（即使失败也包含已完成部分）。
    pub summary: WriteSummary,
    /// 失败原因（已脱敏）。
    pub error: Option<String>,
}

#[cfg(target_os = "linux")]
pub mod imp {
    use bb_bluez::{
        ChangeKind, ConversionPolicy, DevicePlan, INFO_FILE_NAME, ServiceStatus, StateDir,
        WritePlan, apply, bluetoothd_status, list_backups, preview, probe_info, read_device,
        read_info_doc, restore,
    };
    use bb_core::{AddressMap, Device, ExportFile, Mac};
    use bb_windows::WindowsPolicy;

    use super::WriteOutcome;
    use crate::error::{Error, Result};
    use crate::protocol::{
        ChangeSummary, DeviceProbeSummary, DeviceSummary, FingerprintSummary, Inspection,
        WriteSummary,
    };

    /// 把底层错误转成统一的平台错误（底层库已保证脱敏）。
    fn platform_error(error: impl std::fmt::Display) -> Error {
        Error::Platform(error.to_string())
    }

    /// 系统状态目录。
    fn state_dir() -> Result<StateDir> {
        StateDir::system().map_err(platform_error)
    }

    /// 解析本机适配器：显式指定则校验存在，否则要求本机恰好有一个。
    fn resolve_adapter(state: &StateDir, requested: Option<Mac>) -> Result<Mac> {
        let adapters = state.list_adapters().map_err(platform_error)?;
        match (requested, adapters.len()) {
            (Some(mac), _) => {
                if adapters.contains(&mac) {
                    Ok(mac)
                } else {
                    Err(Error::AdapterNotFound(mac.to_string()))
                }
            }
            (None, 0) => Err(Error::AdapterNotFound("本机未找到适配器".to_string())),
            (None, 1) => Ok(adapters[0]),
            (None, _) => Err(Error::AmbiguousAdapter(
                adapters
                    .iter()
                    .map(|mac| mac.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
        }
    }

    /// 把 bb-bluez 的报告转成统一汇总（不含任何值）。
    fn summarize(
        report: &bb_bluez::ApplyReport,
        dry_run: bool,
        rolled_back: Option<bool>,
        rollback_errors: Vec<String>,
    ) -> WriteSummary {
        WriteSummary {
            dry_run,
            devices: report
                .devices
                .iter()
                .map(|device| DeviceSummary {
                    mac: device.mac,
                    written: device.written,
                    changes: device
                        .changes
                        .iter()
                        .map(|change| ChangeSummary {
                            location: change.section.clone(),
                            name: change.key.clone(),
                            kind: match change.kind {
                                ChangeKind::Added => "added",
                                ChangeKind::Modified => "modified",
                                ChangeKind::Unchanged => "unchanged",
                            }
                            .to_string(),
                        })
                        .collect(),
                    unchanged: device.unchanged,
                    warnings: device.warnings.clone(),
                    backup: device
                        .backup
                        .as_ref()
                        .map(|path| path.display().to_string()),
                })
                .collect(),
            rolled_back,
            rollback_errors,
        }
    }

    /// 只读环境检视。
    pub fn inspect() -> Result<Inspection> {
        let state = state_dir()?;
        let listing = state.list_adapters();
        let privileged = listing.is_ok();
        let adapters = listing.unwrap_or_default();
        let service = match bluetoothd_status() {
            ServiceStatus::Running => "running",
            ServiceStatus::Stopped => "stopped",
            ServiceStatus::Unknown => "unknown",
            ServiceStatus::NotApplicable => "not_applicable",
        };
        Ok(Inspection {
            platform: "linux".to_string(),
            privileged,
            adapters,
            service: Some(service.to_string()),
            fast_start: None,
            notes: vec![
                "BlueZ 写入时机与 bluetoothd 的交互未经真机验证（V5）：本工具不启停服务"
                    .to_string(),
                "适配器与设备目录名的大小写风格未经真机验证（V11）".to_string(),
                "读取 /var/lib/bluetooth 需要 root；请通过 pkexec 调起本帮助程序".to_string(),
            ],
        })
    }

    /// 读出本机配对密钥。
    pub fn read_state(
        requested: Option<Mac>,
        policy: &ConversionPolicy,
        _windows_policy: &WindowsPolicy,
    ) -> Result<Vec<Device>> {
        let state = state_dir()?;
        let adapter = resolve_adapter(&state, requested)?;
        let mut devices = Vec::new();
        for device_mac in state.list_devices(&adapter).map_err(platform_error)? {
            // 用实际存在的目录（大小写风格可能与规范形式不同，⚠️ V11）。
            let Some(dir) = state
                .find_device_dir(&adapter, &device_mac)
                .map_err(platform_error)?
            else {
                continue;
            };
            let Some(doc) = read_info_doc(&dir.join(INFO_FILE_NAME)).map_err(platform_error)?
            else {
                continue;
            };
            devices.push(read_device(&doc, &device_mac, policy).map_err(platform_error)?);
        }
        Ok(devices)
    }

    /// 写入本机配对密钥（`dry_run` 时零写入）。
    pub fn write_state(
        requested: Option<Mac>,
        export: &ExportFile,
        policy: &ConversionPolicy,
        _windows_policy: &WindowsPolicy,
        mapping: &AddressMap,
        dry_run: bool,
    ) -> Result<WriteOutcome> {
        let state = state_dir()?;
        let local = resolve_adapter(&state, requested)?;
        if export.adapter.mac != local {
            return Err(Error::AdapterMismatch {
                file: export.adapter.mac.to_string(),
                local: local.to_string(),
            });
        }
        // 映射来自不可信输入：先整体自检再使用。
        mapping
            .validate()
            .map_err(|error| Error::Platform(error.to_string()))?;

        let items = export
            .devices
            .iter()
            .map(|device| DevicePlan {
                device: device.clone(),
                policy: policy.clone(),
            })
            .collect::<Vec<_>>();
        let plan = WritePlan::with_mapping(local, items, mapping.clone());

        let result = if dry_run {
            preview(&state, &plan)
        } else {
            apply(&state, &plan)
        };

        Ok(match result {
            Ok(report) => WriteOutcome {
                summary: summarize(&report, dry_run, None, Vec::new()),
                error: None,
            },
            Err(failure) => WriteOutcome {
                error: Some(failure.error.to_string()),
                summary: summarize(
                    &failure.partial,
                    dry_run,
                    Some(failure.rolled_back),
                    failure.rollback_errors.clone(),
                ),
            },
        })
    }

    /// 从最近一次备份回滚某台设备。
    pub fn restore_backup(adapter: Option<Mac>, device: Mac) -> Result<String> {
        let state = state_dir()?;
        let adapter = resolve_adapter(&state, adapter)?;
        let Some(dir) = state
            .find_device_dir(&adapter, &device)
            .map_err(platform_error)?
        else {
            return Err(Error::Platform(format!("设备目录不存在：{device}")));
        };
        let backups = list_backups(&dir).map_err(platform_error)?;
        let Some(latest) = backups.last() else {
            return Err(Error::Platform(format!("没有可用的备份：{device}")));
        };
        restore(&latest.path, &dir.join(INFO_FILE_NAME)).map_err(platform_error)?;
        Ok(latest.path.display().to_string())
    }

    /// 密钥指纹探测：读本机 `info` 的原始值，输出**不可逆指纹**。
    pub fn probe_keys(requested: Option<Mac>) -> Result<Vec<DeviceProbeSummary>> {
        let state = state_dir()?;
        let adapter = resolve_adapter(&state, requested)?;
        let mut out = Vec::new();
        for device_mac in state.list_devices(&adapter).map_err(platform_error)? {
            let Some(dir) = state
                .find_device_dir(&adapter, &device_mac)
                .map_err(platform_error)?
            else {
                continue;
            };
            let Some(doc) = read_info_doc(&dir.join(INFO_FILE_NAME)).map_err(platform_error)?
            else {
                continue;
            };
            let probe = probe_info(&doc, &device_mac).map_err(platform_error)?;
            if probe.fingerprints.is_empty() {
                continue;
            }
            out.push(DeviceProbeSummary {
                mac: probe.mac,
                fingerprints: probe
                    .fingerprints
                    .iter()
                    .map(|print| FingerprintSummary {
                        field: print.field.label().to_string(),
                        interpretation: print.interpretation.label().to_string(),
                        value: print.value.clone(),
                    })
                    .collect(),
            });
        }
        out.sort_by_key(|probe| probe.mac);
        Ok(out)
    }

    /// 结构探测仅适用于 Windows 注册表。
    pub fn probe_structure() -> Result<String> {
        Err(Error::Unsupported(
            "结构探测仅适用于 Windows 注册表（Linux 侧可直接查看 info 文件）",
        ))
    }
}

#[cfg(windows)]
pub mod imp {
    use std::io;

    use bb_bluez::ConversionPolicy;
    use bb_core::{AddressMap, Device, ExportFile, Mac};
    use bb_windows::{
        ChangeKind, FastStart, Layout, RegistryReader, WinRegRegistry, WindowsPolicy, WritePlan,
        apply, device_plan_for, fast_start_status, preview, probe_devices, read_devices,
        render_structure, resolve_target,
    };

    use super::WriteOutcome;
    use crate::error::{Error, Result};
    use crate::protocol::{
        ChangeSummary, DeviceProbeSummary, DeviceSummary, FingerprintSummary, Inspection,
        WriteSummary,
    };

    /// 把底层错误转成统一的平台错误（底层库已保证脱敏）。
    fn platform_error(error: impl std::fmt::Display) -> Error {
        Error::Platform(error.to_string())
    }

    /// 解析本机适配器（注册表密钥根键下的子键）。
    fn resolve_adapter(
        registry: &WinRegRegistry,
        layout: &Layout,
        requested: Option<Mac>,
    ) -> Result<Mac> {
        if !registry
            .key_exists(&layout.keys_root)
            .map_err(platform_error)?
        {
            return Err(Error::AdapterNotFound(layout.keys_root.clone()));
        }
        let adapters: Vec<Mac> = registry
            .list_subkeys(&layout.keys_root)
            .map_err(platform_error)?
            .iter()
            .filter_map(|name| Mac::parse(name).ok())
            .collect();
        match (requested, adapters.len()) {
            (Some(mac), _) => {
                if adapters.contains(&mac) {
                    Ok(mac)
                } else {
                    Err(Error::AdapterNotFound(mac.to_string()))
                }
            }
            (None, 0) => Err(Error::AdapterNotFound("本机未找到适配器".to_string())),
            (None, 1) => Ok(adapters[0]),
            (None, _) => Err(Error::AmbiguousAdapter(
                adapters
                    .iter()
                    .map(|mac| mac.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
        }
    }

    /// 把 bb-windows 的报告转成统一汇总（不含任何值）。
    fn summarize(
        report: &bb_windows::ApplyReport,
        dry_run: bool,
        rolled_back: Option<bool>,
        rollback_errors: Vec<String>,
    ) -> WriteSummary {
        WriteSummary {
            dry_run,
            devices: report
                .devices
                .iter()
                .map(|device| DeviceSummary {
                    mac: device.mac,
                    written: device.written,
                    changes: device
                        .changes
                        .iter()
                        .map(|change| ChangeSummary {
                            location: change.path.clone(),
                            name: change.name.clone(),
                            kind: match change.kind {
                                ChangeKind::KeyCreated => "key_created",
                                ChangeKind::Added => "added",
                                ChangeKind::Modified => "modified",
                            }
                            .to_string(),
                        })
                        .collect(),
                    unchanged: device.unchanged,
                    warnings: device.warnings.clone(),
                    backup: None,
                })
                .collect(),
            rolled_back,
            rollback_errors,
        }
    }

    /// 把"读取注册表失败"转成给用户看的说明（**不含任何密钥**）。
    ///
    /// 关键点：区分"拒绝访问"（需要提权）与"键不存在"（布局可能不对，V1），
    /// 否则调用方会把两者都当成"本机没有适配器"。
    fn describe_listing_error(error: &bb_windows::Error) -> String {
        match error {
            bb_windows::Error::Io { context, source } => match source.kind() {
                io::ErrorKind::PermissionDenied => {
                    format!("{context}：拒绝访问（需要管理员 / SYSTEM 权限）")
                }
                io::ErrorKind::NotFound => {
                    format!("{context}：键不存在（键路径可能与本机不符，V1 未验证）")
                }
                _ => format!("{context}：{source}"),
            },
            other => other.to_string(),
        }
    }

    /// 只读环境检视。
    pub fn inspect() -> Result<Inspection> {
        // 特权进程**不接受**调用方传入的布局，只用固定默认布局。
        let layout = Layout::unverified_default();
        let registry = WinRegRegistry::new();
        let mut notes = vec![
            "读写 BTHPORT 密钥需要管理员 / SYSTEM 权限；请通过 UAC 提权调起本帮助程序（V4 待验证）"
                .to_string(),
            "快速启动开启时，Linux 侧可能读不到共享分区（V10）".to_string(),
        ];
        notes.extend(
            layout
                .unverified_fields()
                .iter()
                .map(|field| format!("未经真机验证：{field}")),
        );

        // 区分三种情况，避免把"读不到"误报成"本机没有适配器"：
        // 1) 读到了但没有 MAC 形子键 → 可能真没有适配器，也可能键路径不对（V1）；
        // 2) 拒绝访问 → 权限不足（V4）；
        // 3) 键不存在 → 布局与本机不符（V1）。
        let (adapters, privileged) = match registry.list_subkeys(&layout.keys_root) {
            Ok(names) => {
                let adapters: Vec<Mac> = names
                    .iter()
                    .filter_map(|name| Mac::parse(name).ok())
                    .collect();
                if adapters.is_empty() {
                    notes.push(format!(
                        "在 {} 下没有找到形如 MAC 的子键：可能是本机没有蓝牙适配器，也可能是键路径与本机不符（V1 未验证）。",
                        layout.keys_root
                    ));
                }
                (adapters, true)
            }
            Err(error) => {
                notes.push(format!(
                    "无法读取 {}：{}。Windows 侧提权尚未实现，请以管理员身份运行终端并加 --no-elevation。",
                    layout.keys_root,
                    describe_listing_error(&error)
                ));
                (Vec::new(), false)
            }
        };

        let fast_start = match fast_start_status(&registry) {
            FastStart::Enabled => "enabled",
            FastStart::Disabled => "disabled",
            FastStart::Unknown => "unknown",
        };
        Ok(Inspection {
            platform: "windows".to_string(),
            privileged,
            adapters,
            service: None,
            fast_start: Some(fast_start.to_string()),
            notes,
        })
    }

    /// 读出本机配对密钥。
    pub fn read_state(
        requested: Option<Mac>,
        _linux_policy: &ConversionPolicy,
        windows_policy: &WindowsPolicy,
    ) -> Result<Vec<Device>> {
        let layout = Layout::unverified_default();
        let registry = WinRegRegistry::new();
        let adapter = resolve_adapter(&registry, &layout, requested)?;
        read_devices(&registry, &layout, &adapter, windows_policy).map_err(platform_error)
    }

    /// 写入本机配对密钥（`dry_run` 时零写入）。
    pub fn write_state(
        requested: Option<Mac>,
        export: &ExportFile,
        _linux_policy: &ConversionPolicy,
        windows_policy: &WindowsPolicy,
        mapping: &AddressMap,
        dry_run: bool,
    ) -> Result<WriteOutcome> {
        let layout = Layout::unverified_default();
        let mut registry = WinRegRegistry::new();
        let local = resolve_adapter(&registry, &layout, requested)?;
        if export.adapter.mac != local {
            return Err(Error::AdapterMismatch {
                file: export.adapter.mac.to_string(),
                local: local.to_string(),
            });
        }
        // 映射来自不可信输入：先整体自检再使用。
        mapping
            .validate()
            .map_err(|error| Error::Platform(error.to_string()))?;

        let mut items = Vec::with_capacity(export.devices.len());
        for device in &export.devices {
            // 优先写入本机已存在的（映射 / 别名地址的）键；都不存在则按文件地址新建。
            let target = resolve_target(&registry, &layout, &local, device, mapping)
                .map_err(platform_error)?
                .unwrap_or_else(|| mapping.resolve(&device.mac));
            items.push(
                device_plan_for(&layout, &local, device, target, windows_policy)
                    .map_err(platform_error)?,
            );
        }
        let plan = WritePlan::new(local, layout.adapter_key(&local), items);

        let result = if dry_run {
            preview(&registry, &plan)
        } else {
            apply(&mut registry, &plan)
        };

        Ok(match result {
            Ok(report) => WriteOutcome {
                summary: summarize(&report, dry_run, None, Vec::new()),
                error: None,
            },
            Err(failure) => WriteOutcome {
                error: Some(failure.error.to_string()),
                summary: summarize(
                    &failure.partial,
                    dry_run,
                    Some(failure.rolled_back),
                    failure.rollback_errors.clone(),
                ),
            },
        })
    }

    /// Windows 侧的回滚由写入流程自动完成，不提供独立入口。
    pub fn restore_backup(_adapter: Option<Mac>, _device: Mac) -> Result<String> {
        Err(Error::Unsupported(
            "Windows 侧回滚由写入流程自动完成；如需手动恢复请使用注册表备份",
        ))
    }

    /// 导出脱敏结构（用于回填 V1/V2）。
    pub fn probe_structure() -> Result<String> {
        let layout = Layout::unverified_default();
        let registry = WinRegRegistry::new();
        // 注意：不能 `use bb_windows::probe_structure`，否则与本函数同名冲突。
        let entries = bb_windows::probe_structure(&registry, &layout.keys_root, 3, 500)
            .map_err(platform_error)?;
        Ok(render_structure(&entries))
    }

    /// 密钥指纹探测：读注册表原始值，输出**不可逆指纹**（用于回填 V3）。
    pub fn probe_keys(requested: Option<Mac>) -> Result<Vec<DeviceProbeSummary>> {
        let layout = Layout::unverified_default();
        let registry = WinRegRegistry::new();
        let adapter = resolve_adapter(&registry, &layout, requested)?;
        let probes = probe_devices(&registry, &layout, &adapter).map_err(platform_error)?;
        Ok(probes
            .into_iter()
            .map(|probe| DeviceProbeSummary {
                mac: probe.mac,
                fingerprints: probe
                    .fingerprints
                    .iter()
                    .map(|print| FingerprintSummary {
                        field: print.field.label().to_string(),
                        interpretation: print.interpretation.label().to_string(),
                        value: print.value.clone(),
                    })
                    .collect(),
            })
            .collect())
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
pub mod imp {
    use bb_bluez::ConversionPolicy;
    use bb_core::{AddressMap, Device, ExportFile, Mac};
    use bb_windows::WindowsPolicy;

    use super::WriteOutcome;
    use crate::error::{Error, Result};
    use crate::protocol::{DeviceProbeSummary, Inspection};

    const MESSAGE: &str = "当前平台没有系统蓝牙状态的读写实现（本期只支持 Windows 与 Linux）";

    /// 不支持。
    pub fn inspect() -> Result<Inspection> {
        Err(Error::Unsupported(MESSAGE))
    }

    /// 不支持。
    pub fn read_state(
        _requested: Option<Mac>,
        _linux_policy: &ConversionPolicy,
        _windows_policy: &WindowsPolicy,
    ) -> Result<Vec<Device>> {
        Err(Error::Unsupported(MESSAGE))
    }

    /// 不支持。
    pub fn write_state(
        _requested: Option<Mac>,
        _export: &ExportFile,
        _linux_policy: &ConversionPolicy,
        _windows_policy: &WindowsPolicy,
        _mapping: &AddressMap,
        _dry_run: bool,
    ) -> Result<WriteOutcome> {
        Err(Error::Unsupported(MESSAGE))
    }

    /// 不支持。
    pub fn restore_backup(_adapter: Option<Mac>, _device: Mac) -> Result<String> {
        Err(Error::Unsupported(MESSAGE))
    }

    /// 不支持。
    pub fn probe_structure() -> Result<String> {
        Err(Error::Unsupported(MESSAGE))
    }

    /// 不支持。
    pub fn probe_keys(_requested: Option<Mac>) -> Result<Vec<DeviceProbeSummary>> {
        Err(Error::Unsupported(MESSAGE))
    }
}
