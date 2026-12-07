//! bb-windows：Windows 侧注册表的读取、转换与写入计划。
//!
//! 职责边界：
//! - 平台无关部分（可在任意平台测试）：注册表抽象 trait、内存实现 [`fake::FakeRegistry`]、
//!   布局、转换、写入计划与回滚、快速启动检测、脱敏结构探测；
//! - 平台专属部分（[`real`] 模块，仅 Windows）：把 `winreg` 的原始值搬进本 crate 的类型。
//!
//! 硬性约束：
//! - **本期禁止离线改写注册表 hive 文件**；Windows 侧写入只能由 Windows 自己
//!   在管理员 / SYSTEM 权限下完成（由 `bb-helper` 调起本 crate 的写能力）；
//! - **dry-run 零写入**：[`preview`] 的泛型约束里没有 [`RegistryWriter`]，
//!   在类型层面就不可能写注册表；
//! - 键名只由已校验的 `Mac` 或布局常量构造，自由文本永不参与路径拼接；
//! - 未经真机验证的转换（EDIV 字节序、ERand 类型与字节序）必须显式指定策略，
//!   否则返回 [`Error::NeedsVerification`]。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

pub mod apply;
pub mod convert;
pub mod error;
pub mod fake;
pub mod faststart;
pub mod keyprobe;
pub mod layout;
pub mod probe;
#[cfg(windows)]
pub mod real;
pub mod registry;

pub use apply::{
    ApplyFailure, ApplyReport, ChangeKind, DevicePlan, DeviceReport, Mode, RegistryOp, ValueChange,
    WritePlan, apply, preview,
};
pub use convert::{
    ByteOrder, ErandKind, NumericOrder, WindowsPolicy, device_plan, device_plan_for, read_devices,
    resolve_target,
};
pub use error::{Error, Result};
pub use fake::FakeRegistry;
pub use faststart::{FastStart, fast_start_status};
pub use keyprobe::{DeviceProbe, probe_devices, render_probe as render_key_probe};
pub use layout::{BleValueNames, ClassicStorage, KeyNameStyle, Layout};
pub use probe::{EntryKind, StructureEntry, probe_structure, render_structure};
#[cfg(windows)]
pub use real::WinRegRegistry;
pub use registry::{RegistryReader, RegistryValue, RegistryWriter, ValueKind, join_key, normalize};

/// 本 crate 在当前平台是否有真实实现。
pub fn is_supported() -> bool {
    cfg!(windows)
}

#[cfg(test)]
mod tests {
    use super::{FakeRegistry, RegistryReader, is_supported};

    #[test]
    fn support_flag_matches_target() {
        assert_eq!(is_supported(), cfg!(windows));
    }

    #[test]
    fn fake_registry_is_usable_everywhere() {
        let registry = FakeRegistry::new();
        assert!(!registry.key_exists("HKLM\\Nothing").expect("查询"));
    }
}
