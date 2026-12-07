//! bb-bluez：Linux 侧 BlueZ 状态目录的读写。
//!
//! 职责边界：
//! - 解析与写入 `/var/lib/bluetooth/<adapter>/<device>/info`（INI 往返保真）；
//! - 写入前备份、原子写入、失败回滚、dry-run 零写入；
//! - **不做**目录重命名（地址漂移留到 M7）、**不启停** bluetoothd（V5 待验证，
//!   特权操作属于 `bb-helper`）。
//!
//! 平台说明：本 crate 的解析、写入、备份与回滚逻辑只依赖 `std::fs`，
//! 因此可以在任意平台用临时目录跑测试（这是跨平台单测的前提）；
//! 与真实系统相关的部分只有默认状态目录与 [`service`] 里的只读探测。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

pub mod convert;
pub mod error;
pub mod ini;
pub mod probe;
pub mod report;
pub mod service;
pub mod store;
pub mod write;

pub use convert::{
    ApplyOutcome, ByteOrder, ConversionPolicy, LtkSections, LtkSource, NumericOrder,
    SignatureSection, apply_device, read_device,
};
pub use error::{Error, Result};
pub use ini::{Eol, InfoDoc, SetOutcome};
pub use probe::{DeviceProbe, probe_info, render_probe};
pub use report::{ApplyFailure, ApplyReport, Backup, ChangeKind, DeviceReport, FieldChange};
pub use service::{ServiceStatus, bluetoothd_status};
pub use store::{BACKUP_SUFFIX, INFO_FILE_NAME, StateDir};
pub use write::{
    DevicePlan, MAX_INFO_BYTES, Mode, WritePlan, apply, list_backups, preview, read_info_doc,
    restore,
};

/// BlueZ 状态目录根路径。
///
/// 待真机验证（docs/formats.md V11）：适配器与设备目录名的大小写与分隔符风格。
/// 查找已有目录时按 MAC 匹配（大小写不敏感），只有新建目录才使用规范形式。
pub const BLUETOOTH_STATE_DIR: &str = "/var/lib/bluetooth";

/// 本 crate 在当前平台是否有实际用途（真实 BlueZ 只存在于 Linux）。
pub fn is_supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(test)]
mod tests {
    use super::{BLUETOOTH_STATE_DIR, StateDir, is_supported};

    #[test]
    fn support_flag_matches_target() {
        assert_eq!(is_supported(), cfg!(target_os = "linux"));
    }

    #[test]
    fn state_dir_is_absolute() {
        assert!(BLUETOOTH_STATE_DIR.starts_with('/'));
        assert!(StateDir::system().is_ok());
    }
}
