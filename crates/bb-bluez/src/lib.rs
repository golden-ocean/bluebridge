//! bb-bluez：Linux 侧 BlueZ 状态目录的读写。
//!
//! 职责边界：
//! - 解析与写入 `/var/lib/bluetooth/<adapter>/<device>/info`（INI 往返保真）；
//! - 写入前备份、原子写入、失败回滚、dry-run 零写入。
//!
//! 平台专属：本 crate 只在 Linux 上有实际实现，其余平台提供可编译的占位，
//! 以便跨平台逻辑（bb-core / bb-transfer / bb-gui）在任意平台跑测试。
//!
//! 当前阶段：M1 骨架；M3 实现解析与写入。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

/// BlueZ 状态目录根路径。
///
/// 待真机验证（docs/formats.md V11）：适配器与设备目录名的大小写与分隔符风格。
pub const BLUETOOTH_STATE_DIR: &str = "/var/lib/bluetooth";

/// 本 crate 在当前平台是否有实际实现。
pub fn is_supported() -> bool {
    cfg!(target_os = "linux")
}

#[cfg(test)]
mod tests {
    use super::{BLUETOOTH_STATE_DIR, is_supported};

    #[test]
    fn support_flag_matches_target() {
        // 占位测试：确认 cfg 隔离在任意平台都能编译并给出正确结果。
        assert_eq!(is_supported(), cfg!(target_os = "linux"));
    }

    #[test]
    fn state_dir_is_absolute() {
        // 状态目录必须是绝对路径，避免相对路径带来的路径注入与歧义。
        assert!(BLUETOOTH_STATE_DIR.starts_with('/'));
    }
}
