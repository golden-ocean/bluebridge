//! bb-transfer：导出文件在两个系统之间的传输抽象。
//!
//! 职责边界：
//! - 定义 `Transport` trait（M5），本期只实现 `SharedFileTransport`
//!   （Windows NTFS 共享分区）与 `ManualFileTransport`（U 盘等手动选择文件）；
//! - 预留"短码 + 加密中转（1 小时有效）"接口，本期不实现；
//! - 本 crate 不联网、不引入任何遥测。
//!
//! 当前阶段：M1 骨架；M5 实现 trait 与两种传输。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

/// 本期已实现的传输方式标识（用于日志与 GUI 展示，不含任何密钥）。
pub const SUPPORTED_TRANSPORTS: [&str; 2] = ["shared-file", "manual-file"];

/// 预留但本期不实现的传输方式标识。
pub const PLANNED_TRANSPORTS: [&str; 1] = ["short-code-relay"];

#[cfg(test)]
mod tests {
    use super::{PLANNED_TRANSPORTS, SUPPORTED_TRANSPORTS};

    #[test]
    fn supported_transports_are_unique() {
        // 占位测试：防止将来重复登记同名传输方式。
        let mut names = SUPPORTED_TRANSPORTS.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SUPPORTED_TRANSPORTS.len());
    }

    #[test]
    fn planned_transports_are_not_supported() {
        // 预留的传输方式不得出现在已实现列表里，避免 GUI 误导用户。
        for planned in PLANNED_TRANSPORTS {
            assert!(!SUPPORTED_TRANSPORTS.contains(&planned));
        }
    }
}
