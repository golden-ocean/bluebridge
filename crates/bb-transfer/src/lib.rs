//! bb-transfer：导出文件在两个系统之间的传输抽象。
//!
//! 职责边界：
//! - 定义 [`Transport`] trait，本期实现 [`SharedFileTransport`]
//!   （Windows NTFS 共享分区）与 [`ManualFileTransport`]（U 盘等手动选定文件）；
//! - 预留"短码 + 加密中转（1 小时有效）"接口（[`RemoteTransport`]），本期不实现；
//! - 文件名规则（[`name`]）与指纹（[`fingerprint`]，TOCTOU 防护）；
//! - 本 crate 不联网、不引入任何遥测。
//!
//! 安全要点见 [`transport`] 与 [`name`] 模块的文档。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

pub mod error;
pub mod fingerprint;
pub mod name;
pub mod transport;

pub use error::{Error, Result};
pub use fingerprint::{Fingerprint, ensure_unchanged};
pub use name::{EXTENSION, MAX_NAME_LEN, PREFIX, adapter_from_name, export_name, validate_name};
pub use transport::{
    Loaded, ManualFileTransport, RemoteTransport, SharedFileTransport, Stored, Transport,
    TransportKind,
};

/// 本期已实现的传输方式标识（用于日志与 GUI 展示，不含任何密钥）。
pub const SUPPORTED_TRANSPORTS: [&str; 2] = ["shared-file", "manual-file"];

/// 预留但本期不实现的传输方式标识。
pub const PLANNED_TRANSPORTS: [&str; 1] = ["short-code-relay"];

#[cfg(test)]
mod tests {
    use super::{PLANNED_TRANSPORTS, SUPPORTED_TRANSPORTS, TransportKind};

    #[test]
    fn supported_transports_are_unique() {
        let mut names = SUPPORTED_TRANSPORTS.to_vec();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), SUPPORTED_TRANSPORTS.len());
    }

    #[test]
    fn planned_transports_are_not_supported() {
        for planned in PLANNED_TRANSPORTS {
            assert!(!SUPPORTED_TRANSPORTS.contains(&planned));
        }
    }

    #[test]
    fn labels_match_supported_list() {
        assert!(SUPPORTED_TRANSPORTS.contains(&TransportKind::SharedFile.label()));
        assert!(SUPPORTED_TRANSPORTS.contains(&TransportKind::ManualFile.label()));
    }
}
