//! bb-core：平台无关的核心逻辑。
//!
//! 职责边界（详见 `docs/formats.md` 与根目录 `AGENTS.md`）：
//! - 数据模型、十六进制/字节/十进制转换；
//! - 导出文件格式（JSON v1）与口令加密（age）；
//! - 密钥类型的安全约束（Drop 擦除、Debug 脱敏、常数时间比较）。
//!
//! 硬性要求：本 crate 必须能在任意平台编译与测试，不含任何平台专属代码。
//!
//! 当前阶段：M7（BLE 完整：可选 LTK、手动地址映射、密钥指纹探测）。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

pub mod error;
pub mod export;
pub mod hex;
pub mod mac;
pub mod mapping;
pub mod model;
pub mod probe;
pub mod secret;

pub use error::{Error, Result};
pub use export::{
    AGE_ARMOR_HEADER, AGE_MAGIC, DIGEST_ALGORITHM, FORMAT_TAG, MIN_PASSPHRASE_LEN, compute_digest,
    decode, encode, ensure_adapter_matches, from_json, looks_like_age, new_export, open, seal,
    to_json, verify_digest,
};
pub use mac::Mac;
pub use mapping::{AddressMap, drift_candidates};
pub use model::{
    Adapter, AddressType, BleKeys, ClassicKeys, Device, DeviceKind, ExportFile, Integrity,
    MAX_KEY_SIZE, MAX_TEXT_LEN, SourceOs, Timestamp,
};
pub use probe::{
    FINGERPRINT_BYTES, Field, Fingerprint, Interpretation, candidates_reversible, candidates_u16,
    candidates_u64, fingerprint, match_pairs,
};
pub use secret::{Csrk, Erand, Irk, LinkKey, Ltk};

/// 导出文件格式版本号，对应 `docs/formats.md` 第 2 节的 `version` 字段。
///
/// 导入时遇到高于此版本的文件必须拒绝并提示升级工具。
pub const EXPORT_FORMAT_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::EXPORT_FORMAT_VERSION;

    #[test]
    fn export_format_version_is_one() {
        assert_eq!(EXPORT_FORMAT_VERSION, 1);
    }
}
