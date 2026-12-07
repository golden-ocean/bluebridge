//! 导出文件的指纹：用于发现"预览之后文件被另一个系统改动"（TOCTOU 防护）。
//!
//! 指纹 = 长度 + SHA-256（大写十六进制）+ 修改时间。
//! 它**不是认证**：能改文件的人同样能重算指纹，只用于发现意外改动
//! （docs/formats.md 第 8 节第 5、6 条）。

use std::time::SystemTime;

use bb_core::hex::encode_upper;
use sha2::{Digest, Sha256};

use crate::error::{Error, Result};

/// 文件指纹。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// 字节长度。
    pub len: u64,
    /// 内容摘要（大写十六进制 SHA-256）。
    pub digest: String,
    /// 文件修改时间（取不到时为 `None`）。
    pub modified: Option<SystemTime>,
}

impl Fingerprint {
    /// 计算指纹。
    pub fn of(bytes: &[u8], modified: Option<SystemTime>) -> Self {
        let digest = Sha256::digest(bytes);
        Self {
            len: bytes.len() as u64,
            digest: encode_upper(digest.as_ref()),
            modified,
        }
    }

    /// 内容是否一致（只比较长度与摘要，不比较修改时间）。
    pub fn same_content(&self, other: &Self) -> bool {
        self.len == other.len && self.digest == other.digest
    }
}

/// 复核实际读到的指纹与预览时的指纹是否一致；不一致即拒绝继续。
pub fn ensure_unchanged(expected: &Fingerprint, actual: &Fingerprint) -> Result<()> {
    if expected.same_content(actual) {
        Ok(())
    } else {
        Err(Error::FingerprintMismatch(format!(
            "预览时 {} 字节 / {}，现在 {} 字节 / {}",
            expected.len, expected.digest, actual.len, actual.digest
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_is_stable_and_uppercase_hex() {
        let first = Fingerprint::of(b"fake export", None);
        let second = Fingerprint::of(b"fake export", None);
        assert_eq!(first, second);
        assert_eq!(first.digest.len(), 64);
        assert!(
            first
                .digest
                .chars()
                .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
        );
        assert_eq!(first.len, 11);
    }

    #[test]
    fn different_content_differs() {
        let first = Fingerprint::of(b"fake export", None);
        let second = Fingerprint::of(b"fake export!", None);
        assert!(!first.same_content(&second));
        assert!(matches!(
            ensure_unchanged(&first, &second),
            Err(Error::FingerprintMismatch(_))
        ));
    }

    #[test]
    fn unchanged_content_passes_even_if_mtime_differs() {
        let expected = Fingerprint::of(b"fake export", Some(SystemTime::UNIX_EPOCH));
        let actual = Fingerprint::of(b"fake export", None);
        assert!(expected.same_content(&actual));
        ensure_unchanged(&expected, &actual).expect("内容一致必须通过");
    }
}
