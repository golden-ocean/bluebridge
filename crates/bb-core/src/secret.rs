//! 密钥类型。
//!
//! 安全约束（AGENTS.md 硬规则 1）：
//! - 每个类型只保存定长字节，构造时校验长度与字符集；
//! - `Debug` 输出**永远脱敏**，只给类型名与字节数；
//! - `Drop` 时用 `zeroize::zeroize_bytes` 擦除内存，并标记 `ZeroizeOnDrop`。
//!   按 zeroize 官方建议，这类"总是机密"的类型**不实现** `Zeroize`，
//!   以免出现"擦除后仍被使用"的无效状态；
//! - 相等比较使用常数时间实现，避免通过比较耗时推断密钥字节；
//! - 序列化输出十六进制字符串（导出文件需要）；反序列化时的中间字符串
//!   用 `Zeroizing` 包裹，作用域结束即擦除。
//!
//! 已知限制（如实记录）：[`to_hex`](LinkKey::to_hex) 返回的 `String`
//! 以及明文导出文件本身不受自动擦除保护，调用方不得把前者写入日志。

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::error::Result;
use crate::hex::{decode_array, encode_upper};

/// 常数时间相等比较：逐字节异或后累积，避免提前返回造成时序差异。
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// 生成定长密钥类型。
macro_rules! secret_key {
    ($(#[$doc:meta])* $name:ident, $len:literal) => {
        $(#[$doc])*
        #[derive(Clone)]
        pub struct $name([u8; $len]);

        impl $name {
            /// 密钥字节数。
            pub const LEN: usize = $len;

            /// 由定长字节构造。调用方需保证来源可信。
            pub fn from_bytes(bytes: [u8; $len]) -> Self {
                Self(bytes)
            }

            /// 从十六进制字符串构造；长度或字符集不符即报错。
            pub fn from_hex(text: &str) -> Result<Self> {
                Ok(Self(decode_array::<$len>(text)?))
            }

            /// 借用内部字节（只读）。
            pub fn as_bytes(&self) -> &[u8; $len] {
                &self.0
            }

            /// 编码为大写十六进制字符串。
            ///
            /// 注意：返回的 `String` 不受自动擦除保护，不得写入日志；
            /// 必要时请用 `Zeroizing<String>` 包裹后再传递。
            pub fn to_hex(&self) -> String {
                encode_upper(&self.0)
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                // 脱敏：绝不输出任何密钥字节。
                write!(
                    f,
                    concat!(
                        stringify!($name),
                        "([REDACTED; ",
                        stringify!($len),
                        " bytes])"
                    )
                )
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                constant_time_eq(&self.0, &other.0)
            }
        }

        impl Eq for $name {}

        impl Drop for $name {
            fn drop(&mut self) {
                zeroize::zeroize_bytes(&mut self.0);
            }
        }

        impl ZeroizeOnDrop for $name {}

        impl Serialize for $name {
            fn serialize<S: Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.to_hex())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> std::result::Result<Self, D::Error> {
                // 中间字符串用 Zeroizing 包裹，作用域结束即擦除。
                let text = Zeroizing::new(String::deserialize(deserializer)?);
                Self::from_hex(&text).map_err(serde::de::Error::custom)
            }
        }
    };
}

secret_key!(
    /// 经典蓝牙 LinkKey（16 字节）。
    LinkKey, 16
);

secret_key!(
    /// BLE Long Term Key（16 字节）。
    Ltk, 16
);

secret_key!(
    /// BLE Identity Resolving Key（16 字节）。
    Irk, 16
);

secret_key!(
    /// BLE Connection Signature Resolving Key（16 字节）。
    Csrk, 16
);

secret_key!(
    /// BLE ERand（8 字节）。
    ///
    /// 导出文件保存字节序列原样，**不做隐式反转**；
    /// 字节序策略只在导入目标系统时生效（docs/formats.md 第 4 节）。
    Erand, 8
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_output_is_redacted() {
        let key = LinkKey::from_bytes([0x11; 16]);
        let text = format!("{key:?}");
        assert_eq!(text, "LinkKey([REDACTED; 16 bytes])");
        assert!(!text.contains(&key.to_hex()), "Debug 不得包含密钥内容");
    }

    #[test]
    fn nested_debug_is_also_redacted() {
        // 密钥被包在 Option / Vec 里时，派生 Debug 的外层类型也不得泄露。
        let keys = vec![Some(Ltk::from_bytes([0xAB; 16]))];
        let text = format!("{keys:?}");
        assert!(!text.to_uppercase().contains("ABABABAB"));
        assert!(text.contains("REDACTED"));
    }

    #[test]
    fn hex_roundtrip() {
        let key = Ltk::from_hex("00112233445566778899AABBCCDDEEFF").expect("合法十六进制");
        assert_eq!(key.to_hex(), "00112233445566778899AABBCCDDEEFF");
        assert_eq!(key.as_bytes()[0], 0x00);
        assert_eq!(key.as_bytes()[15], 0xFF);
    }

    #[test]
    fn wrong_length_is_rejected() {
        assert!(Irk::from_hex("00").is_err());
        assert!(Erand::from_hex("00112233445566778899AABBCCDDEEFF").is_err());
    }

    #[test]
    fn equality_is_value_based() {
        let a = Csrk::from_bytes([7; 16]);
        let b = Csrk::from_bytes([7; 16]);
        let c = Csrk::from_bytes([8; 16]);
        assert_eq!(a, b);
        assert_ne!(a, c);
    }

    #[test]
    fn serde_uses_hex_string() {
        let key = Erand::from_bytes([0xAB; 8]);
        let json = serde_json::to_string(&key).expect("序列化");
        assert_eq!(json, "\"ABABABABABABABAB\"");
        let back: Erand = serde_json::from_str(&json).expect("反序列化");
        assert_eq!(back, key);
    }

    #[test]
    fn deserialization_rejects_bad_hex() {
        assert!(serde_json::from_str::<Ltk>("\"ZZ\"").is_err());
        assert!(serde_json::from_str::<Ltk>("\"00\"").is_err());
    }

    #[test]
    fn length_constants_match_types() {
        assert_eq!(LinkKey::LEN, 16);
        assert_eq!(Erand::LEN, 8);
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// 16 字节密钥：字节 → 十六进制 → 字节 必须可逆。
        #[test]
        fn key16_hex_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 16)) {
            let mut array = [0u8; 16];
            array.copy_from_slice(&bytes);
            let key = Ltk::from_bytes(array);
            let text = key.to_hex();
            prop_assert_eq!(Ltk::from_hex(&text).expect("编码结果必须可解码"), key);
        }

        /// 8 字节密钥（ERand）：同样必须可逆。
        #[test]
        fn key8_hex_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 8)) {
            let mut array = [0u8; 8];
            array.copy_from_slice(&bytes);
            let key = Erand::from_bytes(array);
            let text = key.to_hex();
            prop_assert_eq!(Erand::from_hex(&text).expect("编码结果必须可解码"), key);
        }
    }
}
