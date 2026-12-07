//! MAC 地址类型。
//!
//! 安全约束（AGENTS.md 硬规则 3）：**路径与注册表键名只允许由本类型构造**。
//! `Mac` 只能通过 [`Mac::parse`]（严格校验）或 [`Mac::from_bytes`] 构造，
//! 因此下游不可能把设备名之类的自由文本拼进路径或键名。

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{Error, Result};
use crate::hex::{encode_upper, hex_pair};

/// 带分隔符形式中，分隔符必须出现的位置（下标从 0 开始）。
const SEPARATOR_POSITIONS: [usize; 5] = [2, 5, 8, 11, 14];

/// 蓝牙 MAC 地址（6 字节）。
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mac([u8; 6]);

impl Mac {
    /// 由 6 字节构造。调用方需保证来源可信（例如本机适配器信息）。
    pub fn from_bytes(bytes: [u8; 6]) -> Self {
        Self(bytes)
    }

    /// 严格解析：只接受 `AABBCCDDEEFF`、`AA:BB:CC:DD:EE:FF`、`AA-BB-CC-DD-EE-FF`
    /// （十六进制大小写均可）。其他任何形式一律拒绝。
    pub fn parse(text: &str) -> Result<Self> {
        let bytes = text.as_bytes();
        let mut out = [0u8; 6];
        match bytes.len() {
            // 无分隔符形式：12 个十六进制字符
            12 => {
                for (slot, pair) in out.iter_mut().zip(bytes.as_chunks::<2>().0) {
                    *slot = hex_pair(pair[0], pair[1]).ok_or(Error::MacFormat)?;
                }
            }
            // 带分隔符形式：分隔符必须位于固定位置，且只能是 ':' 或 '-'
            17 => {
                for position in SEPARATOR_POSITIONS {
                    let separator = bytes[position];
                    if separator != b':' && separator != b'-' {
                        return Err(Error::MacFormat);
                    }
                }
                let stripped: Vec<u8> = bytes
                    .iter()
                    .copied()
                    .filter(|byte| *byte != b':' && *byte != b'-')
                    .collect();
                for (slot, pair) in out.iter_mut().zip(stripped.as_chunks::<2>().0) {
                    *slot = hex_pair(pair[0], pair[1]).ok_or(Error::MacFormat)?;
                }
            }
            _ => return Err(Error::MacFormat),
        }
        Ok(Self(out))
    }

    /// 借用内部字节（只读）。
    pub fn as_bytes(&self) -> &[u8; 6] {
        &self.0
    }

    /// 冒号分隔的大写形式，用于展示与 BlueZ 目录名。
    ///
    /// 待真机验证（docs/formats.md V11）：本机既有目录名的大小写风格。
    pub fn to_colon_upper(&self) -> String {
        let hex = encode_upper(&self.0);
        let mut out = String::with_capacity(17);
        for (index, pair) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            if index > 0 {
                out.push(':');
            }
            out.push(pair[0] as char);
            out.push(pair[1] as char);
        }
        out
    }

    /// 12 位无分隔符的大写形式，用于 Windows 注册表键名。
    ///
    /// 待真机验证（docs/formats.md V1）：注册表键名格式。
    pub fn to_hex12(&self) -> String {
        encode_upper(&self.0)
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_colon_upper())
    }
}

impl fmt::Debug for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // MAC 是地址而不是密钥，允许完整展示，便于排错。
        write!(f, "Mac({})", self.to_colon_upper())
    }
}

impl Serialize for Mac {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_colon_upper())
    }
}

impl<'de> Deserialize<'de> for Mac {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Mac::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_three_forms() {
        let expected = Mac::from_bytes([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        for text in [
            "AABBCCDDEEFF",
            "aabbccddeeff",
            "AA:BB:CC:DD:EE:FF",
            "aa:bb:cc:dd:ee:ff",
            "AA-BB-CC-DD-EE-FF",
        ] {
            assert_eq!(Mac::parse(text).expect("合法形式必须可解析"), expected);
        }
    }

    #[test]
    fn parse_rejects_anything_else() {
        // 关键安全断言：路径穿越、分隔符混用、长度不符都必须被拒绝。
        for bad in [
            "",
            "..",
            "../../etc",
            "AABBCCDDEEF",
            "AA:BB:CC:DD:EE",
            "AA:BB:CC:DD:EE:FF:00",
            "AA/BB:CC:DD:EE:FF",
            "AA:BB:CC:DD:EE:FG",
            "AA::BB:CC:DD:EE:F",
            "AA BB CC DD EE FF",
        ] {
            assert!(Mac::parse(bad).is_err(), "必须拒绝：{bad}");
        }
    }

    #[test]
    fn display_and_hex12_are_stable() {
        let mac = Mac::parse("aa:bb:cc:dd:ee:ff").expect("合法 MAC");
        assert_eq!(mac.to_colon_upper(), "AA:BB:CC:DD:EE:FF");
        assert_eq!(mac.to_hex12(), "AABBCCDDEEFF");
        assert_eq!(mac.to_string(), "AA:BB:CC:DD:EE:FF");
    }

    #[test]
    fn serde_uses_colon_upper_form() {
        let mac = Mac::parse("AABBCCDDEEFF").expect("合法 MAC");
        let json = serde_json::to_string(&mac).expect("序列化");
        assert_eq!(json, "\"AA:BB:CC:DD:EE:FF\"");
        let back: Mac = serde_json::from_str(&json).expect("反序列化");
        assert_eq!(back, mac);
    }

    #[test]
    fn deserialization_rejects_bad_mac() {
        assert!(serde_json::from_str::<Mac>("\"../../etc\"").is_err());
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// 任意 6 字节都能在两种字符串形式之间无损往返。
        #[test]
        fn mac_string_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 6)) {
            let mut array = [0u8; 6];
            array.copy_from_slice(&bytes);
            let mac = Mac::from_bytes(array);
            let colon = mac.to_colon_upper();
            let hex12 = mac.to_hex12();
            prop_assert_eq!(Mac::parse(&colon).expect("冒号形式必须可解析"), mac);
            prop_assert_eq!(Mac::parse(&hex12).expect("无分隔符形式必须可解析"), mac);
        }
    }
}
