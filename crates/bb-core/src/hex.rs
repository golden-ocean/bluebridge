//! 十六进制与字节序列之间的严格转换。
//!
//! 约定（docs/formats.md 第 4 节）：
//! - 编码一律输出**大写、无分隔符**；
//! - 解码只接受 `0-9`、`A-F`、`a-f`，长度必须是偶数；
//! - 任何来自导入文件的十六进制字符串都必须经过本模块校验，
//!   绝不允许直接拼接或交给其他解析器。
//!
//! 安全要点：定长解析直接写入数组，不产生中间 `Vec`，
//! 避免密钥在堆上留下无法擦除的副本；出错时会把已写入的部分擦除。

use crate::error::{Error, Result};

/// 把字节序列编码为大写十六进制字符串（无分隔符）。
pub fn encode_upper(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        // 高 4 位与低 4 位分别查表，避免手写分支出错。
        out.push(LUT[(byte >> 4) as usize] as char);
        out.push(LUT[(byte & 0x0F) as usize] as char);
    }
    out
}

/// 把单个十六进制字符转换为 0..=15；非法字符返回 `None`。
fn nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// 把两个十六进制字符解析为一个字节；任一字符非法则返回 `None`。
pub(crate) fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let high = nibble(high)?;
    let low = nibble(low)?;
    Some((high << 4) | low)
}

/// 解码为定长字节数组（用于密钥）。
///
/// 长度不符时只报告字节数，不回显原始字符串，避免密钥出现在错误信息里。
pub fn decode_array<const N: usize>(text: &str) -> Result<[u8; N]> {
    let bytes = text.as_bytes();
    if bytes.len() != N * 2 {
        return Err(Error::KeyLength {
            expected: N,
            actual: bytes.len() / 2,
        });
    }
    let mut out = [0u8; N];
    for (index, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        match hex_pair(chunk[0], chunk[1]) {
            Some(byte) => out[index] = byte,
            None => {
                // 已写入的部分可能含密钥片段，出错前先擦除。
                zeroize::zeroize_bytes(&mut out);
                return Err(Error::HexChar);
            }
        }
    }
    Ok(out)
}

/// 解码为变长字节序列（仅用于非密钥数据）。
pub fn decode_strict(text: &str) -> Result<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::HexOddLength {
            actual: bytes.len(),
        });
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        match hex_pair(chunk[0], chunk[1]) {
            Some(byte) => out.push(byte),
            None => return Err(Error::HexChar),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_is_uppercase_without_separators() {
        assert_eq!(encode_upper(&[0x00, 0xAB, 0xFF]), "00ABFF");
        assert_eq!(encode_upper(&[]), "");
    }

    #[test]
    fn decode_array_accepts_mixed_case() {
        let bytes: [u8; 2] = decode_array("0aFf").expect("合法十六进制必须可解码");
        assert_eq!(bytes, [0x0A, 0xFF]);
    }

    #[test]
    fn decode_array_rejects_wrong_length() {
        let err = decode_array::<4>("00").expect_err("长度不符必须报错");
        assert!(matches!(
            err,
            Error::KeyLength {
                expected: 4,
                actual: 1
            }
        ));
    }

    #[test]
    fn decode_rejects_non_hex_characters() {
        assert!(matches!(decode_strict("0G"), Err(Error::HexChar)));
    }

    #[test]
    fn decode_rejects_odd_length() {
        assert!(matches!(
            decode_strict("ABC"),
            Err(Error::HexOddLength { actual: 3 })
        ));
    }

    #[test]
    fn path_separators_are_never_accepted() {
        // 关键安全断言：路径相关字符不可能被当作十六进制接受。
        for bad in ["..", "/0", "0:", "..\\", "//"] {
            assert!(decode_strict(bad).is_err(), "必须拒绝：{bad}");
        }
    }

    #[test]
    fn error_message_does_not_echo_input() {
        // 错误信息不得回显原始字符串（可能含密钥）。
        let err =
            decode_array::<16>("00112233445566778899AABBCCDDEEFZ").expect_err("非法字符必须报错");
        let text = err.to_string();
        assert!(!text.contains("00112233445566778899AABBCCDDEEFZ"));
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        /// 变长十六进制往返：编码后再解码必须得到原字节。
        #[test]
        fn hex_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let text = encode_upper(&bytes);
            let decoded = decode_strict(&text).expect("编码结果必须可解码");
            prop_assert_eq!(decoded, bytes);
        }

        /// 定长十六进制往返：密钥长度路径同样必须可逆。
        #[test]
        fn fixed_length_roundtrip(bytes in proptest::collection::vec(any::<u8>(), 16)) {
            let mut array = [0u8; 16];
            array.copy_from_slice(&bytes);
            let text = encode_upper(&array);
            let decoded = decode_array::<16>(&text).expect("编码结果必须可解码");
            prop_assert_eq!(decoded, array);
        }
    }
}
