//! 平台无关的注册表抽象：值类型、读写 trait、路径工具与 UTF-16 编解码。
//!
//! 设计要点：
//! - 真实实现（`real` 模块，仅 Windows）只做"winreg ↔ 本模块类型"的搬运，
//!   所有解析、比较、编码逻辑都在这里，因此**可以在任意平台用 [`crate::fake`] 测试**；
//! - 路径一律用 `\` 分隔、以根键前缀开头（`HKLM\...`），
//!   由 [`join_key`] 与 [`normalize`] 统一处理，**键名只来自已校验的 MAC 或布局常量**；
//! - 值可能是密钥：[`RegistryValue`] 的 `Debug` **只输出类型与长度**，
//!   `Drop` 时擦除字节内容。

use std::fmt;

use crate::error::{Error, Result};

/// 注册表值类型（只覆盖本项目需要的几种）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ValueKind {
    /// `REG_BINARY`。
    Binary,
    /// `REG_DWORD`。
    Dword,
    /// `REG_QWORD`。
    Qword,
    /// `REG_SZ` / `REG_EXPAND_SZ`。
    Sz,
    /// `REG_MULTI_SZ`。
    MultiSz,
    /// 其他类型：保留原始类型码，便于排错与结构探测。
    Other(u32),
}

impl ValueKind {
    /// 用于报告的稳定标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::Binary => "REG_BINARY",
            Self::Dword => "REG_DWORD",
            Self::Qword => "REG_QWORD",
            Self::Sz => "REG_SZ",
            Self::MultiSz => "REG_MULTI_SZ",
            Self::Other(_) => "REG_OTHER",
        }
    }
}

/// 注册表值。
///
/// 注意：`Debug` 与 `Drop` 是手写的：
/// - 值可能是密钥（LinkKey / LTK / IRK / ERand 等），`Debug` 绝不输出内容；
/// - `Drop` 擦除字节序列（`Sz` / `MultiSz` 是设备名之类的文本，不擦除）。
#[derive(Clone)]
pub enum RegistryValue {
    /// `REG_BINARY`：原始字节。
    Binary(Vec<u8>),
    /// `REG_DWORD`：32 位无符号整数。
    Dword(u32),
    /// `REG_QWORD`：64 位无符号整数。
    Qword(u64),
    /// `REG_SZ`：字符串。
    Sz(String),
    /// `REG_MULTI_SZ`：字符串列表。
    MultiSz(Vec<String>),
    /// 其他类型：保留类型码与原始字节。
    Other {
        /// 原始类型码。
        type_code: u32,
        /// 原始字节。
        bytes: Vec<u8>,
    },
}

impl RegistryValue {
    /// 由字节构造 `REG_BINARY`。
    pub fn from_binary(bytes: Vec<u8>) -> Self {
        Self::Binary(bytes)
    }

    /// 由整数构造 `REG_DWORD`。
    pub fn from_dword(value: u32) -> Self {
        Self::Dword(value)
    }

    /// 由整数构造 `REG_QWORD`。
    pub fn from_qword(value: u64) -> Self {
        Self::Qword(value)
    }

    /// 由字符串构造 `REG_SZ`。
    pub fn from_sz(text: impl Into<String>) -> Self {
        Self::Sz(text.into())
    }

    /// 值类型。
    pub fn kind(&self) -> ValueKind {
        match self {
            Self::Binary(_) => ValueKind::Binary,
            Self::Dword(_) => ValueKind::Dword,
            Self::Qword(_) => ValueKind::Qword,
            Self::Sz(_) => ValueKind::Sz,
            Self::MultiSz(_) => ValueKind::MultiSz,
            Self::Other { type_code, .. } => ValueKind::Other(*type_code),
        }
    }

    /// 借用字节（仅 `REG_BINARY`）。
    pub fn binary(&self) -> Option<&[u8]> {
        match self {
            Self::Binary(bytes) => Some(bytes.as_slice()),
            _ => None,
        }
    }

    /// 读取 `REG_DWORD`。
    pub fn dword(&self) -> Option<u32> {
        match self {
            Self::Dword(value) => Some(*value),
            _ => None,
        }
    }

    /// 读取 `REG_QWORD`。
    pub fn qword(&self) -> Option<u64> {
        match self {
            Self::Qword(value) => Some(*value),
            _ => None,
        }
    }

    /// 读取字符串（仅 `REG_SZ`）。
    pub fn sz(&self) -> Option<&str> {
        match self {
            Self::Sz(text) => Some(text.as_str()),
            _ => None,
        }
    }

    /// 字节长度（数值类型按其存储宽度计算）。
    pub fn byte_len(&self) -> usize {
        match self {
            Self::Binary(bytes) | Self::Other { bytes, .. } => bytes.len(),
            Self::Dword(_) => 4,
            Self::Qword(_) => 8,
            Self::Sz(text) => text.encode_utf16().count() * 2 + 2,
            Self::MultiSz(items) => {
                items
                    .iter()
                    .map(|item| item.encode_utf16().count() * 2 + 2)
                    .sum::<usize>()
                    + 2
            }
        }
    }
}

impl fmt::Debug for RegistryValue {
    /// 脱敏：只输出类型与长度，**绝不输出内容**。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Binary(bytes) => write!(f, "Binary([REDACTED; {} bytes])", bytes.len()),
            Self::Dword(_) => write!(f, "Dword([REDACTED])"),
            Self::Qword(_) => write!(f, "Qword([REDACTED])"),
            Self::Sz(text) => write!(f, "Sz({} chars)", text.chars().count()),
            Self::MultiSz(items) => write!(f, "MultiSz({} items)", items.len()),
            Self::Other { type_code, bytes } => {
                write!(f, "Other({type_code}; [REDACTED; {} bytes])", bytes.len())
            }
        }
    }
}

impl PartialEq for RegistryValue {
    /// 按类型与内容比较。比较发生在本进程内存里（用于"是否需要改动"与写入后复核），
    /// 不涉及把密钥暴露给外部，因此不额外做常数时间处理。
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Binary(left), Self::Binary(right)) => left == right,
            (Self::Dword(left), Self::Dword(right)) => left == right,
            (Self::Qword(left), Self::Qword(right)) => left == right,
            (Self::Sz(left), Self::Sz(right)) => left == right,
            (Self::MultiSz(left), Self::MultiSz(right)) => left == right,
            (
                Self::Other {
                    type_code: left_code,
                    bytes: left_bytes,
                },
                Self::Other {
                    type_code: right_code,
                    bytes: right_bytes,
                },
            ) => left_code == right_code && left_bytes == right_bytes,
            _ => false,
        }
    }
}

impl Drop for RegistryValue {
    /// 擦除字节内容（值可能是密钥）。
    fn drop(&mut self) {
        match self {
            Self::Binary(bytes) | Self::Other { bytes, .. } => zeroize::zeroize_bytes(bytes),
            Self::Dword(_) | Self::Qword(_) | Self::Sz(_) | Self::MultiSz(_) => {}
        }
    }
}

/// 只读注册表。
///
/// 约定：路径以根键前缀开头（`HKLM\...`）；键名与值名**大小写不敏感**。
pub trait RegistryReader {
    /// 键是否存在。
    fn key_exists(&self, path: &str) -> Result<bool>;

    /// 列出直接子键名（保持本机原始大小写）。
    fn list_subkeys(&self, path: &str) -> Result<Vec<String>>;

    /// 列出键下的全部值（保持本机原始值名）。
    ///
    /// 键不存在时返回 [`Error::KeyNotFound`]。
    fn list_values(&self, path: &str) -> Result<Vec<(String, RegistryValue)>>;

    /// 读取单个值；键存在但值不存在时返回 `Ok(None)`。
    fn read_value(&self, path: &str, name: &str) -> Result<Option<RegistryValue>>;
}

/// 可写注册表。
///
/// **本项目只在提权帮助进程里使用写能力**；GUI 与普通权限进程只读。
/// 本期禁止离线改写注册表 hive 文件，所有写入都由 Windows 自己以管理员 / SYSTEM 权限完成。
pub trait RegistryWriter {
    /// 创建键（幂等；已存在时不做任何事）。
    fn create_key(&mut self, path: &str) -> Result<()>;

    /// 写入值。键必须已存在，否则返回 [`Error::KeyNotFound`]。
    fn write_value(&mut self, path: &str, name: &str, value: &RegistryValue) -> Result<()>;

    /// 删除值（不存在时视为成功，便于回滚）。
    fn delete_value(&mut self, path: &str, name: &str) -> Result<()>;

    /// 删除**空**键（不存在时视为成功；非空时返回 [`Error::KeyNotEmpty`]）。
    fn delete_key(&mut self, path: &str) -> Result<()>;
}

/// 把路径切成非空段。
pub fn segments(path: &str) -> Vec<&str> {
    path.split('\\').filter(|part| !part.is_empty()).collect()
}

/// 规范化路径：去掉空段、折叠多余分隔符、统一大写（注册表键名大小写不敏感）。
pub fn normalize(path: &str) -> String {
    segments(path)
        .iter()
        .map(|part| part.to_ascii_uppercase())
        .collect::<Vec<_>>()
        .join("\\")
}

/// 拼接键路径。`child` 只能是已校验的 MAC 派生名或布局常量。
pub fn join_key(parent: &str, child: &str) -> String {
    let parent = segments(parent).join("\\");
    let child = segments(child).join("\\");
    if parent.is_empty() {
        child
    } else if child.is_empty() {
        parent
    } else {
        format!("{parent}\\{child}")
    }
}

/// 解码 UTF-16LE 字符串（去掉结尾的 NUL）。
pub fn decode_utf16le(bytes: &[u8]) -> Result<String> {
    let units = utf16_units(bytes)?;
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    String::from_utf16(&units[..end]).map_err(|_| Error::BadUtf16)
}

/// 编码 UTF-16LE 字符串（含结尾 NUL）。
pub fn encode_utf16le(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((text.len() + 1) * 2);
    for unit in text.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&[0, 0]);
    out
}

/// 解码 `REG_MULTI_SZ`（以 NUL 分隔、双 NUL 结尾）。
pub fn decode_multi_sz(bytes: &[u8]) -> Result<Vec<String>> {
    let units = utf16_units(bytes)?;
    let mut out = Vec::new();
    let mut current: Vec<u16> = Vec::new();
    for unit in units {
        if unit == 0 {
            if current.is_empty() {
                // 连续 NUL：列表结束。
                break;
            }
            out.push(String::from_utf16(&current).map_err(|_| Error::BadUtf16)?);
            current.clear();
        } else {
            current.push(unit);
        }
    }
    if !current.is_empty() {
        out.push(String::from_utf16(&current).map_err(|_| Error::BadUtf16)?);
    }
    Ok(out)
}

/// 把字节切成 UTF-16 码元；长度必须为偶数。
fn utf16_units(bytes: &[u8]) -> Result<Vec<u16>> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::BadUtf16);
    }
    Ok(bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_is_case_insensitive_and_collapses_separators() {
        assert_eq!(
            normalize("hklm\\SYSTEM\\\\Services\\"),
            "HKLM\\SYSTEM\\SERVICES"
        );
        assert_eq!(normalize("HKLM\\System"), normalize("hklm\\SYSTEM"));
    }

    #[test]
    fn join_key_trims_separators() {
        assert_eq!(join_key("HKLM\\A\\", "\\B"), "HKLM\\A\\B");
        assert_eq!(join_key("", "B"), "B");
        assert_eq!(join_key("HKLM\\A", ""), "HKLM\\A");
    }

    #[test]
    fn debug_never_prints_content() {
        let binary = RegistryValue::from_binary(vec![0xAB; 16]);
        let text = format!("{binary:?}");
        assert!(text.contains("REDACTED"));
        assert!(!text.to_uppercase().contains("ABAB"));

        let dword = RegistryValue::from_dword(0x1234_5678);
        assert!(!format!("{dword:?}").contains("12345678"));

        let qword = RegistryValue::from_qword(1_234_567_890);
        assert!(!format!("{qword:?}").contains("1234567890"));
    }

    #[test]
    fn equality_compares_kind_and_content() {
        assert_eq!(
            RegistryValue::from_binary(vec![1, 2, 3]),
            RegistryValue::from_binary(vec![1, 2, 3])
        );
        assert_ne!(
            RegistryValue::from_binary(vec![1, 2, 3]),
            RegistryValue::from_binary(vec![1, 2, 4])
        );
        assert_ne!(
            RegistryValue::from_dword(1),
            RegistryValue::from_qword(1),
            "类型不同必须不相等"
        );
    }

    #[test]
    fn accessors_match_kinds() {
        let binary = RegistryValue::from_binary(vec![1, 2]);
        assert_eq!(binary.kind(), ValueKind::Binary);
        assert_eq!(binary.binary(), Some(&[1u8, 2][..]));
        assert_eq!(binary.dword(), None);
        assert_eq!(binary.byte_len(), 2);

        assert_eq!(RegistryValue::from_dword(7).dword(), Some(7));
        assert_eq!(RegistryValue::from_qword(9).qword(), Some(9));
        assert_eq!(RegistryValue::from_sz("Fake").sz(), Some("Fake"));
        assert_eq!(RegistryValue::from_sz("Fake").byte_len(), 10);
    }

    #[test]
    fn other_kind_keeps_type_code() {
        let value = RegistryValue::Other {
            type_code: 8,
            bytes: vec![0xFF],
        };
        assert_eq!(value.kind(), ValueKind::Other(8));
        assert_eq!(value.kind().label(), "REG_OTHER");
    }

    #[test]
    fn utf16_roundtrip() {
        let text = "Fake 键盘";
        let bytes = encode_utf16le(text);
        assert_eq!(decode_utf16le(&bytes).expect("解码"), text);
    }

    #[test]
    fn utf16_rejects_odd_length() {
        assert!(matches!(decode_utf16le(&[0x41]), Err(Error::BadUtf16)));
    }

    #[test]
    fn multi_sz_decoding() {
        // "ab\0cd\0\0"
        let bytes = vec![
            0x61, 0x00, 0x62, 0x00, 0x00, 0x00, 0x63, 0x00, 0x64, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(
            decode_multi_sz(&bytes).expect("解码"),
            vec!["ab".to_string(), "cd".to_string()]
        );
    }
}
