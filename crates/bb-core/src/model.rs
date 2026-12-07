//! 导出文件的数据模型（docs/formats.md 第 2 节）。
//!
//! 约定：
//! - 所有密钥字段使用 [`crate::secret`] 中的定长类型，绝不保存裸字节或裸字符串；
//! - `name` / `notes` / `extra` 等自由文本**永不参与路径或注册表键名拼接**；
//! - 反序列化一律 `deny_unknown_fields`，遇到未知字段直接失败，
//!   避免"看起来能导入、实际语义不明"的文件进入写入流程；
//! - 数值范围与文本约束在 [`ExportFile::validate`] 中统一校验。

use std::collections::BTreeMap;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::error::{Error, Result};
use crate::mac::Mac;
use crate::secret::{Csrk, Erand, Irk, LinkKey, Ltk};

/// 自由文本字段的长度上限（字符数）。
pub const MAX_TEXT_LEN: usize = 256;

/// `pin_length` 与 `enc_size` 的上限（字节）。
pub const MAX_KEY_SIZE: u8 = 16;

/// 导出方操作系统。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceOs {
    /// Windows 侧导出。
    Windows,
    /// Linux（BlueZ）侧导出。
    Linux,
}

/// 设备类型。
///
/// 待真机验证（docs/formats.md V1/V7）：两侧的判定依据。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DeviceKind {
    /// 只有经典蓝牙 LinkKey。
    Classic,
    /// 只有 BLE 密钥。
    Ble,
    /// 同时有 LinkKey 与 BLE 密钥。
    Dual,
    /// 无法判定。
    Unknown,
}

impl DeviceKind {
    /// 用于错误信息的稳定标签。
    fn label(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Ble => "ble",
            Self::Dual => "dual",
            Self::Unknown => "unknown",
        }
    }
}

/// BLE 地址类型。
///
/// 待真机验证（docs/formats.md V7/V8）：BlueZ `AddressType` 的取值集合。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AddressType {
    /// 公开地址。
    Public,
    /// 随机地址。
    Random,
    /// 未知（缺省值）。
    #[default]
    Unknown,
}

/// RFC3339 时间戳。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    /// 当前 UTC 时间。
    pub fn now_utc() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    /// 解析 RFC3339 字符串。
    pub fn parse(text: &str) -> Result<Self> {
        OffsetDateTime::parse(text, &Rfc3339)
            .map(Self)
            .map_err(|err| Error::Timestamp(err.to_string()))
    }

    /// 输出 RFC3339 字符串。
    pub fn to_rfc3339(&self) -> Result<String> {
        // clone 后按值格式化，避免依赖 OffsetDateTime 是否实现 Copy。
        self.0
            .format(&Rfc3339)
            .map_err(|err| Error::Timestamp(err.to_string()))
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let text = self.to_rfc3339().map_err(serde::ser::Error::custom)?;
        serializer.serialize_str(&text)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Timestamp::parse(&text).map_err(serde::de::Error::custom)
    }
}

/// 蓝牙适配器。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    /// 适配器 MAC；导入前必须与本机一致。
    pub mac: Mac,
    /// 展示用名称；不参与任何路径拼接。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// 经典蓝牙密钥。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassicKeys {
    /// LinkKey（16 字节）。
    pub link_key: LinkKey,
    /// BlueZ `[LinkKey] Type`；Windows 侧对应值未知（docs/formats.md ❓）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_type: Option<u8>,
    /// BlueZ `[LinkKey] PINLength`；Windows 侧对应值未知（docs/formats.md ❓）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_length: Option<u8>,
}

/// BLE 密钥。
///
/// 约束：**至少要有一个密钥**（`ltk` / `irk` / `csrk` 之一），由
/// [`BleKeys::has_any_key`] 与 [`ExportFile::validate`] 保证。
/// 之所以允许"没有 LTK"，是因为真机上存在只保存 IRK（甚至只有 CSRK）
/// 的 BLE 设备——M3 之前这类设备会被直接拒绝（`UnsupportedDevice`），
/// M7 起如实导出。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BleKeys {
    /// Long Term Key（16 字节），可缺失。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ltk: Option<Ltk>,
    /// Identity Resolving Key（16 字节），可缺失。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub irk: Option<Irk>,
    /// Connection Signature Resolving Key（16 字节），可缺失。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub csrk: Option<Csrk>,
    /// EDIV（0..=65535，由类型本身保证）。
    pub ediv: u16,
    /// ERand 字节序列原样，不做隐式反转。
    pub erand: Erand,
    /// 加密长度（0..=16），对应 BlueZ `EncSize` / Windows `KeyLength`。
    pub enc_size: u8,
    /// 配对是否经过 MITM 保护；Windows 侧对应值未知（❓）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authenticated: Option<bool>,
}

impl BleKeys {
    /// 是否至少携带一个密钥。
    pub fn has_any_key(&self) -> bool {
        self.ltk.is_some() || self.irk.is_some() || self.csrk.is_some()
    }
}

/// 一台已配对设备。
///
/// 注意：本类型**不派生 `Eq`**，因为 `extra` 里可能含 `serde_json::Value`（浮点数）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    /// 设备身份地址。
    pub mac: Mac,
    /// 展示用名称；不参与任何路径拼接。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// 设备类型。
    pub kind: DeviceKind,
    /// 地址类型。
    #[serde(default)]
    pub address_type: AddressType,
    /// 手动地址映射：同一设备在另一系统出现的其他地址。
    #[serde(default)]
    pub alias_macs: Vec<Mac>,
    /// 最近配对时间；来源可靠性待验证（docs/formats.md V9）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paired_at: Option<Timestamp>,
    /// 经典蓝牙密钥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classic: Option<ClassicKeys>,
    /// BLE 密钥。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ble: Option<BleKeys>,
    /// 诊断信息；**不得包含任何密钥**。
    #[serde(default)]
    pub extra: BTreeMap<String, serde_json::Value>,
}

/// 完整性信息。
///
/// 摘要只用于发现截断 / 损坏 / 意外改动，**不是认证**：
/// 能修改文件的人同样能重算摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Integrity {
    /// 摘要算法标识（当前固定 `sha256`）。
    pub algorithm: String,
    /// payload 摘要，大写十六进制。
    pub payload_digest: String,
}

/// 导出文件（格式 v1）。
///
/// 注意：本类型**不派生 `Eq`**，原因同 [`Device`]。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportFile {
    /// 格式标识，固定为 `bluebridge-export`。
    pub format: String,
    /// 格式版本。
    pub version: u32,
    /// 导出时刻（UTC）。
    pub exported_at: Timestamp,
    /// 导出方操作系统。
    pub source_os: SourceOs,
    /// 生成该文件的工具版本。
    pub tool_version: String,
    /// 适配器。
    pub adapter: Adapter,
    /// 设备列表。
    #[serde(default)]
    pub devices: Vec<Device>,
    /// 完整性信息。
    pub integrity: Integrity,
    /// 自由文本备注，仅展示用。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

/// 校验自由文本：长度上限 + 禁止控制字符。
fn check_text(field: &'static str, value: Option<&str>) -> Result<()> {
    let Some(text) = value else {
        return Ok(());
    };
    if text.chars().count() > MAX_TEXT_LEN {
        return Err(Error::TextTooLong {
            field,
            max: MAX_TEXT_LEN,
        });
    }
    if text.chars().any(char::is_control) {
        return Err(Error::TextHasControlChars { field });
    }
    Ok(())
}

impl ExportFile {
    /// 校验导入数据的合法性（**不含**摘要校验，摘要由 `bb_core::export::verify_digest` 负责）。
    ///
    /// 校验内容：格式标识、版本上限、摘要算法、文本字段、数值范围、
    /// 设备类型与密钥的自洽性、设备是否重复。
    pub fn validate(&self) -> Result<()> {
        if self.format != crate::export::FORMAT_TAG {
            return Err(Error::FormatTag(self.format.clone()));
        }
        if self.version > crate::EXPORT_FORMAT_VERSION {
            return Err(Error::UnsupportedVersion {
                found: self.version,
                supported: crate::EXPORT_FORMAT_VERSION,
            });
        }
        if self.integrity.algorithm != crate::export::DIGEST_ALGORITHM {
            return Err(Error::UnsupportedAlgorithm(
                self.integrity.algorithm.clone(),
            ));
        }
        check_text("adapter.name", self.adapter.name.as_deref())?;
        check_text("notes", self.notes.as_deref())?;

        let mut seen: Vec<&Mac> = Vec::with_capacity(self.devices.len());
        for device in &self.devices {
            if seen.contains(&&device.mac) {
                return Err(Error::DuplicateDevice(device.mac.to_string()));
            }
            seen.push(&device.mac);

            check_text("device.name", device.name.as_deref())?;

            if let Some(classic) = &device.classic
                && let Some(pin_length) = classic.pin_length
                && pin_length > MAX_KEY_SIZE
            {
                return Err(Error::OutOfRange {
                    field: "classic.pin_length",
                    value: pin_length.to_string(),
                });
            }
            if let Some(ble) = &device.ble {
                if ble.enc_size > MAX_KEY_SIZE {
                    return Err(Error::OutOfRange {
                        field: "ble.enc_size",
                        value: ble.enc_size.to_string(),
                    });
                }
                // `ble` 存在却一个密钥都没有：这样的记录无法用于同步，直接拒绝。
                if !ble.has_any_key() {
                    return Err(Error::EmptyBleKeys {
                        mac: device.mac.to_string(),
                    });
                }
            }

            // `alias_macs` 里不得包含设备自身地址（那是自映射，会让查找逻辑产生歧义）。
            if device.alias_macs.contains(&device.mac) {
                return Err(Error::SelfAlias {
                    mac: device.mac.to_string(),
                });
            }
            // `alias_macs` 内部也不得重复。
            for (index, alias) in device.alias_macs.iter().enumerate() {
                if device.alias_macs[..index].contains(alias) {
                    return Err(Error::DuplicateAlias {
                        mac: device.mac.to_string(),
                        alias: alias.to_string(),
                    });
                }
            }

            // 类型标记必须与实际携带的密钥一致，避免导入后写入错误的节。
            let has_classic = device.classic.is_some();
            let has_ble = device.ble.is_some();
            let consistent = match device.kind {
                DeviceKind::Classic => has_classic && !has_ble,
                DeviceKind::Ble => has_ble && !has_classic,
                DeviceKind::Dual => has_classic && has_ble,
                DeviceKind::Unknown => true,
            };
            if !consistent {
                return Err(Error::KindMismatch {
                    mac: device.mac.to_string(),
                    kind: device.kind.label(),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_roundtrip() {
        let stamp = Timestamp::parse("2026-01-01T00:00:00Z").expect("合法 RFC3339");
        assert_eq!(stamp.to_rfc3339().expect("格式化"), "2026-01-01T00:00:00Z");
    }

    #[test]
    fn timestamp_rejects_garbage() {
        assert!(Timestamp::parse("2026-13-45").is_err());
        assert!(Timestamp::parse("not a time").is_err());
    }

    #[test]
    fn timestamp_serde_roundtrip() {
        let stamp = Timestamp::parse("2026-01-01T00:00:00Z").expect("合法 RFC3339");
        let json = serde_json::to_string(&stamp).expect("序列化");
        assert_eq!(json, "\"2026-01-01T00:00:00Z\"");
        let back: Timestamp = serde_json::from_str(&json).expect("反序列化");
        assert_eq!(back, stamp);
    }

    #[test]
    fn address_type_defaults_to_unknown() {
        assert_eq!(AddressType::default(), AddressType::Unknown);
    }
}
