//! BlueZ `info` 文档与 bb-core 数据模型之间的转换。
//!
//! 方向：
//! - [`read_device`]：BlueZ → 导出模型（Linux 侧导出）；
//! - [`apply_device`]：导出模型 → BlueZ（Linux 侧导入）。
//!
//! 未经真机验证的部分（docs/formats.md 第 7 节）一律通过 [`ConversionPolicy`]
//! 显式表达：**策略未指定时直接返回 [`Error::NeedsVerification`]，绝不猜测**。
//! 经典蓝牙 LinkKey 没有字节序争议，因此纯经典设备无需任何策略即可往返。

use std::collections::BTreeMap;

use bb_core::hex::{decode_array, encode_upper};
use bb_core::{
    AddressType, BleKeys, ClassicKeys, Csrk, Device, DeviceKind, Erand, Irk, LinkKey, Ltk,
    MAX_TEXT_LEN, Mac,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::ini::InfoDoc;
use crate::report::{ChangeKind, FieldChange};

/// 节名常量（BlueZ 侧）。
pub const SECTION_GENERAL: &str = "General";
/// 经典蓝牙 LinkKey 节。
pub const SECTION_LINK_KEY: &str = "LinkKey";
/// BLE LTK 主节。
pub const SECTION_LONG_TERM_KEY: &str = "LongTermKey";
/// BLE LTK 外设变体节（⚠️ 写入条件未经真机验证，V3/V7）。
pub const SECTION_PERIPHERAL_LTK: &str = "PeripheralLongTermKey";
/// BLE LTK 从机变体节（⚠️ 同上）。
pub const SECTION_SLAVE_LTK: &str = "SlaveLongTermKey";
/// IRK 节。
pub const SECTION_IRK: &str = "IdentityResolvingKey";
/// 本地 CSRK 节。
pub const SECTION_LOCAL_SIGNATURE: &str = "LocalSignatureKey";
/// 远端 CSRK 节。
pub const SECTION_REMOTE_SIGNATURE: &str = "RemoteSignatureKey";

const KEY_NAME: &str = "Name";
const KEY_ADDRESS_TYPE: &str = "AddressType";
const KEY_SUPPORTED_TECHNOLOGIES: &str = "SupportedTechnologies";
/// 密钥值所在的值名（`[LinkKey]` / LTK / IRK / 签名节共用）。
pub const KEY_KEY: &str = "Key";
const KEY_TYPE: &str = "Type";
const KEY_PIN_LENGTH: &str = "PINLength";
const KEY_AUTHENTICATED: &str = "Authenticated";
const KEY_ENC_SIZE: &str = "EncSize";
/// `[LongTermKey] EDiv` 的值名。
pub const KEY_EDIV: &str = "EDiv";
/// `[LongTermKey] Rand` 的值名。
pub const KEY_RAND: &str = "Rand";

/// 8 字节序列与十进制 uint64 之间的解释顺序。
///
/// 用于 `[LongTermKey] Rand`（对应导出文件的 `ble.erand`）。
/// 公开资料对"是否需要反转"结论冲突且因设备而异（docs/formats.md V3），
/// 因此必须显式指定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericOrder {
    /// 按大端解释（字节序列原样）。
    BigEndian,
    /// 按小端解释（等价于"先反转字节再按大端"）。
    LittleEndian,
}

/// 十六进制字节序列是否需要反转。
///
/// 用于 IRK / CSRK（docs/formats.md V3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    /// 字节序列原样。
    AsIs,
    /// 逐字节反转。
    Reversed,
}

/// CSRK 落在哪个节。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignatureSection {
    /// `[LocalSignatureKey]`。
    Local,
    /// `[RemoteSignatureKey]`。
    Remote,
}

impl SignatureSection {
    /// 对应的节名。
    pub fn name(self) -> &'static str {
        match self {
            Self::Local => SECTION_LOCAL_SIGNATURE,
            Self::Remote => SECTION_REMOTE_SIGNATURE,
        }
    }
}

/// 写入时除 `[LongTermKey]` 外还要同步哪些 LTK 节。
///
/// ⚠️ 写入条件未经真机验证（V3/V7），默认只写主节。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LtkSections {
    /// 只写 `[LongTermKey]`（默认）。
    #[default]
    LongTermOnly,
    /// 同时写 `[PeripheralLongTermKey]`。
    LongTermAndPeripheral,
    /// 同时写 `[SlaveLongTermKey]`。
    LongTermAndSlave,
    /// 三个节都写。
    All,
}

impl LtkSections {
    /// 需要额外同步的节名。
    pub fn extra_sections(self) -> Vec<&'static str> {
        match self {
            Self::LongTermOnly => Vec::new(),
            Self::LongTermAndPeripheral => vec![SECTION_PERIPHERAL_LTK],
            Self::LongTermAndSlave => vec![SECTION_SLAVE_LTK],
            Self::All => vec![SECTION_PERIPHERAL_LTK, SECTION_SLAVE_LTK],
        }
    }
}

/// 读取时从哪个节取 LTK（仅在多个节密钥不一致时必需）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LtkSource {
    /// `[LongTermKey]`。
    LongTerm,
    /// `[PeripheralLongTermKey]`。
    Peripheral,
    /// `[SlaveLongTermKey]`。
    Slave,
}

impl LtkSource {
    /// 对应的节名。
    pub fn name(self) -> &'static str {
        match self {
            Self::LongTerm => SECTION_LONG_TERM_KEY,
            Self::Peripheral => SECTION_PERIPHERAL_LTK,
            Self::Slave => SECTION_SLAVE_LTK,
        }
    }
}

/// 转换策略：所有"未经真机验证"的选择都必须在这里显式给出。
///
/// `None` 表示"未验证"：涉及该字段的读写会返回 [`Error::NeedsVerification`]。
/// 这样做的目的是避免工具悄悄按错误规则搬运密钥，导致设备无法连接且难以排查。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConversionPolicy {
    /// `ble.erand` ↔ `[LongTermKey] Rand` 的字节序（V3）。
    pub erand: Option<NumericOrder>,
    /// `ble.irk` ↔ `[IdentityResolvingKey] Key` 是否反转（V3）。
    pub irk: Option<ByteOrder>,
    /// `ble.csrk` 是否反转（V3）。
    pub csrk: Option<ByteOrder>,
    /// `ble.csrk` 落在哪个签名节（V3）。
    pub csrk_section: Option<SignatureSection>,
    /// 多个 LTK 节密钥不一致时取哪一个（V3/V7）。
    pub ltk_source: Option<LtkSource>,
    /// 写入时额外同步哪些 LTK 节（V3/V7）。
    pub ltk_sections: LtkSections,
}

/// [`apply_device`] 的结果：将要发生的变更与需要提示的事项。
#[derive(Debug, Clone, Default)]
pub struct ApplyOutcome {
    /// 将发生的变更（不含值）。
    pub changes: Vec<FieldChange>,
    /// 值本来就相同的键数量。
    pub unchanged: usize,
    /// 需要提示用户的注意事项。
    pub warnings: Vec<String>,
}

/// 把 8 字节按指定顺序解释为 uint64。
fn u64_from_bytes(bytes: &[u8; 8], order: NumericOrder) -> u64 {
    match order {
        NumericOrder::BigEndian => u64::from_be_bytes(*bytes),
        NumericOrder::LittleEndian => u64::from_le_bytes(*bytes),
    }
}

/// 把 uint64 按指定顺序还原为 8 字节。
fn bytes_from_u64(value: u64, order: NumericOrder) -> [u8; 8] {
    match order {
        NumericOrder::BigEndian => value.to_be_bytes(),
        NumericOrder::LittleEndian => value.to_le_bytes(),
    }
}

/// 按策略决定是否反转 16 字节序列。
fn apply_order_16(bytes: &[u8; 16], order: ByteOrder) -> [u8; 16] {
    let mut out = *bytes;
    if order == ByteOrder::Reversed {
        out.reverse();
    }
    out
}

/// 清洗自由文本：去首尾空白、限长、禁止控制字符。
///
/// 不合格返回 `None`（调用方决定跳过还是报错）。自由文本永不参与路径拼接。
fn sanitize_text(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty()
        || trimmed.chars().count() > MAX_TEXT_LEN
        || trimmed.chars().any(char::is_control)
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// 解析 `u8` 十进制值；值本身不回显到错误里。
fn parse_u8(value: Option<&str>, section: &str, key: &str) -> Result<Option<u8>> {
    match value {
        None => Ok(None),
        Some(text) => text
            .trim()
            .parse::<u8>()
            .map(Some)
            .map_err(|_| Error::InvalidValue {
                section: section.to_string(),
                key: key.to_string(),
                reason: "不是 0..=255 的十进制整数",
            }),
    }
}

/// 解析 `u16` 十进制值。
fn parse_u16(value: Option<&str>, section: &str, key: &str) -> Result<Option<u16>> {
    match value {
        None => Ok(None),
        Some(text) => text
            .trim()
            .parse::<u16>()
            .map(Some)
            .map_err(|_| Error::InvalidValue {
                section: section.to_string(),
                key: key.to_string(),
                reason: "不是 0..=65535 的十进制整数",
            }),
    }
}

/// 解析 `u64` 十进制值。
fn parse_u64(value: Option<&str>, section: &str, key: &str) -> Result<Option<u64>> {
    match value {
        None => Ok(None),
        Some(text) => text
            .trim()
            .parse::<u64>()
            .map(Some)
            .map_err(|_| Error::InvalidValue {
                section: section.to_string(),
                key: key.to_string(),
                reason: "不是 0..=18446744073709551615 的十进制整数",
            }),
    }
}

/// 解析布尔标志（`0` / `1` / `true` / `false`）。
fn parse_flag(value: Option<&str>, section: &str, key: &str) -> Result<Option<bool>> {
    match value {
        None => Ok(None),
        Some("1" | "true") => Ok(Some(true)),
        Some("0" | "false") => Ok(Some(false)),
        Some(_) => Err(Error::InvalidValue {
            section: section.to_string(),
            key: key.to_string(),
            reason: "不是 0 / 1 / true / false",
        }),
    }
}

/// 把十六进制文本解析为定长数组；失败时不回显原文。
fn decode_key_16(text: &str, section: &str) -> Result<Zeroizing<[u8; 16]>> {
    decode_array::<16>(text)
        .map(Zeroizing::new)
        .map_err(|_| Error::InvalidValue {
            section: section.to_string(),
            key: KEY_KEY.to_string(),
            reason: "不是 32 位十六进制",
        })
}

/// 从 `info` 读取经典蓝牙密钥。
fn read_classic(doc: &InfoDoc) -> Result<Option<ClassicKeys>> {
    let Some(text) = doc.get(SECTION_LINK_KEY, KEY_KEY) else {
        return Ok(None);
    };
    let link_key = LinkKey::from_hex(text).map_err(|_| Error::InvalidValue {
        section: SECTION_LINK_KEY.to_string(),
        key: KEY_KEY.to_string(),
        reason: "不是 32 位十六进制",
    })?;
    let key_type = parse_u8(
        doc.get(SECTION_LINK_KEY, KEY_TYPE),
        SECTION_LINK_KEY,
        KEY_TYPE,
    )?;
    let pin_length = parse_u8(
        doc.get(SECTION_LINK_KEY, KEY_PIN_LENGTH),
        SECTION_LINK_KEY,
        KEY_PIN_LENGTH,
    )?;
    Ok(Some(ClassicKeys {
        link_key,
        key_type,
        pin_length,
    }))
}

/// 在多个 LTK 节之间选择来源。
fn select_ltk(
    found: &[(&'static str, Ltk)],
    policy: &ConversionPolicy,
) -> Result<(&'static str, Ltk)> {
    if found.len() == 1 {
        return Ok((found[0].0, found[0].1.clone()));
    }
    // 多个节但密钥完全一致：取第一个即可，不算歧义。
    let all_equal = found.iter().all(|(_, key)| *key == found[0].1);
    if all_equal {
        return Ok((found[0].0, found[0].1.clone()));
    }
    match policy.ltk_source {
        Some(source) => {
            let wanted = source.name();
            found
                .iter()
                .find(|(section, _)| *section == wanted)
                .map(|(section, key)| (*section, key.clone()))
                .ok_or_else(|| Error::MissingField {
                    section: wanted.to_string(),
                    key: KEY_KEY.to_string(),
                })
        }
        None => Err(Error::AmbiguousLtk {
            sections: found
                .iter()
                .map(|(section, _)| (*section).to_string())
                .collect::<Vec<_>>()
                .join(", "),
        }),
    }
}

/// 从 `info` 读取 CSRK。
fn read_csrk(doc: &InfoDoc, policy: &ConversionPolicy) -> Result<Option<Csrk>> {
    let local = doc.get(SECTION_LOCAL_SIGNATURE, KEY_KEY);
    let remote = doc.get(SECTION_REMOTE_SIGNATURE, KEY_KEY);
    let (text, section) = match (local, remote) {
        (None, None) => return Ok(None),
        (Some(text), None) => (text, SECTION_LOCAL_SIGNATURE),
        (None, Some(text)) => (text, SECTION_REMOTE_SIGNATURE),
        (Some(local_text), Some(remote_text)) => match policy.csrk_section {
            Some(SignatureSection::Local) => (local_text, SECTION_LOCAL_SIGNATURE),
            Some(SignatureSection::Remote) => (remote_text, SECTION_REMOTE_SIGNATURE),
            None => {
                // 两侧都有：先比较原始字节（顺序策略对两侧同样适用，不影响相等性判断）。
                let local_raw = decode_key_16(local_text, SECTION_LOCAL_SIGNATURE)?;
                let remote_raw = decode_key_16(remote_text, SECTION_REMOTE_SIGNATURE)?;
                if *local_raw == *remote_raw {
                    (local_text, SECTION_LOCAL_SIGNATURE)
                } else {
                    return Err(Error::AmbiguousCsrk {
                        sections: format!("{SECTION_LOCAL_SIGNATURE}, {SECTION_REMOTE_SIGNATURE}"),
                    });
                }
            }
        },
    };

    let order = policy.csrk.ok_or_else(|| Error::NeedsVerification {
        fields: "ble.csrk ↔ 签名节 Key（是否需要反转，V3）".to_string(),
    })?;
    let raw = decode_key_16(text, section)?;
    Ok(Some(Csrk::from_bytes(apply_order_16(&raw, order))))
}

/// 从 `info` 读取 BLE 密钥。
///
/// M7 起支持"只有 IRK / CSRK 而没有 LTK"的设备：此时 `ltk` 为 `None`，
/// `erand` / `ediv` / `enc_size` 没有来源，按 0 处理并记入 `extra`。
fn read_ble(
    doc: &InfoDoc,
    policy: &ConversionPolicy,
    extra: &mut BTreeMap<String, Value>,
) -> Result<Option<BleKeys>> {
    let mut found: Vec<(&'static str, Ltk)> = Vec::new();
    for section in [
        SECTION_LONG_TERM_KEY,
        SECTION_PERIPHERAL_LTK,
        SECTION_SLAVE_LTK,
    ] {
        if let Some(text) = doc.get(section, KEY_KEY) {
            let ltk = Ltk::from_hex(text).map_err(|_| Error::InvalidValue {
                section: section.to_string(),
                key: KEY_KEY.to_string(),
                reason: "不是 32 位十六进制",
            })?;
            found.push((section, ltk));
        }
    }

    // 没有 LTK：先看有没有 IRK / CSRK；有就按"无 LTK 的 BLE 设备"导出，没有就根本不是 BLE 设备。
    let selected = if found.is_empty() {
        None
    } else {
        Some(select_ltk(&found, policy)?)
    };

    let irk = match doc.get(SECTION_IRK, KEY_KEY) {
        None => None,
        Some(text) => {
            let order = policy.irk.ok_or_else(|| Error::NeedsVerification {
                fields: "ble.irk ↔ [IdentityResolvingKey] Key（是否需要反转，V3）".to_string(),
            })?;
            let raw = decode_key_16(text, SECTION_IRK)?;
            Some(Irk::from_bytes(apply_order_16(&raw, order)))
        }
    };
    let csrk = read_csrk(doc, policy)?;

    if selected.is_none() && irk.is_none() && csrk.is_none() {
        // 没有任何 BLE 密钥：不是 BLE 设备。
        return Ok(None);
    }

    let mut missing: Vec<String> = Vec::new();

    let Some((section, ltk)) = selected else {
        // 只有 IRK / CSRK：erand / ediv / enc_size 无来源。
        extra.insert("bluez.no_ltk".to_string(), json!(true));
        missing.push(format!("[{SECTION_LONG_TERM_KEY}] {KEY_KEY}"));
        missing.push(format!("[{SECTION_LONG_TERM_KEY}] {KEY_RAND}"));
        missing.push(format!("[{SECTION_LONG_TERM_KEY}] {KEY_EDIV}"));
        missing.push(format!("[{SECTION_LONG_TERM_KEY}] {KEY_ENC_SIZE}"));
        if !missing.is_empty() {
            extra.insert("bluez.missing_fields".to_string(), json!(missing));
        }
        return Ok(Some(BleKeys {
            ltk: None,
            irk,
            csrk,
            ediv: 0,
            erand: Erand::from_bytes([0u8; 8]),
            enc_size: 0,
            authenticated: None,
        }));
    };

    extra.insert("bluez.ltk_section".to_string(), json!(section));

    let erand_order = policy.erand.ok_or_else(|| Error::NeedsVerification {
        fields: "ble.erand ↔ [LongTermKey] Rand（字节序，V3）".to_string(),
    })?;

    let rand_value =
        parse_u64(doc.get(section, KEY_RAND), section, KEY_RAND)?.ok_or_else(|| {
            Error::MissingField {
                section: section.to_string(),
                key: KEY_RAND.to_string(),
            }
        })?;
    let erand = Erand::from_bytes(bytes_from_u64(rand_value, erand_order));

    let ediv = match parse_u16(doc.get(section, KEY_EDIV), section, KEY_EDIV)? {
        Some(value) => value,
        None => {
            missing.push(format!("[{section}] {KEY_EDIV}"));
            0
        }
    };
    let enc_size = match parse_u8(doc.get(section, KEY_ENC_SIZE), section, KEY_ENC_SIZE)? {
        Some(value) => value,
        None => {
            missing.push(format!("[{section}] {KEY_ENC_SIZE}"));
            0
        }
    };
    let authenticated = match parse_flag(
        doc.get(section, KEY_AUTHENTICATED),
        section,
        KEY_AUTHENTICATED,
    )? {
        Some(value) => Some(value),
        None => {
            missing.push(format!("[{section}] {KEY_AUTHENTICATED}"));
            None
        }
    };
    if !missing.is_empty() {
        extra.insert("bluez.missing_fields".to_string(), json!(missing));
    }

    Ok(Some(BleKeys {
        ltk: Some(ltk),
        irk,
        csrk,
        ediv,
        erand,
        enc_size,
        authenticated,
    }))
}

/// 把一份 `info` 文档读成导出模型里的设备。
///
/// `mac` 由调用方给出（来自目录名），本函数不做路径相关的事。
///
/// 规则：
/// - `kind` 只按"存在哪些密钥节"判定（⚠️ V7：`SupportedTechnologies` 仅记录到 `extra`）；
/// - `paired_at` 不从 BlueZ 推断（⚠️ V9），恒为 `None`；
/// - `alias_macs` 恒为空（地址映射只能由用户显式给出，⚠️ V8）；
/// - 诊断信息写入 `extra`，**不含任何密钥**。
pub fn read_device(doc: &InfoDoc, mac: &Mac, policy: &ConversionPolicy) -> Result<Device> {
    let mut extra: BTreeMap<String, Value> = BTreeMap::new();

    let name = doc.get(SECTION_GENERAL, KEY_NAME).and_then(sanitize_text);
    let address_type = match doc.get(SECTION_GENERAL, KEY_ADDRESS_TYPE) {
        Some("public") => AddressType::Public,
        // ⚠️ V7：`static` 是否应归为 Random 待真机确认。
        Some("random" | "static") => AddressType::Random,
        _ => AddressType::Unknown,
    };
    if let Some(raw) = doc
        .get(SECTION_GENERAL, KEY_ADDRESS_TYPE)
        .and_then(sanitize_text)
    {
        extra.insert("bluez.address_type".to_string(), json!(raw));
    }
    if let Some(raw) = doc
        .get(SECTION_GENERAL, KEY_SUPPORTED_TECHNOLOGIES)
        .and_then(sanitize_text)
    {
        extra.insert("bluez.supported_technologies".to_string(), json!(raw));
    }
    let sections: Vec<String> = doc
        .sections()
        .iter()
        .filter_map(|section| sanitize_text(section))
        .collect();
    extra.insert("bluez.sections".to_string(), json!(sections));

    // 漂移候选只作为提示写进 extra，**绝不自动采用**（V8 未验证）。
    let drift: Vec<String> = bb_core::drift_candidates(mac)
        .iter()
        .map(|candidate| candidate.to_string())
        .collect();
    if !drift.is_empty() {
        extra.insert("bluez.drift_candidates".to_string(), json!(drift));
    }

    let classic = read_classic(doc)?;
    let ble = read_ble(doc, policy, &mut extra)?;

    let kind = match (classic.is_some(), ble.is_some()) {
        (true, true) => DeviceKind::Dual,
        (true, false) => DeviceKind::Classic,
        (false, true) => DeviceKind::Ble,
        (false, false) => DeviceKind::Unknown,
    };

    Ok(Device {
        mac: *mac,
        name,
        kind,
        address_type,
        alias_macs: Vec::new(),
        paired_at: None,
        classic,
        ble,
        extra,
    })
}

/// 写入一个键并记录变更（不含值）。
fn set_field(doc: &mut InfoDoc, section: &str, key: &str, value: &str, outcome: &mut ApplyOutcome) {
    // 这里比较的是本机已有值与待写入值；两者都在本进程内存里，
    // 不涉及把密钥暴露给外部，因此用普通比较即可。
    let kind = match doc.get(section, key) {
        Some(existing) if existing == value => {
            outcome.unchanged += 1;
            return;
        }
        Some(_) => ChangeKind::Modified,
        None => ChangeKind::Added,
    };
    doc.set(section, key, value);
    outcome.changes.push(FieldChange {
        section: section.to_string(),
        key: key.to_string(),
        kind,
    });
}

/// 写入"源侧未知"的字段：未知时保留目标侧原值并给出提示。
fn set_optional_field(
    doc: &mut InfoDoc,
    section: &str,
    key: &str,
    value: Option<String>,
    outcome: &mut ApplyOutcome,
    source_field: &str,
) {
    match value {
        Some(value) => set_field(doc, section, key, &value, outcome),
        None => {
            if doc.get(section, key).is_some() {
                outcome.warnings.push(format!(
                    "{source_field} 未知，保留目标侧 [{section}] {key} 原值"
                ));
            } else {
                outcome.warnings.push(format!(
                    "{source_field} 未知且目标侧无原值，未写入 [{section}] {key}（❓ 待真机验证）"
                ));
            }
        }
    }
}

/// 写入经典蓝牙密钥。
fn apply_classic(doc: &mut InfoDoc, classic: &ClassicKeys, outcome: &mut ApplyOutcome) {
    let key_hex = Zeroizing::new(classic.link_key.to_hex());
    set_field(doc, SECTION_LINK_KEY, KEY_KEY, key_hex.as_str(), outcome);
    set_optional_field(
        doc,
        SECTION_LINK_KEY,
        KEY_TYPE,
        classic.key_type.map(|value| value.to_string()),
        outcome,
        "classic.key_type",
    );
    set_optional_field(
        doc,
        SECTION_LINK_KEY,
        KEY_PIN_LENGTH,
        classic.pin_length.map(|value| value.to_string()),
        outcome,
        "classic.pin_length",
    );
}

/// 写入 BLE 密钥。
///
/// `ble.ltk` 为 `None` 时（只有 IRK / CSRK 的设备）**不写** `[LongTermKey]` 及其
/// 附属的 `EncSize` / `EDiv` / `Rand`——这些字段在没有 LTK 时没有意义，
/// 写进去反而可能让 BlueZ 误判设备状态。
fn apply_ble(
    doc: &mut InfoDoc,
    ble: &BleKeys,
    policy: &ConversionPolicy,
    outcome: &mut ApplyOutcome,
) -> Result<()> {
    if let Some(ltk) = &ble.ltk {
        let erand_order = policy.erand.ok_or_else(|| Error::NeedsVerification {
            fields: "ble.erand → [LongTermKey] Rand（字节序，V3）".to_string(),
        })?;

        let ltk_hex = Zeroizing::new(ltk.to_hex());
        set_field(
            doc,
            SECTION_LONG_TERM_KEY,
            KEY_KEY,
            ltk_hex.as_str(),
            outcome,
        );

        let extra_sections = policy.ltk_sections.extra_sections();
        for section in &extra_sections {
            set_field(doc, section, KEY_KEY, ltk_hex.as_str(), outcome);
        }
        if !extra_sections.is_empty() {
            outcome.warnings.push(format!(
                "已按策略同步额外 LTK 节：{}（写入条件未经真机验证，V3/V7）",
                extra_sections.join(", ")
            ));
        }

        set_field(
            doc,
            SECTION_LONG_TERM_KEY,
            KEY_ENC_SIZE,
            &ble.enc_size.to_string(),
            outcome,
        );
        set_field(
            doc,
            SECTION_LONG_TERM_KEY,
            KEY_EDIV,
            &ble.ediv.to_string(),
            outcome,
        );
        let rand = u64_from_bytes(ble.erand.as_bytes(), erand_order);
        set_field(
            doc,
            SECTION_LONG_TERM_KEY,
            KEY_RAND,
            &rand.to_string(),
            outcome,
        );
        set_optional_field(
            doc,
            SECTION_LONG_TERM_KEY,
            KEY_AUTHENTICATED,
            ble.authenticated.map(|value| {
                if value {
                    "1".to_string()
                } else {
                    "0".to_string()
                }
            }),
            outcome,
            "ble.authenticated",
        );
    } else {
        outcome.warnings.push(
            "该设备没有 LTK：只写入 IRK / CSRK，不写 [LongTermKey] 及其附属字段（EncSize / EDiv / Rand）"
                .to_string(),
        );
        // 目标侧已有 LTK 时不能悄悄删掉——那属于破坏性操作，必须由用户显式决定。
        if doc.get(SECTION_LONG_TERM_KEY, KEY_KEY).is_some() {
            outcome.warnings.push(
                "目标侧已存在 [LongTermKey] Key，本工具不会删除它；若确实需要清除请手工处理"
                    .to_string(),
            );
        }
    }

    if let Some(irk) = &ble.irk {
        let order = policy.irk.ok_or_else(|| Error::NeedsVerification {
            fields: "ble.irk → [IdentityResolvingKey] Key（是否需要反转，V3）".to_string(),
        })?;
        let hex = Zeroizing::new(encode_upper(&apply_order_16(irk.as_bytes(), order)));
        set_field(doc, SECTION_IRK, KEY_KEY, hex.as_str(), outcome);
    }

    if let Some(csrk) = &ble.csrk {
        let order = policy.csrk.ok_or_else(|| Error::NeedsVerification {
            fields: "ble.csrk → 签名节 Key（是否需要反转，V3）".to_string(),
        })?;
        let section = policy
            .csrk_section
            .ok_or_else(|| Error::NeedsVerification {
                fields: "ble.csrk → Local / RemoteSignatureKey（目标节，V3）".to_string(),
            })?;
        let hex = Zeroizing::new(encode_upper(&apply_order_16(csrk.as_bytes(), order)));
        set_field(doc, section.name(), KEY_KEY, hex.as_str(), outcome);
    }

    Ok(())
}

/// 把导出模型里的设备写进 `info` 文档（只改内存，不落盘）。
///
/// `is_new_file` 表示目标 `info` 文件原本不存在：
/// - 为 `true` 时会把 `name` 写进 `[General] Name`；
/// - 为 `false` 时**绝不覆盖**已有的 `Name`（仅展示用，避免覆盖本机命名）。
///
/// 未涉及的节与键一律原样保留。返回值只含节名 / 键名与变更类型。
pub fn apply_device(
    doc: &mut InfoDoc,
    device: &Device,
    policy: &ConversionPolicy,
    is_new_file: bool,
) -> Result<ApplyOutcome> {
    let mut outcome = ApplyOutcome::default();

    if let Some(classic) = &device.classic {
        apply_classic(doc, classic, &mut outcome);
    }
    if let Some(ble) = &device.ble {
        apply_ble(doc, ble, policy, &mut outcome)?;
    }

    if is_new_file {
        match device.name.as_deref().and_then(sanitize_text) {
            Some(name) => set_field(doc, SECTION_GENERAL, KEY_NAME, &name, &mut outcome),
            None => outcome
                .warnings
                .push("设备名缺失或不合法，未写入 [General] Name（仅展示用）".to_string()),
        }
        outcome.warnings.push(
            "新建 info 文件：未写入 Trusted / Blocked / Class 等字段，BlueZ 的默认值行为待真机验证（V7/V12）"
                .to_string(),
        );
    } else if device.name.is_some() {
        outcome.warnings.push(
            "已存在的 info 文件不会覆盖 [General] Name（仅展示用，避免覆盖本机命名）".to_string(),
        );
    }

    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CLASSIC_INFO: &str = "[General]\n\
Name=Fake Keyboard\n\
AddressType=public\n\
SupportedTechnologies=BR/EDR;\n\
Trusted=true\n\
\n\
[LinkKey]\n\
Key=00112233445566778899AABBCCDDEEFF\n\
Type=4\n\
PINLength=0\n\
\n\
[ConnectionParameters]\n\
MinInterval=6\n";

    const BLE_INFO: &str = "[General]\n\
Name=Fake Mouse\n\
AddressType=random\n\
SupportedTechnologies=LE;\n\
\n\
[LongTermKey]\n\
Key=0F0E0D0C0B0A09080706050403020100\n\
Authenticated=0\n\
EncSize=16\n\
EDiv=0\n\
Rand=1234567890123456789\n\
\n\
[IdentityResolvingKey]\n\
Key=FFEEDDCCBBAA99887766554433221100\n\
\n\
[LocalSignatureKey]\n\
Key=102030405060708090A0B0C0D0E0F000\n\
Counter=0\n\
Authenticated=0\n";

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    /// 读取仓库内的伪造 fixture（密钥与设备名均为伪造值）。
    fn fixture(name: &str) -> String {
        let path = format!("{}/../../tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
        std::fs::read_to_string(path).expect("fixture 必须存在")
    }

    #[test]
    fn fixtures_roundtrip_byte_exact_and_parse() {
        for name in ["fake-info-classic.info", "fake-info-ble.info"] {
            let text = fixture(name);
            let doc = InfoDoc::parse(&text);
            assert_eq!(doc.to_text(), text, "{name} 必须逐字节往返");
        }

        let classic = InfoDoc::parse(&fixture("fake-info-classic.info"));
        let device = read_device(
            &classic,
            &mac("11:22:33:44:55:66"),
            &ConversionPolicy::default(),
        )
        .expect("纯经典设备无需策略");
        assert_eq!(device.kind, DeviceKind::Classic);

        let ble = InfoDoc::parse(&fixture("fake-info-ble.info"));
        let device =
            read_device(&ble, &mac("11:22:33:44:55:67"), &verified_policy()).expect("策略齐全可读");
        assert_eq!(device.kind, DeviceKind::Ble);
    }

    /// 全部策略都已显式指定的策略（仅测试使用；真机上必须来自真机验证结论）。
    fn verified_policy() -> ConversionPolicy {
        ConversionPolicy {
            erand: Some(NumericOrder::LittleEndian),
            irk: Some(ByteOrder::Reversed),
            csrk: Some(ByteOrder::AsIs),
            csrk_section: Some(SignatureSection::Local),
            ltk_source: Some(LtkSource::LongTerm),
            ltk_sections: LtkSections::LongTermOnly,
        }
    }

    #[test]
    fn read_classic_device() {
        let doc = InfoDoc::parse(CLASSIC_INFO);
        let device = read_device(
            &doc,
            &mac("11:22:33:44:55:66"),
            &ConversionPolicy::default(),
        )
        .expect("纯经典设备无需任何策略");
        assert_eq!(device.kind, DeviceKind::Classic);
        assert_eq!(device.name.as_deref(), Some("Fake Keyboard"));
        assert_eq!(device.address_type, AddressType::Public);
        assert!(device.ble.is_none());
        let classic = device.classic.expect("必须有 LinkKey");
        assert_eq!(
            classic.link_key.to_hex(),
            "00112233445566778899AABBCCDDEEFF"
        );
        assert_eq!(classic.key_type, Some(4));
        assert_eq!(classic.pin_length, Some(0));
        assert!(device.paired_at.is_none(), "不从 BlueZ 推断配对时间");
        assert!(device.alias_macs.is_empty());
        // 诊断信息不得含密钥。
        let extra_text = device
            .extra
            .values()
            .map(|v| v.to_string())
            .collect::<String>();
        assert!(!extra_text.contains("00112233445566778899AABBCCDDEEFF"));
        assert_eq!(
            device.extra.get("bluez.supported_technologies"),
            Some(&json!("BR/EDR;"))
        );
    }

    #[test]
    fn read_ble_requires_policy() {
        let doc = InfoDoc::parse(BLE_INFO);
        let err = read_device(
            &doc,
            &mac("11:22:33:44:55:67"),
            &ConversionPolicy::default(),
        )
        .expect_err("未指定策略必须拒绝");
        assert!(matches!(err, Error::NeedsVerification { .. }));
        assert!(err.to_string().contains("V3"));
    }

    #[test]
    fn read_ble_with_policy() {
        let doc = InfoDoc::parse(BLE_INFO);
        let device = read_device(&doc, &mac("11:22:33:44:55:67"), &verified_policy())
            .expect("策略齐全时必须可读");
        assert_eq!(device.kind, DeviceKind::Ble);
        let ble = device.ble.expect("必须有 BLE 密钥");
        assert_eq!(
            ble.ltk.expect("必须有 LTK").to_hex(),
            "0F0E0D0C0B0A09080706050403020100"
        );
        assert_eq!(ble.enc_size, 16);
        assert_eq!(ble.ediv, 0);
        assert_eq!(ble.authenticated, Some(false));
        // Rand 按 LittleEndian 解释 → 字节序列应为 1234567890123456789 的小端形式。
        assert_eq!(
            u64::from_le_bytes(*ble.erand.as_bytes()),
            1_234_567_890_123_456_789
        );
        assert_eq!(
            device.extra.get("bluez.ltk_section"),
            Some(&json!("LongTermKey"))
        );
        let irk = ble.irk.expect("必须有 IRK");
        assert_eq!(
            irk.to_hex(),
            "00112233445566778899AABBCCDDEEFF",
            "Reversed 策略必须反转字节"
        );
        assert!(ble.csrk.is_some());
    }

    #[test]
    fn erand_order_changes_the_bytes() {
        let doc = InfoDoc::parse(BLE_INFO);
        let mut policy = verified_policy();
        policy.erand = Some(NumericOrder::BigEndian);
        let big = read_device(&doc, &mac("11:22:33:44:55:67"), &policy).expect("可读");
        policy.erand = Some(NumericOrder::LittleEndian);
        let little = read_device(&doc, &mac("11:22:33:44:55:67"), &policy).expect("可读");

        let big_bytes = *big.ble.expect("ble").erand.as_bytes();
        let little_bytes = *little.ble.expect("ble").erand.as_bytes();
        assert_ne!(big_bytes, little_bytes, "两种策略必须给出不同字节");
        let mut reversed = big_bytes;
        reversed.reverse();
        assert_eq!(reversed, little_bytes);
    }

    #[test]
    fn ambiguous_ltk_is_rejected_without_source() {
        let info = "[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\nRand=1\n\
[PeripheralLongTermKey]\nKey=FFEEDDCCBBAA99887766554433221100\nRand=1\n";
        let doc = InfoDoc::parse(info);
        let mut policy = verified_policy();
        policy.ltk_source = None;
        let err = read_device(&doc, &mac("11:22:33:44:55:67"), &policy)
            .expect_err("多个不一致的 LTK 必须拒绝");
        assert!(matches!(err, Error::AmbiguousLtk { .. }));
        assert!(err.to_string().contains("PeripheralLongTermKey"));

        policy.ltk_source = Some(LtkSource::Peripheral);
        let device = read_device(&doc, &mac("11:22:33:44:55:67"), &policy).expect("指定来源后可读");
        assert_eq!(
            device.ble.expect("ble").ltk.expect("ltk").to_hex(),
            "FFEEDDCCBBAA99887766554433221100"
        );
    }

    #[test]
    fn identical_ltk_sections_are_not_ambiguous() {
        let info = "[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\nRand=1\n\
[PeripheralLongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\nRand=1\n";
        let doc = InfoDoc::parse(info);
        let mut policy = verified_policy();
        policy.ltk_source = None;
        let device =
            read_device(&doc, &mac("11:22:33:44:55:67"), &policy).expect("内容一致不算歧义");
        assert_eq!(
            device.ble.expect("ble").ltk.expect("ltk").to_hex(),
            "00112233445566778899AABBCCDDEEFF"
        );
    }

    #[test]
    fn irk_only_device_is_exported_without_ltk() {
        // M7：只有 IRK 的设备如实导出（ltk 为 None），不再报 UnsupportedDevice。
        let doc = InfoDoc::parse("[IdentityResolvingKey]\nKey=00112233445566778899AABBCCDDEEFF\n");
        let device = read_device(&doc, &mac("11:22:33:44:55:68"), &verified_policy())
            .expect("只有 IRK 的设备必须可读");
        assert_eq!(device.kind, DeviceKind::Ble);
        let ble = device.ble.expect("必须有 BLE 段");
        assert!(ble.ltk.is_none(), "没有 LTK 时 ltk 必须为 None");
        assert!(ble.irk.is_some(), "IRK 必须保留");
        assert!(ble.has_any_key());
        // 没有来源的字段按 0 处理，并在 extra 里记录。
        assert_eq!(ble.ediv, 0);
        assert_eq!(ble.enc_size, 0);
        assert_eq!(
            device.extra.get("bluez.no_ltk").and_then(|v| v.as_bool()),
            Some(true)
        );
        assert!(device.extra.contains_key("bluez.missing_fields"));
    }

    #[test]
    fn irk_only_device_does_not_write_ltk_section() {
        // 导入方向：只有 IRK 的设备不得写 [LongTermKey]。
        let mut doc = InfoDoc::new();
        let device = Device {
            mac: mac("11:22:33:44:55:68"),
            name: None,
            kind: DeviceKind::Ble,
            address_type: AddressType::Random,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: None,
            ble: Some(BleKeys {
                ltk: None,
                irk: Some(Irk::from_bytes([0x42; 16])),
                csrk: None,
                ediv: 0,
                erand: Erand::from_bytes([0u8; 8]),
                enc_size: 0,
                authenticated: None,
            }),
            extra: BTreeMap::new(),
        };
        let outcome = apply_device(&mut doc, &device, &verified_policy(), true).expect("写入");
        let text = doc.to_text();
        assert!(text.contains("[IdentityResolvingKey]"), "必须写 IRK 节");
        assert!(!text.contains("[LongTermKey]"), "不得写 LTK 节：{text}");
        assert!(!text.contains("Rand="), "不得写 Rand");
        assert!(!text.contains("EDiv="), "不得写 EDiv");
        assert!(outcome.warnings.iter().any(|w| w.contains("没有 LTK")));
    }

    #[test]
    fn irk_only_device_keeps_existing_ltk() {
        // 目标侧已有 LTK 时，绝不能悄悄删掉（那是破坏性操作）。
        let mut doc = InfoDoc::parse("[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\n");
        let device = Device {
            mac: mac("11:22:33:44:55:68"),
            name: None,
            kind: DeviceKind::Ble,
            address_type: AddressType::Random,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: None,
            ble: Some(BleKeys {
                ltk: None,
                irk: Some(Irk::from_bytes([0x42; 16])),
                csrk: None,
                ediv: 0,
                erand: Erand::from_bytes([0u8; 8]),
                enc_size: 0,
                authenticated: None,
            }),
            extra: BTreeMap::new(),
        };
        let outcome = apply_device(&mut doc, &device, &verified_policy(), false).expect("写入");
        assert!(
            doc.get(SECTION_LONG_TERM_KEY, KEY_KEY).is_some(),
            "已有的 LTK 必须保留"
        );
        assert!(outcome.warnings.iter().any(|w| w.contains("不会删除")));
    }

    #[test]
    fn info_without_any_ble_key_is_not_ble() {
        // 既无 LTK 也无 IRK / CSRK：不是 BLE 设备。
        let doc = InfoDoc::parse("[General]\nName=Nothing\n");
        let device =
            read_device(&doc, &mac("11:22:33:44:55:68"), &verified_policy()).expect("可读");
        assert!(device.ble.is_none());
        assert_eq!(device.kind, DeviceKind::Unknown);
    }

    #[test]
    fn invalid_rand_error_does_not_echo_value() {
        let info = "[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\nRand=not-a-number\n";
        let doc = InfoDoc::parse(info);
        let err = read_device(&doc, &mac("11:22:33:44:55:67"), &verified_policy())
            .expect_err("非法 Rand 必须报错");
        let text = err.to_string();
        assert!(text.contains("Rand"));
        assert!(!text.contains("not-a-number"), "错误信息不得回显原始值");
    }

    #[test]
    fn invalid_key_hex_error_does_not_echo_value() {
        let doc = InfoDoc::parse("[LinkKey]\nKey=ZZZZ\n");
        let err = read_device(
            &doc,
            &mac("11:22:33:44:55:66"),
            &ConversionPolicy::default(),
        )
        .expect_err("非法十六进制必须报错");
        assert!(!err.to_string().contains("ZZZZ"));
    }

    #[test]
    fn missing_rand_is_an_error_not_a_silent_zero() {
        let doc = InfoDoc::parse("[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\n");
        let err = read_device(&doc, &mac("11:22:33:44:55:67"), &verified_policy())
            .expect_err("缺少 Rand 必须报错");
        assert!(matches!(err, Error::MissingField { .. }));
    }

    #[test]
    fn missing_optional_fields_are_recorded() {
        let info = "[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\nRand=7\n";
        let doc = InfoDoc::parse(info);
        let device =
            read_device(&doc, &mac("11:22:33:44:55:67"), &verified_policy()).expect("可读");
        let ble = device.ble.expect("ble");
        assert_eq!(ble.ediv, 0);
        assert_eq!(ble.enc_size, 0);
        assert_eq!(ble.authenticated, None);
        let missing = device
            .extra
            .get("bluez.missing_fields")
            .and_then(|value| value.as_array())
            .expect("必须记录缺失字段");
        assert_eq!(missing.len(), 3);
    }

    #[test]
    fn apply_classic_device_reports_changes_without_values() {
        let mut doc = InfoDoc::parse(CLASSIC_INFO);
        let device = read_device(
            &doc,
            &mac("11:22:33:44:55:66"),
            &ConversionPolicy::default(),
        )
        .expect("可读");
        let mut modified = device.clone();
        modified.classic.as_mut().expect("classic").link_key = LinkKey::from_bytes([0xAB; 16]);

        let outcome = apply_device(&mut doc, &modified, &ConversionPolicy::default(), false)
            .expect("写入内存文档");
        assert_eq!(outcome.changes.len(), 1);
        assert_eq!(outcome.changes[0].section, "LinkKey");
        assert_eq!(outcome.changes[0].key, "Key");
        assert_eq!(outcome.changes[0].kind, ChangeKind::Modified);
        // 其余键值相同 → 计入 unchanged。
        assert_eq!(outcome.unchanged, 2);

        let text = doc.to_text();
        assert!(text.contains("Key=ABABABABABABABABABABABABABABABAB"));
        // 未涉及的节原样保留。
        assert!(text.contains("[ConnectionParameters]"));
        assert!(text.contains("MinInterval=6"));
        // 已有 Name 不被覆盖。
        assert!(text.contains("Name=Fake Keyboard"));
    }

    #[test]
    fn apply_ble_requires_policy() {
        let doc = InfoDoc::parse(BLE_INFO);
        let device =
            read_device(&doc, &mac("11:22:33:44:55:67"), &verified_policy()).expect("可读");
        let mut target = InfoDoc::parse("[General]\nName=Fake Mouse\n");
        let err = apply_device(&mut target, &device, &ConversionPolicy::default(), false)
            .expect_err("未指定策略必须拒绝");
        assert!(matches!(err, Error::NeedsVerification { .. }));
    }

    #[test]
    fn ble_roundtrip_with_same_policy() {
        let doc = InfoDoc::parse(BLE_INFO);
        let policy = verified_policy();
        let device = read_device(&doc, &mac("11:22:33:44:55:67"), &policy).expect("可读");

        let mut target = InfoDoc::new();
        let outcome = apply_device(&mut target, &device, &policy, true).expect("写入内存文档");
        assert!(!outcome.changes.is_empty());

        let back = read_device(&target, &mac("11:22:33:44:55:67"), &policy).expect("回读");
        let original = device.ble.expect("ble");
        let restored = back.ble.expect("ble");
        assert_eq!(original.ltk, restored.ltk);
        assert_eq!(original.irk, restored.irk);
        assert_eq!(original.csrk, restored.csrk);
        assert_eq!(original.erand, restored.erand);
        assert_eq!(original.ediv, restored.ediv);
        assert_eq!(original.enc_size, restored.enc_size);
        assert_eq!(original.authenticated, restored.authenticated);
    }

    #[test]
    fn apply_writes_name_only_for_new_file() {
        let policy = ConversionPolicy::default();
        let device = read_device(
            &InfoDoc::parse(CLASSIC_INFO),
            &mac("11:22:33:44:55:66"),
            &policy,
        )
        .expect("可读");

        let mut existing = InfoDoc::parse("[General]\nName=Local Name\n[LinkKey]\nKey=00\n");
        let outcome = apply_device(&mut existing, &device, &policy, false).expect("写入");
        assert!(existing.to_text().contains("Name=Local Name"));
        assert!(outcome.warnings.iter().any(|w| w.contains("Name")));

        let mut fresh = InfoDoc::new();
        apply_device(&mut fresh, &device, &policy, true).expect("写入");
        assert!(fresh.to_text().contains("Name=Fake Keyboard"));
    }

    #[test]
    fn apply_keeps_unknown_sections_and_comments() {
        let mut doc = InfoDoc::parse(
            "# 注释\n[General]\nName=Fake\n\n[DeviceID]\nVendor=0x1234\n\n[LinkKey]\nKey=00\n",
        );
        let device = read_device(
            &InfoDoc::parse(CLASSIC_INFO),
            &mac("11:22:33:44:55:66"),
            &ConversionPolicy::default(),
        )
        .expect("可读");
        apply_device(&mut doc, &device, &ConversionPolicy::default(), false).expect("写入");
        let text = doc.to_text();
        assert!(text.contains("# 注释"));
        assert!(text.contains("[DeviceID]"));
        assert!(text.contains("Vendor=0x1234"));
    }

    #[test]
    fn extra_ltk_sections_follow_policy() {
        let doc = InfoDoc::parse(BLE_INFO);
        let mut policy = verified_policy();
        policy.ltk_sections = LtkSections::All;
        let device = read_device(&doc, &mac("11:22:33:44:55:67"), &policy).expect("可读");

        let mut target = InfoDoc::new();
        let outcome = apply_device(&mut target, &device, &policy, true).expect("写入");
        let text = target.to_text();
        assert!(text.contains("[PeripheralLongTermKey]"));
        assert!(text.contains("[SlaveLongTermKey]"));
        assert!(outcome.warnings.iter().any(|w| w.contains("V3/V7")));
    }

    #[test]
    fn unknown_optional_fields_keep_target_values() {
        let doc = InfoDoc::parse("[LinkKey]\nKey=00112233445566778899AABBCCDDEEFF\n");
        let device = read_device(
            &doc,
            &mac("11:22:33:44:55:66"),
            &ConversionPolicy::default(),
        )
        .expect("可读");
        assert!(device.classic.as_ref().expect("classic").key_type.is_none());

        let mut target = InfoDoc::parse("[LinkKey]\nKey=00\nType=4\n");
        let outcome =
            apply_device(&mut target, &device, &ConversionPolicy::default(), false).expect("写入");
        assert!(target.to_text().contains("Type=4"), "目标侧原值必须保留");
        assert!(
            outcome
                .warnings
                .iter()
                .any(|w| w.contains("classic.key_type"))
        );
    }

    #[test]
    fn sanitize_rejects_control_characters_and_long_text() {
        assert_eq!(sanitize_text("  ok  ").as_deref(), Some("ok"));
        assert!(sanitize_text("bad\nname").is_none());
        assert!(sanitize_text("").is_none());
        assert!(sanitize_text(&"x".repeat(MAX_TEXT_LEN + 1)).is_none());
    }
}
