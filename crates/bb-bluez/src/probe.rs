//! Linux 侧密钥指纹探测：读 `info` 的**原始值**，为每种候选解释算一个不可逆指纹。
//!
//! 用途（docs/formats.md V3）：ERand / EDIV / IRK / CSRK 的字节序因设备而异。
//! 在 Windows 与 Linux 上各跑一次 `probe`，把两侧的指纹列表贴在一起比对，
//! 哪一对相等就说明该设备需要哪种策略。
//!
//! 安全要点（AGENTS.md 硬规则 1）：
//! - **只输出指纹，绝不输出密钥**：`bb_core::probe` 的指纹是
//!   `SHA-256(域前缀 || 字段 || 字节)` 的前 8 字节，不可逆；
//! - 指纹仍应视为敏感信息：它足以让持有候选密钥的人确认密钥是否相同，
//!   因此只用于用户自己在两台机器之间比对，不要贴到公开 issue；
//! - 本模块**不做任何策略判断**，只负责"把原始值按各种解释各算一个指纹"；
//!   策略仍然必须由用户显式指定（`ConversionPolicy`）。
//!
//! 与 `read_device` 的区别：`read_device` 会按 `ConversionPolicy` 把原始值转换成
//! 导出模型（策略未指定就报 `NeedsVerification`）；本模块**不需要策略**，
//! 因为它把所有候选解释都算出来，正是为了让用户能决定策略。

use bb_core::probe::{Field, Fingerprint, candidates_reversible, candidates_u16, candidates_u64};

use crate::convert::{
    KEY_EDIV, KEY_KEY, KEY_RAND, SECTION_IRK, SECTION_LINK_KEY, SECTION_LOCAL_SIGNATURE,
    SECTION_LONG_TERM_KEY, SECTION_PERIPHERAL_LTK, SECTION_REMOTE_SIGNATURE, SECTION_SLAVE_LTK,
};
use crate::error::{Error, Result};
use crate::ini::InfoDoc;

/// 单台设备的指纹集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbe {
    /// 设备 MAC（来自目录名）。
    pub mac: bb_core::Mac,
    /// 指纹列表（**不含任何密钥字节**）。
    pub fingerprints: Vec<Fingerprint>,
}

/// 解析十进制 `u64`；失败时不回显原始值。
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
                reason: "不是合法的十进制 uint64",
            }),
    }
}

/// 解析十进制 `u16`；失败时不回显原始值。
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

/// 把十六进制文本解码为字节；失败时不回显原文。
fn decode_bytes(text: &str, section: &str) -> Result<Vec<u8>> {
    bb_core::hex::decode_strict(text).map_err(|_| Error::InvalidValue {
        section: section.to_string(),
        key: KEY_KEY.to_string(),
        reason: "不是合法的十六进制",
    })
}

/// 对一份 `info` 文档产出全部候选指纹。
///
/// 覆盖的字段与候选解释：
/// - `[LinkKey] Key`：`as_is` / `reversed`（经典蓝牙无字节序争议，这里只是便于交叉确认）；
/// - 三个 LTK 节的 `Key`：`as_is` / `reversed`；
/// - `[IdentityResolvingKey] Key`：`as_is` / `reversed`；
/// - 两个签名节的 `Key`：`as_is` / `reversed`；
/// - `[LongTermKey] Rand`（十进制 uint64）：`big_endian` / `little_endian`；
/// - `[LongTermKey] EDiv`（十进制 uint16）：`as_is` / `swapped16`。
///
/// **不需要 `ConversionPolicy`**：本函数把所有候选都算出来。
pub fn probe_info(doc: &InfoDoc, mac: &bb_core::Mac) -> Result<DeviceProbe> {
    let mut fingerprints = Vec::new();

    // 经典 LinkKey。
    if let Some(text) = doc.get(SECTION_LINK_KEY, KEY_KEY) {
        let bytes = decode_bytes(text, SECTION_LINK_KEY)?;
        fingerprints.extend(candidates_reversible(Field::LinkKey, &bytes));
    }

    // 三个 LTK 节各自算（它们的值可能不一致，不能只取一个）。
    for section in [
        SECTION_LONG_TERM_KEY,
        SECTION_PERIPHERAL_LTK,
        SECTION_SLAVE_LTK,
    ] {
        if let Some(text) = doc.get(section, KEY_KEY) {
            let bytes = decode_bytes(text, section)?;
            fingerprints.extend(candidates_reversible(Field::Ltk, &bytes));
        }
        // Rand / EDiv 跟随 LTK 所在节。
        if let Some(value) = parse_u64(doc.get(section, KEY_RAND), section, KEY_RAND)? {
            fingerprints.extend(candidates_u64(Field::Erand, value));
        }
        if let Some(value) = parse_u16(doc.get(section, KEY_EDIV), section, KEY_EDIV)? {
            fingerprints.extend(candidates_u16(Field::Ediv, value));
        }
    }

    // IRK。
    if let Some(text) = doc.get(SECTION_IRK, KEY_KEY) {
        let bytes = decode_bytes(text, SECTION_IRK)?;
        fingerprints.extend(candidates_reversible(Field::Irk, &bytes));
    }

    // CSRK（两个节都算）。
    for section in [SECTION_LOCAL_SIGNATURE, SECTION_REMOTE_SIGNATURE] {
        if let Some(text) = doc.get(section, KEY_KEY) {
            let bytes = decode_bytes(text, section)?;
            fingerprints.extend(candidates_reversible(Field::Csrk, &bytes));
        }
    }

    Ok(DeviceProbe {
        mac: *mac,
        fingerprints,
    })
}

/// 把探测结果渲染成可粘贴的文本。
///
/// 输出只含 MAC、字段名、候选解释与指纹，**不含任何密钥**。
pub fn render_probe(probes: &[DeviceProbe]) -> String {
    let mut out = String::new();
    out.push_str("# BlueBridge 密钥指纹（Linux / BlueZ 侧）\n");
    out.push_str("# 指纹不可逆，但足以确认密钥是否相同；请勿贴到公开 issue。\n");
    out.push_str("# 用法：在另一系统跑同样的命令，把两侧输出逐行比对，\n");
    out.push_str("#       值相等的那一对即为该设备所需的字节序策略。\n");
    for probe in probes {
        out.push_str(&format!("\n[{}]\n", probe.mac));
        for print in &probe.fingerprints {
            out.push_str(&format!(
                "  {:<10} {:<13} {}\n",
                print.field.label(),
                print.interpretation.label(),
                print.value
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bb_core::Mac;
    use bb_core::probe::{Interpretation, match_pairs};

    const BLE_INFO: &str = "[General]\n\
Name=Fake Mouse\n\
AddressType=random\n\
\n\
[LongTermKey]\n\
Key=0F0E0D0C0B0A09080706050403020100\n\
EncSize=16\n\
EDiv=4660\n\
Rand=72623859790382856\n\
Authenticated=0\n\
\n\
[IdentityResolvingKey]\n\
Key=00112233445566778899AABBCCDDEEFF\n";

    const CLASSIC_INFO: &str = "[General]\n\
Name=Fake Keyboard\n\
\n\
[LinkKey]\n\
Key=00112233445566778899AABBCCDDEEFF\n\
Type=4\n";

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    #[test]
    fn probe_needs_no_policy() {
        // 关键性质：探测不依赖 ConversionPolicy（策略正是它要帮忙确定的东西）。
        let doc = InfoDoc::parse(BLE_INFO);
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        assert!(!probe.fingerprints.is_empty());
    }

    #[test]
    fn probe_covers_all_fields() {
        let doc = InfoDoc::parse(BLE_INFO);
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        let fields: Vec<Field> = probe.fingerprints.iter().map(|f| f.field).collect();
        assert!(fields.contains(&Field::Ltk));
        assert!(fields.contains(&Field::Irk));
        assert!(fields.contains(&Field::Erand));
        assert!(fields.contains(&Field::Ediv));
        assert!(!fields.contains(&Field::LinkKey), "BLE info 没有 LinkKey");
        assert!(!fields.contains(&Field::Csrk), "样例没有签名节");
    }

    #[test]
    fn probe_gives_two_candidates_per_field() {
        let doc = InfoDoc::parse(BLE_INFO);
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        let ltk: Vec<&Fingerprint> = probe
            .fingerprints
            .iter()
            .filter(|f| f.field == Field::Ltk)
            .collect();
        assert_eq!(ltk.len(), 2, "LTK 必须是 as_is + reversed");
        assert_eq!(ltk[0].interpretation, Interpretation::AsIs);
        assert_eq!(ltk[1].interpretation, Interpretation::Reversed);
    }

    #[test]
    fn classic_probe_only_has_link_key() {
        let doc = InfoDoc::parse(CLASSIC_INFO);
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        assert!(probe.fingerprints.iter().all(|f| f.field == Field::LinkKey));
    }

    #[test]
    fn probe_output_never_contains_keys() {
        let doc = InfoDoc::parse(BLE_INFO);
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        let text = render_probe(std::slice::from_ref(&probe));
        // 原始十六进制串不得出现。
        assert!(!text.contains("0F0E0D0C0B0A09080706050403020100"));
        assert!(!text.contains("00112233445566778899AABBCCDDEEFF"));
        // 也不得出现原始十进制 Rand / EDiv。
        assert!(!text.contains("72623859790382856"));
        assert!(!text.contains("4660"));
        // 但必须含有 MAC 与字段名。
        assert!(text.contains("11:22:33:44:55:66"));
        assert!(text.contains("ltk"));
    }

    #[test]
    fn render_includes_all_fingerprints() {
        let doc = InfoDoc::parse(BLE_INFO);
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        let text = render_probe(std::slice::from_ref(&probe));
        for print in &probe.fingerprints {
            assert!(
                text.contains(&print.value),
                "渲染必须包含指纹 {}",
                print.value
            );
        }
    }

    #[test]
    fn probe_rejects_malformed_hex_without_echoing_it() {
        let doc = InfoDoc::parse("[LongTermKey]\nKey=ZZZZ\n");
        let error = probe_info(&doc, &mac("11:22:33:44:55:66")).expect_err("必须失败");
        let message = error.to_string();
        assert!(!message.contains("ZZZZ"), "错误不得回显原始值：{message}");
    }

    #[test]
    fn probe_rejects_malformed_rand_without_echoing_it() {
        let doc = InfoDoc::parse(
            "[LongTermKey]\nKey=00112233445566778899AABBCCDDEEFF\nRand=notanumber\n",
        );
        let error = probe_info(&doc, &mac("11:22:33:44:55:66")).expect_err("必须失败");
        let message = error.to_string();
        assert!(
            !message.contains("notanumber"),
            "错误不得回显原始值：{message}"
        );
    }

    #[test]
    fn cross_system_matching_detects_reversal() {
        // 模拟：Windows 侧 IRK 字节原样；BlueZ 里存的是反转后的字节。
        // 那么 BlueZ 的 as_is 指纹应等于"对 Windows 字节取 reversed"的指纹。
        let windows_bytes = bb_core::hex::decode_strict("00112233445566778899AABBCCDDEEFF")
            .expect("测试用十六进制");
        let mut bluez_bytes = windows_bytes.clone();
        bluez_bytes.reverse();

        let windows = candidates_reversible(Field::Irk, &windows_bytes);
        let bluez = candidates_reversible(Field::Irk, &bluez_bytes);

        let pairs = match_pairs(&windows, &bluez);
        assert!(
            pairs.contains(&(0, 1)),
            "Windows as_is ↔ BlueZ reversed：{pairs:?}"
        );
    }

    #[test]
    fn erand_byte_order_can_be_determined() {
        // BlueZ 的 Rand 是十进制；Windows 的 ERand 是 8 字节。
        // 若 Windows 字节恰为该十进制的大端表示，则两侧 big_endian 指纹相等。
        let rand_decimal = 0x0102_0304_0506_0708u64;
        let windows_bytes = rand_decimal.to_be_bytes();

        let bluez = candidates_u64(Field::Erand, rand_decimal);
        let windows = candidates_reversible(Field::Erand, &windows_bytes);

        let pairs = match_pairs(&bluez, &windows);
        assert!(!pairs.is_empty(), "必须能找到配对：{pairs:?}");
    }

    #[test]
    fn empty_info_yields_empty_probe() {
        let doc = InfoDoc::parse("[General]\nName=Nothing\n");
        let probe = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        assert!(probe.fingerprints.is_empty());
    }

    #[test]
    fn probe_is_deterministic() {
        let doc = InfoDoc::parse(BLE_INFO);
        let a = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        let b = probe_info(&doc, &mac("11:22:33:44:55:66")).expect("探测");
        assert_eq!(a, b);
    }
}
