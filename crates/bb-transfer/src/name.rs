//! 导出文件的命名规则与校验。
//!
//! 命名规则：`bluebridge-<适配器 MAC 12 位大写十六进制>-<YYYYmmdd>T<HHMMSS>Z[-N].bbexp`
//!
//! 安全要点（AGENTS.md 硬规则 3）：**文件名是唯一来自"外部选择"的路径片段**，
//! 因此必须严格白名单校验：
//! - 只允许 `[0-9A-Za-z._-]`，且长度有上限；
//! - 必须严格匹配上述结构（适配器段必须是 12 位十六进制）；
//! - 任何包含 `\`、`/`、`..`、空格或控制字符的名字一律拒绝。
//!
//! 这样即使调用方把恶意文件名传进来，也不可能拼出状态目录之外的路径。

use bb_core::Mac;

use crate::error::{Error, Result};

/// 文件名前缀。
pub const PREFIX: &str = "bluebridge";

/// 文件扩展名（不含点）。
pub const EXTENSION: &str = "bbexp";

/// 文件名长度上限。
pub const MAX_NAME_LEN: usize = 64;

/// 时间戳标签长度（`YYYYmmddTHHMMSSZ`）。
const STAMP_LEN: usize = 16;

/// 生成导出文件名。
///
/// `stamp` 必须是 `YYYYmmddTHHMMSSZ` 形式；`counter` 用于同一秒内多次导出。
pub fn export_name(adapter: &Mac, stamp: &str, counter: Option<u32>) -> String {
    let suffix = match counter {
        Some(counter) => format!("-{counter}"),
        None => String::new(),
    };
    format!(
        "{PREFIX}-{}-{stamp}{suffix}.{EXTENSION}",
        adapter.to_hex12()
    )
}

/// 校验文件名是否合规。
pub fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err(Error::BadName(name.to_string()));
    }
    if name
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_')))
    {
        return Err(Error::BadName(name.to_string()));
    }

    let stem = name
        .strip_suffix(&format!(".{EXTENSION}"))
        .ok_or_else(|| Error::BadName(name.to_string()))?;
    let rest = stem
        .strip_prefix(&format!("{PREFIX}-"))
        .ok_or_else(|| Error::BadName(name.to_string()))?;

    let mut parts = rest.split('-');
    let mac_part = parts
        .next()
        .ok_or_else(|| Error::BadName(name.to_string()))?;
    if mac_part.len() != 12
        || !mac_part
            .chars()
            .all(|c| c.is_ascii_digit() || ('A'..='F').contains(&c))
    {
        return Err(Error::BadName(name.to_string()));
    }

    let stamp = parts
        .next()
        .ok_or_else(|| Error::BadName(name.to_string()))?;
    if !is_stamp(stamp) {
        return Err(Error::BadName(name.to_string()));
    }

    if let Some(counter) = parts.next() {
        if counter.is_empty() || !counter.chars().all(|c| c.is_ascii_digit()) {
            return Err(Error::BadName(name.to_string()));
        }
    }
    if parts.next().is_some() {
        return Err(Error::BadName(name.to_string()));
    }

    Ok(())
}

/// 从合规文件名里取出适配器 MAC。
pub fn adapter_from_name(name: &str) -> Result<Mac> {
    validate_name(name)?;
    let stem = name
        .strip_suffix(&format!(".{EXTENSION}"))
        .ok_or_else(|| Error::BadName(name.to_string()))?;
    let rest = stem
        .strip_prefix(&format!("{PREFIX}-"))
        .ok_or_else(|| Error::BadName(name.to_string()))?;
    let mac_part = rest
        .split('-')
        .next()
        .ok_or_else(|| Error::BadName(name.to_string()))?;
    Mac::parse(mac_part).map_err(|_| Error::BadName(name.to_string()))
}

/// 判断是否为 `YYYYmmddTHHMMSSZ` 形式。
fn is_stamp(text: &str) -> bool {
    if text.len() != STAMP_LEN {
        return false;
    }
    let bytes = text.as_bytes();
    // 位置 8 必须是 'T'，位置 15 必须是 'Z'，其余全部是数字。
    if bytes[8] != b'T' || bytes[15] != b'Z' {
        return false;
    }
    bytes
        .iter()
        .enumerate()
        .all(|(index, byte)| index == 8 || index == 15 || byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    #[test]
    fn generated_name_is_valid() {
        let name = export_name(&mac("aa:bb:cc:dd:ee:ff"), "20261207T113000Z", None);
        assert_eq!(name, "bluebridge-AABBCCDDEEFF-20261207T113000Z.bbexp");
        validate_name(&name).expect("生成的名字必须合规");
        assert_eq!(
            adapter_from_name(&name).expect("解析"),
            mac("AA:BB:CC:DD:EE:FF")
        );
    }

    #[test]
    fn counter_variant_is_valid() {
        let name = export_name(&mac("AA:BB:CC:DD:EE:FF"), "20261207T113000Z", Some(2));
        assert_eq!(name, "bluebridge-AABBCCDDEEFF-20261207T113000Z-2.bbexp");
        validate_name(&name).expect("带计数器的名字必须合规");
    }

    #[test]
    fn path_traversal_names_are_rejected() {
        for bad in [
            "../../etc/passwd",
            "..\\..\\windows\\system32",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z.bbexp/../x",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z.bbexp\\x",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z.bbexp ",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z.bbexp\u{0007}",
            "",
        ] {
            assert!(validate_name(bad).is_err(), "必须拒绝：{bad:?}");
        }
    }

    #[test]
    fn structurally_wrong_names_are_rejected() {
        for bad in [
            "bluebridge-AABBCCDDEEFF.bbexp",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z.json",
            "bluebridge-aabbccddeeff-20261207T113000Z.bbexp",
            "bluebridge-AABBCCDDEEF-20261207T113000Z.bbexp",
            "bluebridge-GGBBCCDDEEFF-20261207T113000Z.bbexp",
            "bluebridge-AABBCCDDEEFF-20261207113000Z.bbexp",
            "bluebridge-AABBCCDDEEFF-20261207T113000X.bbexp",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z-abc.bbexp",
            "bluebridge-AABBCCDDEEFF-20261207T113000Z-1-2.bbexp",
            "other-AABBCCDDEEFF-20261207T113000Z.bbexp",
        ] {
            assert!(validate_name(bad).is_err(), "必须拒绝：{bad}");
        }
    }

    #[test]
    fn overlong_name_is_rejected() {
        let long = format!("{PREFIX}-{}-20261207T113000Z.bbexp", "A".repeat(64));
        assert!(validate_name(&long).is_err());
    }

    #[test]
    fn adapter_parsing_rejects_bad_name() {
        assert!(adapter_from_name("../x.bbexp").is_err());
    }
}
