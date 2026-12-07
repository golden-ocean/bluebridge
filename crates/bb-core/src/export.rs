//! 导出文件的编码、解码、摘要校验与口令加密。
//!
//! 格式要点（docs/formats.md 第 2 节）：
//! - 明文导出文件是 UTF-8 JSON（格式 v1）；
//! - 加密导出文件是 age 密文，本项目**写出二进制形式**，
//!   读入时同时接受二进制与 ASCII armor（`armor` feature 已开启）；
//! - 内容自描述：先判断是否为 age 密文，否则按 JSON 解析；
//! - `decode` 会校验摘要，摘要不匹配即拒绝（防止截断或被意外改动的文件进入写入流程）。
//!
//! 安全要点：
//! - 摘要**不是认证**，只用于发现意外改动；
//! - 明文 JSON 在内存中用 `Zeroizing` 包裹，作用域结束即擦除；
//! - 口令只以 `SecretString` 形式交给 age，函数返回后不保留副本。

use age::secrecy::SecretString;
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::hex::encode_upper;
use crate::mac::Mac;
use crate::model::{Adapter, Device, ExportFile, Integrity, SourceOs, Timestamp};

/// 格式标识（`format` 字段的固定取值）。
pub const FORMAT_TAG: &str = "bluebridge-export";

/// 摘要算法标识（`integrity.algorithm` 的固定取值）。
pub const DIGEST_ALGORITHM: &str = "sha256";

/// age 二进制文件头（age v1 规范的版本行）。
pub const AGE_MAGIC: &[u8] = b"age-encryption.org/v1";

/// age ASCII armor 文件头。
pub const AGE_ARMOR_HEADER: &[u8] = b"-----BEGIN AGE ENCRYPTED FILE-----";

/// 口令最短长度（字符数）。age 使用 scrypt 派生密钥，但弱口令仍是主要风险。
pub const MIN_PASSPHRASE_LEN: usize = 12;

/// 参与摘要计算的 payload（除 `integrity` 外的全部字段）。
#[derive(Serialize)]
struct Payload<'a> {
    format: &'a str,
    version: u32,
    exported_at: &'a Timestamp,
    source_os: SourceOs,
    tool_version: &'a str,
    adapter: &'a Adapter,
    devices: &'a [Device],
    notes: &'a Option<String>,
}

/// 计算 payload 摘要。
///
/// 规范化方式：先把 payload 序列化成 `serde_json::Value`，再重新序列化成字符串。
/// serde_json 默认不保留对象插入顺序（键按字典序），因此结果与结构体字段声明顺序无关。
/// 摘要以**大写十六进制**输出。
pub fn compute_digest(file: &ExportFile) -> Result<String> {
    let payload = Payload {
        format: &file.format,
        version: file.version,
        exported_at: &file.exported_at,
        source_os: file.source_os,
        tool_version: &file.tool_version,
        adapter: &file.adapter,
        devices: &file.devices,
        notes: &file.notes,
    };
    let value: Value =
        serde_json::to_value(&payload).map_err(|err| Error::Json(err.to_string()))?;
    let canonical = serde_json::to_string(&value).map_err(|err| Error::Json(err.to_string()))?;
    let digest = Sha256::digest(canonical.as_bytes());
    // as_ref 让编译器把摘要数组按 &[u8] 取用，避免依赖具体数组类型的 API。
    Ok(encode_upper(digest.as_ref()))
}

/// 校验摘要是否与内容匹配。
pub fn verify_digest(file: &ExportFile) -> Result<()> {
    let expected = compute_digest(file)?;
    if expected == file.integrity.payload_digest {
        Ok(())
    } else {
        Err(Error::DigestMismatch)
    }
}

/// 构造一份新的导出文件：自动填充格式标识、版本、导出时间与摘要，并做一次自检。
pub fn new_export(
    adapter: Adapter,
    devices: Vec<Device>,
    source_os: SourceOs,
    tool_version: &str,
    notes: Option<String>,
) -> Result<ExportFile> {
    let mut file = ExportFile {
        format: FORMAT_TAG.to_string(),
        version: crate::EXPORT_FORMAT_VERSION,
        exported_at: Timestamp::now_utc(),
        source_os,
        tool_version: tool_version.to_string(),
        adapter,
        devices,
        integrity: Integrity {
            algorithm: DIGEST_ALGORITHM.to_string(),
            payload_digest: String::new(),
        },
        notes,
    };
    file.integrity.payload_digest = compute_digest(&file)?;
    file.validate()?;
    Ok(file)
}

/// 序列化为带缩进的 JSON 文本。
pub fn to_json(file: &ExportFile) -> Result<String> {
    serde_json::to_string_pretty(file).map_err(|err| Error::Json(err.to_string()))
}

/// 解析 JSON 文本并做结构校验（**不**校验摘要）。
pub fn from_json(text: &str) -> Result<ExportFile> {
    let file: ExportFile =
        serde_json::from_str(text).map_err(|err| Error::Json(err.to_string()))?;
    file.validate()?;
    Ok(file)
}

/// 校验口令强度。
fn check_passphrase(passphrase: &str) -> Result<()> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(Error::WeakPassphrase {
            min: MIN_PASSPHRASE_LEN,
        });
    }
    Ok(())
}

/// 用口令把导出文件加密为 age 二进制密文。
pub fn seal(file: &ExportFile, passphrase: &str) -> Result<Vec<u8>> {
    check_passphrase(passphrase)?;
    // 明文 JSON 含密钥，用 Zeroizing 包裹，作用域结束即擦除。
    let json = Zeroizing::new(to_json(file)?);
    let recipient = age::scrypt::Recipient::new(SecretString::from(passphrase.to_owned()));
    age::encrypt(&recipient, json.as_bytes()).map_err(|err| Error::Encrypt(err.to_string()))
}

/// 用口令解密 age 密文并解析为导出文件（会校验结构，不校验摘要）。
pub fn open(bytes: &[u8], passphrase: &str) -> Result<ExportFile> {
    let identity = age::scrypt::Identity::new(SecretString::from(passphrase.to_owned()));
    let plain = Zeroizing::new(
        age::decrypt(&identity, bytes).map_err(|err| Error::Decrypt(err.to_string()))?,
    );
    let text = std::str::from_utf8(&plain).map_err(|_| Error::UnknownContent)?;
    from_json(text)
}

/// 判断内容是否为 age 密文（二进制或 ASCII armor）。
pub fn looks_like_age(bytes: &[u8]) -> bool {
    bytes.starts_with(AGE_MAGIC) || bytes.starts_with(AGE_ARMOR_HEADER)
}

/// 编码为文件字节：给出口令则加密，否则输出明文 JSON。
pub fn encode(file: &ExportFile, passphrase: Option<&str>) -> Result<Vec<u8>> {
    match passphrase {
        Some(passphrase) => seal(file, passphrase),
        None => Ok(to_json(file)?.into_bytes()),
    }
}

/// 解码文件字节：自动识别明文 JSON 与 age 密文，并**校验摘要**。
pub fn decode(bytes: &[u8], passphrase: Option<&str>) -> Result<ExportFile> {
    let file = if looks_like_age(bytes) {
        let passphrase = passphrase.ok_or(Error::PassphraseRequired)?;
        open(bytes, passphrase)?
    } else {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::UnknownContent)?;
        from_json(text)?
    };
    verify_digest(&file)?;
    Ok(file)
}

/// 导入前的适配器校验：文件中的适配器 MAC 必须与本机完全一致。
pub fn ensure_adapter_matches(file: &ExportFile, local: &Mac) -> Result<()> {
    if file.adapter.mac == *local {
        Ok(())
    } else {
        Err(Error::AdapterMismatch {
            file: file.adapter.mac.to_string(),
            local: local.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    use crate::model::{AddressType, BleKeys, ClassicKeys, DeviceKind};
    use crate::secret::{Erand, LinkKey, Ltk};

    /// 构造一份完全伪造的导出文件（密钥为明显的占位值）。
    fn sample_file() -> ExportFile {
        let adapter = Adapter {
            mac: Mac::parse("AA:BB:CC:DD:EE:FF").expect("测试用 MAC"),
            name: Some("Fake Adapter".to_string()),
        };
        let classic = ClassicKeys {
            link_key: LinkKey::from_bytes([0x11; 16]),
            key_type: Some(4),
            pin_length: Some(0),
        };
        let ble = BleKeys {
            ltk: Some(Ltk::from_bytes([0x22; 16])),
            irk: None,
            csrk: None,
            ediv: 0,
            erand: Erand::from_bytes([0x33; 8]),
            enc_size: 16,
            authenticated: Some(false),
        };
        let devices = vec![
            Device {
                mac: Mac::parse("11:22:33:44:55:66").expect("测试用 MAC"),
                name: Some("Fake Keyboard".to_string()),
                kind: DeviceKind::Classic,
                address_type: AddressType::Public,
                alias_macs: vec![],
                paired_at: None,
                classic: Some(classic),
                ble: None,
                extra: BTreeMap::new(),
            },
            Device {
                mac: Mac::parse("11:22:33:44:55:67").expect("测试用 MAC"),
                name: None,
                kind: DeviceKind::Ble,
                address_type: AddressType::Random,
                alias_macs: vec![Mac::parse("11:22:33:44:55:68").expect("测试用 MAC")],
                paired_at: None,
                classic: None,
                ble: Some(ble),
                extra: BTreeMap::new(),
            },
        ];
        new_export(adapter, devices, SourceOs::Windows, "0.1.0-test", None).expect("构造导出文件")
    }

    #[test]
    fn json_roundtrip_preserves_everything() {
        let file = sample_file();
        let json = to_json(&file).expect("序列化");
        let back = from_json(&json).expect("反序列化");
        assert_eq!(back, file);
        assert_eq!(back.devices.len(), 2);
        assert_eq!(back.devices[1].alias_macs.len(), 1);
    }

    #[test]
    fn digest_matches_after_construction() {
        let file = sample_file();
        verify_digest(&file).expect("新构造的文件摘要必须自洽");
        assert_eq!(file.integrity.algorithm, DIGEST_ALGORITHM);
        assert_eq!(file.integrity.payload_digest.len(), 64);
    }

    #[test]
    fn digest_detects_tampering() {
        let mut file = sample_file();
        file.devices[0].name = Some("Tampered".to_string());
        assert!(matches!(verify_digest(&file), Err(Error::DigestMismatch)));
    }

    #[test]
    fn decode_verifies_digest() {
        let file = sample_file();
        let bytes = encode(&file, None).expect("编码");
        let back = decode(&bytes, None).expect("解码");
        assert_eq!(back, file);

        // 改动一个字节后，decode 必须因摘要不匹配而失败。
        let mut tampered = bytes.clone();
        let needle: &[u8] = b"Fake Keyboard";
        let position = tampered
            .windows(needle.len())
            .position(|window| window == needle)
            .expect("测试数据必须包含设备名");
        tampered[position] = b'X';
        assert!(matches!(
            decode(&tampered, None),
            Err(Error::DigestMismatch) | Err(Error::Json(_))
        ));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let file = sample_file();
        let mut value: Value =
            serde_json::from_str(&to_json(&file).expect("序列化")).expect("解析为 Value");
        value
            .as_object_mut()
            .expect("顶层必须是对象")
            .insert("evil".to_string(), Value::from(1));
        assert!(from_json(&value.to_string()).is_err());
    }

    #[test]
    fn future_version_is_rejected() {
        let mut file = sample_file();
        file.version = crate::EXPORT_FORMAT_VERSION + 1;
        assert!(matches!(
            file.validate(),
            Err(Error::UnsupportedVersion { .. })
        ));
    }

    #[test]
    fn wrong_format_tag_is_rejected() {
        let mut file = sample_file();
        file.format = "something-else".to_string();
        assert!(matches!(file.validate(), Err(Error::FormatTag(_))));
    }

    #[test]
    fn adapter_mismatch_is_rejected() {
        let file = sample_file();
        let local = Mac::parse("00:11:22:33:44:55").expect("测试用 MAC");
        assert!(matches!(
            ensure_adapter_matches(&file, &local),
            Err(Error::AdapterMismatch { .. })
        ));
        ensure_adapter_matches(&file, &file.adapter.mac).expect("一致时必须通过");
    }

    #[test]
    fn age_seal_open_roundtrip() {
        let file = sample_file();
        let sealed = seal(&file, "correct horse battery").expect("加密");
        assert!(looks_like_age(&sealed));
        let back = open(&sealed, "correct horse battery").expect("解密");
        assert_eq!(back, file);
    }

    #[test]
    fn wrong_passphrase_fails() {
        let file = sample_file();
        let sealed = seal(&file, "correct horse battery").expect("加密");
        assert!(matches!(
            open(&sealed, "another passphrase!"),
            Err(Error::Decrypt(_))
        ));
    }

    #[test]
    fn short_passphrase_is_rejected() {
        assert!(matches!(
            seal(&sample_file(), "short"),
            Err(Error::WeakPassphrase {
                min: MIN_PASSPHRASE_LEN
            })
        ));
    }

    #[test]
    fn decode_requires_passphrase_for_age() {
        let sealed = seal(&sample_file(), "correct horse battery").expect("加密");
        assert!(matches!(
            decode(&sealed, None),
            Err(Error::PassphraseRequired)
        ));
    }

    #[test]
    fn decode_rejects_unknown_content() {
        assert!(matches!(
            decode(b"\xFF\xFE\x00binary junk", None),
            Err(Error::UnknownContent)
        ));
    }

    #[test]
    fn kind_must_match_keys() {
        let mut file = sample_file();
        file.devices[0].kind = DeviceKind::Ble;
        assert!(matches!(file.validate(), Err(Error::KindMismatch { .. })));
    }

    #[test]
    fn out_of_range_values_are_rejected() {
        let mut file = sample_file();
        if let Some(ble) = file.devices[1].ble.as_mut() {
            ble.enc_size = 17;
        }
        assert!(matches!(
            file.validate(),
            Err(Error::OutOfRange {
                field: "ble.enc_size",
                ..
            })
        ));
    }

    #[test]
    fn duplicate_devices_are_rejected() {
        let mut file = sample_file();
        let duplicate = file.devices[0].clone();
        file.devices.push(duplicate);
        assert!(matches!(file.validate(), Err(Error::DuplicateDevice(_))));
    }

    #[test]
    fn control_characters_in_name_are_rejected() {
        let mut file = sample_file();
        file.devices[0].name = Some("bad\u{0007}name".to_string());
        assert!(matches!(
            file.validate(),
            Err(Error::TextHasControlChars {
                field: "device.name"
            })
        ));
    }

    #[test]
    fn overlong_name_is_rejected() {
        let mut file = sample_file();
        file.devices[0].name = Some("x".repeat(crate::model::MAX_TEXT_LEN + 1));
        assert!(matches!(
            file.validate(),
            Err(Error::TextTooLong {
                field: "device.name",
                ..
            })
        ));
    }

    #[test]
    fn fixture_parses_but_digest_is_placeholder() {
        // 仓库内的伪造 fixture：结构必须可解析，摘要为占位值（因此必然不匹配）。
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/fake-export-v1.json"
        );
        let text = std::fs::read_to_string(path).expect("fixture 必须存在");
        let file = from_json(&text).expect("fixture 必须可解析");
        assert_eq!(file.version, crate::EXPORT_FORMAT_VERSION);
        assert_eq!(file.devices.len(), 2);
        assert!(matches!(verify_digest(&file), Err(Error::DigestMismatch)));
    }
}
