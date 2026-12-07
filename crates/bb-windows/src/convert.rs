//! Windows 注册表与 bb-core 数据模型之间的转换。
//!
//! 方向：
//! - [`read_devices`]：注册表 → 导出模型（Windows 侧导出）；
//! - [`device_plan`]：导出模型 → 写操作序列（Windows 侧导入）。
//!
//! 未经真机验证的部分（docs/formats.md 第 7 节）一律通过 [`WindowsPolicy`]
//! 显式表达：**策略未指定时直接返回 [`Error::NeedsVerification`]，绝不猜测**。
//!
//! 关于字节序的分工（重要）：
//! - 导出文件里的 `erand` / `irk` / `csrk` 保存**源系统字节序列原样**，
//!   因此从 Windows 读取 `REG_BINARY` 时**不做任何反转**；
//! - 反转 / 字节序的争议只在"写入目标系统"时由目标侧策略决定
//!   （Linux 侧见 `bb-bluez` 的 `ConversionPolicy`）；
//! - `ediv` 在导出文件里是 `u16` 数字，Windows 侧是 `REG_DWORD`，
//!   两者之间的字节序争议必须由 [`WindowsPolicy::ediv`] 显式指定；
//! - `ERand` 若以 `REG_QWORD` 存储，还原为字节序列时需要指定字节序
//!   （[`WindowsPolicy::erand_qword`]）。

use std::collections::{BTreeMap, BTreeSet};

use bb_core::{
    AddressType, BleKeys, ClassicKeys, Csrk, Device, DeviceKind, Erand, Irk, LinkKey, Ltk,
    MAX_TEXT_LEN, Mac,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::apply::{DevicePlan, RegistryOp};
use crate::error::{Error, Result};
use crate::layout::{ClassicStorage, Layout};
use crate::registry::{RegistryReader, RegistryValue, ValueKind, join_key};

/// 16 位数值的字节序（用于 EDIV）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ByteOrder {
    /// 原样。
    AsIs,
    /// 交换高低字节。
    Reversed,
}

/// 64 位数值的字节序（用于以 `REG_QWORD` 存储的 ERand）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NumericOrder {
    /// 小端。
    LittleEndian,
    /// 大端。
    BigEndian,
}

/// 写入 Windows 时 ERand 使用的值类型（⚠️ V2）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErandKind {
    /// `REG_BINARY(8)`：字节序列原样。
    Binary,
    /// `REG_QWORD`：需要同时指定字节序。
    Qword,
}

/// 转换策略：所有"未经真机验证"的选择都必须在这里显式给出。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsPolicy {
    /// `ble.ediv` ↔ Windows `EDIV`（`REG_DWORD` 低 16 位）的字节序（V3）。
    pub ediv: Option<ByteOrder>,
    /// `ERand` 以 `REG_QWORD` 存储时还原字节序列的字节序（V2/V3）。
    pub erand_qword: Option<NumericOrder>,
    /// 写入 Windows 时 ERand 使用哪种值类型（V2）。
    pub erand_write_kind: Option<ErandKind>,
    /// 目标侧缺少 `ERand` 时是否按全 0 处理（默认 `false`：直接报错）。
    pub allow_missing_erand: bool,
}

/// 按策略处理 16 位数值（`Reversed` 是自逆变换，读写对称）。
fn apply_u16_order(value: u16, order: ByteOrder) -> u16 {
    match order {
        ByteOrder::AsIs => value,
        ByteOrder::Reversed => value.swap_bytes(),
    }
}

/// 清洗自由文本：去首尾空白、限长、禁止控制字符。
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

/// 把 `REG_BINARY` 值转成定长数组（可能是密钥，用 `Zeroizing` 包裹）。
fn fixed_bytes<const N: usize>(
    value: &RegistryValue,
    path: &str,
    name: &str,
) -> Result<Zeroizing<[u8; N]>> {
    let bytes = value.binary().ok_or_else(|| Error::ValueType {
        path: path.to_string(),
        name: name.to_string(),
        expected: "REG_BINARY",
        actual: value.kind().label(),
    })?;
    let array: [u8; N] = bytes.try_into().map_err(|_| Error::ValueLength {
        path: path.to_string(),
        name: name.to_string(),
        expected: N,
        actual: bytes.len(),
    })?;
    Ok(Zeroizing::new(array))
}

/// 读取 `REG_DWORD`。
fn read_dword(value: &RegistryValue, path: &str, name: &str) -> Result<u32> {
    value.dword().ok_or_else(|| Error::ValueType {
        path: path.to_string(),
        name: name.to_string(),
        expected: "REG_DWORD",
        actual: value.kind().label(),
    })
}

/// 把地址值转成可记录的文本（地址不是密钥，可以展示）。
fn address_text(value: &RegistryValue) -> Option<String> {
    match value {
        RegistryValue::Binary(bytes) if bytes.len() == 6 => {
            let mut array = [0u8; 6];
            array.copy_from_slice(bytes);
            Some(Mac::from_bytes(array).to_colon_upper())
        }
        RegistryValue::Sz(text) => sanitize_text(text),
        _ => None,
    }
}

/// 读取一个 BLE 子键；没有 LTK 时返回 `None`。
fn read_ble<R: RegistryReader>(
    registry: &R,
    layout: &Layout,
    path: &str,
    policy: &WindowsPolicy,
) -> Result<Option<(BleKeys, BTreeMap<String, Value>)>> {
    let names = &layout.ble_values;
    let Some(ltk_value) = registry.read_value(path, &names.ltk)? else {
        return Ok(None);
    };
    let ltk = Ltk::from_bytes(*fixed_bytes::<16>(&ltk_value, path, &names.ltk)?);

    let mut extra: BTreeMap<String, Value> = BTreeMap::new();
    let mut missing: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    let irk = match registry.read_value(path, &names.irk)? {
        Some(value) => Some(Irk::from_bytes(*fixed_bytes::<16>(
            &value, path, &names.irk,
        )?)),
        None => None,
    };
    let csrk = match registry.read_value(path, &names.csrk)? {
        Some(value) => Some(Csrk::from_bytes(*fixed_bytes::<16>(
            &value,
            path,
            &names.csrk,
        )?)),
        None => None,
    };

    // EDIV：缺少时按 0 处理并记录（LE Secure Connections 下 EDIV 本就为 0，⚠️ 仍属假设）。
    let ediv = match registry.read_value(path, &names.ediv)? {
        Some(value) => {
            let raw = read_dword(&value, path, &names.ediv)?;
            let narrowed = u16::try_from(raw).map_err(|_| Error::OutOfRange {
                field: "EDIV",
                value: raw.to_string(),
            })?;
            let order = policy.ediv.ok_or_else(|| Error::NeedsVerification {
                fields: "ble.ediv ← Windows EDIV（16 位字节序，V3）".to_string(),
            })?;
            apply_u16_order(narrowed, order)
        }
        None => {
            missing.push(format!("{path}\\{}", names.ediv));
            0
        }
    };

    // ERand：REG_BINARY(8) 字节原样；REG_QWORD 需要显式字节序。
    let erand = match registry.read_value(path, &names.erand)? {
        Some(value) => match value.kind() {
            ValueKind::Binary => {
                extra.insert("windows.erand_kind".to_string(), json!("binary"));
                Erand::from_bytes(*fixed_bytes::<8>(&value, path, &names.erand)?)
            }
            ValueKind::Qword => {
                let order = policy.erand_qword.ok_or_else(|| Error::NeedsVerification {
                    fields: "ble.erand ← Windows ERand(REG_QWORD)（字节序，V2/V3）".to_string(),
                })?;
                let raw = value.qword().unwrap_or_default();
                extra.insert("windows.erand_kind".to_string(), json!("qword"));
                Erand::from_bytes(match order {
                    NumericOrder::LittleEndian => raw.to_le_bytes(),
                    NumericOrder::BigEndian => raw.to_be_bytes(),
                })
            }
            other => {
                return Err(Error::ValueType {
                    path: path.to_string(),
                    name: names.erand.clone(),
                    expected: "REG_BINARY(8) 或 REG_QWORD",
                    actual: other.label(),
                });
            }
        },
        None => {
            if !policy.allow_missing_erand {
                return Err(Error::LayoutMismatch {
                    path: path.to_string(),
                    reason: "BLE 子键缺少 ERand（若确认该设备确实没有，可显式允许按 0 处理）",
                });
            }
            missing.push(format!("{path}\\{}", names.erand));
            warnings.push(format!(
                "{path} 缺少 ERand，已按全 0 导出（⚠️ 未经真机验证）"
            ));
            Erand::from_bytes([0u8; 8])
        }
    };

    let enc_size = match registry.read_value(path, &names.key_length)? {
        Some(value) => {
            let raw = read_dword(&value, path, &names.key_length)?;
            u8::try_from(raw).map_err(|_| Error::OutOfRange {
                field: "KeyLength",
                value: raw.to_string(),
            })?
        }
        None => {
            missing.push(format!("{path}\\{}", names.key_length));
            0
        }
    };

    // 地址：只记录，不做自动映射（docs/formats.md 第 5 节）。
    let address_value = match &names.address {
        Some(address_name) => registry.read_value(path, address_name)?,
        None => None,
    };
    if let Some(value) = address_value {
        extra.insert(
            "windows.address_type".to_string(),
            json!(value.kind().label()),
        );
        if let Some(text) = address_text(&value) {
            extra.insert("windows.address".to_string(), json!(text));
        }
    }

    if !missing.is_empty() {
        extra.insert("windows.missing_fields".to_string(), json!(missing));
    }
    if !warnings.is_empty() {
        extra.insert("windows.warnings".to_string(), json!(warnings));
    }

    Ok(Some((
        BleKeys {
            ltk,
            irk,
            csrk,
            ediv,
            erand,
            enc_size,
            // Windows 侧没有可靠对应值（❓）。
            authenticated: None,
        },
        extra,
    )))
}

/// 读取设备名（默认布局下不启用，⚠️ V9）。
fn read_device_name<R: RegistryReader>(
    registry: &R,
    layout: &Layout,
    device: &Mac,
    extra: &mut BTreeMap<String, Value>,
) -> Result<Option<String>> {
    let (Some(path), Some(value_name)) =
        (layout.device_info_key(device), &layout.device_name_value)
    else {
        extra.insert("windows.name_unavailable".to_string(), json!(true));
        return Ok(None);
    };
    if !registry.key_exists(&path)? {
        return Ok(None);
    }
    let Some(value) = registry.read_value(&path, value_name)? else {
        return Ok(None);
    };
    Ok(value.sz().and_then(sanitize_text))
}

/// 从注册表读取某个适配器下的全部已配对设备。
///
/// 规则：
/// - `kind` 只按"存在哪些密钥"判定（⚠️ V1/V7）；
/// - `paired_at` 不从 Windows 推断（⚠️ V9），恒为 `None`；
/// - `alias_macs` 恒为空（地址映射只能由用户显式给出，⚠️ V8）；
/// - 诊断信息写入 `extra`，**不含任何密钥**。
pub fn read_devices<R: RegistryReader>(
    registry: &R,
    layout: &Layout,
    adapter: &Mac,
    policy: &WindowsPolicy,
) -> Result<Vec<Device>> {
    let adapter_key = layout.adapter_key(adapter);
    if !registry.key_exists(&adapter_key)? {
        return Err(Error::LayoutMismatch {
            path: adapter_key,
            reason: "适配器键不存在",
        });
    }

    let mut classic: BTreeMap<Mac, ClassicKeys> = BTreeMap::new();
    let mut ble: BTreeMap<Mac, (BleKeys, BTreeMap<String, Value>)> = BTreeMap::new();

    // 经典：值形式。
    if layout.classic_storage == ClassicStorage::ValueNamedByMac {
        for (name, value) in registry.list_values(&adapter_key)? {
            let Ok(mac) = Mac::parse(&name) else {
                continue;
            };
            let bytes = fixed_bytes::<16>(&value, &adapter_key, &name)?;
            classic.insert(
                mac,
                ClassicKeys {
                    link_key: LinkKey::from_bytes(*bytes),
                    key_type: None,
                    pin_length: None,
                },
            );
        }
    }

    // 子键：可能是 BLE 子键，也可能是经典子键形式。
    for subkey in registry.list_subkeys(&adapter_key)? {
        let Ok(mac) = Mac::parse(&subkey) else {
            continue;
        };
        let path = join_key(&adapter_key, &subkey);

        if layout.classic_storage == ClassicStorage::SubkeyWithValue {
            if let Some(value) = registry.read_value(&path, &layout.classic_value_name)? {
                let bytes = fixed_bytes::<16>(&value, &path, &layout.classic_value_name)?;
                classic.insert(
                    mac,
                    ClassicKeys {
                        link_key: LinkKey::from_bytes(*bytes),
                        key_type: None,
                        pin_length: None,
                    },
                );
            }
        }

        if let Some(entry) = read_ble(registry, layout, &path, policy)? {
            ble.insert(mac, entry);
        }
    }

    let mut macs: BTreeSet<Mac> = BTreeSet::new();
    macs.extend(classic.keys().copied());
    macs.extend(ble.keys().copied());

    let storage_label = match layout.classic_storage {
        ClassicStorage::ValueNamedByMac => "value",
        ClassicStorage::SubkeyWithValue => "subkey",
    };

    let mut devices = Vec::with_capacity(macs.len());
    for mac in macs {
        let classic_keys = classic.remove(&mac);
        let ble_entry = ble.remove(&mac);
        let mut extra = ble_entry
            .as_ref()
            .map(|(_, extra)| extra.clone())
            .unwrap_or_default();
        extra.insert("windows.classic_storage".to_string(), json!(storage_label));
        let name = read_device_name(registry, layout, &mac, &mut extra)?;
        let kind = match (classic_keys.is_some(), ble_entry.is_some()) {
            (true, true) => DeviceKind::Dual,
            (true, false) => DeviceKind::Classic,
            (false, true) => DeviceKind::Ble,
            (false, false) => DeviceKind::Unknown,
        };
        devices.push(Device {
            mac,
            name,
            kind,
            address_type: AddressType::Unknown,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: classic_keys,
            ble: ble_entry.map(|(keys, _)| keys),
            extra,
        });
    }

    Ok(devices)
}

/// 生成导入时需要提示的事项。
fn device_warnings(layout: &Layout, device: &Device) -> Vec<String> {
    let mut warnings = vec![
        "Windows 侧只写入密钥；若设备尚未在 Windows 上出现，需先在 Windows 上配对一次再导入（V12 待验证）"
            .to_string(),
        "当前注册表布局包含未经真机验证的假设（V1/V2），导入前请用 probe 导出脱敏结构核对"
            .to_string(),
    ];
    if device.name.is_some() {
        warnings.push("Windows 侧不写入设备名（仅展示用）".to_string());
    }
    if !layout.unverified_fields().is_empty() {
        warnings.push(format!(
            "未验证项：{}",
            layout.unverified_fields().join("；")
        ));
    }
    warnings
}

/// 把导出模型里的设备转成注册表写操作序列（只构造计划，不写注册表）。
pub fn device_plan(
    layout: &Layout,
    adapter: &Mac,
    device: &Device,
    policy: &WindowsPolicy,
) -> Result<DevicePlan> {
    let adapter_key = layout.adapter_key(adapter);
    let device_name = layout.device_key_name(&device.mac);
    let device_key = layout.device_key(adapter, &device.mac);
    let mut ops = Vec::new();

    if let Some(classic) = &device.classic {
        let value = RegistryValue::from_binary(classic.link_key.as_bytes().to_vec());
        match layout.classic_storage {
            ClassicStorage::ValueNamedByMac => ops.push(RegistryOp::WriteValue {
                path: adapter_key.clone(),
                name: device_name.clone(),
                value,
            }),
            ClassicStorage::SubkeyWithValue => {
                ops.push(RegistryOp::CreateKey {
                    path: device_key.clone(),
                });
                ops.push(RegistryOp::WriteValue {
                    path: device_key.clone(),
                    name: layout.classic_value_name.clone(),
                    value,
                });
            }
        }
    }

    if let Some(ble) = &device.ble {
        let names = &layout.ble_values;
        ops.push(RegistryOp::CreateKey {
            path: device_key.clone(),
        });
        ops.push(RegistryOp::WriteValue {
            path: device_key.clone(),
            name: names.ltk.clone(),
            value: RegistryValue::from_binary(ble.ltk.as_bytes().to_vec()),
        });
        if let Some(irk) = &ble.irk {
            ops.push(RegistryOp::WriteValue {
                path: device_key.clone(),
                name: names.irk.clone(),
                value: RegistryValue::from_binary(irk.as_bytes().to_vec()),
            });
        }
        if let Some(csrk) = &ble.csrk {
            ops.push(RegistryOp::WriteValue {
                path: device_key.clone(),
                name: names.csrk.clone(),
                value: RegistryValue::from_binary(csrk.as_bytes().to_vec()),
            });
        }

        let ediv_order = policy.ediv.ok_or_else(|| Error::NeedsVerification {
            fields: "ble.ediv → Windows EDIV（16 位字节序，V3）".to_string(),
        })?;
        ops.push(RegistryOp::WriteValue {
            path: device_key.clone(),
            name: names.ediv.clone(),
            value: RegistryValue::from_dword(u32::from(apply_u16_order(ble.ediv, ediv_order))),
        });

        let erand_kind = policy
            .erand_write_kind
            .ok_or_else(|| Error::NeedsVerification {
                fields: "ble.erand → Windows ERand 的值类型（REG_BINARY / REG_QWORD，V2）"
                    .to_string(),
            })?;
        let erand_value = match erand_kind {
            ErandKind::Binary => RegistryValue::from_binary(ble.erand.as_bytes().to_vec()),
            ErandKind::Qword => {
                let order = policy.erand_qword.ok_or_else(|| Error::NeedsVerification {
                    fields: "ble.erand → REG_QWORD 的字节序（V2/V3）".to_string(),
                })?;
                let raw = match order {
                    NumericOrder::LittleEndian => u64::from_le_bytes(*ble.erand.as_bytes()),
                    NumericOrder::BigEndian => u64::from_be_bytes(*ble.erand.as_bytes()),
                };
                RegistryValue::from_qword(raw)
            }
        };
        ops.push(RegistryOp::WriteValue {
            path: device_key.clone(),
            name: names.erand.clone(),
            value: erand_value,
        });

        ops.push(RegistryOp::WriteValue {
            path: device_key,
            name: names.key_length.clone(),
            value: RegistryValue::from_dword(u32::from(ble.enc_size)),
        });
    }

    Ok(DevicePlan {
        device: device.clone(),
        ops,
        warnings: device_warnings(layout, device),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeRegistry;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    /// 全部策略都显式指定（仅测试使用；真机上必须来自真机验证结论）。
    fn verified_policy() -> WindowsPolicy {
        WindowsPolicy {
            ediv: Some(ByteOrder::AsIs),
            erand_qword: Some(NumericOrder::LittleEndian),
            erand_write_kind: Some(ErandKind::Binary),
            allow_missing_erand: false,
        }
    }

    /// 构造一个只含经典设备的假注册表。
    fn classic_registry(layout: &Layout, adapter: &Mac) -> FakeRegistry {
        let mut registry = FakeRegistry::new();
        let adapter_key = layout.adapter_key(adapter);
        registry.insert_key(&adapter_key);
        registry.put(
            &adapter_key,
            &layout.device_key_name(&mac("11:22:33:44:55:66")),
            RegistryValue::from_binary(vec![0x11; 16]),
        );
        registry
    }

    #[test]
    fn read_classic_device_from_value() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let registry = classic_registry(&layout, &adapter);

        let devices = read_devices(&registry, &layout, &adapter, &WindowsPolicy::default())
            .expect("纯经典设备无需策略");
        assert_eq!(devices.len(), 1);
        let device = &devices[0];
        assert_eq!(device.mac, mac("11:22:33:44:55:66"));
        assert_eq!(device.kind, DeviceKind::Classic);
        assert_eq!(
            device.classic.as_ref().expect("classic").link_key.to_hex(),
            "11111111111111111111111111111111"
        );
        assert!(device.name.is_none(), "默认布局不读取设备名");
        assert_eq!(
            device.extra.get("windows.name_unavailable"),
            Some(&json!(true))
        );
        assert!(device.paired_at.is_none());
    }

    #[test]
    fn read_classic_device_from_subkey() {
        let mut layout = Layout::unverified_default();
        layout.classic_storage = ClassicStorage::SubkeyWithValue;
        layout.classic_value_name = "LinkKey".to_string();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");

        let mut registry = FakeRegistry::new();
        registry.put(
            &layout.device_key(&adapter, &device_mac),
            "LinkKey",
            RegistryValue::from_binary(vec![0x22; 16]),
        );

        let devices = read_devices(&registry, &layout, &adapter, &WindowsPolicy::default())
            .expect("子键形式可读");
        assert_eq!(devices.len(), 1);
        assert_eq!(
            devices[0]
                .classic
                .as_ref()
                .expect("classic")
                .link_key
                .to_hex(),
            "22222222222222222222222222222222"
        );
    }

    #[test]
    fn missing_adapter_key_is_reported() {
        let layout = Layout::unverified_default();
        let registry = FakeRegistry::new();
        let err = read_devices(
            &registry,
            &layout,
            &mac("AA:BB:CC:DD:EE:FF"),
            &WindowsPolicy::default(),
        )
        .expect_err("必须报错");
        assert!(matches!(err, Error::LayoutMismatch { .. }));
    }

    #[test]
    fn ble_requires_policy() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0));
        registry.put(&key, "ERand", RegistryValue::from_binary(vec![0x44; 8]));
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));

        let err = read_devices(&registry, &layout, &adapter, &WindowsPolicy::default())
            .expect_err("未指定策略必须拒绝");
        assert!(matches!(err, Error::NeedsVerification { .. }));
        assert!(err.to_string().contains("V3"));
    }

    #[test]
    fn ble_read_with_policy() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "IRK", RegistryValue::from_binary(vec![0x55; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0x0102));
        registry.put(&key, "ERand", RegistryValue::from_binary(vec![0x44; 8]));
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));
        registry.put(
            &key,
            "Address",
            RegistryValue::from_binary(vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x68]),
        );

        let devices =
            read_devices(&registry, &layout, &adapter, &verified_policy()).expect("策略齐全可读");
        assert_eq!(devices.len(), 1);
        let device = &devices[0];
        assert_eq!(device.kind, DeviceKind::Ble);
        let ble = device.ble.as_ref().expect("ble");
        assert_eq!(ble.ltk.to_hex(), "33333333333333333333333333333333");
        assert_eq!(ble.ediv, 0x0102);
        assert_eq!(ble.enc_size, 16);
        assert_eq!(ble.erand.to_hex(), "4444444444444444");
        assert!(ble.authenticated.is_none());
        // 字节原样：读取 IRK 不做任何反转。
        assert_eq!(
            ble.irk.as_ref().expect("irk").to_hex(),
            "55555555555555555555555555555555"
        );
        // 地址只记录，不自动映射。
        assert_eq!(
            device.extra.get("windows.address"),
            Some(&json!("11:22:33:44:55:68"))
        );
        assert!(device.alias_macs.is_empty());
    }

    #[test]
    fn ediv_order_matters() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0x0102));
        registry.put(&key, "ERand", RegistryValue::from_binary(vec![0x44; 8]));
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));

        let mut policy = verified_policy();
        policy.ediv = Some(ByteOrder::Reversed);
        let devices = read_devices(&registry, &layout, &adapter, &policy).expect("可读");
        assert_eq!(devices[0].ble.as_ref().expect("ble").ediv, 0x0201);
    }

    #[test]
    fn qword_erand_requires_order() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0));
        registry.put(
            &key,
            "ERand",
            RegistryValue::from_qword(0x0102_0304_0506_0708),
        );
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));

        let mut policy = verified_policy();
        policy.erand_qword = None;
        let err = read_devices(&registry, &layout, &adapter, &policy).expect_err("必须拒绝");
        assert!(matches!(err, Error::NeedsVerification { .. }));

        policy.erand_qword = Some(NumericOrder::LittleEndian);
        let devices = read_devices(&registry, &layout, &adapter, &policy).expect("可读");
        let ble = devices[0].ble.as_ref().expect("ble");
        assert_eq!(ble.erand.to_hex(), "0807060504030201");
        assert_eq!(
            devices[0].extra.get("windows.erand_kind"),
            Some(&json!("qword"))
        );
    }

    #[test]
    fn missing_erand_is_an_error_by_default() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0));
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));

        let err = read_devices(&registry, &layout, &adapter, &verified_policy())
            .expect_err("缺少 ERand 必须报错");
        assert!(matches!(err, Error::LayoutMismatch { .. }));

        let mut policy = verified_policy();
        policy.allow_missing_erand = true;
        let devices = read_devices(&registry, &layout, &adapter, &policy).expect("显式允许后可读");
        assert_eq!(
            devices[0].ble.as_ref().expect("ble").erand.to_hex(),
            "0000000000000000"
        );
        assert!(devices[0].extra.contains_key("windows.missing_fields"));
    }

    #[test]
    fn wrong_value_type_is_reported_without_echoing_content() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let adapter_key = layout.adapter_key(&adapter);

        let mut registry = FakeRegistry::new();
        registry.put(
            &adapter_key,
            &layout.device_key_name(&mac("11:22:33:44:55:66")),
            RegistryValue::from_dword(0xDEAD_BEEF),
        );

        let err = read_devices(&registry, &layout, &adapter, &WindowsPolicy::default())
            .expect_err("类型不符必须报错");
        let text = err.to_string();
        assert!(text.contains("REG_BINARY"));
        assert!(!text.to_uppercase().contains("DEADBEEF"));
    }

    #[test]
    fn non_mac_entries_are_ignored() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let adapter_key = layout.adapter_key(&adapter);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&adapter_key);
        registry.put(
            &adapter_key,
            "NotAMac",
            RegistryValue::from_binary(vec![0x11; 16]),
        );
        registry.insert_key(&format!("{adapter_key}\\..evil"));
        registry.insert_key(&format!("{adapter_key}\\cache"));

        let devices =
            read_devices(&registry, &layout, &adapter, &WindowsPolicy::default()).expect("可读");
        assert!(devices.is_empty(), "非 MAC 条目必须被忽略");
    }

    #[test]
    fn dual_device_is_detected() {
        let mut layout = Layout::unverified_default();
        layout.classic_storage = ClassicStorage::SubkeyWithValue;
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LinkKey", RegistryValue::from_binary(vec![0x11; 16]));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0));
        registry.put(&key, "ERand", RegistryValue::from_binary(vec![0x44; 8]));
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));

        let devices = read_devices(&registry, &layout, &adapter, &verified_policy()).expect("可读");
        assert_eq!(devices[0].kind, DeviceKind::Dual);
    }

    #[test]
    fn plan_for_classic_device() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        let mut registry = classic_registry(&layout, &adapter);
        let devices =
            read_devices(&registry, &layout, &adapter, &WindowsPolicy::default()).expect("可读");
        let mut device = devices[0].clone();
        device.classic.as_mut().expect("classic").link_key = LinkKey::from_bytes([0xAB; 16]);

        let plan =
            device_plan(&layout, &adapter, &device, &WindowsPolicy::default()).expect("构造计划");
        assert_eq!(plan.ops.len(), 1);
        match &plan.ops[0] {
            RegistryOp::WriteValue { path, name, value } => {
                assert_eq!(path, &layout.adapter_key(&adapter));
                assert_eq!(name, "112233445566");
                assert_eq!(value.binary(), Some(&[0xABu8; 16][..]));
            }
            other => panic!("意外的操作：{other:?}"),
        }
        assert!(plan.warnings.iter().any(|warning| warning.contains("V12")));
        assert!(plan.warnings.iter().any(|warning| warning.contains("V1")));

        // 计划必须真的能写进去。
        let write_plan =
            crate::apply::WritePlan::new(adapter, layout.adapter_key(&adapter), vec![plan]);
        crate::apply::apply(&mut registry, &write_plan).expect("写入");
        let written = registry
            .read_value(
                &layout.adapter_key(&adapter),
                &layout.device_key_name(&device_mac),
            )
            .expect("读取")
            .expect("值必须存在");
        assert_eq!(written.binary(), Some(&[0xABu8; 16][..]));
    }

    #[test]
    fn plan_for_ble_requires_policy() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device = Device {
            mac: mac("11:22:33:44:55:67"),
            name: None,
            kind: DeviceKind::Ble,
            address_type: AddressType::Unknown,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: None,
            ble: Some(BleKeys {
                ltk: Ltk::from_bytes([0x33; 16]),
                irk: None,
                csrk: None,
                ediv: 0,
                erand: Erand::from_bytes([0x44; 8]),
                enc_size: 16,
                authenticated: None,
            }),
            extra: BTreeMap::new(),
        };

        let err = device_plan(&layout, &adapter, &device, &WindowsPolicy::default())
            .expect_err("未指定策略必须拒绝");
        assert!(matches!(err, Error::NeedsVerification { .. }));

        let plan = device_plan(&layout, &adapter, &device, &verified_policy()).expect("构造计划");
        // CreateKey + LTK + EDIV + ERand + KeyLength
        assert_eq!(plan.ops.len(), 5);
    }

    #[test]
    fn ble_roundtrip_through_registry() {
        let layout = Layout::unverified_default();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        let key = layout.device_key(&adapter, &device_mac);
        let policy = verified_policy();

        let mut registry = FakeRegistry::new();
        registry.insert_key(&layout.adapter_key(&adapter));
        registry.put(&key, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&key, "IRK", RegistryValue::from_binary(vec![0x55; 16]));
        registry.put(&key, "EDIV", RegistryValue::from_dword(0x0102));
        registry.put(&key, "ERand", RegistryValue::from_binary(vec![0x44; 8]));
        registry.put(&key, "KeyLength", RegistryValue::from_dword(16));

        let devices = read_devices(&registry, &layout, &adapter, &policy).expect("可读");
        let device = devices[0].clone();

        // 写到另一份注册表再读回，密钥必须一致。
        let mut target = FakeRegistry::new();
        target.insert_key(&layout.adapter_key(&adapter));
        let plan = device_plan(&layout, &adapter, &device, &policy).expect("计划");
        let write_plan =
            crate::apply::WritePlan::new(adapter, layout.adapter_key(&adapter), vec![plan]);
        crate::apply::apply(&mut target, &write_plan).expect("写入");

        let back = read_devices(&target, &layout, &adapter, &policy).expect("回读");
        let original = device.ble.as_ref().expect("ble");
        let restored = back[0].ble.as_ref().expect("ble");
        assert_eq!(original.ltk, restored.ltk);
        assert_eq!(original.irk, restored.irk);
        assert_eq!(original.ediv, restored.ediv);
        assert_eq!(original.erand, restored.erand);
        assert_eq!(original.enc_size, restored.enc_size);
    }
}
