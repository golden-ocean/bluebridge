//! Windows 侧密钥指纹探测：读注册表的**原始值**，为每种候选解释算一个不可逆指纹。
//!
//! 与 [`crate::probe`] 的区别：
//! - [`crate::probe`] 导出的是**结构**（键路径、值名、类型、长度），用于回填 V1 / V2，
//!   完全不读值内容；
//! - 本模块读**值**，但只输出**不可逆指纹**，用于回填 V3（字节序）。
//!
//! 用途（docs/formats.md V3）：ERand / EDIV / IRK / CSRK 的字节序因设备而异。
//! 在 Windows 与 Linux 上各跑一次探测，把两侧的指纹列表贴在一起比对，
//! 哪一对相等就说明该设备需要哪种策略。
//!
//! 安全要点（AGENTS.md 硬规则 1）：
//! - **只输出指纹，绝不输出密钥**：`bb_core::probe` 的指纹是
//!   `SHA-256(域前缀 || 字段 || 字节)` 的前 8 字节，不可逆；
//! - 指纹仍应视为敏感信息：它足以让持有候选密钥的人确认密钥是否相同，
//!   因此只用于用户自己在两台机器之间比对，不要贴到公开 issue；
//! - 本模块**不做任何策略判断**：`ERand` 无论是 `REG_BINARY(8)` 还是 `REG_QWORD`，
//!   都把两种字节序的候选指纹都算出来，正是为了让用户能决定策略；
//! - 只用 [`RegistryReader`]，在类型层面不可能写注册表。

use bb_core::Mac;
use bb_core::probe::{Field, Fingerprint, candidates_reversible, candidates_u16, candidates_u64};

use crate::error::{Error, Result};
use crate::layout::{ClassicStorage, Layout};
use crate::registry::{RegistryReader, RegistryValue, ValueKind, join_key};

/// 单台设备的指纹集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProbe {
    /// 设备 MAC（来自键名）。
    pub mac: Mac,
    /// 指纹列表（**不含任何密钥字节**）。
    pub fingerprints: Vec<Fingerprint>,
}

/// 把值转成字节序列；类型不符时只报类型，不回显内容。
fn value_bytes(value: &RegistryValue, path: &str, name: &str) -> Result<Vec<u8>> {
    value
        .binary()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| Error::ValueType {
            path: path.to_string(),
            name: name.to_string(),
            expected: "REG_BINARY",
            actual: value.kind().label(),
        })
}

/// 对某个适配器下的全部设备产出候选指纹。
///
/// 覆盖的字段与候选解释：
/// - 经典 LinkKey：`as_is` / `reversed`；
/// - `LTK` / `IRK` / `CSRK`（`REG_BINARY(16)`）：`as_is` / `reversed`；
/// - `ERand`：`REG_BINARY(8)` 给 `as_is` / `reversed`，
///   `REG_QWORD` 给 `big_endian` / `little_endian`；
/// - `EDIV`（`REG_DWORD`）：`as_is` / `swapped16`。
///
/// **不需要 `WindowsPolicy`**：本函数把所有候选都算出来。
pub fn probe_devices<R: RegistryReader>(
    registry: &R,
    layout: &Layout,
    adapter: &Mac,
) -> Result<Vec<DeviceProbe>> {
    let adapter_key = layout.adapter_key(adapter);
    if !registry.key_exists(&adapter_key)? {
        return Err(Error::LayoutMismatch {
            path: adapter_key,
            reason: "适配器键不存在",
        });
    }

    let names = &layout.ble_values;
    let mut probes: Vec<DeviceProbe> = Vec::new();

    // 经典：值形式（适配器键下以设备 MAC 命名的 REG_BINARY）。
    if layout.classic_storage == ClassicStorage::ValueNamedByMac {
        for (name, value) in registry.list_values(&adapter_key)? {
            let Ok(mac) = Mac::parse(&name) else {
                continue;
            };
            let bytes = value_bytes(&value, &adapter_key, &name)?;
            probes.push(DeviceProbe {
                mac,
                fingerprints: candidates_reversible(Field::LinkKey, &bytes),
            });
        }
    }

    // 子键：BLE 或经典子键形式。
    let mut subkeys = registry.list_subkeys(&adapter_key)?;
    subkeys.sort();
    for subkey in subkeys {
        let Ok(mac) = Mac::parse(&subkey) else {
            continue;
        };
        let path = join_key(&adapter_key, &subkey);
        let mut fingerprints = Vec::new();

        if layout.classic_storage == ClassicStorage::SubkeyWithValue
            && let Some(value) = registry.read_value(&path, &layout.classic_value_name)?
        {
            let bytes = value_bytes(&value, &path, &layout.classic_value_name)?;
            fingerprints.extend(candidates_reversible(Field::LinkKey, &bytes));
        }

        for (value_name, field) in [
            (&names.ltk, Field::Ltk),
            (&names.irk, Field::Irk),
            (&names.csrk, Field::Csrk),
        ] {
            if let Some(value) = registry.read_value(&path, value_name)? {
                let bytes = value_bytes(&value, &path, value_name)?;
                fingerprints.extend(candidates_reversible(field, &bytes));
            }
        }

        // ERand：类型决定候选集合。
        if let Some(value) = registry.read_value(&path, &names.erand)? {
            match value.kind() {
                ValueKind::Binary => {
                    let bytes = value_bytes(&value, &path, &names.erand)?;
                    fingerprints.extend(candidates_reversible(Field::Erand, &bytes));
                }
                ValueKind::Qword => {
                    let raw = value.qword().unwrap_or_default();
                    fingerprints.extend(candidates_u64(Field::Erand, raw));
                }
                other => {
                    return Err(Error::ValueType {
                        path: path.clone(),
                        name: names.erand.clone(),
                        expected: "REG_BINARY(8) 或 REG_QWORD",
                        actual: other.label(),
                    });
                }
            }
        }

        // EDIV：REG_DWORD，取低 16 位。
        if let Some(value) = registry.read_value(&path, &names.ediv)? {
            let raw = value.dword().ok_or_else(|| Error::ValueType {
                path: path.clone(),
                name: names.ediv.clone(),
                expected: "REG_DWORD",
                actual: value.kind().label(),
            })?;
            let narrowed = u16::try_from(raw).map_err(|_| Error::OutOfRange {
                field: "EDIV",
                value: raw.to_string(),
            })?;
            fingerprints.extend(candidates_u16(Field::Ediv, narrowed));
        }

        if !fingerprints.is_empty() {
            probes.push(DeviceProbe { mac, fingerprints });
        }
    }

    probes.sort_by_key(|probe| probe.mac);
    Ok(probes)
}

/// 把探测结果渲染成可粘贴的文本。
///
/// 输出只含 MAC、字段名、候选解释与指纹，**不含任何密钥**。
pub fn render_probe(probes: &[DeviceProbe]) -> String {
    let mut out = String::new();
    out.push_str("# BlueBridge 密钥指纹（Windows / 注册表侧）\n");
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
    use crate::fake::FakeRegistry;
    use bb_core::probe::Interpretation;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    fn adapter_key() -> String {
        Layout::unverified_default().adapter_key(&mac("AA:BB:CC:DD:EE:FF"))
    }

    fn ble_registry() -> FakeRegistry {
        let mut registry = FakeRegistry::new();
        let key = adapter_key();
        registry.insert_key(&key);
        let device = join_key(&key, "112233445566");
        registry.insert_key(&device);
        registry.put(&device, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&device, "IRK", RegistryValue::from_binary(vec![0x44; 16]));
        registry.put(&device, "ERand", RegistryValue::from_binary(vec![0x55; 8]));
        registry.put(&device, "EDIV", RegistryValue::from_dword(0x1234));
        registry.put(&device, "KeyLength", RegistryValue::from_dword(16));
        registry
    }

    #[test]
    fn probe_needs_no_policy() {
        // 关键性质：探测不依赖 WindowsPolicy（策略正是它要帮忙确定的东西）。
        let registry = ble_registry();
        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        assert_eq!(probes.len(), 1);
        assert!(!probes[0].fingerprints.is_empty());
    }

    #[test]
    fn probe_covers_ble_fields() {
        let registry = ble_registry();
        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        let fields: Vec<Field> = probes[0].fingerprints.iter().map(|f| f.field).collect();
        assert!(fields.contains(&Field::Ltk));
        assert!(fields.contains(&Field::Irk));
        assert!(fields.contains(&Field::Erand));
        assert!(fields.contains(&Field::Ediv));
    }

    #[test]
    fn binary_erand_gets_reversible_candidates() {
        let registry = ble_registry();
        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        let erand: Vec<&Fingerprint> = probes[0]
            .fingerprints
            .iter()
            .filter(|f| f.field == Field::Erand)
            .collect();
        assert_eq!(erand.len(), 2);
        assert_eq!(erand[0].interpretation, Interpretation::AsIs);
        assert_eq!(erand[1].interpretation, Interpretation::Reversed);
    }

    #[test]
    fn qword_erand_gets_endianness_candidates() {
        let mut registry = FakeRegistry::new();
        let key = adapter_key();
        registry.insert_key(&key);
        let device = join_key(&key, "112233445566");
        registry.insert_key(&device);
        registry.put(&device, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(
            &device,
            "ERand",
            RegistryValue::from_qword(0x0102_0304_0506_0708),
        );

        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        let erand: Vec<&Fingerprint> = probes[0]
            .fingerprints
            .iter()
            .filter(|f| f.field == Field::Erand)
            .collect();
        assert_eq!(erand.len(), 2);
        assert_eq!(erand[0].interpretation, Interpretation::BigEndian);
        assert_eq!(erand[1].interpretation, Interpretation::LittleEndian);
    }

    #[test]
    fn classic_value_is_probed() {
        let mut registry = FakeRegistry::new();
        let key = adapter_key();
        registry.insert_key(&key);
        registry.put(
            &key,
            "112233445566",
            RegistryValue::from_binary(vec![0x66; 16]),
        );

        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        assert_eq!(probes.len(), 1);
        assert!(
            probes[0]
                .fingerprints
                .iter()
                .all(|f| f.field == Field::LinkKey)
        );
    }

    #[test]
    fn probe_output_never_contains_keys() {
        let registry = ble_registry();
        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        let text = render_probe(&probes);
        // 原始字节的十六进制串不得出现。
        assert!(!text.contains("3333333333333333"));
        assert!(!text.contains("4444444444444444"));
        assert!(!text.contains("5555555555555555"));
        // EDIV 的原始数值也不得出现。
        assert!(!text.contains("4660"));
        assert!(!text.contains("1234"));
        // 但必须含 MAC 与字段名。
        assert!(text.contains("11:22:33:44:55:66"));
        assert!(text.contains("ltk"));
    }

    #[test]
    fn render_includes_all_fingerprints() {
        let registry = ble_registry();
        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        let text = render_probe(&probes);
        for print in &probes[0].fingerprints {
            assert!(text.contains(&print.value), "渲染必须包含 {}", print.value);
        }
    }

    #[test]
    fn missing_adapter_key_is_reported() {
        let registry = FakeRegistry::new();
        let layout = Layout::unverified_default();
        let error =
            probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect_err("必须失败");
        assert!(matches!(error, Error::LayoutMismatch { .. }));
    }

    #[test]
    fn probe_is_deterministic() {
        let registry = ble_registry();
        let layout = Layout::unverified_default();
        let a = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        let b = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        assert_eq!(a, b);
    }

    #[test]
    fn probe_never_writes() {
        // probe 只用 RegistryReader；额外断言它没有产生任何写操作日志。
        let registry = ble_registry();
        let before = registry.writes().len();
        let layout = Layout::unverified_default();
        probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        assert_eq!(registry.writes().len(), before, "probe 必须零写入");
    }

    #[test]
    fn ediv_out_of_range_is_rejected() {
        let mut registry = FakeRegistry::new();
        let key = adapter_key();
        registry.insert_key(&key);
        let device = join_key(&key, "112233445566");
        registry.insert_key(&device);
        registry.put(&device, "LTK", RegistryValue::from_binary(vec![0x33; 16]));
        registry.put(&device, "EDIV", RegistryValue::from_dword(0x1_0000));

        let layout = Layout::unverified_default();
        let error =
            probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect_err("必须失败");
        assert!(matches!(error, Error::OutOfRange { .. }));
    }

    #[test]
    fn subkey_without_any_key_is_skipped() {
        let mut registry = FakeRegistry::new();
        let key = adapter_key();
        registry.insert_key(&key);
        let device = join_key(&key, "112233445566");
        registry.insert_key(&device);
        // 只有 KeyLength，没有任何密钥值。
        registry.put(&device, "KeyLength", RegistryValue::from_dword(16));

        let layout = Layout::unverified_default();
        let probes = probe_devices(&registry, &layout, &mac("AA:BB:CC:DD:EE:FF")).expect("探测");
        assert!(probes.is_empty(), "没有密钥的子键不应产生指纹");
    }
}
