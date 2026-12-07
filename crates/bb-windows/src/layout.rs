//! Windows 侧注册表布局。
//!
//! ⚠️ **本模块的每一项都是待真机验证的假设**（docs/formats.md V1/V2/V9）：
//! 公开资料对键路径、键名格式、经典设备是"值"还是"子键"、BLE 值名清单的描述
//! 来源单一且互相冲突。因此：
//! - 布局做成可配置结构，默认值来自 `docs/formats.md` 3.1；
//! - [`Layout::unverified_fields`] 列出所有未验证项，GUI 必须原样提示；
//! - 读取时按"实际存在什么就读什么"处理，遇到与布局不符的结构返回
//!   [`crate::error::Error::LayoutMismatch`]，并引导用户用
//!   [`crate::probe`] 导出脱敏结构回填文档。

use bb_core::Mac;

use crate::registry::join_key;

/// BTHPORT 密钥根键（⚠️ V1）。
pub const DEFAULT_KEYS_ROOT: &str =
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Keys";

/// BTHPORT 设备信息根键（⚠️ V9，设备名来源，默认不启用）。
pub const DEFAULT_DEVICES_ROOT: &str =
    "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Devices";

/// 键名（适配器 / 设备）的格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyNameStyle {
    /// 12 位无分隔符十六进制，例如 `AABBCCDDEEFF`。
    Hex12,
    /// 大写冒号分隔，例如 `AA:BB:CC:DD:EE:FF`。
    ColonUpper,
}

impl KeyNameStyle {
    /// 按本风格渲染 MAC。键名**只**能由 MAC 构造。
    pub fn render(self, mac: &Mac) -> String {
        match self {
            Self::Hex12 => mac.to_hex12(),
            Self::ColonUpper => mac.to_colon_upper(),
        }
    }
}

/// 经典蓝牙密钥的存储形态（⚠️ V1）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicStorage {
    /// 适配器键下以设备 MAC 命名的 `REG_BINARY` 值。
    ValueNamedByMac,
    /// 以设备 MAC 命名的子键，密钥是子键里的一个值。
    SubkeyWithValue,
}

/// BLE 子键内的值名（⚠️ V2：名称与类型都待验证）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BleValueNames {
    /// Long Term Key。
    pub ltk: String,
    /// Identity Resolving Key。
    pub irk: String,
    /// Connection Signature Resolving Key。
    pub csrk: String,
    /// ERand（类型可能是 `REG_BINARY(8)` 或 `REG_QWORD`）。
    pub erand: String,
    /// EDIV。
    pub ediv: String,
    /// 加密长度。
    pub key_length: String,
    /// 真实身份地址（⚠️ V8，单一来源；仅记录，不做自动映射）。
    pub address: Option<String>,
}

impl Default for BleValueNames {
    fn default() -> Self {
        Self {
            ltk: "LTK".to_string(),
            irk: "IRK".to_string(),
            csrk: "CSRK".to_string(),
            erand: "ERand".to_string(),
            ediv: "EDIV".to_string(),
            key_length: "KeyLength".to_string(),
            address: Some("Address".to_string()),
        }
    }
}

/// 注册表布局。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Layout {
    /// 密钥根键。
    pub keys_root: String,
    /// 适配器与设备键名格式。
    pub adapter_key_style: KeyNameStyle,
    /// 经典密钥存储形态。
    pub classic_storage: ClassicStorage,
    /// `SubkeyWithValue` 形态下经典密钥的值名（⚠️ V1）。
    pub classic_value_name: String,
    /// BLE 子键内的值名。
    pub ble_values: BleValueNames,
    /// 设备信息根键；`None` 表示不读取设备名。
    pub devices_root: Option<String>,
    /// 设备名所在的值名；`None` 表示不读取设备名。
    pub device_name_value: Option<String>,
}

impl Default for Layout {
    fn default() -> Self {
        Self::unverified_default()
    }
}

impl Layout {
    /// 依据 `docs/formats.md` 3.1 的默认布局（**全部未经真机验证**）。
    pub fn unverified_default() -> Self {
        Self {
            keys_root: DEFAULT_KEYS_ROOT.to_string(),
            adapter_key_style: KeyNameStyle::Hex12,
            classic_storage: ClassicStorage::ValueNamedByMac,
            classic_value_name: "LinkKey".to_string(),
            ble_values: BleValueNames::default(),
            devices_root: None,
            device_name_value: None,
        }
    }

    /// 当前布局中所有未经真机验证的项（GUI 必须提示"未经真机验证"）。
    pub fn unverified_fields(&self) -> Vec<&'static str> {
        vec![
            "keys_root（V1：键路径与 ControlSet 差异）",
            "adapter_key_style（V1：适配器与设备键名格式）",
            "classic_storage（V1：经典设备是值还是子键）",
            "classic_value_name（V1：子键形态下的值名）",
            "ble_values.*（V2：BLE 值名清单与类型）",
            "devices_root / device_name_value（V9：设备名来源，默认关闭）",
        ]
    }

    /// 适配器键路径。
    pub fn adapter_key(&self, adapter: &Mac) -> String {
        join_key(&self.keys_root, &self.adapter_key_style.render(adapter))
    }

    /// 设备键名（适配器键下的子键名 / 经典值名）。
    pub fn device_key_name(&self, device: &Mac) -> String {
        self.adapter_key_style.render(device)
    }

    /// 设备子键路径。
    pub fn device_key(&self, adapter: &Mac, device: &Mac) -> String {
        join_key(&self.adapter_key(adapter), &self.device_key_name(device))
    }

    /// 设备信息键路径（仅在启用设备名读取时有意义）。
    pub fn device_info_key(&self, device: &Mac) -> Option<String> {
        self.devices_root
            .as_ref()
            .map(|root| join_key(root, &self.device_key_name(device)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    #[test]
    fn default_layout_matches_documented_assumptions() {
        let layout = Layout::unverified_default();
        assert_eq!(layout.keys_root, DEFAULT_KEYS_ROOT);
        assert_eq!(layout.classic_storage, ClassicStorage::ValueNamedByMac);
        assert_eq!(layout.ble_values.ltk, "LTK");
        assert!(layout.devices_root.is_none(), "设备名默认不读取");
    }

    #[test]
    fn key_paths_come_from_mac_only() {
        let layout = Layout::unverified_default();
        let adapter = mac("aa:bb:cc:dd:ee:ff");
        let device = mac("11:22:33:44:55:66");
        assert_eq!(
            layout.adapter_key(&adapter),
            "HKLM\\SYSTEM\\CurrentControlSet\\Services\\BTHPORT\\Parameters\\Keys\\AABBCCDDEEFF"
        );
        assert_eq!(layout.device_key_name(&device), "112233445566");
        assert!(
            layout
                .device_key(&adapter, &device)
                .ends_with("\\112233445566")
        );
    }

    #[test]
    fn colon_style_is_supported() {
        let mut layout = Layout::unverified_default();
        layout.adapter_key_style = KeyNameStyle::ColonUpper;
        assert_eq!(
            layout.device_key_name(&mac("11:22:33:44:55:66")),
            "11:22:33:44:55:66"
        );
    }

    #[test]
    fn unverified_fields_are_listed() {
        let fields = Layout::unverified_default().unverified_fields();
        assert!(fields.iter().any(|field| field.contains("V1")));
        assert!(fields.iter().any(|field| field.contains("V2")));
        assert!(fields.iter().any(|field| field.contains("V9")));
    }

    #[test]
    fn device_info_key_is_none_by_default() {
        let layout = Layout::unverified_default();
        assert!(layout.device_info_key(&mac("11:22:33:44:55:66")).is_none());
    }
}
