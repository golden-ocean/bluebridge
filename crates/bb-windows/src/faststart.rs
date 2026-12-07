//! Windows 快速启动（Fast Startup / Hiberboot）检测。
//!
//! 快速启动开启时，Windows"关机"并不真正断电，NTFS 分区可能处于休眠锁定状态，
//! Linux 侧会读不到或只能只读挂载共享分区（docs/formats.md V10）。
//! 因此环境检查必须提示用户：需要**完全关机**（或关闭快速启动）后再切换系统。
//!
//! 读取 `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Power\HiberbootEnabled`
//! 不需要管理员权限。本模块只读，不做任何修改。

use crate::registry::RegistryReader;

/// 电源设置键路径。
pub const POWER_KEY: &str = "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Power";

/// 快速启动开关值名。
pub const HIBERBOOT_VALUE: &str = "HiberbootEnabled";

/// 快速启动状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastStart {
    /// 已开启（`HiberbootEnabled = 1`）。
    Enabled,
    /// 已关闭（`HiberbootEnabled = 0`）。
    Disabled,
    /// 无法判定（值缺失、类型不符或读取失败）。
    Unknown,
}

impl FastStart {
    /// 是否确认开启。
    pub fn is_enabled(self) -> bool {
        self == Self::Enabled
    }
}

/// 检测快速启动状态。
///
/// 任何读取失败都返回 [`FastStart::Unknown`]：环境检查只给警告与指引，不直接报错。
pub fn fast_start_status<R: RegistryReader>(registry: &R) -> FastStart {
    match registry.read_value(POWER_KEY, HIBERBOOT_VALUE) {
        Ok(Some(value)) => match value.dword() {
            Some(1) => FastStart::Enabled,
            Some(0) => FastStart::Disabled,
            _ => FastStart::Unknown,
        },
        _ => FastStart::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeRegistry;
    use crate::registry::RegistryValue;

    #[test]
    fn enabled_and_disabled_are_detected() {
        let mut registry = FakeRegistry::new();
        registry.put(POWER_KEY, HIBERBOOT_VALUE, RegistryValue::from_dword(1));
        assert_eq!(fast_start_status(&registry), FastStart::Enabled);
        assert!(fast_start_status(&registry).is_enabled());

        registry.put(POWER_KEY, HIBERBOOT_VALUE, RegistryValue::from_dword(0));
        assert_eq!(fast_start_status(&registry), FastStart::Disabled);
    }

    #[test]
    fn missing_key_or_value_is_unknown() {
        let registry = FakeRegistry::new();
        assert_eq!(fast_start_status(&registry), FastStart::Unknown);

        let mut registry = FakeRegistry::new();
        registry.insert_key(POWER_KEY);
        assert_eq!(fast_start_status(&registry), FastStart::Unknown);
    }

    #[test]
    fn unexpected_type_or_value_is_unknown() {
        let mut registry = FakeRegistry::new();
        registry.put(POWER_KEY, HIBERBOOT_VALUE, RegistryValue::from_sz("1"));
        assert_eq!(fast_start_status(&registry), FastStart::Unknown);

        registry.put(POWER_KEY, HIBERBOOT_VALUE, RegistryValue::from_dword(2));
        assert_eq!(fast_start_status(&registry), FastStart::Unknown);
    }
}
