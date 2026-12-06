//! bb-windows：Windows 侧蓝牙配对注册表的读写。
//!
//! 职责边界：
//! - 定义与平台无关的 `RegistryReader` / `RegistryWriter` 抽象（M4），
//!   并提供 `FakeRegistry` 内存实现，使跨平台逻辑可在任意平台测试；
//! - 真实实现仅在 `cfg(windows)` 下编译，读取并转换注册表中的配对密钥；
//! - 写入只由提权后的帮助进程（bb-helper）执行，本 crate 不做离线 hive 改写。
//!
//! 当前阶段：M1 骨架；M4 实现 trait、FakeRegistry 与真实读写。
//!
//! 待真机验证（docs/formats.md V1/V2/V4）：BTHPORT 键结构、BLE 值清单与类型、
//! 以 SYSTEM 权限读写的最稳妥方式。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

// 平台隔离：真实实现只在 Windows 编译；其余平台提供空实现以便整体编译与测试。
#[cfg(windows)]
mod platform {
    /// 当前平台的实现标识。
    pub const PLATFORM: &str = "windows";
}

#[cfg(not(windows))]
mod platform {
    /// 当前平台的实现标识（非 Windows 上没有真实注册表实现）。
    pub const PLATFORM: &str = "unsupported";
}

pub use platform::PLATFORM;

/// 本 crate 在当前平台是否有真实注册表实现。
pub fn is_supported() -> bool {
    cfg!(windows)
}

#[cfg(test)]
mod tests {
    use super::{PLATFORM, is_supported};

    #[test]
    fn support_flag_matches_target() {
        // 占位测试：非 Windows 平台必须仍可编译并通过测试。
        assert_eq!(is_supported(), cfg!(windows));
    }

    #[test]
    fn platform_label_matches_target() {
        let expected = if cfg!(windows) {
            "windows"
        } else {
            "unsupported"
        };
        assert_eq!(PLATFORM, expected);
    }
}
