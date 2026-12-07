//! bluetoothd 状态探测（**只读**）。
//!
//! 待真机验证（docs/formats.md V5）：写入 `info` 前后是否必须停止 bluetoothd、
//! bluetoothd 退出时是否会重写 `info`。
//!
//! 因此本模块**只提供状态探测**，不提供停止 / 启动服务的能力：
//! 服务启停是特权操作，属于 M5 的 `bb-helper`，并且在 V5 得出结论前不应实现。

/// bluetoothd 的运行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceStatus {
    /// 正在运行。
    Running,
    /// 已停止。
    Stopped,
    /// 无法判定（例如 `systemctl` 不可用）。
    Unknown,
    /// 当前平台不适用（非 Linux）。
    NotApplicable,
}

/// 探测 bluetoothd 是否在运行（只读，不产生任何副作用）。
#[cfg(target_os = "linux")]
pub fn bluetoothd_status() -> ServiceStatus {
    use std::process::Command;

    match Command::new("systemctl")
        .args(["is-active", "--quiet", "bluetooth"])
        .status()
    {
        Ok(status) if status.success() => ServiceStatus::Running,
        Ok(_) => ServiceStatus::Stopped,
        Err(_) => ServiceStatus::Unknown,
    }
}

/// 非 Linux 平台不适用。
#[cfg(not(target_os = "linux"))]
pub fn bluetoothd_status() -> ServiceStatus {
    ServiceStatus::NotApplicable
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_is_platform_appropriate() {
        let status = bluetoothd_status();
        if cfg!(target_os = "linux") {
            // Linux 上可能是任意状态，但不应是"不适用"。
            assert_ne!(status, ServiceStatus::NotApplicable);
        } else {
            assert_eq!(status, ServiceStatus::NotApplicable);
        }
    }
}
