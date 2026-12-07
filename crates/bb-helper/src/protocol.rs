//! 特权帮助程序的请求 / 响应协议（经 stdin / stdout 管道交换，密钥不落盘）。
//!
//! 设计要点：
//! - **接口最小化**：只有 6 个操作（环境检视、读出本机密钥、写入本机密钥、回滚、结构探测、密钥指纹）；
//! - **不接受任何路径**：请求里只有 MAC、导出数据与转换策略，
//!   注册表路径与 BlueZ 目录都由特权进程按固定布局自己构造，
//!   因此调用方无法把特权进程引导到任意位置；
//! - **未知字段一律拒绝**（`deny_unknown_fields`），避免"看起来生效、实际被忽略"的策略；
//! - 响应里的差异摘要只含位置、名称与变更类型，**不含任何值**。

use bb_bluez::ConversionPolicy;
use bb_core::{Device, ExportFile, Mac};
use bb_windows::WindowsPolicy;
use serde::{Deserialize, Serialize};

/// 操作类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    /// 只读环境检视：平台、是否具备权限、适配器列表、服务状态、快速启动状态。
    Inspect,
    /// 读出本机已配对设备的密钥（用于导出）。
    ReadState,
    /// 写入本机配对密钥（`dry_run = true` 时只读预览）。
    WriteState,
    /// 从最近一次备份回滚某台设备（仅 Linux 侧有意义）。
    RestoreBackup,
    /// 导出脱敏结构（用于回填 docs/formats.md V1/V2）。
    ProbeStructure,
    /// 导出密钥指纹（用于回填 docs/formats.md V3）。
    ///
    /// 响应里**只有不可逆指纹**，不含任何密钥字节。
    ProbeKeys,
}

/// 一次请求。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperRequest {
    /// 协议版本。
    pub protocol: u32,
    /// 操作。
    pub operation: Operation,
    /// 适配器 MAC（读 / 写 / 回滚时使用；`None` 表示"本机唯一适配器"）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub adapter: Option<Mac>,
    /// 设备 MAC（仅回滚使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<Mac>,
    /// 导入数据（仅写入使用）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<ExportFile>,
    /// Linux 侧转换策略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linux_policy: Option<ConversionPolicy>,
    /// Windows 侧转换策略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub windows_policy: Option<WindowsPolicy>,
    /// 手动地址映射（文件地址 → 本机地址）。
    ///
    /// 只能由用户显式给出（docs/formats.md V8：漂移规律未经真机验证）。
    /// 特权进程收到后必须先 `validate()`，再用于定位写入目标。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<bb_core::AddressMap>,
    /// 是否只做预览（零写入）。
    #[serde(default)]
    pub dry_run: bool,
}

/// 环境检视结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inspection {
    /// 平台标识（`linux` / `windows` / `unsupported`）。
    pub platform: String,
    /// 是否具备读取系统蓝牙状态所需的权限。
    pub privileged: bool,
    /// 本机适配器列表。
    pub adapters: Vec<Mac>,
    /// bluetoothd 状态（仅 Linux）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    /// 快速启动状态（仅 Windows）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fast_start: Option<String>,
    /// 需要提示用户的注意事项（含"未经真机验证"的项）。
    pub notes: Vec<String>,
}

/// 一条差异摘要（**不含值**）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeSummary {
    /// 位置：Linux 侧是节名，Windows 侧是键路径。
    pub location: String,
    /// 名称：Linux 侧是键名，Windows 侧是值名。
    pub name: String,
    /// 变更类型：`added` / `modified` / `key_created`。
    pub kind: String,
}

/// 单台设备的写入结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceSummary {
    /// 设备 MAC。
    pub mac: Mac,
    /// 是否真的写入了系统。
    pub written: bool,
    /// 差异摘要。
    pub changes: Vec<ChangeSummary>,
    /// 本来就一致的条目数量。
    pub unchanged: usize,
    /// 注意事项。
    pub warnings: Vec<String>,
    /// 备份位置（仅 Linux 侧）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

/// 一次写入 / 预览的汇总。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteSummary {
    /// 是否为预览。
    pub dry_run: bool,
    /// 每台设备的结果。
    pub devices: Vec<DeviceSummary>,
    /// 失败时：已完成的步骤是否全部成功回滚。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rolled_back: Option<bool>,
    /// 失败时：回滚失败的步骤。
    #[serde(default)]
    pub rollback_errors: Vec<String>,
}

/// 一条指纹记录（**不含任何密钥字节**）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FingerprintSummary {
    /// 字段标签（`ltk` / `irk` / `csrk` / `erand` / `ediv` / `link_key`）。
    pub field: String,
    /// 候选解释标签（`as_is` / `reversed` / `big_endian` / `little_endian` / `swapped16`）。
    pub interpretation: String,
    /// 指纹值（16 位大写十六进制，不可逆）。
    pub value: String,
}

/// 单台设备的指纹集合（**不含任何密钥字节**）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceProbeSummary {
    /// 设备 MAC。
    pub mac: Mac,
    /// 指纹列表。
    pub fingerprints: Vec<FingerprintSummary>,
}

/// 一次响应。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelperResponse {
    /// 协议版本。
    pub protocol: u32,
    /// 是否成功。
    pub ok: bool,
    /// 失败原因（已脱敏）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// 环境检视结果。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspection: Option<Inspection>,
    /// 读出的设备（**含密钥**，仅经管道传输，不得记录到日志）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub devices: Option<Vec<Device>>,
    /// 写入 / 预览汇总。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<WriteSummary>,
    /// 脱敏结构文本。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structure: Option<String>,
    /// 密钥指纹（**只有不可逆指纹，不含任何密钥字节**）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<Vec<DeviceProbeSummary>>,
    /// 面向用户的补充信息（例如回滚所用的备份文件路径）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

impl HelperResponse {
    /// 成功响应（只有协议版本与 `ok`）。
    pub fn ok() -> Self {
        Self {
            protocol: crate::PROTOCOL_VERSION,
            ok: true,
            error: None,
            inspection: None,
            devices: None,
            summary: None,
            structure: None,
            probe: None,
            message: None,
        }
    }

    /// 失败响应。
    ///
    /// 注意：`ok` 必须显式置为 `false`——不能依赖 `..Self::ok()` 展开，
    /// 否则会继承 `ok: true`，让调用方误以为失败的操作成功了。
    pub fn failure(message: &str) -> Self {
        Self {
            protocol: crate::PROTOCOL_VERSION,
            ok: false,
            error: Some(message.to_string()),
            inspection: None,
            devices: None,
            summary: None,
            structure: None,
            probe: None,
            message: None,
        }
    }

    /// 带上写入汇总（`ok` 取决于汇总里是否记录了失败）。
    pub fn with_summary(summary: WriteSummary, error: Option<String>) -> Self {
        Self {
            protocol: crate::PROTOCOL_VERSION,
            ok: error.is_none(),
            error,
            inspection: None,
            devices: None,
            summary: Some(summary),
            structure: None,
            probe: None,
            message: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(operation: Operation) -> HelperRequest {
        HelperRequest {
            protocol: crate::PROTOCOL_VERSION,
            operation,
            adapter: None,
            device: None,
            export: None,
            linux_policy: None,
            windows_policy: None,
            mapping: None,
            dry_run: false,
        }
    }

    #[test]
    fn request_roundtrips_through_json() {
        let original = request(Operation::Inspect);
        let text = serde_json::to_string(&original).expect("序列化");
        let back: HelperRequest = serde_json::from_str(&text).expect("反序列化");
        assert_eq!(back.operation, Operation::Inspect);
        assert_eq!(back.protocol, crate::PROTOCOL_VERSION);
    }

    #[test]
    fn operation_names_are_snake_case() {
        let text = serde_json::to_string(&request(Operation::ProbeStructure)).expect("序列化");
        assert!(text.contains("probe_structure"));
    }

    #[test]
    fn unknown_fields_are_rejected() {
        let text = r#"{"protocol":1,"operation":"inspect","evil":true}"#;
        assert!(serde_json::from_str::<HelperRequest>(text).is_err());
    }

    #[test]
    fn unknown_operation_is_rejected() {
        let text = r#"{"protocol":1,"operation":"format_disk"}"#;
        assert!(serde_json::from_str::<HelperRequest>(text).is_err());
    }

    #[test]
    fn missing_optional_fields_default_to_none() {
        let text = r#"{"protocol":1,"operation":"inspect"}"#;
        let parsed: HelperRequest = serde_json::from_str(text).expect("反序列化");
        assert!(parsed.adapter.is_none());
        assert!(!parsed.dry_run);
    }

    #[test]
    fn policy_unknown_field_is_rejected() {
        // 策略里出现未知字段必须拒绝，避免"看起来设置了、实际被忽略"。
        let text = r#"{"protocol":1,"operation":"write_state","linux_policy":{"nope":1}}"#;
        assert!(serde_json::from_str::<HelperRequest>(text).is_err());
    }

    #[test]
    fn failure_response_carries_message() {
        let response = HelperResponse::failure("出错了");
        assert!(!response.ok);
        assert_eq!(response.error.as_deref(), Some("出错了"));
        assert_eq!(response.protocol, crate::PROTOCOL_VERSION);
    }

    #[test]
    fn summary_response_marks_failure() {
        let summary = WriteSummary {
            dry_run: true,
            devices: Vec::new(),
            rolled_back: None,
            rollback_errors: Vec::new(),
        };
        assert!(HelperResponse::with_summary(summary.clone(), None).ok);
        assert!(!HelperResponse::with_summary(summary, Some("失败".to_string())).ok);
    }

    #[test]
    fn change_summary_has_no_value_field() {
        let change = ChangeSummary {
            location: "LinkKey".to_string(),
            name: "Key".to_string(),
            kind: "modified".to_string(),
        };
        let text = serde_json::to_string(&change).expect("序列化");
        assert!(!text.contains("value"));
    }
}
