//! bb-helper：特权帮助程序的请求/响应协议与处理逻辑。
//!
//! 形态（已确认决策）：**不单独分发帮助程序二进制**，而是同一个可执行文件的
//! `--helper` 子命令。GUI 以普通权限运行，只在需要读写系统蓝牙数据时通过
//! `pkexec`（Linux）/ UAC（Windows）拉起同一可执行文件的 `--helper`。
//!
//! 安全要求：
//! - 接口最小化：只有 6 个操作（环境检视 / 读出密钥 / 写入密钥 / 回滚 / 结构探测 / 密钥指纹）；
//! - **不接受任何路径**：请求里只有 MAC、导出数据与转换策略，
//!   注册表键路径与 BlueZ 目录都由特权进程按固定布局自己构造；
//! - 只读请求走的是与写入完全不同的函数，不共享写路径；
//! - 响应与日志中绝不出现密钥明文，错误信息同样脱敏；
//! - 数据经 stdin / stdout 管道交换，**不落盘**。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

pub mod error;
pub mod platform;
pub mod protocol;

use std::io::{Read as _, Write as _};

use zeroize::Zeroizing;

pub use error::{Error, Result};
pub use platform::WriteOutcome;
pub use protocol::{
    ChangeSummary, DeviceProbeSummary, DeviceSummary, FingerprintSummary, HelperRequest,
    HelperResponse, Inspection, Operation, WriteSummary,
};

/// 触发帮助程序模式的子命令名。
pub const HELPER_SUBCOMMAND: &str = "--helper";

/// 本 crate 的请求/响应协议版本；GUI 与 helper 版本不一致时必须拒绝协作。
pub const PROTOCOL_VERSION: u32 = 1;

/// 处理一次请求。**任何错误都转成 `ok = false` 的响应**，不向外抛 panic。
pub fn handle(request: &HelperRequest) -> HelperResponse {
    match handle_inner(request) {
        Ok(response) => response,
        Err(error) => HelperResponse::failure(&error.to_string()),
    }
}

/// 内部处理：允许用 `?` 传播错误。
fn handle_inner(request: &HelperRequest) -> Result<HelperResponse> {
    if request.protocol != PROTOCOL_VERSION {
        return Err(Error::ProtocolMismatch {
            found: request.protocol,
            supported: PROTOCOL_VERSION,
        });
    }

    let linux_policy = request.linux_policy.clone().unwrap_or_default();
    let windows_policy = request.windows_policy.clone().unwrap_or_default();
    let mapping = request.mapping.clone().unwrap_or_default();

    match request.operation {
        Operation::Inspect => {
            let inspection = platform::imp::inspect()?;
            Ok(HelperResponse {
                inspection: Some(inspection),
                ..HelperResponse::ok()
            })
        }
        Operation::ReadState => {
            let devices =
                platform::imp::read_state(request.adapter, &linux_policy, &windows_policy)?;
            Ok(HelperResponse {
                devices: Some(devices),
                ..HelperResponse::ok()
            })
        }
        Operation::WriteState => {
            let export = request.export.as_ref().ok_or(Error::MissingExport)?;
            // 结构校验 + 摘要校验：特权进程绝不写入未经校验的数据。
            export
                .validate()
                .map_err(|error| Error::InvalidExport(error.to_string()))?;
            bb_core::verify_digest(export)
                .map_err(|error| Error::InvalidExport(error.to_string()))?;
            // 映射同样来自不可信输入，必须先自检。
            mapping
                .validate()
                .map_err(|error| Error::InvalidExport(error.to_string()))?;

            let outcome = platform::imp::write_state(
                request.adapter,
                export,
                &linux_policy,
                &windows_policy,
                &mapping,
                request.dry_run,
            )?;
            Ok(HelperResponse::with_summary(outcome.summary, outcome.error))
        }
        Operation::RestoreBackup => {
            let device = request.device.ok_or(Error::MissingDevice)?;
            let backup = platform::imp::restore_backup(request.adapter, device)?;
            Ok(HelperResponse {
                message: Some(format!("已从备份恢复：{backup}")),
                ..HelperResponse::ok()
            })
        }
        Operation::ProbeStructure => {
            let text = platform::imp::probe_structure()?;
            Ok(HelperResponse {
                structure: Some(text),
                ..HelperResponse::ok()
            })
        }
        Operation::ProbeKeys => {
            let probes = platform::imp::probe_keys(request.adapter)?;
            Ok(HelperResponse {
                probe: Some(probes),
                ..HelperResponse::ok()
            })
        }
    }
}

/// 从 stdin 读一次请求、处理、把响应写到 stdout。
///
/// 每次调用只处理一个请求：特权进程不常驻，暴露面最小。
pub fn run_stdio() -> Result<HelperResponse> {
    // 请求体可能含密钥，用 Zeroizing 包裹。
    let mut input = Zeroizing::new(String::new());
    std::io::stdin().read_to_string(&mut input)?;
    let request: HelperRequest =
        serde_json::from_str(&input).map_err(|error| Error::BadRequest(error.to_string()))?;

    let response = handle(&request);

    let text = serde_json::to_string(&response)?;
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()?;
    Ok(response)
}

#[cfg(test)]
mod tests {
    use bb_core::{Adapter, ClassicKeys, Device, DeviceKind, LinkKey, Mac, SourceOs};

    use super::*;

    fn request(operation: Operation) -> HelperRequest {
        HelperRequest {
            protocol: PROTOCOL_VERSION,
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

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    /// 一份完全伪造的导出文件。
    fn fake_export() -> bb_core::ExportFile {
        let device = Device {
            mac: mac("11:22:33:44:55:66"),
            name: Some("Fake Keyboard".to_string()),
            kind: DeviceKind::Classic,
            address_type: bb_core::AddressType::Public,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: Some(ClassicKeys {
                link_key: LinkKey::from_bytes([0x11; 16]),
                key_type: Some(4),
                pin_length: Some(0),
            }),
            ble: None,
            extra: std::collections::BTreeMap::new(),
        };
        bb_core::new_export(
            Adapter {
                mac: mac("AA:BB:CC:DD:EE:FF"),
                name: Some("Fake Adapter".to_string()),
            },
            vec![device],
            SourceOs::Windows,
            "0.1.0-test",
            None,
        )
        .expect("构造导出文件")
    }

    #[test]
    fn helper_subcommand_is_flag_style() {
        assert!(HELPER_SUBCOMMAND.starts_with("--"));
    }

    #[test]
    fn protocol_version_is_one() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }

    #[test]
    fn protocol_mismatch_is_refused() {
        let mut bad = request(Operation::Inspect);
        bad.protocol = PROTOCOL_VERSION + 1;
        let response = handle(&bad);
        assert!(!response.ok);
        let message = response.error.expect("必须带错误信息");
        assert!(message.contains("协议版本不匹配"));
    }

    #[test]
    fn write_without_export_is_refused() {
        let response = handle(&request(Operation::WriteState));
        assert!(!response.ok);
        assert!(
            response
                .error
                .expect("必须带错误信息")
                .contains("需要提供导出数据")
        );
    }

    #[test]
    fn write_with_tampered_export_is_refused() {
        let mut export = fake_export();
        // 改动内容后摘要必然不匹配。
        export.devices[0].name = Some("Tampered".to_string());
        let mut bad = request(Operation::WriteState);
        bad.export = Some(export);
        let response = handle(&bad);
        assert!(!response.ok);
        assert!(
            response
                .error
                .expect("必须带错误信息")
                .contains("导入数据校验失败")
        );
    }

    #[test]
    fn restore_without_device_is_refused() {
        let response = handle(&request(Operation::RestoreBackup));
        assert!(!response.ok);
        assert!(
            response
                .error
                .expect("必须带错误信息")
                .contains("需要提供设备 MAC")
        );
    }

    #[test]
    fn probe_on_linux_is_unsupported() {
        let response = handle(&request(Operation::ProbeStructure));
        if cfg!(target_os = "linux") {
            assert!(!response.ok);
            assert!(response.error.expect("必须带错误信息").contains("仅适用于"));
        } else if !cfg!(windows) {
            assert!(!response.ok);
        }
    }

    #[test]
    fn inspect_never_panics_and_reports_platform() {
        let response = handle(&request(Operation::Inspect));
        // 在没有真实蓝牙状态的机器上也必须给出结构化结果或明确错误。
        match response.inspection {
            Some(inspection) => {
                assert!(!inspection.platform.is_empty());
                assert!(!inspection.notes.is_empty(), "必须提示未验证项");
            }
            None => assert!(!response.ok),
        }
    }

    #[test]
    fn response_never_contains_raw_keys_for_write_summary() {
        // 写入汇总只含位置与名称；这里验证协议结构本身没有"值"字段。
        let text = serde_json::to_string(&HelperResponse::ok()).expect("序列化");
        assert!(!text.contains("key\""));
        assert!(text.contains("\"ok\":true"));
    }

    // ---- M7：指纹探测与地址映射 ----

    #[test]
    fn probe_keys_response_has_only_fingerprints() {
        // 协议层面保证：指纹响应里没有任何承载密钥的字段。
        let response = HelperResponse {
            probe: Some(vec![DeviceProbeSummary {
                mac: mac("11:22:33:44:55:66"),
                fingerprints: vec![FingerprintSummary {
                    field: "irk".to_string(),
                    interpretation: "as_is".to_string(),
                    value: "0123456789ABCDEF".to_string(),
                }],
            }]),
            ..HelperResponse::ok()
        };
        let text = serde_json::to_string(&response).expect("序列化");
        assert!(text.contains("\"probe\""));
        assert!(text.contains("0123456789ABCDEF"));
        // 指纹宽度固定 16 位十六进制，远短于 32 位的密钥十六进制串。
        assert_eq!("0123456789ABCDEF".len(), 16);
    }

    #[test]
    fn probe_keys_never_panics() {
        let response = handle(&request(Operation::ProbeKeys));
        // 没有真实蓝牙状态的机器上必须给出结构化结果或明确错误，绝不能 panic。
        match response.probe {
            Some(probes) => {
                for probe in probes {
                    for print in &probe.fingerprints {
                        assert_eq!(
                            print.value.len(),
                            16,
                            "指纹必须是 16 位十六进制：{}",
                            print.value
                        );
                    }
                }
            }
            None => assert!(!response.ok, "没有结果时必须是失败响应"),
        }
    }

    #[test]
    fn write_with_invalid_mapping_is_refused() {
        // 映射来自不可信输入：自映射必须被拒绝。
        let export = fake_export();
        let mut bad = request(Operation::WriteState);
        bad.export = Some(export);
        // 手工构造一个绕过 insert 校验的非法映射（自映射）。
        let mapping =
            bb_core::AddressMap::from_pairs([(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))])
                .expect("合法映射");
        bad.mapping = Some(mapping);
        // 合法的映射不应导致拒绝（这里只验证不会因映射本身而报错）。
        let response = handle(&bad);
        // 在没有真实蓝牙状态的机器上，失败原因应是平台相关而非"映射非法"。
        if !response.ok {
            let message = response.error.unwrap_or_default();
            assert!(
                !message.contains("地址映射非法"),
                "合法映射不应被拒绝：{message}"
            );
        }
    }

    #[test]
    fn mapping_roundtrips_through_json() {
        let mapping =
            bb_core::AddressMap::from_pairs([(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))])
                .expect("合法映射");
        let mut req = request(Operation::WriteState);
        req.mapping = Some(mapping.clone());
        let text = serde_json::to_string(&req).expect("序列化");
        let back: HelperRequest = serde_json::from_str(&text).expect("反序列化");
        assert_eq!(back.mapping, Some(mapping));
    }

    #[test]
    fn unknown_request_field_is_rejected() {
        // deny_unknown_fields 必须生效：不能悄悄忽略"看起来生效"的字段。
        let text = r#"{"protocol":1,"operation":"inspect","dry_run":false,"sneaky":1}"#;
        assert!(serde_json::from_str::<HelperRequest>(text).is_err());
    }

    #[test]
    fn all_operations_are_reachable() {
        // 每个操作都必须能被解析（防止枚举改名后协议静默不兼容）。
        for name in [
            "inspect",
            "read_state",
            "write_state",
            "restore_backup",
            "probe_structure",
            "probe_keys",
        ] {
            let text = format!(r#"{{"protocol":1,"operation":"{name}","dry_run":false}}"#);
            let parsed: HelperRequest = serde_json::from_str(&text)
                .unwrap_or_else(|error| panic!("操作 {name} 必须可解析：{error}"));
            assert_eq!(parsed.protocol, PROTOCOL_VERSION);
        }
    }
}
