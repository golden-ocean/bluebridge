//! 后端抽象：向导状态机与"外部世界"之间的唯一接口。
//!
//! 状态机只依赖 [`Backend`]，因此可以完全无界面测试（见 `flow.rs` 的测试）。
//! 真实实现是 [`HelperBackend`]：通过 [`HelperClient`] 调起特权帮助程序，
//! 并用 [`bb_transfer`] 读写共享分区上的导出文件。
//!
//! 安全要点：
//! - 导出文件的读写都经过 `bb-core` 的摘要校验；
//! - 读到的内容附带指纹，预览与执行之间可以复核（TOCTOU 防护）；
//! - 密钥只经管道传给帮助程序，不写临时文件。

use std::fs;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use bb_bluez::ConversionPolicy;
use bb_core::{AddressMap, Device, ExportFile, Mac};
use bb_helper::{
    DeviceProbeSummary, HelperRequest, HelperResponse, Inspection, Operation, PROTOCOL_VERSION,
    WriteSummary,
};
use bb_transfer::{Fingerprint, SharedFileTransport, Stored, Transport, export_name};
use bb_windows::WindowsPolicy;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// 两侧的转换策略（未经真机验证的项必须由调用方显式指定）。
#[derive(Debug, Clone, Default)]
pub struct Policies {
    /// Linux（BlueZ）侧策略。
    pub linux: ConversionPolicy,
    /// Windows（注册表）侧策略。
    pub windows: WindowsPolicy,
}

/// 一次预览 / 写入的结果。
#[derive(Debug, Clone)]
pub struct WriteOutcome {
    /// 差异汇总（不含任何值）。
    pub summary: WriteSummary,
    /// 失败原因（成功时为 `None`）。
    pub error: Option<String>,
}

/// 读到的导出文件。
pub struct LoadedExport {
    /// 解析并校验过摘要的导出数据。
    pub export: ExportFile,
    /// 内容指纹（用于预览与执行之间复核）。
    pub fingerprint: Fingerprint,
}

// 手写 `Debug`：`ExportFile` 内含密钥，虽然密钥类型自身的 `Debug` 已脱敏，
// 但这里连"有哪些设备 / 多少台"都不必暴露，只给出指纹即可。
impl std::fmt::Debug for LoadedExport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LoadedExport")
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

/// 向导依赖的外部能力。
pub trait Backend {
    /// 只读环境检视。
    fn inspect(&mut self) -> Result<Inspection>;

    /// 读出本机配对密钥。
    fn read_state(&mut self, adapter: Option<Mac>, policies: &Policies) -> Result<Vec<Device>>;

    /// 读取并校验导出文件。
    fn load_export(&mut self, path: &Path, passphrase: Option<&str>) -> Result<LoadedExport>;

    /// 把导出文件写到共享分区目录。
    fn save_export(
        &mut self,
        dir: &Path,
        export: &ExportFile,
        passphrase: Option<&str>,
    ) -> Result<Stored>;

    /// 预览写入（零写入）。
    fn preview_write(
        &mut self,
        export: &ExportFile,
        policies: &Policies,
        mapping: &AddressMap,
    ) -> Result<WriteOutcome>;

    /// 实际写入（先备份、失败回滚）。
    fn apply_write(
        &mut self,
        export: &ExportFile,
        policies: &Policies,
        mapping: &AddressMap,
    ) -> Result<WriteOutcome>;

    /// 计算本机密钥指纹（**只含不可逆指纹，不含密钥**）。
    fn probe_keys(&mut self, adapter: Option<Mac>) -> Result<Vec<DeviceProbeSummary>>;
}

/// 特权帮助程序的调用方式。
pub trait HelperClient {
    /// 发送一次请求并取回响应。
    fn call(&mut self, request: &HelperRequest) -> Result<HelperResponse>;
}

/// 提权方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Elevation {
    /// 不提权（调试用；读写系统蓝牙状态通常会失败）。
    None,
    /// Linux：`pkexec`。
    Pkexec,
    /// Windows：UAC `runas`。
    WindowsRunas,
}

/// 通过子进程调用同一可执行文件的 `--helper`。
#[derive(Debug, Clone)]
pub struct SubprocessHelper {
    /// 本程序自身的路径。
    pub program: PathBuf,
    /// 提权方式。
    pub elevation: Elevation,
}

impl HelperClient for SubprocessHelper {
    fn call(&mut self, request: &HelperRequest) -> Result<HelperResponse> {
        let mut command = match self.elevation {
            Elevation::None => Command::new(&self.program),
            Elevation::Pkexec => {
                let mut command = Command::new("pkexec");
                command.arg(&self.program);
                command
            }
            Elevation::WindowsRunas => {
                // UAC 提权后的进程无法继承我们的 stdin/stdout 管道，
                // 需要命名管道或受限临时文件做 IPC；本期不实现（避免让密钥落盘）。
                return Err(Error::Unsupported(
                    "Windows UAC 提权 + 管道 IPC 本期未实现（需要命名管道，见 docs/formats.md 3.7）",
                ));
            }
        };

        command
            .arg(bb_helper::HELPER_SUBCOMMAND)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = command.spawn().map_err(|source| Error::Io {
            context: "启动特权帮助程序",
            source,
        })?;

        // 请求体可能含密钥：只在管道里传输。
        let payload = serde_json::to_string(request)?;
        {
            let stdin = child
                .stdin
                .as_mut()
                .ok_or_else(|| Error::Helper("无法写入帮助程序的 stdin".to_string()))?;
            stdin
                .write_all(payload.as_bytes())
                .map_err(|source| Error::Io {
                    context: "写入帮助程序请求",
                    source,
                })?;
        }

        let output = child.wait_with_output().map_err(|source| Error::Io {
            context: "等待特权帮助程序",
            source,
        })?;

        if output.stdout.is_empty() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(Error::Helper(format!(
                "帮助程序没有返回响应（退出码 {:?}）：{}",
                output.status.code(),
                stderr.trim()
            )));
        }

        let response: HelperResponse = serde_json::from_slice(&output.stdout)?;
        Ok(response)
    }
}

/// 真实后端：帮助程序 + 共享分区传输。
pub struct HelperBackend {
    helper: Box<dyn HelperClient>,
}

// 手写 `Debug`：`HelperClient` 是 trait 对象，且其实现持有可执行文件路径等
// 环境信息，不适合自动派生。
impl std::fmt::Debug for HelperBackend {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HelperBackend")
            .finish_non_exhaustive()
    }
}

impl HelperBackend {
    /// 构造。
    pub fn new(helper: Box<dyn HelperClient>) -> Self {
        Self { helper }
    }

    /// 组装一次请求。
    fn request(
        operation: Operation,
        adapter: Option<Mac>,
        export: Option<ExportFile>,
        policies: &Policies,
        mapping: Option<&AddressMap>,
        dry_run: bool,
    ) -> HelperRequest {
        HelperRequest {
            protocol: PROTOCOL_VERSION,
            operation,
            adapter,
            device: None,
            export,
            linux_policy: Some(policies.linux.clone()),
            windows_policy: Some(policies.windows.clone()),
            mapping: mapping.cloned(),
            dry_run,
        }
    }

    /// 调用写入（预览或实际写入）。
    fn write(
        &mut self,
        export: &ExportFile,
        policies: &Policies,
        mapping: &AddressMap,
        dry_run: bool,
    ) -> Result<WriteOutcome> {
        let request = Self::request(
            Operation::WriteState,
            Some(export.adapter.mac),
            Some(export.clone()),
            policies,
            Some(mapping),
            dry_run,
        );
        let response = self.helper.call(&request)?;
        let summary = response
            .summary
            .ok_or_else(|| Error::Helper("响应缺少写入汇总".to_string()))?;
        Ok(WriteOutcome {
            summary,
            error: response.error,
        })
    }
}

impl Backend for HelperBackend {
    fn inspect(&mut self) -> Result<Inspection> {
        let request = Self::request(
            Operation::Inspect,
            None,
            None,
            &Policies::default(),
            None,
            false,
        );
        let response = self.helper.call(&request)?;
        if !response.ok {
            return Err(Error::HelperRejected(
                response.error.unwrap_or_else(|| "未知错误".to_string()),
            ));
        }
        response
            .inspection
            .ok_or_else(|| Error::Helper("响应缺少环境检视结果".to_string()))
    }

    fn read_state(&mut self, adapter: Option<Mac>, policies: &Policies) -> Result<Vec<Device>> {
        let request = Self::request(Operation::ReadState, adapter, None, policies, None, false);
        let response = self.helper.call(&request)?;
        if !response.ok {
            return Err(Error::HelperRejected(
                response.error.unwrap_or_else(|| "未知错误".to_string()),
            ));
        }
        response
            .devices
            .ok_or_else(|| Error::Helper("响应缺少设备列表".to_string()))
    }

    fn load_export(&mut self, path: &Path, passphrase: Option<&str>) -> Result<LoadedExport> {
        let meta = fs::metadata(path).map_err(|source| Error::Io {
            context: "读取导出文件元数据",
            source,
        })?;
        let bytes = Zeroizing::new(fs::read(path).map_err(|source| Error::Io {
            context: "读取导出文件",
            source,
        })?);
        let fingerprint = Fingerprint::of(&bytes, meta.modified().ok());
        let export = bb_core::decode(&bytes, passphrase)?;
        Ok(LoadedExport {
            export,
            fingerprint,
        })
    }

    fn save_export(
        &mut self,
        dir: &Path,
        export: &ExportFile,
        passphrase: Option<&str>,
    ) -> Result<Stored> {
        let transport = SharedFileTransport::new(dir)?;
        let name = export_name(&export.adapter.mac, &stamp_now(), None);
        let bytes = bb_core::encode(export, passphrase)?;
        Ok(transport.put(&name, &bytes)?)
    }

    fn preview_write(
        &mut self,
        export: &ExportFile,
        policies: &Policies,
        mapping: &AddressMap,
    ) -> Result<WriteOutcome> {
        self.write(export, policies, mapping, true)
    }

    fn apply_write(
        &mut self,
        export: &ExportFile,
        policies: &Policies,
        mapping: &AddressMap,
    ) -> Result<WriteOutcome> {
        self.write(export, policies, mapping, false)
    }

    fn probe_keys(&mut self, adapter: Option<Mac>) -> Result<Vec<DeviceProbeSummary>> {
        let request = Self::request(
            Operation::ProbeKeys,
            adapter,
            None,
            &Policies::default(),
            None,
            false,
        );
        let response = self.helper.call(&request)?;
        if !response.ok {
            return Err(Error::HelperRejected(
                response.error.unwrap_or_else(|| "未知错误".to_string()),
            ));
        }
        Ok(response.probe.unwrap_or_default())
    }
}

/// 生成导出文件名用的 UTC 时间戳标签（`YYYYmmddTHHMMSSZ`）。
fn stamp_now() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 记录请求并返回固定响应的假帮助程序。
    struct RecordingHelper {
        requests: Vec<HelperRequest>,
        response: HelperResponse,
    }

    impl HelperClient for RecordingHelper {
        fn call(&mut self, request: &HelperRequest) -> Result<HelperResponse> {
            self.requests.push(request.clone());
            Ok(self.response.clone())
        }
    }

    fn helper_with(response: HelperResponse) -> Box<RecordingHelper> {
        Box::new(RecordingHelper {
            requests: Vec::new(),
            response,
        })
    }

    #[test]
    fn inspect_requires_inspection_payload() {
        let mut backend = HelperBackend::new(helper_with(HelperResponse::ok()));
        assert!(backend.inspect().is_err());
    }

    #[test]
    fn rejected_response_becomes_error() {
        let mut backend = HelperBackend::new(helper_with(HelperResponse::failure("权限不足")));
        let error = backend.inspect().expect_err("必须报错");
        assert!(error.to_string().contains("权限不足"));
    }

    #[test]
    fn write_requires_summary() {
        let mut backend = HelperBackend::new(helper_with(HelperResponse::ok()));
        let export = bb_core::new_export(
            bb_core::Adapter {
                mac: Mac::parse("AA:BB:CC:DD:EE:FF").expect("MAC"),
                name: None,
            },
            Vec::new(),
            bb_core::SourceOs::Linux,
            "0.1.0-test",
            None,
        )
        .expect("构造");
        assert!(
            backend
                .preview_write(&export, &Policies::default(), &AddressMap::new())
                .is_err()
        );
    }

    #[test]
    fn save_export_writes_named_file() {
        let temp = tempfile::tempdir().expect("临时目录");
        let mut backend = HelperBackend::new(helper_with(HelperResponse::ok()));
        let export = bb_core::new_export(
            bb_core::Adapter {
                mac: Mac::parse("AA:BB:CC:DD:EE:FF").expect("MAC"),
                name: None,
            },
            Vec::new(),
            bb_core::SourceOs::Linux,
            "0.1.0-test",
            None,
        )
        .expect("构造");
        let stored = backend
            .save_export(temp.path(), &export, None)
            .expect("写入导出文件");
        assert!(stored.path.is_file());
        let name = stored
            .path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("文件名");
        assert!(bb_transfer::validate_name(name).is_ok());
        assert!(name.contains("AABBCCDDEEFF"));
    }

    #[test]
    fn load_export_roundtrips_and_fingerprints() {
        let temp = tempfile::tempdir().expect("临时目录");
        let mut backend = HelperBackend::new(helper_with(HelperResponse::ok()));
        let export = bb_core::new_export(
            bb_core::Adapter {
                mac: Mac::parse("AA:BB:CC:DD:EE:FF").expect("MAC"),
                name: None,
            },
            Vec::new(),
            bb_core::SourceOs::Linux,
            "0.1.0-test",
            None,
        )
        .expect("构造");
        let stored = backend
            .save_export(temp.path(), &export, None)
            .expect("写入");
        let loaded = backend.load_export(&stored.path, None).expect("读取");
        assert_eq!(loaded.export.adapter.mac, export.adapter.mac);
        assert!(loaded.fingerprint.same_content(&stored.fingerprint));
    }

    #[test]
    fn load_export_rejects_tampered_file() {
        let temp = tempfile::tempdir().expect("临时目录");
        let mut backend = HelperBackend::new(helper_with(HelperResponse::ok()));
        let export = bb_core::new_export(
            bb_core::Adapter {
                mac: Mac::parse("AA:BB:CC:DD:EE:FF").expect("MAC"),
                name: None,
            },
            Vec::new(),
            bb_core::SourceOs::Linux,
            "0.1.0-test",
            None,
        )
        .expect("构造");
        let stored = backend
            .save_export(temp.path(), &export, None)
            .expect("写入");
        let mut text = fs::read_to_string(&stored.path).expect("读取");
        // 语义篡改：把导出方标识改掉。摘要按规范化 JSON 计算，
        // 因此仅改动空白（如追加空格）不会被判为篡改——那是设计如此，
        // 摘要的职责是发现内容变化，不是逐字节认证。
        let needle = "\"0.1.0-test\"";
        assert!(text.contains(needle), "样例必须包含 {needle}，实际：{text}");
        text = text.replacen(needle, "\"0.1.0-tampered\"", 1);
        fs::write(&stored.path, text).expect("写回");
        assert!(backend.load_export(&stored.path, None).is_err());
    }

    #[test]
    fn windows_elevation_is_not_implemented() {
        let mut helper = SubprocessHelper {
            program: PathBuf::from("bluebridge"),
            elevation: Elevation::WindowsRunas,
        };
        let request = HelperRequest {
            protocol: PROTOCOL_VERSION,
            operation: Operation::Inspect,
            adapter: None,
            device: None,
            export: None,
            linux_policy: None,
            windows_policy: None,
            mapping: None,
            dry_run: false,
        };
        assert!(matches!(helper.call(&request), Err(Error::Unsupported(_))));
    }

    #[test]
    fn stamp_has_expected_shape() {
        let stamp = stamp_now();
        assert_eq!(stamp.len(), 16);
        assert!(stamp.ends_with('Z'));
    }
}
