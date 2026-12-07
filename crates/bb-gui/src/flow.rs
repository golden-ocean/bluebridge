//! 向导状态机（与界面渲染完全分离，可无界面运行与测试）。
//!
//! 步骤：环境检查 → 选择方向 → 选择设备 → 预览差异 → 确认 → 执行 → 下一步指引。
//!
//! 设计要点：
//! - 状态机只依赖 [`Backend`]，不接触任何 GUI 类型；
//! - 导入方向的"预览"与"执行"都基于**按所选设备重建并重新计算摘要**的导出文件，
//!   因此不会把未选中的设备带进写入流程；
//! - 导出方向在"执行"步骤写共享分区文件（创建即 0600、不覆盖）；
//! - 环境检查只给警告与指引，不直接报错退出（AGENTS.md 硬规则 3 的配套要求）。

use std::path::Path;

use bb_core::{Adapter, Device, ExportFile, Mac, SourceOs};
use bb_helper::{Inspection, WriteSummary};

use crate::backend::{Backend, Policies, WriteOutcome};
use crate::error::{Error, Result};
use crate::i18n::{Language, Msg, text};

/// 向导步骤。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// 环境检查。
    EnvCheck,
    /// 选择方向。
    Direction,
    /// 选择设备。
    Devices,
    /// 预览差异（dry-run）。
    Preview,
    /// 确认。
    Confirm,
    /// 执行。
    Apply,
    /// 下一步指引。
    NextSteps,
}

impl Step {
    /// 稳定顺序。
    pub const ORDER: [Step; 7] = [
        Step::EnvCheck,
        Step::Direction,
        Step::Devices,
        Step::Preview,
        Step::Confirm,
        Step::Apply,
        Step::NextSteps,
    ];

    /// 在顺序中的下标。
    pub fn index(self) -> usize {
        Self::ORDER
            .iter()
            .position(|step| *step == self)
            .unwrap_or_default()
    }

    /// 本地化标题。
    pub fn title(self, language: Language) -> &'static str {
        let msg = match self {
            Step::EnvCheck => Msg::StepEnvCheck,
            Step::Direction => Msg::StepDirection,
            Step::Devices => Msg::StepDevices,
            Step::Preview => Msg::StepPreview,
            Step::Confirm => Msg::StepConfirm,
            Step::Apply => Msg::StepApply,
            Step::NextSteps => Msg::StepNextSteps,
        };
        text(language, msg)
    }

    /// 上一步（第一步返回自身）。
    pub fn previous(self) -> Step {
        let index = self.index();
        if index == 0 {
            self
        } else {
            Self::ORDER[index - 1]
        }
    }
}

/// 同步方向。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// 从本系统导出。
    Export,
    /// 导入到本系统。
    Import,
}

/// 向导状态。
pub struct Wizard {
    language: Language,
    step: Step,
    inspection: Option<Inspection>,
    adapter: Option<Mac>,
    direction: Option<Direction>,
    devices: Vec<Device>,
    selected: Vec<Mac>,
    source_export: Option<ExportFile>,
    preview: Option<WriteOutcome>,
    result: Option<WriteOutcome>,
    mapping: bb_core::AddressMap,
    probe: Option<Vec<bb_helper::DeviceProbeSummary>>,
    notes: Vec<String>,
    error: Option<String>,
}

// 手写 `Debug`：`devices` 与 `source_export` 含密钥，绝不能自动派生。
// 只输出步骤、所选设备数量与错误信息。
impl std::fmt::Debug for Wizard {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Wizard")
            .field("language", &self.language)
            .field("step", &self.step)
            .field("adapter", &self.adapter)
            .field("direction", &self.direction)
            .field("device_count", &self.devices.len())
            .field("selected_count", &self.selected.len())
            .field("has_source_export", &self.source_export.is_some())
            .field("has_preview", &self.preview.is_some())
            .field("has_result", &self.result.is_some())
            .field("mapping_len", &self.mapping.len())
            .field("has_probe", &self.probe.is_some())
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

impl Wizard {
    /// 新建向导（停在环境检查）。
    pub fn new(language: Language) -> Self {
        Self {
            language,
            step: Step::EnvCheck,
            inspection: None,
            adapter: None,
            direction: None,
            devices: Vec::new(),
            selected: Vec::new(),
            source_export: None,
            preview: None,
            result: None,
            mapping: bb_core::AddressMap::new(),
            probe: None,
            notes: Vec::new(),
            error: None,
        }
    }

    /// 当前语言。
    pub fn language(&self) -> Language {
        self.language
    }

    /// 切换语言。
    pub fn set_language(&mut self, language: Language) {
        self.language = language;
    }

    /// 当前步骤。
    pub fn step(&self) -> Step {
        self.step
    }

    /// 环境检视结果。
    pub fn inspection(&self) -> Option<&Inspection> {
        self.inspection.as_ref()
    }

    /// 当前适配器。
    pub fn adapter(&self) -> Option<Mac> {
        self.adapter
    }

    /// 当前方向。
    pub fn direction(&self) -> Option<Direction> {
        self.direction
    }

    /// 可选设备。
    pub fn devices(&self) -> &[Device] {
        &self.devices
    }

    /// 已选设备。
    pub fn selected(&self) -> &[Mac] {
        &self.selected
    }

    /// 预览结果。
    pub fn preview(&self) -> Option<&WriteOutcome> {
        self.preview.as_ref()
    }

    /// 执行结果。
    pub fn result(&self) -> Option<&WriteOutcome> {
        self.result.as_ref()
    }

    /// 提示信息。
    pub fn notes(&self) -> &[String] {
        &self.notes
    }

    /// 最近一次错误。
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// 当前地址映射。
    pub fn mapping(&self) -> &bb_core::AddressMap {
        &self.mapping
    }

    /// 最近一次指纹探测结果（**只含不可逆指纹**）。
    pub fn probe(&self) -> Option<&[bb_helper::DeviceProbeSummary]> {
        self.probe.as_deref()
    }

    /// 加入一条地址映射（文件地址 → 本机地址）。
    ///
    /// 只能由用户显式给出：漂移规律未经真机验证（docs/formats.md V8），
    /// 自动猜测会把密钥写到错误的设备上。
    pub fn add_mapping(&mut self, from: Mac, to: Mac) -> Result<()> {
        self.mapping.insert(from, to).map_err(Error::Core)
    }

    /// 移除一条地址映射。
    pub fn remove_mapping(&mut self, from: &Mac) -> Option<Mac> {
        self.mapping.remove(from)
    }

    /// 清空地址映射。
    pub fn clear_mapping(&mut self) {
        self.mapping = bb_core::AddressMap::new();
    }

    /// 某台设备的漂移候选（仅供人工判断，**绝不自动采用**）。
    pub fn drift_candidates(&self, address: &Mac) -> Vec<Mac> {
        bb_core::drift_candidates(address)
    }

    /// 计算本机密钥指纹（只读，零写入）。
    pub fn run_probe<B: Backend>(&mut self, backend: &mut B) -> Result<()> {
        self.error = None;
        match backend.probe_keys(self.adapter) {
            Ok(probes) => {
                self.probe = Some(probes);
                Ok(())
            }
            Err(error) => {
                self.error = Some(error.to_string());
                Err(error)
            }
        }
    }

    /// 第一步：环境检查。只给警告与指引，不因环境问题直接失败。
    pub fn start<B: Backend>(&mut self, backend: &mut B) -> Result<()> {
        self.step = Step::EnvCheck;
        self.error = None;
        match backend.inspect() {
            Ok(inspection) => {
                self.notes = inspection.notes.clone();
                if !inspection.privileged {
                    self.notes
                        .push(text(self.language, Msg::EnvNotPrivileged).to_string());
                }
                match inspection.adapters.len() {
                    0 => {
                        // 未提权（或读不到注册表）时适配器列表必然为空：此时"本机没有适配器"
                        // 是错误结论，具体原因（拒绝访问 / 键路径不符）由后端给出的 note 说明。
                        if inspection.privileged {
                            self.notes
                                .push(text(self.language, Msg::EnvNoAdapter).to_string());
                        }
                    }
                    1 => {
                        self.adapter = inspection.adapters.first().copied();
                        self.step = Step::Direction;
                    }
                    _ => {
                        self.notes
                            .push(text(self.language, Msg::EnvMultipleAdapters).to_string());
                    }
                }
                self.inspection = Some(inspection);
            }
            Err(error) => {
                // 环境检查失败也只记录并给出指引，不退出向导。
                self.error = Some(error.to_string());
            }
        }
        Ok(())
    }

    /// 多适配器时由用户选择。
    pub fn choose_adapter(&mut self, adapter: Mac) -> Result<()> {
        if self.step != Step::EnvCheck {
            return Err(Error::WrongStep("适配器只能在环境检查步骤选择"));
        }
        self.adapter = Some(adapter);
        self.step = Step::Direction;
        Ok(())
    }

    /// 选择方向。
    pub fn choose_direction(&mut self, direction: Direction) -> Result<()> {
        if self.step != Step::Direction {
            return Err(Error::WrongStep("需要先完成环境检查"));
        }
        self.direction = Some(direction);
        self.devices.clear();
        self.selected.clear();
        self.source_export = None;
        self.preview = None;
        self.result = None;
        self.probe = None;
        // 换方向时清空映射：映射是"文件地址 → 本机地址"，换了方向语义就变了。
        self.mapping = bb_core::AddressMap::new();
        self.step = Step::Devices;
        Ok(())
    }

    /// 载入设备列表：导出方向读本机状态，导入方向读导出文件。
    pub fn load_devices<B: Backend>(
        &mut self,
        backend: &mut B,
        policies: &Policies,
        import_path: Option<&Path>,
        passphrase: Option<&str>,
    ) -> Result<()> {
        if self.step != Step::Devices {
            return Err(Error::WrongStep("需要先选择方向"));
        }
        self.error = None;

        match self.direction {
            Some(Direction::Export) => {
                let devices = backend.read_state(self.adapter, policies)?;
                self.devices = devices;
            }
            Some(Direction::Import) => {
                let path = import_path.ok_or(Error::Unsupported("导入需要选择导出文件"))?;
                let loaded = backend.load_export(path, passphrase)?;
                // 适配器必须与本机一致，否则拒绝（不询问、不覆盖）。
                if let Some(local) = self.adapter {
                    if loaded.export.adapter.mac != local {
                        return Err(Error::Core(bb_core::Error::AdapterMismatch {
                            file: loaded.export.adapter.mac.to_string(),
                            local: local.to_string(),
                        }));
                    }
                } else {
                    self.adapter = Some(loaded.export.adapter.mac);
                }
                self.devices = loaded.export.devices.clone();
                self.source_export = Some(loaded.export);
            }
            None => return Err(Error::WrongStep("需要先选择方向")),
        }

        if self.devices.is_empty() {
            self.notes
                .push(text(self.language, Msg::DevicesNone).to_string());
        }
        Ok(())
    }

    /// 勾选 / 取消勾选一台设备。
    pub fn toggle(&mut self, mac: Mac) {
        if let Some(index) = self.selected.iter().position(|item| *item == mac) {
            self.selected.remove(index);
        } else {
            self.selected.push(mac);
        }
    }

    /// 全选。
    pub fn select_all(&mut self) {
        self.selected = self.devices.iter().map(|device| device.mac).collect();
    }

    /// 清空选择。
    pub fn clear_selection(&mut self) {
        self.selected.clear();
    }

    /// 按所选设备重建导出文件（重新计算摘要并校验）。
    fn build_export(&self) -> Result<ExportFile> {
        let devices: Vec<Device> = self
            .devices
            .iter()
            .filter(|device| self.selected.contains(&device.mac))
            .cloned()
            .collect();
        if devices.is_empty() {
            return Err(Error::NothingSelected);
        }

        match self.direction {
            Some(Direction::Import) => {
                let source = self
                    .source_export
                    .as_ref()
                    .ok_or(Error::WrongStep("需要先读取导出文件"))?;
                bb_core::new_export(
                    source.adapter.clone(),
                    devices,
                    source.source_os,
                    env!("CARGO_PKG_VERSION"),
                    source.notes.clone(),
                )
                .map_err(Error::from)
            }
            Some(Direction::Export) => {
                let adapter = self.adapter.ok_or(Error::WrongStep("需要先确定适配器"))?;
                let source_os = if cfg!(windows) {
                    SourceOs::Windows
                } else {
                    SourceOs::Linux
                };
                bb_core::new_export(
                    Adapter {
                        mac: adapter,
                        name: None,
                    },
                    devices,
                    source_os,
                    env!("CARGO_PKG_VERSION"),
                    None,
                )
                .map_err(Error::from)
            }
            None => Err(Error::WrongStep("需要先选择方向")),
        }
    }

    /// 预览差异（dry-run，零写入）。
    pub fn run_preview<B: Backend>(&mut self, backend: &mut B, policies: &Policies) -> Result<()> {
        if self.step != Step::Devices {
            return Err(Error::WrongStep("需要先选择设备"));
        }
        if self.direction != Some(Direction::Import) {
            return Err(Error::Unsupported("只有导入方向需要预览差异"));
        }
        let export = self.build_export()?;
        let outcome = backend.preview_write(&export, policies, &self.mapping)?;
        self.preview = Some(outcome);
        self.step = Step::Preview;
        Ok(())
    }

    /// 确认。
    pub fn confirm(&mut self) -> Result<()> {
        if self.step != Step::Preview && self.step != Step::Devices {
            return Err(Error::WrongStep("需要先预览差异"));
        }
        if self.selected.is_empty() {
            return Err(Error::NothingSelected);
        }
        self.step = Step::Confirm;
        Ok(())
    }

    /// 执行：导入方向写入本机，导出方向写共享分区文件。
    pub fn apply<B: Backend>(
        &mut self,
        backend: &mut B,
        policies: &Policies,
        shared_dir: Option<&Path>,
        passphrase: Option<&str>,
    ) -> Result<()> {
        if self.step != Step::Confirm {
            return Err(Error::WrongStep("需要先确认"));
        }
        let export = self.build_export()?;

        let outcome = match self.direction {
            Some(Direction::Import) => backend.apply_write(&export, policies, &self.mapping)?,
            Some(Direction::Export) => {
                let dir = shared_dir.ok_or(Error::Unsupported("导出需要指定共享分区目录"))?;
                let stored = backend.save_export(dir, &export, passphrase)?;
                self.notes
                    .push(format!("导出文件：{}", stored.path.display()));
                WriteOutcome {
                    summary: WriteSummary {
                        dry_run: false,
                        devices: Vec::new(),
                        rolled_back: None,
                        rollback_errors: Vec::new(),
                    },
                    error: None,
                }
            }
            None => return Err(Error::WrongStep("需要先选择方向")),
        };

        self.result = Some(outcome);
        self.step = Step::Apply;
        Ok(())
    }

    /// 进入"下一步指引"。
    pub fn finish(&mut self) -> Result<()> {
        if self.step != Step::Apply {
            return Err(Error::WrongStep("需要先执行"));
        }
        self.step = Step::NextSteps;
        Ok(())
    }

    /// 返回上一步（清理后续步骤的状态）。
    pub fn back(&mut self) {
        self.step = self.step.previous();
        match self.step {
            Step::EnvCheck | Step::Direction => {
                self.devices.clear();
                self.selected.clear();
                self.source_export = None;
                self.preview = None;
                self.result = None;
            }
            Step::Devices => {
                self.preview = None;
                self.result = None;
            }
            _ => {}
        }
    }

    /// 下一步指引（本地化）。
    pub fn next_steps(&self) -> Vec<String> {
        let mut out = Vec::new();
        match self.direction {
            Some(Direction::Export) => {
                out.push(text(self.language, Msg::NextStepsExport).to_string())
            }
            Some(Direction::Import) => {
                out.push(text(self.language, Msg::NextStepsImport).to_string())
            }
            None => {}
        }
        out.push(text(self.language, Msg::NextStepsUnverified).to_string());
        out
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use bb_core::{ClassicKeys, DeviceKind, LinkKey};

    use super::*;
    use crate::backend::LoadedExport;
    use bb_transfer::{Fingerprint, Stored};

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    fn device(address: &str, key: [u8; 16]) -> Device {
        Device {
            mac: mac(address),
            name: Some("Fake Keyboard".to_string()),
            kind: DeviceKind::Classic,
            address_type: bb_core::AddressType::Public,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: Some(ClassicKeys {
                link_key: LinkKey::from_bytes(key),
                key_type: Some(4),
                pin_length: Some(0),
            }),
            ble: None,
            extra: std::collections::BTreeMap::new(),
        }
    }

    /// 无界面假后端：记录调用次数，便于断言"预览零写入"。
    struct FakeBackend {
        inspection: Inspection,
        devices: Vec<Device>,
        export: Option<ExportFile>,
        preview_calls: usize,
        apply_calls: usize,
        saved: Vec<PathBuf>,
        /// 最近一次写入调用收到的映射条目数（断言映射真的传下去了）。
        last_mapping_len: usize,
    }

    impl FakeBackend {
        fn new(adapters: Vec<Mac>, devices: Vec<Device>) -> Self {
            Self {
                inspection: Inspection {
                    platform: "linux".to_string(),
                    privileged: true,
                    adapters,
                    service: Some("running".to_string()),
                    fast_start: None,
                    notes: vec!["未验证项提示".to_string()],
                },
                devices,
                export: None,
                preview_calls: 0,
                apply_calls: 0,
                saved: Vec::new(),
                last_mapping_len: 0,
            }
        }
    }

    impl Backend for FakeBackend {
        fn inspect(&mut self) -> Result<Inspection> {
            Ok(self.inspection.clone())
        }

        fn read_state(
            &mut self,
            _adapter: Option<Mac>,
            _policies: &Policies,
        ) -> Result<Vec<Device>> {
            Ok(self.devices.clone())
        }

        fn load_export(&mut self, _path: &Path, _passphrase: Option<&str>) -> Result<LoadedExport> {
            let export = self
                .export
                .clone()
                .ok_or(Error::Unsupported("测试未提供导出文件"))?;
            Ok(LoadedExport {
                export,
                fingerprint: Fingerprint::of(b"fake", None),
            })
        }

        fn save_export(
            &mut self,
            dir: &Path,
            export: &ExportFile,
            _passphrase: Option<&str>,
        ) -> Result<Stored> {
            let name = bb_transfer::export_name(&export.adapter.mac, "20261207T113000Z", None);
            let path = dir.join(name);
            std::fs::write(&path, b"fake").expect("写入假文件");
            self.saved.push(path.clone());
            Ok(Stored {
                path,
                fingerprint: Fingerprint::of(b"fake", None),
            })
        }

        fn preview_write(
            &mut self,
            _export: &ExportFile,
            _policies: &Policies,
            mapping: &bb_core::AddressMap,
        ) -> Result<WriteOutcome> {
            self.preview_calls += 1;
            self.last_mapping_len = mapping.len();
            Ok(WriteOutcome {
                summary: WriteSummary {
                    dry_run: true,
                    devices: Vec::new(),
                    rolled_back: None,
                    rollback_errors: Vec::new(),
                },
                error: None,
            })
        }

        fn apply_write(
            &mut self,
            _export: &ExportFile,
            _policies: &Policies,
            mapping: &bb_core::AddressMap,
        ) -> Result<WriteOutcome> {
            self.apply_calls += 1;
            self.last_mapping_len = mapping.len();
            Ok(WriteOutcome {
                summary: WriteSummary {
                    dry_run: false,
                    devices: Vec::new(),
                    rolled_back: None,
                    rollback_errors: Vec::new(),
                },
                error: None,
            })
        }

        fn probe_keys(
            &mut self,
            _adapter: Option<Mac>,
        ) -> Result<Vec<bb_helper::DeviceProbeSummary>> {
            Ok(vec![bb_helper::DeviceProbeSummary {
                mac: mac("11:22:33:44:55:66"),
                fingerprints: vec![bb_helper::FingerprintSummary {
                    field: "irk".to_string(),
                    interpretation: "as_is".to_string(),
                    value: "0123456789ABCDEF".to_string(),
                }],
            }])
        }
    }

    fn policies() -> Policies {
        Policies::default()
    }

    #[test]
    fn single_adapter_advances_to_direction() {
        let mut backend = FakeBackend::new(vec![mac("AA:BB:CC:DD:EE:FF")], Vec::new());
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        assert_eq!(wizard.step(), Step::Direction);
        assert_eq!(wizard.adapter(), Some(mac("AA:BB:CC:DD:EE:FF")));
        assert!(!wizard.notes().is_empty());
    }

    #[test]
    fn multiple_adapters_require_explicit_choice() {
        let mut backend = FakeBackend::new(
            vec![mac("AA:BB:CC:DD:EE:FF"), mac("00:11:22:33:44:55")],
            Vec::new(),
        );
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        assert_eq!(wizard.step(), Step::EnvCheck);
        wizard
            .choose_adapter(mac("00:11:22:33:44:55"))
            .expect("选择适配器");
        assert_eq!(wizard.step(), Step::Direction);
    }

    #[test]
    fn no_adapter_stays_on_env_check_with_note() {
        let mut backend = FakeBackend::new(Vec::new(), Vec::new());
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        assert_eq!(wizard.step(), Step::EnvCheck);
        assert!(
            wizard
                .notes()
                .iter()
                .any(|note| note.contains("No Bluetooth adapter"))
        );
    }

    #[test]
    fn export_flow_writes_file() {
        let temp = tempfile::tempdir().expect("临时目录");
        let mut backend = FakeBackend::new(
            vec![mac("AA:BB:CC:DD:EE:FF")],
            vec![device("11:22:33:44:55:66", [0x11; 16])],
        );
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard
            .choose_direction(Direction::Export)
            .expect("选择方向");
        wizard
            .load_devices(&mut backend, &policies(), None, None)
            .expect("载入设备");
        assert_eq!(wizard.devices().len(), 1);
        wizard.select_all();
        wizard.confirm().expect("确认");
        wizard
            .apply(&mut backend, &policies(), Some(temp.path()), None)
            .expect("执行");
        assert_eq!(backend.saved.len(), 1);
        assert_eq!(wizard.step(), Step::Apply);
        wizard.finish().expect("完成");
        assert_eq!(wizard.step(), Step::NextSteps);
        assert!(!wizard.next_steps().is_empty());
    }

    #[test]
    fn import_flow_previews_before_applying() {
        let mut backend = FakeBackend::new(vec![mac("AA:BB:CC:DD:EE:FF")], Vec::new());
        backend.export = Some(
            bb_core::new_export(
                Adapter {
                    mac: mac("AA:BB:CC:DD:EE:FF"),
                    name: None,
                },
                vec![device("11:22:33:44:55:66", [0x22; 16])],
                SourceOs::Windows,
                "0.1.0-test",
                None,
            )
            .expect("构造导出文件"),
        );

        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard
            .choose_direction(Direction::Import)
            .expect("选择方向");
        wizard
            .load_devices(
                &mut backend,
                &policies(),
                Some(Path::new("/tmp/fake.bbexp")),
                None,
            )
            .expect("载入设备");
        wizard.select_all();
        wizard.run_preview(&mut backend, &policies()).expect("预览");
        assert_eq!(wizard.step(), Step::Preview);
        assert_eq!(backend.preview_calls, 1);
        assert_eq!(backend.apply_calls, 0, "预览阶段不得写入");

        wizard.confirm().expect("确认");
        wizard
            .apply(&mut backend, &policies(), None, None)
            .expect("执行");
        assert_eq!(backend.apply_calls, 1);
        assert!(wizard.result().is_some());
    }

    #[test]
    fn nothing_selected_is_refused() {
        let mut backend = FakeBackend::new(
            vec![mac("AA:BB:CC:DD:EE:FF")],
            vec![device("11:22:33:44:55:66", [0x11; 16])],
        );
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard
            .choose_direction(Direction::Export)
            .expect("选择方向");
        wizard
            .load_devices(&mut backend, &policies(), None, None)
            .expect("载入设备");
        assert!(matches!(wizard.confirm(), Err(Error::NothingSelected)));
    }

    #[test]
    fn import_with_mismatched_adapter_is_refused() {
        let mut backend = FakeBackend::new(vec![mac("AA:BB:CC:DD:EE:FF")], Vec::new());
        backend.export = Some(
            bb_core::new_export(
                Adapter {
                    mac: mac("00:11:22:33:44:55"),
                    name: None,
                },
                vec![device("11:22:33:44:55:66", [0x33; 16])],
                SourceOs::Windows,
                "0.1.0-test",
                None,
            )
            .expect("构造导出文件"),
        );

        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard
            .choose_direction(Direction::Import)
            .expect("选择方向");
        let error = wizard
            .load_devices(
                &mut backend,
                &policies(),
                Some(Path::new("/tmp/fake.bbexp")),
                None,
            )
            .expect_err("适配器不一致必须拒绝");
        assert!(error.to_string().contains("适配器 MAC 不一致"));
    }

    #[test]
    fn back_clears_later_state() {
        let mut backend = FakeBackend::new(
            vec![mac("AA:BB:CC:DD:EE:FF")],
            vec![device("11:22:33:44:55:66", [0x11; 16])],
        );
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard
            .choose_direction(Direction::Export)
            .expect("选择方向");
        wizard
            .load_devices(&mut backend, &policies(), None, None)
            .expect("载入设备");
        wizard.select_all();
        wizard.back();
        assert_eq!(wizard.step(), Step::Direction);
        assert!(wizard.devices().is_empty());
        assert!(wizard.selected().is_empty());
    }

    #[test]
    fn step_titles_are_localized() {
        for step in Step::ORDER {
            assert!(!step.title(Language::English).is_empty());
            assert!(!step.title(Language::Chinese).is_empty());
        }
        assert_ne!(
            Step::EnvCheck.title(Language::English),
            Step::EnvCheck.title(Language::Chinese)
        );
    }

    #[test]
    fn next_steps_are_localized() {
        let mut wizard = Wizard::new(Language::Chinese);
        wizard.direction = Some(Direction::Import);
        let steps = wizard.next_steps();
        assert!(steps.iter().any(|step| step.contains("密钥已写入")));
        assert!(steps.iter().any(|step| step.contains("尚未在真机验证")));
    }

    #[test]
    fn step_order_is_stable() {
        assert_eq!(Step::ORDER.len(), 7);
        assert_eq!(Step::EnvCheck.index(), 0);
        assert_eq!(Step::NextSteps.index(), 6);
        assert_eq!(Step::EnvCheck.previous(), Step::EnvCheck);
        assert_eq!(Step::Preview.previous(), Step::Devices);
    }

    // ---- M7：地址映射与指纹探测 ----

    #[test]
    fn mapping_starts_empty() {
        let wizard = Wizard::new(Language::English);
        assert!(wizard.mapping().is_empty());
        assert!(wizard.probe().is_none());
    }

    #[test]
    fn add_and_remove_mapping() {
        let mut wizard = Wizard::new(Language::English);
        let from = mac("11:22:33:44:55:66");
        let to = mac("11:22:33:44:55:67");
        wizard.add_mapping(from, to).expect("合法映射");
        assert_eq!(wizard.mapping().len(), 1);
        assert_eq!(wizard.mapping().resolve(&from), to);

        assert!(wizard.remove_mapping(&from).is_some());
        assert!(wizard.mapping().is_empty());
    }

    #[test]
    fn self_mapping_is_rejected() {
        let mut wizard = Wizard::new(Language::English);
        let address = mac("11:22:33:44:55:66");
        assert!(wizard.add_mapping(address, address).is_err());
        assert!(wizard.mapping().is_empty());
    }

    #[test]
    fn duplicate_target_is_rejected() {
        let mut wizard = Wizard::new(Language::English);
        let target = mac("11:22:33:44:55:67");
        wizard
            .add_mapping(mac("11:22:33:44:55:66"), target)
            .expect("第一条");
        assert!(
            wizard
                .add_mapping(mac("11:22:33:44:55:68"), target)
                .is_err()
        );
        assert_eq!(wizard.mapping().len(), 1);
    }

    #[test]
    fn changing_direction_clears_mapping() {
        let mut backend = FakeBackend::new(vec![mac("AA:BB:CC:DD:EE:FF")], Vec::new());
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard
            .add_mapping(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))
            .expect("映射");
        assert_eq!(wizard.mapping().len(), 1);

        wizard.choose_direction(Direction::Import).expect("选方向");
        assert!(
            wizard.mapping().is_empty(),
            "换方向必须清空映射：文件地址→本机地址的语义随方向改变"
        );
    }

    #[test]
    fn drift_candidates_are_suggestions_only() {
        let wizard = Wizard::new(Language::English);
        let address = mac("11:22:33:44:55:66");
        let candidates = wizard.drift_candidates(&address);
        assert!(candidates.contains(&mac("11:22:33:44:55:67")));
        // 绝不自动采用：映射仍为空。
        assert!(wizard.mapping().is_empty());
    }

    #[test]
    fn run_probe_stores_fingerprints_only() {
        let mut backend = FakeBackend::new(vec![mac("AA:BB:CC:DD:EE:FF")], Vec::new());
        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard.run_probe(&mut backend).expect("探测");

        let probes = wizard.probe().expect("必须有结果");
        assert_eq!(probes.len(), 1);
        for print in &probes[0].fingerprints {
            assert_eq!(print.value.len(), 16, "指纹必须是 16 位十六进制");
        }
        // 探测是只读的：不得产生预览或写入调用。
        assert_eq!(backend.preview_calls, 0);
        assert_eq!(backend.apply_calls, 0);
    }

    #[test]
    fn mapping_is_passed_to_write() {
        // 映射必须真的传到写入调用（否则映射只是摆设）。
        let mut backend = FakeBackend::new(vec![mac("AA:BB:CC:DD:EE:FF")], Vec::new());
        backend.export = Some(
            bb_core::new_export(
                Adapter {
                    mac: mac("AA:BB:CC:DD:EE:FF"),
                    name: None,
                },
                vec![device("11:22:33:44:55:66", [0x11; 16])],
                bb_core::SourceOs::Windows,
                "0.1.0-test",
                None,
            )
            .expect("构造"),
        );

        let mut wizard = Wizard::new(Language::English);
        wizard.start(&mut backend).expect("环境检查");
        wizard.choose_direction(Direction::Import).expect("方向");
        wizard
            .load_devices(&mut backend, &policies(), Some(Path::new("/fake")), None)
            .expect("载入");
        wizard
            .add_mapping(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))
            .expect("映射");
        wizard.select_all();
        wizard.run_preview(&mut backend, &policies()).expect("预览");
        assert_eq!(backend.preview_calls, 1);
        assert_eq!(backend.last_mapping_len, 1, "映射必须传给预览");
    }
}
