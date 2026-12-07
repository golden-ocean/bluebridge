//! egui 渲染外壳：把 [`bb_gui::Wizard`] 的状态画出来。
//!
//! 约定：
//! - 这里**不含任何业务逻辑**：所有状态迁移都调用 `Wizard` 的方法；
//! - 界面文案一律来自 [`bb_gui::text`]，不硬编码字符串；
//! - 中文字体在启动时按白名单探测并注册，找不到就回退英文；
//! - 后端调用（可能拉起特权帮助程序）在 UI 线程同步执行——
//!   本工具是单次向导，交互简单，不引入异步运行时。
//!
//! 本文件的 eframe / egui API 已对照 egui 仓库 `0.38.0` 标签的源码逐个核实，
//! 并且**已在 Linux 上真实编译通过**（`cargo build -p bb-gui`、clippy `-D warnings` 全绿）：
//! - `eframe::App` 只有 `ui(&mut self, &mut egui::Ui, &mut Frame)` 是必需方法（`epi.rs`）；
//! - `AppCreator = Box<dyn FnOnce(&CreationContext<'_>) -> Result<Box<dyn App>, DynError>>`；
//! - `eframe::run_native(&str, NativeOptions, AppCreator) -> Result`；
//! - `CentralPanel::show(self, &mut Ui, impl FnOnce(&mut Ui) -> R)`；
//! - `FontData::from_owned(Vec<u8>)`、`FontDefinitions { font_data: BTreeMap<String, Arc<FontData>>,
//!   families: BTreeMap<FontFamily, Vec<String>> }`、`FontDefinitions::default()`、
//!   `Context::set_fonts(FontDefinitions)`；
//! - `egui` 重导出了 `FontData` / `FontDefinitions` / `FontFamily`；
//! - `Ui::button` 与 `Ui::selectable_label` 带 `#[must_use]`，因此本文件每次调用都接 `.clicked()`。
//!
//! 注意：本文件只依赖 `eframe`，`egui` 通过 `use eframe::egui;` 引入（见下方导入段），
//! 这样必然与 `eframe` 使用同一个 egui 实例。
//!
//! 若在 Windows 上编译报错，修正点应集中在本文件，不影响 `bb-gui` 的状态机与后端抽象。

use std::path::PathBuf;
use std::sync::Arc;

// `bb-gui` 只依赖 `eframe`，不直接依赖 `egui`。
// 这里用 `eframe` 的重导出（`eframe::egui`，见 eframe 0.38 的 `pub use {egui, …}`）
// 而不是新增一个 `egui` 依赖：这样必然与 `eframe` 使用**同一个** egui 实例，
// 不会因为版本解析出现两个 egui（那会让 `impl eframe::App` 的签名对不上）。
use eframe::egui;

use bb_gui::{
    Direction, Elevation, HelperBackend, Language, Msg, Policies, Step, SubprocessHelper, Wizard,
    detect_cjk_font, load_font_bytes, text,
};

/// 界面状态。
pub struct BlueBridgeApp {
    /// 向导状态机。
    wizard: Wizard,
    /// 后端（特权帮助程序 + 共享分区传输）。
    backend: HelperBackend,
    /// 两侧转换策略（未经真机验证的项需由用户在界面上确认，这里先用默认值）。
    policies: Policies,
    /// 共享分区目录（导出时使用）。
    shared_dir: Option<PathBuf>,
    /// 导入用的导出文件路径。
    import_path: Option<PathBuf>,
    /// 口令（可选，用于加密导出文件）。
    passphrase: String,
    /// 地址映射输入：导出文件里的地址。
    mapping_from: String,
    /// 地址映射输入：本机实际地址。
    mapping_to: String,
    /// 最近一次操作的状态行。
    status: String,
    /// 界面语言。
    language: Language,
}

impl BlueBridgeApp {
    /// 构造并安装字体。
    ///
    /// `elevation` 由入口决定：默认 Linux 用 `pkexec`、其他平台用 UAC；
    /// 调试时可用 `--no-elevation` 传 `Elevation::None`（此时**必须自己以管理员
    /// 权限运行整个程序**，否则读不到 `BTHPORT`）。
    pub fn new(cc: &eframe::CreationContext<'_>, elevation: Elevation) -> Self {
        install_fonts(&cc.egui_ctx);

        let program = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("bluebridge"));

        Self {
            wizard: Wizard::new(Language::English),
            backend: HelperBackend::new(Box::new(SubprocessHelper { program, elevation })),
            policies: Policies::default(),
            shared_dir: None,
            import_path: None,
            passphrase: String::new(),
            mapping_from: String::new(),
            mapping_to: String::new(),
            status: String::new(),
            language: Language::English,
        }
    }

    /// 取本地化文案。
    fn t(&self, msg: Msg) -> &'static str {
        text(self.language, msg)
    }

    /// 记录一次操作结果。
    fn report<T>(&mut self, result: bb_gui::Result<T>) {
        match result {
            Ok(_) => self.status.clear(),
            Err(error) => {
                self.status = format!("{}：{error}", self.t(Msg::ErrorGeneric));
            }
        }
    }

    /// 渲染当前步骤。
    fn render(&mut self, ui: &mut egui::Ui) {
        ui.heading(self.t(Msg::AppTitle));
        ui.label(self.wizard.step().title(self.language));
        ui.separator();

        // 语言切换（前期默认英文，中文同时可用）。
        ui.horizontal(|ui| {
            for language in [Language::English, Language::Chinese] {
                if ui
                    .selectable_label(self.language == language, language.code())
                    .clicked()
                {
                    self.language = language;
                    self.wizard.set_language(language);
                }
            }
        });

        for note in self.wizard.notes() {
            ui.label(note);
        }
        if let Some(error) = self.wizard.error() {
            ui.colored_label(egui::Color32::LIGHT_RED, error);
        }
        if !self.status.is_empty() {
            ui.colored_label(egui::Color32::LIGHT_RED, &self.status);
        }
        ui.separator();

        match self.wizard.step() {
            Step::EnvCheck => self.render_env_check(ui),
            Step::Direction => self.render_direction(ui),
            Step::Devices => self.render_devices(ui),
            Step::Preview => self.render_preview(ui),
            Step::Confirm => self.render_confirm(ui),
            Step::Apply => self.render_apply(ui),
            Step::NextSteps => self.render_next_steps(ui),
        }

        ui.separator();
        if self.wizard.step() != Step::EnvCheck && ui.button(self.t(Msg::ButtonBack)).clicked() {
            self.wizard.back();
        }
    }

    /// 环境检查。
    fn render_env_check(&mut self, ui: &mut egui::Ui) {
        if ui.button(self.t(Msg::StepEnvCheck)).clicked() {
            let result = self.wizard.start(&mut self.backend);
            self.report(result);
        }
        // 先把需要的字段拷成自有数据：`inspection()` 返回的是对向导的借用，
        // 而下面选择适配器要可变借用向导，两者不能同时存在。
        let snapshot = self.wizard.inspection().map(|inspection| {
            (
                inspection.platform.clone(),
                inspection.privileged,
                inspection.adapters.clone(),
            )
        });
        if let Some((platform, privileged, adapters)) = snapshot {
            ui.label(format!("platform: {platform}"));
            ui.label(format!("privileged: {privileged}"));
            for adapter in adapters {
                if ui.button(adapter.to_string()).clicked() {
                    let result = self.wizard.choose_adapter(adapter);
                    self.report(result);
                }
            }
        }
    }

    /// 选择方向。
    fn render_direction(&mut self, ui: &mut egui::Ui) {
        ui.label(self.t(Msg::DirectionExportHint));
        if ui.button(self.t(Msg::DirectionExport)).clicked() {
            let result = self.wizard.choose_direction(Direction::Export);
            self.report(result);
        }
        ui.label(self.t(Msg::DirectionImportHint));
        if ui.button(self.t(Msg::DirectionImport)).clicked() {
            let result = self.wizard.choose_direction(Direction::Import);
            self.report(result);
        }
    }

    /// 选择设备。
    fn render_devices(&mut self, ui: &mut egui::Ui) {
        if self.wizard.direction() == Some(Direction::Import) {
            ui.horizontal(|ui| {
                ui.label("export file:");
                let mut path = self
                    .import_path
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
                if ui.text_edit_singleline(&mut path).changed() {
                    self.import_path = if path.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(path))
                    };
                }
            });
        }

        if ui.button(self.t(Msg::StepDevices)).clicked() {
            let import_path = self.import_path.clone();
            let passphrase = self.passphrase.clone();
            let result = self.wizard.load_devices(
                &mut self.backend,
                &self.policies,
                import_path.as_deref(),
                if passphrase.is_empty() {
                    None
                } else {
                    Some(passphrase.as_str())
                },
            );
            self.report(result);
        }

        if ui.button(self.t(Msg::DevicesSelectAll)).clicked() {
            self.wizard.select_all();
        }

        let devices: Vec<(bb_core::Mac, String)> = self
            .wizard
            .devices()
            .iter()
            .map(|device| {
                (
                    device.mac,
                    device.name.clone().unwrap_or_else(|| "-".to_string()),
                )
            })
            .collect();
        for (mac, name) in devices {
            let mut checked = self.wizard.selected().contains(&mac);
            if ui
                .checkbox(&mut checked, format!("{mac}  {name}"))
                .changed()
            {
                self.wizard.toggle(mac);
            }
        }

        ui.horizontal(|ui| {
            ui.label("passphrase:");
            ui.add(egui::TextEdit::singleline(&mut self.passphrase).password(true));
        });

        if self.wizard.direction() == Some(Direction::Import)
            && ui.button(self.t(Msg::StepPreview)).clicked()
        {
            let result = self.wizard.run_preview(&mut self.backend, &self.policies);
            self.report(result);
        }
        if self.wizard.direction() == Some(Direction::Export)
            && ui.button(self.t(Msg::StepConfirm)).clicked()
        {
            let result = self.wizard.confirm();
            self.report(result);
        }

        self.render_tools(ui);
    }

    /// 辅助面板：手动地址映射（仅导入方向）与密钥指纹（两个方向都可用）。
    ///
    /// 只使用本文件其他位置已经在用的 egui API（heading / label / button /
    /// text_edit_singleline / horizontal / separator），不引入新的 API 面，
    /// 以降低"未在真机编译验证"的风险。
    fn render_tools(&mut self, ui: &mut egui::Ui) {
        ui.separator();

        if self.wizard.direction() == Some(Direction::Import) {
            ui.heading(self.t(Msg::MappingTitle));
            ui.label(self.t(Msg::MappingHint));

            ui.horizontal(|ui| {
                ui.label(self.t(Msg::MappingFrom));
                ui.text_edit_singleline(&mut self.mapping_from);
                ui.label(self.t(Msg::MappingTo));
                ui.text_edit_singleline(&mut self.mapping_to);
                if ui.button(self.t(Msg::MappingAdd)).clicked() {
                    self.add_mapping_from_inputs();
                }
            });

            // 先收集成自有数据，避免在遍历时同时可变借用向导。
            let entries: Vec<(bb_core::Mac, bb_core::Mac)> = self
                .wizard
                .mapping()
                .iter()
                .map(|(from, to)| (*from, *to))
                .collect();
            if entries.is_empty() {
                ui.label(self.t(Msg::MappingNone));
            } else {
                for (from, to) in entries {
                    ui.horizontal(|ui| {
                        ui.label(format!("{from} -> {to}"));
                        if ui.button(self.t(Msg::MappingRemove)).clicked() {
                            self.wizard.remove_mapping(&from);
                        }
                    });
                }
            }

            // 漂移候选只供人工判断，绝不自动采用（docs/formats.md V8 未验证）。
            let devices: Vec<bb_core::Mac> = self
                .wizard
                .devices()
                .iter()
                .map(|device| device.mac)
                .collect();
            if !devices.is_empty() {
                ui.label(self.t(Msg::MappingDriftCandidates));
                for mac in devices {
                    let candidates: Vec<String> = self
                        .wizard
                        .drift_candidates(&mac)
                        .iter()
                        .map(|candidate| candidate.to_string())
                        .collect();
                    ui.label(format!("  {mac} -> {}", candidates.join(", ")));
                }
            }
            ui.separator();
        }

        ui.heading(self.t(Msg::ProbeTitle));
        ui.label(self.t(Msg::ProbeHint));
        if ui.button(self.t(Msg::ProbeRun)).clicked() {
            let result = self.wizard.run_probe(&mut self.backend);
            self.report(result);
        }

        let rows: Vec<(String, String, String, String)> = match self.wizard.probe() {
            Some(probes) => probes
                .iter()
                .flat_map(|probe| {
                    probe.fingerprints.iter().map(move |print| {
                        (
                            probe.mac.to_string(),
                            print.field.clone(),
                            print.interpretation.clone(),
                            print.value.clone(),
                        )
                    })
                })
                .collect(),
            None => Vec::new(),
        };
        if self.wizard.probe().is_some() && rows.is_empty() {
            ui.label(self.t(Msg::ProbeNone));
        }
        for (mac, field, interpretation, value) in rows {
            ui.label(format!("{mac}  {field:<10} {interpretation:<13} {value}"));
        }
        ui.label(self.t(Msg::ProbeSensitive));
    }

    /// 解析两个输入框并加入一条地址映射；失败时把原因写进状态行。
    ///
    /// 映射只能由用户显式给出：地址漂移规律未经真机验证，自动猜测会把密钥
    /// 写到错误的设备上（docs/formats.md 3.9）。
    fn add_mapping_from_inputs(&mut self) {
        let from = match bb_core::Mac::parse(self.mapping_from.trim()) {
            Ok(mac) => mac,
            Err(error) => {
                self.status = format!("{}：{error}", self.t(Msg::MappingInvalid));
                return;
            }
        };
        let to = match bb_core::Mac::parse(self.mapping_to.trim()) {
            Ok(mac) => mac,
            Err(error) => {
                self.status = format!("{}：{error}", self.t(Msg::MappingInvalid));
                return;
            }
        };
        match self.wizard.add_mapping(from, to) {
            Ok(()) => {
                self.mapping_from.clear();
                self.mapping_to.clear();
                self.status.clear();
            }
            Err(error) => {
                self.status = format!("{}：{error}", self.t(Msg::MappingInvalid));
            }
        }
    }

    /// 预览差异。
    fn render_preview(&mut self, ui: &mut egui::Ui) {
        if let Some(preview) = self.wizard.preview() {
            if preview.summary.devices.is_empty() {
                ui.label(self.t(Msg::PreviewNoChanges));
            } else {
                ui.label(self.t(Msg::PreviewChanges));
                for device in &preview.summary.devices {
                    ui.label(format!("{}", device.mac));
                    for change in &device.changes {
                        ui.label(format!(
                            "  [{}] {} {}",
                            change.kind, change.location, change.name
                        ));
                    }
                    ui.label(format!(
                        "  {} {}",
                        device.unchanged,
                        self.t(Msg::PreviewUnchanged)
                    ));
                    for warning in &device.warnings {
                        ui.label(format!("  ! {warning}"));
                    }
                }
            }
        }
        if ui.button(self.t(Msg::StepConfirm)).clicked() {
            let result = self.wizard.confirm();
            self.report(result);
        }
    }

    /// 确认。
    fn render_confirm(&mut self, ui: &mut egui::Ui) {
        ui.label(self.t(Msg::ConfirmPrompt));
        if self.wizard.direction() == Some(Direction::Export) {
            ui.horizontal(|ui| {
                ui.label("shared dir:");
                let mut dir = self
                    .shared_dir
                    .as_ref()
                    .map(|path| path.display().to_string())
                    .unwrap_or_default();
                if ui.text_edit_singleline(&mut dir).changed() {
                    self.shared_dir = if dir.is_empty() {
                        None
                    } else {
                        Some(PathBuf::from(dir))
                    };
                }
            });
        }
        if ui.button(self.t(Msg::StepApply)).clicked() {
            let shared_dir = self.shared_dir.clone();
            let passphrase = self.passphrase.clone();
            let result = self.wizard.apply(
                &mut self.backend,
                &self.policies,
                shared_dir.as_deref(),
                if passphrase.is_empty() {
                    None
                } else {
                    Some(passphrase.as_str())
                },
            );
            self.report(result);
        }
    }

    /// 执行结果。
    fn render_apply(&mut self, ui: &mut egui::Ui) {
        if let Some(result) = self.wizard.result() {
            // 各分支都必须求值为 `()`：第一个分支若直接写 `ui.label(...)`，
            // 会让整个 match 的类型变成 `Response`，与后面的 `{}` 分支冲突。
            match (&result.error, result.summary.rolled_back) {
                (None, _) => {
                    ui.label(self.t(Msg::ApplyDone));
                }
                (Some(message), Some(true)) => {
                    ui.label(self.t(Msg::ApplyRolledBack));
                    ui.colored_label(egui::Color32::LIGHT_RED, message);
                }
                (Some(message), _) => {
                    ui.label(self.t(Msg::ApplyRollbackFailed));
                    ui.colored_label(egui::Color32::LIGHT_RED, message);
                    for item in &result.summary.rollback_errors {
                        ui.colored_label(egui::Color32::LIGHT_RED, item);
                    }
                }
            }
        }
        if ui.button(self.t(Msg::StepNextSteps)).clicked() {
            let result = self.wizard.finish();
            self.report(result);
        }
    }

    /// 下一步指引。
    fn render_next_steps(&mut self, ui: &mut egui::Ui) {
        for step in self.wizard.next_steps() {
            ui.label(step);
        }
    }
}

impl eframe::App for BlueBridgeApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| self.render(ui));
        });
    }
}

/// 注册系统 CJK 字体；找不到时保持 egui 默认字体（界面回退英文）。
fn install_fonts(ctx: &egui::Context) {
    let plan = detect_cjk_font();
    let Ok(Some(bytes)) = load_font_bytes(&plan) else {
        return;
    };

    let mut fonts = egui::FontDefinitions::default();
    fonts.font_data.insert(
        "bb-cjk".to_string(),
        Arc::new(egui::FontData::from_owned(bytes)),
    );
    for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
        if let Some(list) = fonts.families.get_mut(&family) {
            list.push("bb-cjk".to_string());
        }
    }
    ctx.set_fonts(fonts);
}

/// 启动界面。
///
/// `elevation` 决定特权帮助程序如何被调起（见 [`BlueBridgeApp::new`]）。
pub fn run(elevation: Elevation) -> anyhow::Result<()> {
    let options = eframe::NativeOptions::default();
    eframe::run_native(
        "BlueBridge",
        options,
        Box::new(move |cc| Ok(Box::new(BlueBridgeApp::new(cc, elevation)) as Box<dyn eframe::App>)),
    )
    .map_err(|error| anyhow::anyhow!("启动界面失败：{error}"))
}
