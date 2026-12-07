//! 界面文案与中英文切换。
//!
//! 约定（已确认决策）：前期以英文为主，中文同时提供；
//! 所有文案都通过 [`Msg`] 枚举索引，**不允许在界面代码里硬编码字符串**，
//! 这样新增语言只需要补一张表。
//!
//! 安全要点：文案里不得出现任何密钥内容（也不需要）。

/// 界面语言。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Language {
    /// 英文（默认）。
    #[default]
    English,
    /// 简体中文。
    Chinese,
}

impl Language {
    /// 语言代码（用于配置文件与命令行）。
    pub fn code(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::Chinese => "zh",
        }
    }

    /// 由语言代码解析；未知代码返回 `None`。
    pub fn from_code(code: &str) -> Option<Self> {
        match code {
            "en" | "en-US" | "en-GB" => Some(Self::English),
            "zh" | "zh-CN" | "zh-Hans" => Some(Self::Chinese),
            _ => None,
        }
    }
}

/// 界面文案条目。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Msg {
    /// 应用标题。
    AppTitle,
    /// 步骤名：环境检查。
    StepEnvCheck,
    /// 步骤名：选择方向。
    StepDirection,
    /// 步骤名：选择设备。
    StepDevices,
    /// 步骤名：预览差异。
    StepPreview,
    /// 步骤名：确认。
    StepConfirm,
    /// 步骤名：执行。
    StepApply,
    /// 步骤名：下一步指引。
    StepNextSteps,
    /// 环境：已具备权限。
    EnvPrivileged,
    /// 环境：权限不足。
    EnvNotPrivileged,
    /// 环境：没有适配器。
    EnvNoAdapter,
    /// 环境：多个适配器。
    EnvMultipleAdapters,
    /// 环境：快速启动已开启。
    EnvFastStartOn,
    /// 环境：快速启动已关闭。
    EnvFastStartOff,
    /// 环境：快速启动未知。
    EnvFastStartUnknown,
    /// 环境：bluetoothd 运行中。
    EnvServiceRunning,
    /// 环境：bluetoothd 已停止。
    EnvServiceStopped,
    /// 环境：bluetoothd 状态未知。
    EnvServiceUnknown,
    /// 方向：导出。
    DirectionExport,
    /// 方向：导入。
    DirectionImport,
    /// 方向提示：导出。
    DirectionExportHint,
    /// 方向提示：导入。
    DirectionImportHint,
    /// 设备：没有可选设备。
    DevicesNone,
    /// 设备：全选。
    DevicesSelectAll,
    /// 预览：没有差异。
    PreviewNoChanges,
    /// 预览：有差异。
    PreviewChanges,
    /// 预览：未改动条目。
    PreviewUnchanged,
    /// 确认提示。
    ConfirmPrompt,
    /// 执行完成。
    ApplyDone,
    /// 执行失败但已回滚。
    ApplyRolledBack,
    /// 执行失败且回滚失败。
    ApplyRollbackFailed,
    /// 下一步：导出之后。
    NextStepsExport,
    /// 下一步：导入之后。
    NextStepsImport,
    /// 下一步：未验证提示。
    NextStepsUnverified,
    /// 通用错误前缀。
    ErrorGeneric,
    /// 按钮：返回。
    ButtonBack,
    /// 按钮：下一步。
    ButtonNext,
    /// 按钮：取消。
    ButtonCancel,
    /// 地址映射：标题。
    MappingTitle,
    /// 地址映射：说明（为何需要手动映射）。
    MappingHint,
    /// 地址映射：没有映射。
    MappingNone,
    /// 地址映射：漂移候选提示。
    MappingDriftCandidates,
    /// 地址映射：加入失败。
    MappingInvalid,
    /// 地址映射：输入框标签（文件里的地址）。
    MappingFrom,
    /// 地址映射：输入框标签（本机地址）。
    MappingTo,
    /// 地址映射：加入按钮。
    MappingAdd,
    /// 地址映射：移除按钮。
    MappingRemove,
    /// 指纹探测：标题。
    ProbeTitle,
    /// 指纹探测：说明。
    ProbeHint,
    /// 指纹探测：没有结果。
    ProbeNone,
    /// 指纹探测：敏感提示。
    ProbeSensitive,
    /// 指纹探测：按钮。
    ProbeRun,
}

impl Msg {
    /// 全部条目（测试用：保证每条在每种语言下都有文案）。
    pub const ALL: [Msg; 52] = [
        Msg::AppTitle,
        Msg::StepEnvCheck,
        Msg::StepDirection,
        Msg::StepDevices,
        Msg::StepPreview,
        Msg::StepConfirm,
        Msg::StepApply,
        Msg::StepNextSteps,
        Msg::EnvPrivileged,
        Msg::EnvNotPrivileged,
        Msg::EnvNoAdapter,
        Msg::EnvMultipleAdapters,
        Msg::EnvFastStartOn,
        Msg::EnvFastStartOff,
        Msg::EnvFastStartUnknown,
        Msg::EnvServiceRunning,
        Msg::EnvServiceStopped,
        Msg::EnvServiceUnknown,
        Msg::DirectionExport,
        Msg::DirectionImport,
        Msg::DirectionExportHint,
        Msg::DirectionImportHint,
        Msg::DevicesNone,
        Msg::DevicesSelectAll,
        Msg::PreviewNoChanges,
        Msg::PreviewChanges,
        Msg::PreviewUnchanged,
        Msg::ConfirmPrompt,
        Msg::ApplyDone,
        Msg::ApplyRolledBack,
        Msg::ApplyRollbackFailed,
        Msg::NextStepsExport,
        Msg::NextStepsImport,
        Msg::NextStepsUnverified,
        Msg::ErrorGeneric,
        Msg::ButtonBack,
        Msg::ButtonNext,
        Msg::ButtonCancel,
        Msg::MappingTitle,
        Msg::MappingHint,
        Msg::MappingNone,
        Msg::MappingDriftCandidates,
        Msg::MappingInvalid,
        Msg::MappingFrom,
        Msg::MappingTo,
        Msg::MappingAdd,
        Msg::MappingRemove,
        Msg::ProbeTitle,
        Msg::ProbeHint,
        Msg::ProbeNone,
        Msg::ProbeSensitive,
        Msg::ProbeRun,
    ];
}

/// 取文案。
pub fn text(language: Language, msg: Msg) -> &'static str {
    match language {
        Language::English => english(msg),
        Language::Chinese => chinese(msg),
    }
}

/// 英文文案。
fn english(msg: Msg) -> &'static str {
    match msg {
        Msg::AppTitle => "BlueBridge",
        Msg::StepEnvCheck => "Environment check",
        Msg::StepDirection => "Choose direction",
        Msg::StepDevices => "Choose devices",
        Msg::StepPreview => "Preview differences",
        Msg::StepConfirm => "Confirm",
        Msg::StepApply => "Apply",
        Msg::StepNextSteps => "Next steps",
        Msg::EnvPrivileged => "Privileged access is available.",
        Msg::EnvNotPrivileged => {
            "Privileged access is missing. Reading or writing system Bluetooth state needs elevation."
        }
        Msg::EnvNoAdapter => "No Bluetooth adapter was found on this system.",
        Msg::EnvMultipleAdapters => {
            "More than one adapter was found. Pick the one you want to use."
        }
        Msg::EnvFastStartOn => {
            "Windows Fast Startup is ON: shut down fully (or disable it) before switching systems."
        }
        Msg::EnvFastStartOff => "Windows Fast Startup is off.",
        Msg::EnvFastStartUnknown => "Windows Fast Startup state is unknown.",
        Msg::EnvServiceRunning => "bluetoothd is running.",
        Msg::EnvServiceStopped => "bluetoothd is stopped.",
        Msg::EnvServiceUnknown => "bluetoothd state is unknown.",
        Msg::DirectionExport => "Export from this system",
        Msg::DirectionImport => "Import into this system",
        Msg::DirectionExportHint => {
            "Read pairing keys from this system and write an export file to the shared partition."
        }
        Msg::DirectionImportHint => {
            "Read an export file from the shared partition and write its keys into this system."
        }
        Msg::DevicesNone => "No devices to show.",
        Msg::DevicesSelectAll => "Select all",
        Msg::PreviewNoChanges => "Nothing would change.",
        Msg::PreviewChanges => "The following changes would be made:",
        Msg::PreviewUnchanged => "entries already match",
        Msg::ConfirmPrompt => {
            "Apply these changes? A backup is taken first and rolled back on failure."
        }
        Msg::ApplyDone => "Done.",
        Msg::ApplyRolledBack => "Failed, but the system was restored to its previous state.",
        Msg::ApplyRollbackFailed => {
            "Failed and rollback did not fully succeed. Manual intervention is required."
        }
        Msg::NextStepsExport => {
            "Reboot into the other system, run BlueBridge there and choose \"Import into this system\"."
        }
        Msg::NextStepsImport => {
            "The keys are written. Whether a service restart or reboot is required has not been verified on real hardware yet."
        }
        Msg::NextStepsUnverified => {
            "Parts of this flow are not verified on real hardware yet; see docs/formats.md."
        }
        Msg::ErrorGeneric => "Something went wrong",
        Msg::ButtonBack => "Back",
        Msg::ButtonNext => "Next",
        Msg::ButtonCancel => "Cancel",
        Msg::MappingTitle => "Address mapping",
        Msg::MappingHint => {
            "A device may appear under a different address on the other system. BlueBridge never guesses: add an explicit mapping if the addresses differ."
        }
        Msg::MappingNone => "No address mapping is set.",
        Msg::MappingDriftCandidates => {
            "Possible drift candidates (unverified, review before adding):"
        }
        Msg::MappingInvalid => "That mapping is not valid.",
        Msg::MappingFrom => "file address",
        Msg::MappingTo => "local address",
        Msg::MappingAdd => "Add mapping",
        Msg::MappingRemove => "Remove",
        Msg::ProbeTitle => "Key fingerprints",
        Msg::ProbeHint => {
            "Fingerprints are irreversible and contain no key material. Run this on both systems and compare the values to decide the byte-order policy."
        }
        Msg::ProbeNone => "No fingerprints to show.",
        Msg::ProbeSensitive => {
            "Fingerprints can still confirm whether two keys are equal. Do not paste them into public issues."
        }
        Msg::ProbeRun => "Compute fingerprints",
    }
}

/// 中文文案。
fn chinese(msg: Msg) -> &'static str {
    match msg {
        Msg::AppTitle => "BlueBridge",
        Msg::StepEnvCheck => "环境检查",
        Msg::StepDirection => "选择方向",
        Msg::StepDevices => "选择设备",
        Msg::StepPreview => "预览差异",
        Msg::StepConfirm => "确认",
        Msg::StepApply => "执行",
        Msg::StepNextSteps => "下一步指引",
        Msg::EnvPrivileged => "已具备所需权限。",
        Msg::EnvNotPrivileged => "权限不足：读写系统蓝牙状态需要提权。",
        Msg::EnvNoAdapter => "本机没有找到蓝牙适配器。",
        Msg::EnvMultipleAdapters => "本机有多个适配器，请选择要使用的那个。",
        Msg::EnvFastStartOn => "Windows 快速启动已开启：切换系统前请完全关机（或关闭快速启动）。",
        Msg::EnvFastStartOff => "Windows 快速启动已关闭。",
        Msg::EnvFastStartUnknown => "无法判定 Windows 快速启动状态。",
        Msg::EnvServiceRunning => "bluetoothd 正在运行。",
        Msg::EnvServiceStopped => "bluetoothd 已停止。",
        Msg::EnvServiceUnknown => "无法判定 bluetoothd 状态。",
        Msg::DirectionExport => "从本系统导出",
        Msg::DirectionImport => "导入到本系统",
        Msg::DirectionExportHint => "读取本系统的配对密钥，把导出文件写到共享分区。",
        Msg::DirectionImportHint => "从共享分区读取导出文件，把其中的密钥写入本系统。",
        Msg::DevicesNone => "没有可显示的设备。",
        Msg::DevicesSelectAll => "全选",
        Msg::PreviewNoChanges => "不会产生任何改动。",
        Msg::PreviewChanges => "将产生以下改动：",
        Msg::PreviewUnchanged => "项本来就一致",
        Msg::ConfirmPrompt => "确认执行这些改动？会先备份，失败时自动回滚。",
        Msg::ApplyDone => "已完成。",
        Msg::ApplyRolledBack => "执行失败，但系统已恢复到操作前的状态。",
        Msg::ApplyRollbackFailed => "执行失败且回滚未完全成功，需要人工介入。",
        Msg::NextStepsExport => {
            "请重启到另一个系统，在那边运行 BlueBridge 并选择\"导入到本系统\"。"
        }
        Msg::NextStepsImport => "密钥已写入。是否需要重启服务或系统尚未在真机上验证。",
        Msg::NextStepsUnverified => "本流程部分环节尚未在真机验证，详见 docs/formats.md。",
        Msg::ErrorGeneric => "出错了",
        Msg::ButtonBack => "返回",
        Msg::ButtonNext => "下一步",
        Msg::ButtonCancel => "取消",
        Msg::MappingTitle => "地址映射",
        Msg::MappingHint => {
            "同一台设备在另一个系统里可能以不同地址出现。BlueBridge 绝不猜测：地址不同时请显式添加映射。"
        }
        Msg::MappingNone => "当前没有设置地址映射。",
        Msg::MappingDriftCandidates => "可能的漂移候选（未经真机验证，请自行核对后再添加）：",
        Msg::MappingInvalid => "该映射不合法。",
        Msg::MappingFrom => "文件地址",
        Msg::MappingTo => "本机地址",
        Msg::MappingAdd => "添加映射",
        Msg::MappingRemove => "移除",
        Msg::ProbeTitle => "密钥指纹",
        Msg::ProbeHint => {
            "指纹不可逆，不含任何密钥内容。请在两个系统上各运行一次，逐行比对数值以确定字节序策略。"
        }
        Msg::ProbeNone => "没有可显示的指纹。",
        Msg::ProbeSensitive => "指纹仍可用于确认两把密钥是否相同，请勿贴到公开 issue。",
        Msg::ProbeRun => "计算指纹",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_language_is_english() {
        assert_eq!(Language::default(), Language::English);
        assert_eq!(Language::English.code(), "en");
        assert_eq!(Language::Chinese.code(), "zh");
    }

    #[test]
    fn language_codes_roundtrip() {
        assert_eq!(Language::from_code("en"), Some(Language::English));
        assert_eq!(Language::from_code("zh-CN"), Some(Language::Chinese));
        assert_eq!(Language::from_code("fr"), None);
    }

    #[test]
    fn every_message_has_text_in_both_languages() {
        for msg in Msg::ALL {
            assert!(
                !text(Language::English, msg).is_empty(),
                "英文缺失：{msg:?}"
            );
            assert!(
                !text(Language::Chinese, msg).is_empty(),
                "中文缺失：{msg:?}"
            );
        }
    }

    #[test]
    fn translations_are_actually_different() {
        for msg in [
            Msg::StepEnvCheck,
            Msg::DirectionExport,
            Msg::ApplyDone,
            Msg::ButtonNext,
        ] {
            assert_ne!(
                text(Language::English, msg),
                text(Language::Chinese, msg),
                "两种语言不应完全相同：{msg:?}"
            );
        }
    }

    #[test]
    fn texts_never_look_like_keys() {
        // 文案里不应出现 32 位十六进制串（密钥形态）。
        for msg in Msg::ALL {
            for language in [Language::English, Language::Chinese] {
                let value = text(language, msg);
                let long_hex = value
                    .split_whitespace()
                    .any(|word| word.len() >= 32 && word.chars().all(|c| c.is_ascii_hexdigit()));
                assert!(!long_hex, "文案疑似含密钥：{value}");
            }
        }
    }
}
