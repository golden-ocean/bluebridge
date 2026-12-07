//! bb-gui：向导式界面。
//!
//! 职责边界：
//! - 向导状态机（[`flow::Wizard`]：环境检查 → 选择方向 → 选择设备 → 预览差异 →
//!   确认 → 执行 → 下一步指引）与界面渲染严格分离，状态机可无界面运行以便测试；
//! - 界面语言：英文与中文同时提供（[`i18n`]），前期默认英文；
//! - 中文字体：运行时探测系统字体（[`font`]），不内嵌 CJK 子集；
//! - 后端抽象（[`backend`]）：状态机与"特权帮助程序 + 共享分区传输"之间的唯一接口；
//! - egui 渲染层在 M6 的后半段接入，本库不依赖任何 GUI 类型。
//!
//! 硬性约束：状态机不做任何系统写入——写入只经 [`backend::Backend::apply_write`]
//! 交给特权帮助程序；预览（dry-run）在后端层面零写入。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

pub mod backend;
pub mod error;
pub mod flow;
pub mod font;
pub mod i18n;

pub use backend::{
    Backend, Elevation, HelperBackend, HelperClient, LoadedExport, Policies, SubprocessHelper,
    WriteOutcome,
};
pub use error::{Error, Result};
pub use flow::{Direction, Step, Wizard};
pub use font::{FontPlan, detect_cjk_font, load_font_bytes};
pub use i18n::{Language, Msg, text};

/// 默认界面语言代码（前期英文）。
pub const DEFAULT_LANGUAGE: &str = "en";

/// 默认语言。
pub fn default_language() -> Language {
    Language::English
}

#[cfg(test)]
mod tests {
    use super::{DEFAULT_LANGUAGE, Language, Step, default_language};

    #[test]
    fn default_language_is_english() {
        assert_eq!(DEFAULT_LANGUAGE, "en");
        assert_eq!(default_language(), Language::English);
        assert_eq!(default_language().code(), DEFAULT_LANGUAGE);
    }

    #[test]
    fn wizard_has_seven_steps() {
        assert_eq!(Step::ORDER.len(), 7);
    }
}
