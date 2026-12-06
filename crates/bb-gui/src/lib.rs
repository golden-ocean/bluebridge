//! bb-gui：向导式界面。
//!
//! 职责边界：
//! - 向导状态机（环境检查 → 选择方向 → 选择设备 → 预览差异 → 确认 → 执行 →
//!   下一步指引）与界面渲染严格分离，状态机必须可无界面运行以便测试；
//! - 界面语言：前期英文，中文后置（i18n 抽象先预留）；
//! - 渲染库（egui/eframe）在 M6 引入，届时锁定具体版本并复核许可证。
//!
//! 当前阶段：M1 骨架；M6 实现状态机与界面。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

/// 默认界面语言（前期英文，中文在 i18n 抽象就绪后启用）。
pub const DEFAULT_LANGUAGE: &str = "en";

/// 向导步骤的稳定顺序，供状态机与测试共用。
pub const WIZARD_STEPS: [&str; 7] = [
    "env-check",
    "direction",
    "devices",
    "preview",
    "confirm",
    "apply",
    "next-steps",
];

#[cfg(test)]
mod tests {
    use super::{DEFAULT_LANGUAGE, WIZARD_STEPS};

    #[test]
    fn wizard_steps_are_unique() {
        // 占位测试：步骤名必须唯一，否则状态机跳转会出现歧义。
        let mut steps = WIZARD_STEPS.to_vec();
        steps.sort_unstable();
        steps.dedup();
        assert_eq!(steps.len(), WIZARD_STEPS.len());
    }

    #[test]
    fn default_language_is_english() {
        assert_eq!(DEFAULT_LANGUAGE, "en");
    }
}
