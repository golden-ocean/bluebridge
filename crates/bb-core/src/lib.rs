//! bb-core：平台无关的核心逻辑。
//!
//! 职责边界（详见 `docs/formats.md` 与根目录 `AGENTS.md`）：
//! - 数据模型、十六进制/字节/十进制转换；
//! - 导出文件格式（JSON v1）与口令加密；
//! - 密钥类型的安全约束（Zeroize、Debug 脱敏）。
//!
//! 硬性要求：本 crate 必须能在任意平台编译与测试，不含任何平台专属代码。
//!
//! 当前阶段：M1 骨架，仅有占位常量与占位测试；M2 实现数据模型与导出格式。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

/// 导出文件格式版本号，对应 `docs/formats.md` 第 2 节的 `version` 字段。
///
/// 导入时遇到高于此版本的文件必须拒绝并提示升级工具。
pub const EXPORT_FORMAT_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::EXPORT_FORMAT_VERSION;

    #[test]
    fn export_format_version_is_one() {
        // 占位测试：确认骨架可编译、可测试。真正的往返与脱敏测试在 M2 加入。
        assert_eq!(EXPORT_FORMAT_VERSION, 1);
    }
}
