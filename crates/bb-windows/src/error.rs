//! bb-windows 的错误类型。
//!
//! 约定：
//! - 路径与值名可以出现在错误里（它们只由已校验的 MAC 与布局常量构造）；
//! - **任何错误信息都不得包含密钥内容**：值长度、类型不符时只报长度与类型，
//!   绝不回显字节或数值。

use thiserror::Error;

/// bb-windows 的统一错误类型。
#[derive(Debug, Error)]
pub enum Error {
    /// 注册表键不存在。
    #[error("注册表键不存在：{0}")]
    KeyNotFound(String),

    /// 注册表键非空，无法删除（回滚时出现说明有并发写入，需要人工介入）。
    #[error("注册表键非空，无法删除：{0}")]
    KeyNotEmpty(String),

    /// 值的类型与预期不符。
    #[error("值类型不符：{path}\\{name} 期望 {expected}，实际 {actual}")]
    ValueType {
        /// 键路径。
        path: String,
        /// 值名。
        name: String,
        /// 期望类型标签。
        expected: &'static str,
        /// 实际类型标签。
        actual: &'static str,
    },

    /// 值的长度与预期不符。
    #[error("值长度不符：{path}\\{name} 期望 {expected} 字节，实际 {actual} 字节")]
    ValueLength {
        /// 键路径。
        path: String,
        /// 值名。
        name: String,
        /// 期望字节数。
        expected: usize,
        /// 实际字节数。
        actual: usize,
    },

    /// 数值超出允许范围。
    #[error("数值超出允许范围：{field} = {value}")]
    OutOfRange {
        /// 字段名。
        field: &'static str,
        /// 实际取值。
        value: String,
    },

    /// 注册表布局与预期不符（很可能是 docs/formats.md V1/V2 尚未验证）。
    #[error(
        "注册表布局与预期不符（{reason}）：{path}；请用 probe 导出脱敏结构后回填 docs/formats.md"
    )]
    LayoutMismatch {
        /// 出问题的键路径。
        path: String,
        /// 原因。
        reason: &'static str,
    },

    /// 涉及未经真机验证的转换规则，必须由调用方显式指定策略。
    #[error("以下字段的转换规则未经真机验证，必须显式指定策略后才能继续：{fields}")]
    NeedsVerification {
        /// 受影响的字段与对应待验证项。
        fields: String,
    },

    /// 注册表路径缺少可识别的根键前缀。
    #[error("不支持的注册表路径（缺少根键前缀）：{0}")]
    BadPath(String),

    /// 试图写入本项目不支持的值类型。
    #[error("不支持写入的值类型（仅支持 REG_BINARY / REG_DWORD / REG_QWORD / REG_SZ）：{0}")]
    UnsupportedValueType(u32),

    /// UTF-16 解码失败。
    #[error("UTF-16 解码失败（注册表字符串值损坏）")]
    BadUtf16,

    /// 注册表访问失败。
    #[error("注册表访问失败（{context}）：{source}")]
    Io {
        /// 正在做什么。
        context: &'static str,
        /// 底层错误。
        source: std::io::Error,
    },

    /// 写入后复核失败：读回的值与预期不一致（可能被其他进程并发改写）。
    #[error("写入后复核失败，值已被其他进程改动：{path}\\{name}")]
    VerifyFailed {
        /// 键路径。
        path: String,
        /// 值名。
        name: String,
    },

    /// 回滚某一步失败，需要人工介入。
    #[error("回滚失败，需要人工介入：{path}（{source}）")]
    RollbackFailed {
        /// 未能恢复的键路径。
        path: String,
        /// 底层错误。
        source: std::io::Error,
    },

    /// bb-core 的错误（密钥格式、MAC 校验等）。
    #[error(transparent)]
    Core(#[from] bb_core::Error),
}

/// bb-windows 的结果别名。
pub type Result<T> = std::result::Result<T, Error>;
