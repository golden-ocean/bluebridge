//! bb-bluez 的错误类型。
//!
//! 约定：
//! - 库 crate 统一用 thiserror，应用层再决定日志与退出码；
//! - **任何错误信息都不得包含密钥内容**：`info` 里的 `Key` / `Rand` / `EDiv`
//!   都是密钥或密钥派生量，解析失败时只报告"哪个节的哪个键、为什么不合法"，
//!   绝不回显原始值；
//! - 路径可以出现在错误里（路径只由已校验的 MAC 构造，不含自由文本）。

use std::path::PathBuf;

use thiserror::Error;

/// bb-bluez 的统一错误类型。
#[derive(Debug, Error)]
pub enum Error {
    /// `info` 文件不是合法的 UTF-8。
    #[error("info 文件不是合法的 UTF-8 文本")]
    NotUtf8,

    /// `info` 文件超过大小上限，拒绝读取（防止误读异常大文件）。
    #[error("info 文件过大：{size} 字节，上限 {limit} 字节")]
    TooLarge {
        /// 实际大小（字节）。
        size: u64,
        /// 允许的上限（字节）。
        limit: u64,
    },

    /// 状态目录不是绝对路径。
    #[error("BlueZ 状态目录必须是绝对路径：{0}")]
    StateDirNotAbsolute(PathBuf),

    /// 路径存在但类型不符合预期（例如目标是符号链接或目录）。
    #[error("路径不安全（{reason}）：{path}")]
    UnsafePath {
        /// 出问题的路径。
        path: PathBuf,
        /// 不安全的原因。
        reason: &'static str,
    },

    /// 检测到旧版 BlueZ 的单文件布局，本项目只支持 `info` 目录结构。
    #[error("检测到旧版 BlueZ 布局（本项目只支持 info 目录结构）：{path}")]
    LegacyLayout {
        /// 旧布局文件路径。
        path: PathBuf,
    },

    /// 文件系统操作失败。
    #[error("{context}失败：{source}")]
    Io {
        /// 正在做什么（不含路径，路径由调用方按需拼进上下文）。
        context: &'static str,
        /// 底层错误。
        source: std::io::Error,
    },

    /// 涉及未经真机验证的转换规则，必须由调用方显式指定策略。
    #[error("以下字段的转换规则未经真机验证，必须显式指定策略后才能继续：{fields}")]
    NeedsVerification {
        /// 受影响的字段与对应待验证项。
        fields: String,
    },

    /// 存在多个 LTK 节且密钥不一致，无法自动决定取哪一个。
    #[error("存在多个 LTK 节且密钥不一致，请在策略中显式指定来源：{sections}")]
    AmbiguousLtk {
        /// 涉及的节名。
        sections: String,
    },

    /// 存在多个 CSRK 节且密钥不一致，无法自动决定取哪一个。
    #[error("存在多个 CSRK 节且密钥不一致，请在策略中显式指定来源：{sections}")]
    AmbiguousCsrk {
        /// 涉及的节名。
        sections: String,
    },

    /// 某个键的值无法解析（**不回显原始值**，它可能是密钥）。
    #[error("[{section}] {key} 的值无法解析：{reason}")]
    InvalidValue {
        /// 节名。
        section: String,
        /// 键名。
        key: String,
        /// 失败原因（不含原始值）。
        reason: &'static str,
    },

    /// 缺少必需的键。
    #[error("info 文件缺少必需字段：[{section}] {key}")]
    MissingField {
        /// 节名。
        section: String,
        /// 键名。
        key: String,
    },

    /// 设备形态无法用导出格式 v1 表示。
    #[error("当前设备形态无法用导出格式 v1 表示：{reason}")]
    UnsupportedDevice {
        /// 原因说明。
        reason: String,
    },

    /// 写入后复核失败：磁盘内容与预期不一致（可能被 bluetoothd 或其他进程改动）。
    #[error("写入后复核失败，文件已被其他进程改动：{0}")]
    VerifyFailed(PathBuf),

    /// 回滚某一步失败，需要人工介入。
    #[error("回滚失败，需要人工介入：{path}（{source}）")]
    RollbackFailed {
        /// 未能恢复的路径。
        path: PathBuf,
        /// 底层错误。
        source: std::io::Error,
    },

    /// bb-core 的错误（密钥格式、MAC 校验等）。
    #[error(transparent)]
    Core(#[from] bb_core::Error),
}

/// bb-bluez 的结果别名。
pub type Result<T> = std::result::Result<T, Error>;
