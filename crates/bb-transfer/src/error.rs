//! bb-transfer 的错误类型。

use std::path::PathBuf;

use thiserror::Error;

/// bb-transfer 的统一错误类型。
#[derive(Debug, Error)]
pub enum Error {
    /// 文件名不符合导出文件命名规则（防止路径注入与误覆盖）。
    #[error("文件名不合法（只接受 bluebridge-<适配器MAC>-<时间戳>.bbexp）：{0}")]
    BadName(String),

    /// 传输目录不是绝对路径。
    #[error("传输目录必须是绝对路径：{0}")]
    DirNotAbsolute(PathBuf),

    /// 传输目录不存在或不是目录。
    #[error("传输目录不存在或不是目录：{0}")]
    DirNotUsable(PathBuf),

    /// 文件不存在。
    #[error("文件不存在：{0}")]
    NotFound(PathBuf),

    /// 目标文件已存在，拒绝覆盖（避免误覆盖另一个系统的导出）。
    #[error("目标文件已存在，拒绝覆盖：{0}")]
    AlreadyExists(PathBuf),

    /// 文件系统操作失败。
    #[error("{context}失败：{source}")]
    Io {
        /// 正在做什么。
        context: &'static str,
        /// 底层错误。
        source: std::io::Error,
    },

    /// 文件在预览之后被改动（TOCTOU 防护）。
    #[error("文件在预览之后被改动（指纹不一致），请重新预览：{0}")]
    FingerprintMismatch(String),

    /// 该传输方式本期未实现。
    #[error("该传输方式本期未实现：{0}")]
    Unsupported(&'static str),

    /// 导出文件内容无效。
    #[error(transparent)]
    Core(#[from] bb_core::Error),
}

/// bb-transfer 的结果别名。
pub type Result<T> = std::result::Result<T, Error>;
