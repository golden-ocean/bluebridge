//! bb-gui 的错误类型。

use thiserror::Error;

/// bb-gui 的统一错误类型。
#[derive(Debug, Error)]
pub enum Error {
    /// 特权帮助程序调用失败（进程无法启动、管道断开等）。
    #[error("特权帮助程序调用失败：{0}")]
    Helper(String),

    /// 帮助程序返回了失败响应。
    #[error("帮助程序返回了失败响应：{0}")]
    HelperRejected(String),

    /// 当前平台或配置不支持。
    #[error("当前平台或配置不支持：{0}")]
    Unsupported(&'static str),

    /// 传输失败。
    #[error("传输失败：{0}")]
    Transfer(#[from] bb_transfer::Error),

    /// 导出数据无效。
    #[error("导出数据无效：{0}")]
    Core(#[from] bb_core::Error),

    /// JSON 处理失败。
    #[error("JSON 处理失败：{0}")]
    Json(#[from] serde_json::Error),

    /// 文件系统操作失败。
    #[error("{context}失败：{source}")]
    Io {
        /// 正在做什么。
        context: &'static str,
        /// 底层错误。
        source: std::io::Error,
    },

    /// 字体文件超过大小上限。
    #[error("字体文件过大：{size} 字节，上限 {limit} 字节")]
    FontTooLarge {
        /// 实际大小。
        size: u64,
        /// 上限。
        limit: u64,
    },

    /// 状态机步骤顺序错误。
    #[error("需要先完成上一步：{0}")]
    WrongStep(&'static str),

    /// 没有选择任何设备。
    #[error("没有选择任何设备")]
    NothingSelected,
}

/// bb-gui 的结果别名。
pub type Result<T> = std::result::Result<T, Error>;
