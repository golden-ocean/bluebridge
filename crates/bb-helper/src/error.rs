//! bb-helper 的错误类型。

use thiserror::Error;

/// bb-helper 的统一错误类型。
///
/// 约定：错误信息**不得包含密钥**。各平台实现把底层错误转成字符串时，
/// 底层库本身已经保证脱敏。
#[derive(Debug, Error)]
pub enum Error {
    /// 请求的协议版本与本程序不一致。
    #[error("协议版本不匹配：请求 {found}，本程序 {supported}，请让两端使用同一版本")]
    ProtocolMismatch {
        /// 请求里的版本。
        found: u32,
        /// 本程序支持的版本。
        supported: u32,
    },

    /// 请求体无法解析。
    #[error("请求无法解析：{0}")]
    BadRequest(String),

    /// 该操作必须提供适配器 MAC。
    #[error("该操作需要提供适配器 MAC")]
    MissingAdapter,

    /// 该操作必须提供设备 MAC。
    #[error("该操作需要提供设备 MAC")]
    MissingDevice,

    /// 该操作必须提供导出数据。
    #[error("该操作需要提供导出数据")]
    MissingExport,

    /// 导入数据校验失败（结构、摘要或版本）。
    #[error("导入数据校验失败：{0}")]
    InvalidExport(String),

    /// 适配器 MAC 与本机不一致。
    #[error("适配器 MAC 不一致：文件为 {file}，本机为 {local}，拒绝导入")]
    AdapterMismatch {
        /// 文件里的适配器。
        file: String,
        /// 本机适配器。
        local: String,
    },

    /// 本机没有找到适配器。
    #[error("本机没有找到蓝牙适配器：{0}")]
    AdapterNotFound(String),

    /// 本机存在多个适配器，必须显式指定。
    #[error("本机存在多个蓝牙适配器，请显式指定：{0}")]
    AmbiguousAdapter(String),

    /// 当前平台不支持该操作。
    #[error("当前平台不支持该操作：{0}")]
    Unsupported(&'static str),

    /// 系统蓝牙状态读写失败。
    #[error("系统蓝牙状态读写失败：{0}")]
    Platform(String),

    /// 管道读写失败。
    #[error("管道读写失败：{0}")]
    Io(#[from] std::io::Error),

    /// JSON 处理失败。
    #[error("JSON 处理失败：{0}")]
    Json(#[from] serde_json::Error),
}

/// bb-helper 的结果别名。
pub type Result<T> = std::result::Result<T, Error>;
