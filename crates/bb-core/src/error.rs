//! bb-core 的错误类型。
//!
//! 约定：
//! - 库 crate 统一使用本错误类型（thiserror），应用层再决定日志与退出码；
//! - **任何错误信息都不得包含密钥内容**：十六进制相关错误只报告长度与位置类别，
//!   绝不回显原始字符串。

use thiserror::Error;

/// bb-core 的统一错误类型。
#[derive(Debug, Error)]
pub enum Error {
    /// 十六进制字符串长度为奇数，无法按字节解析。
    #[error("十六进制字符串长度为奇数：{actual} 个字符")]
    HexOddLength { actual: usize },

    /// 十六进制字符串包含 0-9 / A-F / a-f 之外的字符。
    #[error("十六进制字符串包含非法字符（仅允许 0-9、A-F、a-f）")]
    HexChar,

    /// 定长密钥的长度与预期不符。
    #[error("密钥长度不符：期望 {expected} 字节，实际 {actual} 字节")]
    KeyLength { expected: usize, actual: usize },

    /// MAC 地址格式非法。
    #[error("MAC 地址格式非法（仅接受 AABBCCDDEEFF、AA:BB:CC:DD:EE:FF 或 AA-BB-CC-DD-EE-FF）")]
    MacFormat,

    /// 时间戳不是合法的 RFC3339。
    #[error("时间戳不是合法的 RFC3339：{0}")]
    Timestamp(String),

    /// 导出文件的 `format` 字段不是本项目的格式标识。
    #[error("导出文件格式标识不符：{0}")]
    FormatTag(String),

    /// 导出文件版本高于本工具支持的版本。
    #[error("导出文件版本 {found} 高于本工具支持的版本 {supported}，请升级 BlueBridge")]
    UnsupportedVersion { found: u32, supported: u32 },

    /// 摘要算法不是本工具支持的算法。
    #[error("不支持的摘要算法：{0}")]
    UnsupportedAlgorithm(String),

    /// 数值字段超出允许范围。
    #[error("字段 {field} 取值超出允许范围：{value}")]
    OutOfRange { field: &'static str, value: String },

    /// 设备的 `kind` 标记与实际携带的密钥不一致。
    #[error("设备 {mac} 的类型标记 {kind} 与实际携带的密钥不一致")]
    KindMismatch { mac: String, kind: &'static str },

    /// 设备带有 `ble` 段，但其中没有任何密钥（LTK / IRK / CSRK 全缺）。
    #[error("设备 {mac} 的 ble 段不包含任何密钥（LTK / IRK / CSRK 全缺），无法用于同步")]
    EmptyBleKeys { mac: String },

    /// 设备的 `alias_macs` 包含了自身地址。
    #[error("设备 {mac} 的 alias_macs 包含自身地址（自映射会导致查找歧义）")]
    SelfAlias { mac: String },

    /// 设备的 `alias_macs` 内部出现重复地址。
    #[error("设备 {mac} 的 alias_macs 中地址 {alias} 重复出现")]
    DuplicateAlias { mac: String, alias: String },

    /// 地址映射把一个地址映射到它自己。
    #[error("地址映射非法：{0} 不能映射到自身")]
    SelfMapping(String),

    /// 地址映射的源地址同时是另一条映射的目标地址（链式映射）。
    #[error("地址映射非法：{from} -> {to} 构成链式映射（{to} 已是另一条映射的目标）")]
    ChainedMapping { from: String, to: String },

    /// 多个源地址映射到同一个目标地址。
    #[error("地址映射非法：目标地址 {0} 被多条映射共用")]
    DuplicateMappingTarget(String),

    /// 导出文件中同一台设备出现多次。
    #[error("导出文件中设备 {0} 重复出现")]
    DuplicateDevice(String),

    /// 自由文本字段超过长度上限。
    #[error("字段 {field} 超过长度上限 {max} 个字符")]
    TextTooLong { field: &'static str, max: usize },

    /// 自由文本字段包含控制字符。
    #[error("字段 {field} 含有控制字符")]
    TextHasControlChars { field: &'static str },

    /// payload 摘要与文件内容不匹配（文件被截断或被改动）。
    #[error("导出文件摘要不匹配：文件可能被截断或被改动，请重新导出")]
    DigestMismatch,

    /// 导出文件的适配器 MAC 与本机不一致。
    #[error("适配器 MAC 不一致：文件为 {file}，本机为 {local}，拒绝导入")]
    AdapterMismatch { file: String, local: String },

    /// 口令长度不足。
    #[error("口令长度不足：至少需要 {min} 个字符")]
    WeakPassphrase { min: usize },

    /// 文件是加密的导出文件，但调用方没有提供口令。
    #[error("文件是加密的导出文件，需要提供口令")]
    PassphraseRequired,

    /// age 加密失败。
    #[error("口令加密失败：{0}")]
    Encrypt(String),

    /// age 解密失败（口令错误或文件损坏）。
    #[error("口令解密失败（口令错误或文件损坏）：{0}")]
    Decrypt(String),

    /// JSON 序列化 / 反序列化失败。
    #[error("JSON 处理失败：{0}")]
    Json(String),

    /// 文件内容既不是 JSON 也不是 age 密文。
    #[error("无法识别的文件内容：既不是 JSON 也不是 age 密文")]
    UnknownContent,
}

/// bb-core 的结果别名。
pub type Result<T> = std::result::Result<T, Error>;
