//! 写入流程的报告类型。
//!
//! 安全要点（AGENTS.md 硬规则 1）：报告里**只有节名、键名与变更类型**，
//! 绝不包含任何值——`info` 的值可能是密钥。GUI 的"预览差异"直接展示这些结构，
//! 因此它们必须可以安全地打印、记录与快照。

use std::path::PathBuf;

use bb_core::Mac;

use crate::error::Error;

/// 单个键的变更类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChangeKind {
    /// 目标侧不存在该键，将新增。
    Added,
    /// 目标侧已有该键且值不同，将覆盖。
    Modified,
    /// 目标侧已有该键且值相同，无需改动（不会出现在 `changes` 里，只计数）。
    Unchanged,
}

/// 一个键的变更记录（**不含值**）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldChange {
    /// 节名，例如 `LinkKey`。
    pub section: String,
    /// 键名，例如 `Key`。
    pub key: String,
    /// 变更类型。
    pub kind: ChangeKind,
}

/// 单台设备的写入结果。
#[derive(Debug, Clone)]
pub struct DeviceReport {
    /// 导出文件中的设备地址。
    pub mac: Mac,
    /// 实际使用的设备目录。
    pub target_dir: PathBuf,
    /// 若通过 `alias_macs` 匹配到已有目录，记录该地址。
    pub matched_alias: Option<Mac>,
    /// 是否需要新建设备目录。
    pub creates_dir: bool,
    /// 是否需要新建 `info` 文件（目标侧尚无该设备）。
    pub creates_file: bool,
    /// 将发生的变更（不含 `Unchanged`）。
    pub changes: Vec<FieldChange>,
    /// 值本来就相同的键数量。
    pub unchanged: usize,
    /// 需要提示用户的注意事项（含"未经真机验证"的项）。
    pub warnings: Vec<String>,
    /// 备份文件路径（仅实际写入且原文件存在时）。
    pub backup: Option<PathBuf>,
    /// 是否真的写入了磁盘（dry-run 恒为 `false`）。
    pub written: bool,
}

/// 一次预览 / 写入的整体报告。
#[derive(Debug, Clone)]
pub struct ApplyReport {
    /// 本次是预览还是实际写入。
    pub mode: crate::write::Mode,
    /// 每台设备的结果，顺序与计划一致。
    pub devices: Vec<DeviceReport>,
}

/// 写入失败时的附带信息。
///
/// 失败不一定意味着"系统状态被改坏"：本类型明确区分
/// "已完全回滚"与"回滚失败（需要人工介入）"。
#[derive(Debug)]
pub struct ApplyFailure {
    /// 导致失败的首个错误。
    pub error: Box<Error>,
    /// 已完成的写入步骤是否全部成功回滚。
    /// 若失败发生在任何写入之前（没有任何需要撤销的步骤），本字段同样为 `true`，
    /// 表示系统状态未被本工具改动。
    pub rolled_back: bool,
    /// 回滚过程中失败的步骤（每条含路径与原因）。
    pub rollback_errors: Vec<String>,
    /// 失败前已经处理完的设备报告（可为空）。
    pub partial: ApplyReport,
}

/// 一个备份文件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Backup {
    /// 备份文件路径。
    pub path: PathBuf,
    /// 文件名里的时间戳标签，例如 `20261207T113000Z`。
    pub label: String,
}
