//! 写入流程：预览（dry-run）、备份、原子写入、复核与回滚。
//!
//! 硬性要求（AGENTS.md 硬规则 4、6、9）：
//! - **dry-run 零写入**：不创建备份、不写临时文件、不创建目录、不改 mtime；
//! - 先备份、再"临时文件 + 原子重命名"写入，写入后复核；
//! - 任一步失败都按逆序回滚全部已完成步骤，并在报告里区分"已回滚"与"回滚失败"；
//! - 报告只含节名 / 键名 / 变更类型，**不含任何值**。
//!
//! 本模块不做重命名（地址漂移处理留到 M7），也**不启停 bluetoothd**：
//! 写入时机与服务交互属于待真机验证项（V5），服务启停属于特权操作（M5 的 bb-helper）。

use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use bb_core::{Device, Mac};
use zeroize::Zeroizing;

use crate::convert::{self, ConversionPolicy};
use crate::error::{Error, Result};
use crate::ini::InfoDoc;
use crate::report::{ApplyFailure, ApplyReport, Backup, DeviceReport};
use crate::store::{BACKUP_SUFFIX, INFO_FILE_NAME, StateDir};

/// 读取 `info` 文件的大小上限（字节）。
///
/// 正常 `info` 只有几 KB；设上限是为了避免误读异常大文件把内存撑爆。
pub const MAX_INFO_BYTES: u64 = 1 << 20;

/// 临时文件名前缀（以 `.` 开头，避免被 BlueZ 当成状态文件）。
const TEMP_PREFIX: &str = ".bb-tmp-";

/// 本次运行是预览还是实际写入。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 只读预览：对文件系统零写入。
    DryRun,
    /// 实际写入。
    Apply,
}

/// 单台设备的写入计划。
#[derive(Debug, Clone)]
pub struct DevicePlan {
    /// 目标数据（来自导出文件）。
    pub device: Device,
    /// 转换策略（未经真机验证的项必须显式指定）。
    pub policy: ConversionPolicy,
}

/// 一次写入计划。
#[derive(Debug, Clone)]
pub struct WritePlan {
    /// 适配器 MAC（必须与本机一致，调用方负责校验）。
    pub adapter: Mac,
    /// 待写入的设备。
    pub items: Vec<DevicePlan>,
    /// 手动地址映射（文件地址 → 本机地址）；默认为空，即不做映射。
    ///
    /// 映射只能由用户显式给出（docs/formats.md V8：漂移规律未经真机验证，
    /// 自动猜测会把密钥写到错误的设备上）。
    pub mapping: bb_core::AddressMap,
}

impl WritePlan {
    /// 构造计划（不带地址映射）。
    pub fn new(adapter: Mac, items: Vec<DevicePlan>) -> Self {
        Self {
            adapter,
            items,
            mapping: bb_core::AddressMap::new(),
        }
    }

    /// 构造带地址映射的计划。
    pub fn with_mapping(
        adapter: Mac,
        items: Vec<DevicePlan>,
        mapping: bb_core::AddressMap,
    ) -> Self {
        Self {
            adapter,
            items,
            mapping,
        }
    }
}

/// 已读取的 `info` 文件。
struct Existing {
    /// 解析后的文档。
    doc: InfoDoc,
    /// 原文件权限（仅 Unix）。
    mode: Option<u32>,
}

/// 目标位置解析结果。
struct Target {
    /// 设备目录。
    dir: PathBuf,
    /// `info` 文件路径。
    info_path: PathBuf,
    /// 是否需要新建目录。
    creates_dir: bool,
    /// 通过 `alias_macs` 匹配到已有目录时记录该地址。
    matched_alias: Option<Mac>,
}

/// 需要撤销的步骤。
enum Undo {
    /// 用备份覆盖回原文件。
    RestoreFile { backup: PathBuf, target: PathBuf },
    /// 删除本次新建的文件。
    RemoveFile { path: PathBuf },
    /// 删除本次新建的目录（必须为空）。
    RemoveDir { path: PathBuf },
}

/// 预览：只读，不产生任何写入。
pub fn preview(
    state: &StateDir,
    plan: &WritePlan,
) -> std::result::Result<ApplyReport, ApplyFailure> {
    run(state, plan, Mode::DryRun)
}

/// 实际写入：备份 → 原子写入 → 复核，失败自动回滚。
pub fn apply(state: &StateDir, plan: &WritePlan) -> std::result::Result<ApplyReport, ApplyFailure> {
    run(state, plan, Mode::Apply)
}

/// 从备份恢复 `info`（原子覆盖）。
pub fn restore(backup: &Path, target: &Path) -> Result<()> {
    let meta = fs::metadata(backup).map_err(|source| Error::Io {
        context: "读取备份元数据",
        source,
    })?;
    let bytes = Zeroizing::new(fs::read(backup).map_err(|source| Error::Io {
        context: "读取备份",
        source,
    })?);
    atomic_write(target, bytes.as_slice(), file_mode(&meta))
}

/// 列出某个设备目录下的全部备份（按时间戳标签升序）。
pub fn list_backups(device_dir: &Path) -> Result<Vec<Backup>> {
    let entries = fs::read_dir(device_dir).map_err(|source| Error::Io {
        context: "读取备份目录",
        source,
    })?;
    let prefix = format!("{INFO_FILE_NAME}.");
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            context: "读取备份目录项",
            source,
        })?;
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        // 先取出标签（借用 path），再把 path 移入结构体。
        let Some(label) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix(prefix.as_str()))
            .and_then(|rest| rest.strip_suffix(BACKUP_SUFFIX))
            .map(str::to_string)
        else {
            continue;
        };
        out.push(Backup { path, label });
    }
    out.sort_by(|left, right| left.label.cmp(&right.label));
    Ok(out)
}

/// 预览或写入的主流程。
fn run(
    state: &StateDir,
    plan: &WritePlan,
    mode: Mode,
) -> std::result::Result<ApplyReport, ApplyFailure> {
    let mut report = ApplyReport {
        mode,
        devices: Vec::new(),
    };
    let mut undo: Vec<Undo> = Vec::new();

    for item in &plan.items {
        match process_device(state, plan, item, mode, &mut undo) {
            Ok(device_report) => report.devices.push(device_report),
            Err(error) => {
                let (rolled_back, rollback_errors) = rollback(&mut undo);
                return Err(ApplyFailure {
                    error: Box::new(error),
                    rolled_back,
                    rollback_errors,
                    partial: report,
                });
            }
        }
    }

    Ok(report)
}

/// 处理单台设备。
fn process_device(
    state: &StateDir,
    plan: &WritePlan,
    item: &DevicePlan,
    mode: Mode,
    undo: &mut Vec<Undo>,
) -> Result<DeviceReport> {
    let device = &item.device;
    let target = resolve_target(state, plan, device)?;

    // 读现有 info（dry-run 也只读）。
    let existing = read_info(&target.info_path)?;
    let creates_file = existing.is_none();
    let original_mode = existing.as_ref().and_then(|existing| existing.mode);
    let mut doc = match existing {
        Some(existing) => existing.doc,
        None => InfoDoc::new(),
    };

    // 只在内存里计算变更。
    let outcome = convert::apply_device(&mut doc, device, &item.policy, creates_file)?;

    let mut report = DeviceReport {
        mac: device.mac,
        target_dir: target.dir.clone(),
        matched_alias: target.matched_alias,
        creates_dir: target.creates_dir,
        creates_file,
        changes: outcome.changes,
        unchanged: outcome.unchanged,
        warnings: outcome.warnings,
        backup: None,
        written: false,
    };

    if mode == Mode::DryRun {
        // dry-run 到此为止：不创建目录、不写备份、不写临时文件。
        return Ok(report);
    }

    // 1) 目录（回滚时必须先删文件再删目录，所以先登记目录的撤销步骤）。
    if target.creates_dir {
        fs::create_dir(&target.dir).map_err(|source| Error::Io {
            context: "创建设备目录",
            source,
        })?;
        undo.push(Undo::RemoveDir {
            path: target.dir.clone(),
        });
    }

    // 2) 备份（新建文件时无需备份，撤销步骤是"删除文件"）。
    if creates_file {
        undo.push(Undo::RemoveFile {
            path: target.info_path.clone(),
        });
    } else {
        let backup = backup_file(&target.info_path)?;
        report.backup = Some(backup.clone());
        undo.push(Undo::RestoreFile {
            backup,
            target: target.info_path.clone(),
        });
    }

    // 3) 原子写入。
    let bytes = doc.to_bytes();
    atomic_write(&target.info_path, bytes.as_slice(), original_mode)?;

    // 4) 复核：磁盘内容必须与预期一致（防止 bluetoothd 或其他进程并发改写）。
    verify(&target.info_path, bytes.as_slice())?;

    report.written = true;
    Ok(report)
}

/// 解析目标目录：按映射 → `mac` → `alias_macs` 的顺序查找已有目录，找不到则准备新建。
///
/// 查找顺序（先命中者胜）：
/// 1. 手动地址映射给出的本机地址（用户显式指定，优先级最高）；
/// 2. 设备自身的 `mac`；
/// 3. `alias_macs` 里的其他地址。
///
/// 本函数**不做任何重命名**：即使通过别名或映射命中了已有目录，也只写那个目录，
/// 不把它改名成 `device.mac`。目录重命名属于破坏性操作（会丢弃目录里的其他状态），
/// 因此本项目不自动做，需要用户手工处理。
fn resolve_target(state: &StateDir, plan: &WritePlan, device: &Device) -> Result<Target> {
    if let Some(path) = state.legacy_linkkeys(&plan.adapter)? {
        return Err(Error::LegacyLayout { path });
    }

    // 候选地址及其"命中来源"标记：(地址, 是否来自映射, 是否来自别名)。
    let mut candidates: Vec<(Mac, bool, bool)> = Vec::new();
    if let Some(mapped) = plan.mapping.get(&device.mac) {
        candidates.push((mapped, true, false));
    }
    candidates.push((device.mac, false, false));
    for alias in &device.alias_macs {
        candidates.push((*alias, false, true));
    }

    for (candidate, from_mapping, from_alias) in candidates {
        if let Some(dir) = state.find_device_dir(&plan.adapter, &candidate)? {
            ensure_not_symlink(&dir)?;
            return Ok(Target {
                info_path: dir.join(INFO_FILE_NAME),
                dir,
                creates_dir: false,
                matched_alias: if from_mapping || from_alias {
                    Some(candidate)
                } else {
                    None
                },
            });
        }
    }

    // 都不存在：按映射后的地址新建（映射优先），否则用设备自身地址。
    let new_address = plan.mapping.resolve(&device.mac);
    let dir = state.device_dir(&plan.adapter, &new_address);
    Ok(Target {
        info_path: dir.join(INFO_FILE_NAME),
        dir,
        creates_dir: true,
        matched_alias: None,
    })
}

/// 读取并解析 `info` 文件；不存在时返回 `None`。
///
/// 公开给特权帮助程序（`bb-helper`）做"只读导出"使用：
/// 读取路径与写入路径共用同一套安全检查（符号链接、大小上限、UTF-8）。
pub fn read_info_doc(path: &Path) -> Result<Option<InfoDoc>> {
    Ok(read_info(path)?.map(|existing| existing.doc))
}

/// 读取 `info` 文件；不存在返回 `None`。
fn read_info(path: &Path) -> Result<Option<Existing>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(Error::Io {
                context: "读取 info 元数据",
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        return Err(Error::UnsafePath {
            path: path.to_path_buf(),
            reason: "info 是符号链接",
        });
    }
    if !meta.is_file() {
        return Err(Error::UnsafePath {
            path: path.to_path_buf(),
            reason: "info 不是普通文件",
        });
    }
    if meta.len() > MAX_INFO_BYTES {
        return Err(Error::TooLarge {
            size: meta.len(),
            limit: MAX_INFO_BYTES,
        });
    }
    let bytes = Zeroizing::new(fs::read(path).map_err(|source| Error::Io {
        context: "读取 info",
        source,
    })?);
    let doc = InfoDoc::parse_bytes(bytes.as_slice())?;
    Ok(Some(Existing {
        doc,
        mode: file_mode(&meta),
    }))
}

/// 拒绝符号链接目录（避免写入被重定向到状态目录之外）。
fn ensure_not_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => Err(Error::UnsafePath {
            path: path.to_path_buf(),
            reason: "设备目录是符号链接",
        }),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::Io {
            context: "读取目录元数据",
            source,
        }),
    }
}

/// 把原文件复制为带时间戳的 `.bak`。
///
/// 备份与原文件放在同一目录（同一文件系统），保证回滚时的原子替换可行。
/// 备份文件以 `create_new` + `0600` 创建，避免覆盖已有备份与权限窗口。
fn backup_file(path: &Path) -> Result<PathBuf> {
    let stamp = timestamp_label();
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(INFO_FILE_NAME);
    for attempt in 0..100u32 {
        let suffix = if attempt == 0 {
            String::new()
        } else {
            format!("-{}", attempt + 1)
        };
        let candidate = path.with_file_name(format!("{file_name}.{stamp}{suffix}{BACKUP_SUFFIX}"));
        match copy_new(path, &candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(Error::Io {
                    context: "创建备份",
                    source,
                });
            }
        }
    }
    Err(Error::Io {
        context: "创建备份（同名备份过多）",
        source: io::Error::other("too many backup name collisions"),
    })
}

/// 以"仅当前用户可读写"的权限新建文件并复制内容。
fn copy_new(source: &Path, destination: &Path) -> io::Result<()> {
    let mut input = fs::File::open(source)?;
    let mut output = open_private_new(destination)?;
    io::copy(&mut input, &mut output)?;
    output.sync_all()
}

/// 以 `create_new` + `0600` 打开文件（Unix）；其他平台退化为 `create_new`。
fn open_private_new(path: &Path) -> io::Result<fs::File> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// 原子写入：临时文件 → fsync → 设定权限 → rename → fsync 目录。
///
/// 临时文件与目标在同一目录（同一文件系统），`rename` 因此是原子的。
/// 失败时删除临时文件；目标文件要么是旧内容，要么是新内容，不会出现半截文件。
fn atomic_write(path: &Path, contents: &[u8], mode: Option<u32>) -> Result<()> {
    let dir = path.parent().ok_or_else(|| Error::UnsafePath {
        path: path.to_path_buf(),
        reason: "缺少父目录",
    })?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or(INFO_FILE_NAME);

    // 用 create_new 选取未被占用的临时文件名，避免跟随攻击者预置的符号链接。
    let mut opened: Option<(fs::File, PathBuf)> = None;
    for attempt in 0..100u32 {
        let candidate = dir.join(format!(".{file_name}{TEMP_PREFIX}{attempt}"));
        match open_private_new(&candidate) {
            Ok(file) => {
                opened = Some((file, candidate));
                break;
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(source) => {
                return Err(Error::Io {
                    context: "创建临时文件",
                    source,
                });
            }
        }
    }
    let Some((mut file, temp_path)) = opened else {
        return Err(Error::Io {
            context: "创建临时文件（同名过多）",
            source: io::Error::other("too many temp name collisions"),
        });
    };

    let result = (|| -> io::Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        if let Some(mode) = mode {
            set_mode(&temp_path, mode)?;
        }
        fs::rename(&temp_path, path)?;
        sync_dir(dir);
        Ok(())
    })();

    if let Err(source) = result {
        // 尽力删除临时文件；即使删除失败，目标文件也未被改动。
        let _ = fs::remove_file(&temp_path);
        return Err(Error::Io {
            context: "原子写入",
            source,
        });
    }
    Ok(())
}

/// 复核磁盘内容是否与预期一致。
fn verify(path: &Path, expected: &[u8]) -> Result<()> {
    let actual = Zeroizing::new(fs::read(path).map_err(|source| Error::Io {
        context: "写入后复核读取",
        source,
    })?);
    if actual.as_slice() == expected {
        Ok(())
    } else {
        Err(Error::VerifyFailed(path.to_path_buf()))
    }
}

/// 按逆序撤销全部已登记的步骤。
///
/// 返回（是否全部成功，失败步骤的说明）。
fn rollback(undo: &mut Vec<Undo>) -> (bool, Vec<String>) {
    let mut errors = Vec::new();
    while let Some(step) = undo.pop() {
        let outcome = match step {
            Undo::RestoreFile { backup, target } => {
                restore(&backup, &target).map_err(|error| Error::RollbackFailed {
                    path: target.clone(),
                    source: io::Error::other(error.to_string()),
                })
            }
            Undo::RemoveFile { path } => remove_file_if_exists(&path),
            Undo::RemoveDir { path } => remove_dir_if_empty(&path),
        };
        if let Err(error) = outcome {
            errors.push(error.to_string());
        }
    }
    (errors.is_empty(), errors)
}

/// 删除文件（不存在视为成功）。
fn remove_file_if_exists(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::RollbackFailed {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// 删除空目录（不存在或非空都视为失败，需要人工介入）。
fn remove_dir_if_empty(path: &Path) -> Result<()> {
    match fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(source) => Err(Error::RollbackFailed {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// 生成备份文件名用的 UTC 时间戳标签，例如 `20261207T113000Z`。
fn timestamp_label() -> String {
    let now = time::OffsetDateTime::now_utc();
    format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// 取文件权限位（仅 Unix）。
#[cfg(unix)]
fn file_mode(meta: &fs::Metadata) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    Some(meta.permissions().mode() & 0o7777)
}

/// 非 Unix 平台没有可保留的权限位。
#[cfg(not(unix))]
fn file_mode(_meta: &fs::Metadata) -> Option<u32> {
    None
}

/// 设定文件权限位（仅 Unix）。
#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// 非 Unix 平台不做任何事。
#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> io::Result<()> {
    Ok(())
}

/// 尽力 fsync 目录，让 rename 结果落盘。
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(handle) = fs::File::open(dir) {
        let _ = handle.sync_all();
    }
}

/// 非 Unix 平台不做任何事。
#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::SystemTime;

    use crate::report::ChangeKind;
    use bb_core::{ClassicKeys, DeviceKind, LinkKey};

    use super::*;

    const CLASSIC_INFO: &str = "[General]\n\
Name=Fake Keyboard\n\
Trusted=true\n\
\n\
[LinkKey]\n\
Key=00112233445566778899AABBCCDDEEFF\n\
Type=4\n\
PINLength=0\n\
\n\
[ConnectionParameters]\n\
MinInterval=6\n";

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    fn temp_state() -> (tempfile::TempDir, StateDir) {
        let dir = tempfile::tempdir().expect("创建临时目录");
        let state = StateDir::new(dir.path()).expect("临时目录必须是绝对路径");
        (dir, state)
    }

    fn write_info(state: &StateDir, adapter: &Mac, device: &Mac, text: &str) {
        let dir = state.device_dir(adapter, device);
        fs::create_dir_all(&dir).expect("创建设备目录");
        fs::write(dir.join(INFO_FILE_NAME), text).expect("写入 info");
    }

    /// 经典设备（密钥为明显的伪造值）。
    fn classic_device(device_mac: Mac, key: [u8; 16]) -> Device {
        Device {
            mac: device_mac,
            name: Some("Fake Keyboard".to_string()),
            kind: DeviceKind::Classic,
            address_type: bb_core::AddressType::Public,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: Some(ClassicKeys {
                link_key: LinkKey::from_bytes(key),
                key_type: Some(4),
                pin_length: Some(0),
            }),
            ble: None,
            extra: BTreeMap::new(),
        }
    }

    /// 目录快照：递归记录每个条目的长度、修改时间、类型与内容。
    #[derive(Debug, PartialEq)]
    struct Entry {
        len: u64,
        modified: Option<SystemTime>,
        is_dir: bool,
        bytes: Option<Vec<u8>>,
    }

    fn snapshot(root: &Path) -> BTreeMap<String, Entry> {
        let mut out = BTreeMap::new();
        collect(root, root, &mut out);
        out
    }

    fn collect(root: &Path, dir: &Path, out: &mut BTreeMap<String, Entry>) {
        let entries = fs::read_dir(dir).expect("读取目录");
        for entry in entries {
            let entry = entry.expect("读取目录项");
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .expect("必须在根目录内")
                .to_string_lossy()
                .to_string();
            let meta = fs::symlink_metadata(&path).expect("读取元数据");
            if meta.is_dir() {
                out.insert(
                    relative.clone(),
                    Entry {
                        len: 0,
                        modified: meta.modified().ok(),
                        is_dir: true,
                        bytes: None,
                    },
                );
                collect(root, &path, out);
            } else {
                out.insert(
                    relative,
                    Entry {
                        len: meta.len(),
                        modified: meta.modified().ok(),
                        is_dir: false,
                        bytes: Some(fs::read(&path).expect("读取文件")),
                    },
                );
            }
        }
    }

    fn plan_for(adapter: Mac, devices: Vec<Device>) -> WritePlan {
        WritePlan::new(
            adapter,
            devices
                .into_iter()
                .map(|device| DevicePlan {
                    device,
                    policy: ConversionPolicy::default(),
                })
                .collect(),
        )
    }

    #[test]
    fn preview_reports_changes_and_writes_nothing() {
        let (temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        write_info(&state, &adapter, &device_mac, CLASSIC_INFO);

        let before = snapshot(temp.path());
        let plan = plan_for(adapter, vec![classic_device(device_mac, [0xAB; 16])]);
        let report = preview(&state, &plan).expect("预览必须成功");

        assert_eq!(report.mode, Mode::DryRun);
        assert_eq!(report.devices.len(), 1);
        let device_report = &report.devices[0];
        assert!(!device_report.written, "dry-run 不得写入");
        assert!(device_report.backup.is_none(), "dry-run 不得创建备份");
        assert!(!device_report.creates_file);
        assert!(!device_report.creates_dir);
        assert!(device_report.changes.iter().any(|change| {
            change.section == "LinkKey"
                && change.key == "Key"
                && change.kind == ChangeKind::Modified
        }));
        // 报告里不得出现任何密钥值。
        let rendered = format!("{device_report:?}");
        assert!(!rendered.contains("ABABABAB"));
        assert!(!rendered.contains("00112233445566778899AABBCCDDEEFF"));

        let after = snapshot(temp.path());
        assert_eq!(before, after, "dry-run 必须对文件系统零写入");
    }

    #[test]
    fn preview_reports_new_device_without_creating_anything() {
        let (temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        fs::create_dir_all(state.adapter_dir(&adapter)).expect("创建适配器目录");

        let before = snapshot(temp.path());
        let plan = plan_for(
            adapter,
            vec![classic_device(mac("11:22:33:44:55:66"), [0x11; 16])],
        );
        let report = preview(&state, &plan).expect("预览必须成功");

        assert!(report.devices[0].creates_dir);
        assert!(report.devices[0].creates_file);
        assert_eq!(snapshot(temp.path()), before, "dry-run 不得创建目录");
    }

    #[test]
    fn apply_writes_atomically_and_keeps_backup() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        write_info(&state, &adapter, &device_mac, CLASSIC_INFO);

        let plan = plan_for(adapter, vec![classic_device(device_mac, [0xAB; 16])]);
        let report = apply(&state, &plan).expect("写入必须成功");

        assert_eq!(report.mode, Mode::Apply);
        let device_report = &report.devices[0];
        assert!(device_report.written);

        let info_path = state.info_path(&adapter, &device_mac);
        let text = fs::read_to_string(&info_path).expect("读取新 info");
        assert!(text.contains("Key=ABABABABABABABABABABABABABABABAB"));
        // 未改动内容必须保留。
        assert!(text.contains("[ConnectionParameters]"));
        assert!(text.contains("MinInterval=6"));
        assert!(text.contains("Name=Fake Keyboard"));

        // 备份内容等于原文件。
        let backup = device_report.backup.clone().expect("必须产生备份");
        assert_eq!(
            fs::read_to_string(&backup).expect("读取备份"),
            CLASSIC_INFO,
            "备份必须是写入前的原样"
        );

        // 不留临时文件。
        let leftovers: Vec<String> = fs::read_dir(state.device_dir(&adapter, &device_mac))
            .expect("读取设备目录")
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
            .filter(|name| name.contains(TEMP_PREFIX))
            .collect();
        assert!(leftovers.is_empty(), "不得残留临时文件：{leftovers:?}");

        // 备份可被列出。
        let backups = list_backups(&state.device_dir(&adapter, &device_mac)).expect("列出备份");
        assert_eq!(backups.len(), 1);
        assert_eq!(backups[0].path, backup);
    }

    #[test]
    fn apply_creates_missing_device_dir_and_file() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        fs::create_dir_all(state.adapter_dir(&adapter)).expect("创建适配器目录");
        let device_mac = mac("11:22:33:44:55:66");

        let plan = plan_for(adapter, vec![classic_device(device_mac, [0x22; 16])]);
        let report = apply(&state, &plan).expect("写入必须成功");

        assert!(report.devices[0].creates_dir);
        assert!(report.devices[0].creates_file);
        assert!(report.devices[0].backup.is_none(), "新建文件无需备份");
        let text = fs::read_to_string(state.info_path(&adapter, &device_mac)).expect("读取");
        assert!(text.contains("Key=22222222222222222222222222222222"));
        assert!(text.contains("Name=Fake Keyboard"), "新文件写入设备名");
        assert!(
            report.devices[0]
                .warnings
                .iter()
                .any(|warning| warning.contains("V7/V12"))
        );
    }

    #[test]
    fn failure_rolls_back_previous_devices() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let good = mac("11:22:33:44:55:66");
        let broken = mac("11:22:33:44:55:77");
        write_info(&state, &adapter, &good, CLASSIC_INFO);
        // 让第二台设备的目录位置被一个普通文件占住：创建目录必然失败。
        fs::write(state.device_dir(&adapter, &broken), b"not a directory").expect("占位");

        let plan = plan_for(
            adapter,
            vec![
                classic_device(good, [0xAB; 16]),
                classic_device(broken, [0xCD; 16]),
            ],
        );
        let failure = apply(&state, &plan).expect_err("第二台设备必须失败");

        assert!(failure.rolled_back, "必须完全回滚");
        assert!(
            failure.rollback_errors.is_empty(),
            "{:?}",
            failure.rollback_errors
        );
        assert_eq!(failure.partial.devices.len(), 1, "第一台设备已处理");

        // 第一台设备的 info 必须恢复原样。
        let text = fs::read_to_string(state.info_path(&adapter, &good)).expect("读取");
        assert_eq!(text, CLASSIC_INFO, "失败后必须回到操作前状态");
    }

    #[test]
    fn rollback_removes_created_file_and_dir() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        fs::create_dir_all(state.adapter_dir(&adapter)).expect("创建适配器目录");
        let good = mac("11:22:33:44:55:66");
        let broken = mac("11:22:33:44:55:77");
        fs::write(state.device_dir(&adapter, &broken), b"not a directory").expect("占位");

        let plan = plan_for(
            adapter,
            vec![
                classic_device(good, [0x33; 16]),
                classic_device(broken, [0x44; 16]),
            ],
        );
        let failure = apply(&state, &plan).expect_err("第二台设备必须失败");
        assert!(failure.rolled_back);

        assert!(
            !state.device_dir(&adapter, &good).exists(),
            "新建的目录与文件必须被回滚删除"
        );
    }

    #[test]
    fn restore_brings_back_original_content() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        write_info(&state, &adapter, &device_mac, CLASSIC_INFO);

        let plan = plan_for(adapter, vec![classic_device(device_mac, [0xAB; 16])]);
        let report = apply(&state, &plan).expect("写入");
        let backup = report.devices[0].backup.clone().expect("备份");

        // 再次改动后从备份恢复。
        fs::write(state.info_path(&adapter, &device_mac), "garbage").expect("破坏");
        restore(&backup, &state.info_path(&adapter, &device_mac)).expect("恢复");
        assert_eq!(
            fs::read_to_string(state.info_path(&adapter, &device_mac)).expect("读取"),
            CLASSIC_INFO
        );
    }

    #[test]
    fn alias_mac_matches_existing_dir_without_renaming() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let alias = mac("11:22:33:44:55:68");
        write_info(&state, &adapter, &alias, CLASSIC_INFO);

        let mut device = classic_device(mac("11:22:33:44:55:67"), [0x55; 16]);
        device.alias_macs = vec![alias];
        let plan = plan_for(adapter, vec![device]);
        let report = apply(&state, &plan).expect("写入");

        assert_eq!(report.devices[0].matched_alias, Some(alias));
        assert!(!report.devices[0].creates_dir, "不得新建目录");
        assert_eq!(
            report.devices[0].target_dir,
            state.device_dir(&adapter, &alias)
        );
        // 没有产生新目录，也没有重命名。
        assert!(
            !state
                .device_dir(&adapter, &mac("11:22:33:44:55:67"))
                .exists()
        );
        let text = fs::read_to_string(state.info_path(&adapter, &alias)).expect("读取");
        assert!(text.contains("Key=55555555555555555555555555555555"));
    }

    #[test]
    fn existing_name_is_never_overwritten() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        write_info(
            &state,
            &adapter,
            &device_mac,
            "[General]\nName=Local Name\n[LinkKey]\nKey=00\n",
        );

        let plan = plan_for(adapter, vec![classic_device(device_mac, [0x66; 16])]);
        apply(&state, &plan).expect("写入");
        let text = fs::read_to_string(state.info_path(&adapter, &device_mac)).expect("读取");
        assert!(text.contains("Name=Local Name"));
        assert!(!text.contains("Name=Fake Keyboard"));
    }

    #[test]
    fn legacy_layout_is_refused() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        fs::create_dir_all(state.adapter_dir(&adapter)).expect("创建适配器目录");
        fs::write(state.adapter_dir(&adapter).join("linkkeys"), b"legacy").expect("写入旧布局");

        let plan = plan_for(
            adapter,
            vec![classic_device(mac("11:22:33:44:55:66"), [0x11; 16])],
        );
        let failure = preview(&state, &plan).expect_err("旧布局必须拒绝");
        assert!(matches!(*failure.error, Error::LegacyLayout { .. }));
        assert!(failure.rolled_back);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_info_is_refused() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        let dir = state.device_dir(&adapter, &device_mac);
        fs::create_dir_all(&dir).expect("创建设备目录");
        std::os::unix::fs::symlink("/etc/hostname", dir.join(INFO_FILE_NAME)).expect("建符号链接");

        let plan = plan_for(adapter, vec![classic_device(device_mac, [0x11; 16])]);
        let failure = preview(&state, &plan).expect_err("符号链接必须拒绝");
        assert!(matches!(*failure.error, Error::UnsafePath { .. }));
    }

    #[test]
    fn oversized_info_is_refused() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        let big = "#".repeat(MAX_INFO_BYTES as usize + 1);
        write_info(&state, &adapter, &device_mac, &big);

        let plan = plan_for(adapter, vec![classic_device(device_mac, [0x11; 16])]);
        let failure = preview(&state, &plan).expect_err("超大文件必须拒绝");
        assert!(matches!(*failure.error, Error::TooLarge { .. }));
    }

    #[test]
    fn ble_without_policy_is_refused_before_any_write() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:67");
        write_info(
            &state,
            &adapter,
            &device_mac,
            "[General]\nName=Fake Mouse\n",
        );

        let device = Device {
            mac: device_mac,
            name: Some("Fake Mouse".to_string()),
            kind: DeviceKind::Ble,
            address_type: bb_core::AddressType::Random,
            alias_macs: Vec::new(),
            paired_at: None,
            classic: None,
            ble: Some(bb_core::BleKeys {
                ltk: Some(bb_core::Ltk::from_bytes([0x77; 16])),
                irk: None,
                csrk: None,
                ediv: 0,
                erand: bb_core::Erand::from_bytes([0x88; 8]),
                enc_size: 16,
                authenticated: Some(false),
            }),
            extra: BTreeMap::new(),
        };
        let plan = plan_for(adapter, vec![device]);
        let failure = apply(&state, &plan).expect_err("缺少策略必须拒绝");
        assert!(matches!(*failure.error, Error::NeedsVerification { .. }));
        // 失败发生在任何写入之前：没有备份、没有临时文件。
        assert!(failure.rolled_back);
        let backups = list_backups(&state.device_dir(&adapter, &device_mac)).expect("列出备份");
        assert!(backups.is_empty());
    }

    #[test]
    fn timestamp_label_has_expected_shape() {
        let label = timestamp_label();
        assert_eq!(label.len(), 16, "标签应为 YYYYmmddTHHMMSSZ：{label}");
        assert!(label.ends_with('Z'));
        assert!(label.contains('T'));
    }

    // ---- M7：手动地址映射 ----

    #[test]
    fn mapping_redirects_to_existing_local_directory() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        // 文件里的地址是 66，但本机目录是 67（地址漂移）。
        let file_mac = mac("11:22:33:44:55:66");
        let local_mac = mac("11:22:33:44:55:67");
        write_info(&state, &adapter, &local_mac, CLASSIC_INFO);

        let mapping = bb_core::AddressMap::from_pairs([(file_mac, local_mac)]).expect("合法映射");
        let plan = WritePlan::with_mapping(
            adapter,
            vec![DevicePlan {
                device: classic_device(file_mac, [0xAB; 16]),
                policy: crate::convert::ConversionPolicy::default(),
            }],
            mapping,
        );

        let report = preview(&state, &plan).expect("预览");
        assert_eq!(report.devices.len(), 1);
        let device_report = &report.devices[0];
        assert_eq!(
            device_report.matched_alias,
            Some(local_mac),
            "必须命中映射地址"
        );
        assert!(!device_report.creates_dir, "不得新建目录");
        // 绝不重命名：本机目录名保持不变。
        assert!(
            state
                .find_device_dir(&adapter, &local_mac)
                .expect("查找")
                .is_some()
        );
        assert!(
            state
                .find_device_dir(&adapter, &file_mac)
                .expect("查找")
                .is_none()
        );
    }

    #[test]
    fn mapping_creates_directory_under_mapped_address() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let file_mac = mac("11:22:33:44:55:66");
        let local_mac = mac("11:22:33:44:55:67");
        fs::create_dir_all(state.adapter_dir(&adapter)).expect("创建适配器目录");

        let mapping = bb_core::AddressMap::from_pairs([(file_mac, local_mac)]).expect("合法映射");
        let plan = WritePlan::with_mapping(
            adapter,
            vec![DevicePlan {
                device: classic_device(file_mac, [0xAB; 16]),
                policy: crate::convert::ConversionPolicy::default(),
            }],
            mapping,
        );

        let report = apply(&state, &plan).expect("写入");
        assert!(report.devices[0].creates_dir);
        // 新目录必须建在映射后的地址上。
        assert!(
            state
                .find_device_dir(&adapter, &local_mac)
                .expect("查找")
                .is_some()
        );
        assert!(
            state
                .find_device_dir(&adapter, &file_mac)
                .expect("查找")
                .is_none()
        );
    }

    #[test]
    fn mapping_takes_priority_over_alias_macs() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let file_mac = mac("11:22:33:44:55:66");
        let mapped = mac("11:22:33:44:55:67");
        let alias = mac("11:22:33:44:55:68");
        // 两个候选目录都存在：映射必须优先。
        write_info(&state, &adapter, &mapped, CLASSIC_INFO);
        write_info(&state, &adapter, &alias, CLASSIC_INFO);

        let mut device = classic_device(file_mac, [0xAB; 16]);
        device.alias_macs = vec![alias];
        let mapping = bb_core::AddressMap::from_pairs([(file_mac, mapped)]).expect("合法映射");
        let plan = WritePlan::with_mapping(
            adapter,
            vec![DevicePlan {
                device,
                policy: crate::convert::ConversionPolicy::default(),
            }],
            mapping,
        );

        let report = preview(&state, &plan).expect("预览");
        assert_eq!(report.devices[0].matched_alias, Some(mapped));
    }

    #[test]
    fn empty_mapping_behaves_like_before() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let device_mac = mac("11:22:33:44:55:66");
        write_info(&state, &adapter, &device_mac, CLASSIC_INFO);

        let plan = WritePlan::new(
            adapter,
            vec![DevicePlan {
                device: classic_device(device_mac, [0xAB; 16]),
                policy: crate::convert::ConversionPolicy::default(),
            }],
        );
        let report = preview(&state, &plan).expect("预览");
        assert_eq!(report.devices[0].matched_alias, None);
        assert!(!report.devices[0].creates_dir);
    }

    #[test]
    fn mapping_dry_run_is_still_zero_write() {
        let (_temp, state) = temp_state();
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        let file_mac = mac("11:22:33:44:55:66");
        let local_mac = mac("11:22:33:44:55:67");
        write_info(&state, &adapter, &local_mac, CLASSIC_INFO);

        let before = snapshot(state.root());
        let mapping = bb_core::AddressMap::from_pairs([(file_mac, local_mac)]).expect("合法映射");
        let plan = WritePlan::with_mapping(
            adapter,
            vec![DevicePlan {
                device: classic_device(file_mac, [0xAB; 16]),
                policy: crate::convert::ConversionPolicy::default(),
            }],
            mapping,
        );
        preview(&state, &plan).expect("预览");
        assert_eq!(
            snapshot(state.root()),
            before,
            "带映射的 dry-run 也必须零写入"
        );
    }
}
