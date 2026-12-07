//! 传输实现：共享分区目录（`SharedFileTransport`）与手动选定文件（`ManualFileTransport`）。
//!
//! 安全要点：
//! - 文件名必须通过 [`crate::name::validate_name`]，因此不可能拼出目录之外的路径；
//! - 写盘一律"创建即 0600 + 临时文件 + 原子重命名"，不存在"先写后改权限"的窗口；
//! - `put` **不覆盖**已有文件（避免误覆盖另一个系统的导出），覆盖必须显式调用
//!   [`ManualFileTransport::replace`]；
//! - 读到的内容用 `Zeroizing` 包裹（导出文件含密钥）；`Loaded` 的 `Debug` 不输出内容；
//! - 指纹随内容一起返回，供调用方在"预览 → 执行"之间复核（TOCTOU 防护）。
//!
//! 已知限制（如实记录）：Windows 上 `0600` 语义不适用，共享分区上的导出文件
//! 依赖分区本身的 ACL；是否需要额外收紧 ACL 待真机验证（docs/formats.md 第 8 节第 4 条）。

use std::fmt;
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::fingerprint::Fingerprint;
use crate::name::validate_name;

/// 传输方式标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportKind {
    /// 共享分区目录（Windows NTFS 分区，Linux 可读写）。
    SharedFile,
    /// 用户手动选定的单个文件（U 盘等）。
    ManualFile,
}

impl TransportKind {
    /// 稳定标签（用于日志与 GUI，不含任何密钥）。
    pub fn label(self) -> &'static str {
        match self {
            Self::SharedFile => "shared-file",
            Self::ManualFile => "manual-file",
        }
    }
}

/// 读到的导出文件。
pub struct Loaded {
    /// 文件内容（含密钥，作用域结束即擦除）。
    pub bytes: Zeroizing<Vec<u8>>,
    /// 内容指纹。
    pub fingerprint: Fingerprint,
}

impl fmt::Debug for Loaded {
    /// 脱敏：只输出指纹，不输出内容。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Loaded")
            .field("fingerprint", &self.fingerprint)
            .finish()
    }
}

/// 写入结果。
#[derive(Debug, Clone)]
pub struct Stored {
    /// 实际写入的路径。
    pub path: PathBuf,
    /// 写入内容的指纹。
    pub fingerprint: Fingerprint,
}

/// 传输抽象。
pub trait Transport {
    /// 传输方式。
    fn kind(&self) -> TransportKind;

    /// 写入导出文件。目标已存在时返回 [`Error::AlreadyExists`]（不覆盖）。
    fn put(&self, name: &str, bytes: &[u8]) -> Result<Stored>;

    /// 读取导出文件。
    fn get(&self, name: &str) -> Result<Loaded>;

    /// 列出可用文件名（已按命名规则过滤）。
    fn list(&self) -> Result<Vec<String>>;
}

/// 共享分区目录传输。
#[derive(Debug, Clone)]
pub struct SharedFileTransport {
    dir: PathBuf,
}

impl SharedFileTransport {
    /// 以指定目录构造。目录必须是绝对路径且已存在。
    pub fn new(dir: impl Into<PathBuf>) -> Result<Self> {
        let dir = dir.into();
        if !dir.is_absolute() {
            return Err(Error::DirNotAbsolute(dir));
        }
        if !dir.is_dir() {
            return Err(Error::DirNotUsable(dir));
        }
        Ok(Self { dir })
    }

    /// 目录。
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// 由合规文件名得到完整路径。
    pub fn path_of(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        Ok(self.dir.join(name))
    }
}

impl Transport for SharedFileTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::SharedFile
    }

    fn put(&self, name: &str, bytes: &[u8]) -> Result<Stored> {
        let path = self.path_of(name)?;
        if path.exists() {
            return Err(Error::AlreadyExists(path));
        }
        write_private_atomic(&path, bytes)?;
        Ok(Stored {
            fingerprint: fingerprint_of_file(&path, bytes)?,
            path,
        })
    }

    fn get(&self, name: &str) -> Result<Loaded> {
        let path = self.path_of(name)?;
        read_file(&path)
    }

    fn list(&self) -> Result<Vec<String>> {
        let entries = fs::read_dir(&self.dir).map_err(|source| Error::Io {
            context: "读取传输目录",
            source,
        })?;
        let mut out = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|source| Error::Io {
                context: "读取传输目录项",
                source,
            })?;
            if !entry.path().is_file() {
                continue;
            }
            let file_name = entry.file_name();
            let Some(text) = file_name.to_str() else {
                continue;
            };
            // 不合规的名字一律不列出（更不可能被读取）。
            if validate_name(text).is_ok() {
                out.push(text.to_string());
            }
        }
        out.sort();
        Ok(out)
    }
}

/// 手动选定的单个文件传输（U 盘等）。
#[derive(Debug, Clone)]
pub struct ManualFileTransport {
    path: PathBuf,
    name: String,
}

impl ManualFileTransport {
    /// 以用户选定的文件路径构造。
    ///
    /// 路径必须是绝对路径、父目录已存在，且**文件名必须符合导出文件命名规则**
    /// （避免把含密钥的导出文件写到任意位置）。
    pub fn new(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        if !path.is_absolute() {
            return Err(Error::DirNotAbsolute(path));
        }
        let Some(parent) = path.parent() else {
            return Err(Error::DirNotUsable(path));
        };
        if !parent.is_dir() {
            return Err(Error::DirNotUsable(parent.to_path_buf()));
        }
        // 先取出文件名并校验（借用 path），再把 path 移入结构体。
        let Some(name) = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(str::to_string)
        else {
            return Err(Error::BadName(path.display().to_string()));
        };
        validate_name(&name)?;
        Ok(Self { path, name })
    }

    /// 文件路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 文件名。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 显式覆盖用户选定的文件（唯一允许覆盖的入口）。
    pub fn replace(&self, bytes: &[u8]) -> Result<Stored> {
        write_private_atomic(&self.path, bytes)?;
        Ok(Stored {
            fingerprint: fingerprint_of_file(&self.path, bytes)?,
            path: self.path.clone(),
        })
    }
}

impl Transport for ManualFileTransport {
    fn kind(&self) -> TransportKind {
        TransportKind::ManualFile
    }

    fn put(&self, name: &str, bytes: &[u8]) -> Result<Stored> {
        if name != self.name {
            return Err(Error::BadName(name.to_string()));
        }
        if self.path.exists() {
            return Err(Error::AlreadyExists(self.path.clone()));
        }
        write_private_atomic(&self.path, bytes)?;
        Ok(Stored {
            fingerprint: fingerprint_of_file(&self.path, bytes)?,
            path: self.path.clone(),
        })
    }

    fn get(&self, name: &str) -> Result<Loaded> {
        if name != self.name {
            return Err(Error::BadName(name.to_string()));
        }
        read_file(&self.path)
    }

    fn list(&self) -> Result<Vec<String>> {
        if self.path.is_file() {
            Ok(vec![self.name.clone()])
        } else {
            Ok(Vec::new())
        }
    }
}

/// 预留：短码 + 加密中转（1 小时有效）。
///
/// 本期**不实现**任何实现体，只固定接口形状，避免将来破坏性改动。
/// 实现时必须保证：短码不可枚举、服务端不落盘明文、到期即删除。
pub trait RemoteTransport {
    /// 上传并返回短码。
    fn upload(&self, bytes: &[u8]) -> Result<String>;

    /// 按短码下载。
    fn download(&self, code: &str) -> Result<Loaded>;
}

/// 读取文件并计算指纹。
fn read_file(path: &Path) -> Result<Loaded> {
    let meta = fs::metadata(path).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            Error::NotFound(path.to_path_buf())
        } else {
            Error::Io {
                context: "读取导出文件元数据",
                source,
            }
        }
    })?;
    let bytes = Zeroizing::new(fs::read(path).map_err(|source| Error::Io {
        context: "读取导出文件",
        source,
    })?);
    let fingerprint = Fingerprint::of(&bytes, meta.modified().ok());
    Ok(Loaded { bytes, fingerprint })
}

/// 按磁盘上的实际内容计算指纹（用于写入后复核）。
fn fingerprint_of_file(path: &Path, expected: &[u8]) -> Result<Fingerprint> {
    let meta = fs::metadata(path).map_err(|source| Error::Io {
        context: "读取写入结果元数据",
        source,
    })?;
    let actual = Zeroizing::new(fs::read(path).map_err(|source| Error::Io {
        context: "复核写入结果",
        source,
    })?);
    let fingerprint = Fingerprint::of(&actual, meta.modified().ok());
    // 写入后立即复核：磁盘内容必须等于我们写进去的内容。
    if fingerprint.same_content(&Fingerprint::of(expected, None)) {
        Ok(fingerprint)
    } else {
        Err(Error::FingerprintMismatch(path.display().to_string()))
    }
}

/// 以"创建即 0600 + 临时文件 + 原子重命名"的方式写文件。
fn write_private_atomic(path: &Path, contents: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::DirNotUsable(path.to_path_buf()))?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| Error::BadName(path.display().to_string()))?;

    let mut opened: Option<(fs::File, PathBuf)> = None;
    for attempt in 0..100u32 {
        let candidate = dir.join(format!(".{file_name}.bb-tmp-{attempt}"));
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

    let write_result = file.write_all(contents).and_then(|()| file.sync_all());
    // Windows 上必须先关闭句柄才能重命名。
    drop(file);
    let result = write_result.and_then(|()| fs::rename(&temp_path, path));

    if let Err(source) = result {
        let _ = fs::remove_file(&temp_path);
        return Err(Error::Io {
            context: "写入导出文件",
            source,
        });
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::name::export_name;

    fn name(stamp: &str) -> String {
        export_name(
            &bb_core::Mac::parse("AA:BB:CC:DD:EE:FF").expect("测试用 MAC"),
            stamp,
            None,
        )
    }

    #[test]
    fn shared_put_get_list_roundtrip() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        let file_name = name("20261207T113000Z");
        let payload = b"fake export bytes";

        let stored = transport.put(&file_name, payload).expect("写入");
        assert_eq!(stored.path, temp.path().join(&file_name));
        assert_eq!(stored.fingerprint.len, payload.len() as u64);

        let loaded = transport.get(&file_name).expect("读取");
        assert_eq!(loaded.bytes.as_slice(), payload);
        assert!(loaded.fingerprint.same_content(&stored.fingerprint));

        assert_eq!(transport.list().expect("列出"), vec![file_name]);
    }

    #[test]
    fn shared_put_refuses_to_overwrite() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        let file_name = name("20261207T113000Z");
        transport.put(&file_name, b"first").expect("写入");
        let err = transport
            .put(&file_name, b"second")
            .expect_err("必须拒绝覆盖");
        assert!(matches!(err, Error::AlreadyExists(_)));
        // 原内容未被改动。
        assert_eq!(
            transport.get(&file_name).expect("读取").bytes.as_slice(),
            b"first"
        );
    }

    #[test]
    fn shared_rejects_bad_names() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        assert!(transport.get("../../etc/passwd").is_err());
        assert!(transport.put("../evil.bbexp", b"x").is_err());
        assert!(transport.path_of("..").is_err());
    }

    #[test]
    fn shared_list_filters_invalid_names() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        let good = name("20261207T113000Z");
        transport.put(&good, b"x").expect("写入");
        fs::write(temp.path().join("notes.txt"), b"x").expect("写入无关文件");
        fs::write(temp.path().join("..evil.bbexp"), b"x").expect("写入恶意名字");

        assert_eq!(transport.list().expect("列出"), vec![good]);
    }

    #[test]
    fn shared_requires_existing_absolute_dir() {
        assert!(matches!(
            SharedFileTransport::new("relative/dir"),
            Err(Error::DirNotAbsolute(_))
        ));
        assert!(matches!(
            SharedFileTransport::new("/definitely/not/here"),
            Err(Error::DirNotUsable(_))
        ));
    }

    #[test]
    fn no_temp_files_left_behind() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        transport
            .put(&name("20261207T113000Z"), b"payload")
            .expect("写入");
        let leftovers: Vec<String> = fs::read_dir(temp.path())
            .expect("读取目录")
            .filter_map(|entry| entry.ok())
            .filter_map(|entry| entry.file_name().to_str().map(str::to_string))
            .filter(|name| name.contains("bb-tmp"))
            .collect();
        assert!(leftovers.is_empty(), "不得残留临时文件：{leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn written_file_is_private() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        let stored = transport
            .put(&name("20261207T113000Z"), b"payload")
            .expect("写入");
        let mode = fs::metadata(&stored.path)
            .expect("元数据")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "导出文件必须仅当前用户可读写");
    }

    #[test]
    fn manual_transport_uses_fixed_path() {
        let temp = tempfile::tempdir().expect("临时目录");
        let file_name = name("20261207T113000Z");
        let path = temp.path().join(&file_name);
        let transport = ManualFileTransport::new(&path).expect("构造");
        assert_eq!(transport.name(), file_name);

        transport.put(&file_name, b"payload").expect("写入");
        assert!(path.is_file());
        assert_eq!(
            transport.get(&file_name).expect("读取").bytes.as_slice(),
            b"payload"
        );
        assert_eq!(transport.list().expect("列出"), vec![file_name.clone()]);

        // 名字不匹配必须拒绝。
        assert!(transport.get(&name("20261207T120000Z")).is_err());

        // 显式覆盖。
        transport.replace(b"replaced").expect("覆盖");
        assert_eq!(
            transport.get(&file_name).expect("读取").bytes.as_slice(),
            b"replaced"
        );
    }

    #[test]
    fn manual_transport_rejects_bad_paths() {
        let temp = tempfile::tempdir().expect("临时目录");
        assert!(matches!(
            ManualFileTransport::new("relative.bbexp"),
            Err(Error::DirNotAbsolute(_))
        ));
        assert!(matches!(
            ManualFileTransport::new(temp.path().join("notes.txt")),
            Err(Error::BadName(_))
        ));
        assert!(matches!(
            ManualFileTransport::new(temp.path().join("missing").join("x.bbexp")),
            Err(Error::DirNotUsable(_))
        ));
    }

    #[test]
    fn missing_file_is_reported() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        let err = transport
            .get(&name("20261207T113000Z"))
            .expect_err("文件不存在");
        assert!(matches!(err, Error::NotFound(_)));
    }

    #[test]
    fn loaded_debug_does_not_print_content() {
        let temp = tempfile::tempdir().expect("临时目录");
        let transport = SharedFileTransport::new(temp.path()).expect("构造");
        let file_name = name("20261207T113000Z");
        transport.put(&file_name, b"SECRETPATTERN").expect("写入");
        let loaded = transport.get(&file_name).expect("读取");
        assert!(!format!("{loaded:?}").contains("SECRETPATTERN"));
    }

    #[test]
    fn transport_kinds_have_stable_labels() {
        let temp = tempfile::tempdir().expect("临时目录");
        let shared = SharedFileTransport::new(temp.path()).expect("构造");
        assert_eq!(shared.kind(), TransportKind::SharedFile);
        assert_eq!(shared.kind().label(), "shared-file");
        let manual =
            ManualFileTransport::new(temp.path().join(name("20261207T113000Z"))).expect("构造");
        assert_eq!(manual.kind().label(), "manual-file");
    }
}
