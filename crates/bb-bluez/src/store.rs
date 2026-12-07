//! BlueZ 状态目录的路径构造与枚举。
//!
//! 路径安全（AGENTS.md 硬规则 3）：
//! - 所有路径都由 [`StateDir`] 的根目录 + **已校验的 [`Mac`]** 构造，
//!   设备名之类的自由文本永不参与拼接；
//! - 查找已有目录时**按解析后的 MAC 匹配**（大小写与分隔符不敏感），
//!   因此本机既有的命名风格（⚠️ V11）不会被改写；
//! - 目录名不是合法 MAC 的条目一律忽略，不会被当成设备。

use std::fs;
use std::path::{Path, PathBuf};

use bb_core::Mac;

use crate::error::{Error, Result};

/// 设备状态文件名。
pub const INFO_FILE_NAME: &str = "info";

/// 备份文件后缀。
pub const BACKUP_SUFFIX: &str = ".bak";

/// 旧版 BlueZ 的单文件布局文件名（本项目不支持，遇到时明确报错）。
pub const LEGACY_LINKKEYS_FILE: &str = "linkkeys";

/// BlueZ 状态目录（默认 `/var/lib/bluetooth`）。
#[derive(Debug, Clone)]
pub struct StateDir {
    root: PathBuf,
}

impl StateDir {
    /// 以指定根目录构造。根目录必须是绝对路径。
    pub fn new(root: impl Into<PathBuf>) -> Result<Self> {
        let root = root.into();
        if !root.is_absolute() {
            return Err(Error::StateDirNotAbsolute(root));
        }
        Ok(Self { root })
    }

    /// 系统默认状态目录（`/var/lib/bluetooth`）。
    pub fn system() -> Result<Self> {
        Self::new(crate::BLUETOOTH_STATE_DIR)
    }

    /// 根目录。
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// 规范形式的适配器目录（仅在需要新建时使用）。
    ///
    /// ⚠️ V11：新建目录时采用"大写 + 冒号"风格，真机上应与既有风格一致。
    pub fn adapter_dir(&self, adapter: &Mac) -> PathBuf {
        self.root.join(adapter.to_colon_upper())
    }

    /// 规范形式的设备目录（仅在需要新建时使用）。
    pub fn device_dir(&self, adapter: &Mac, device: &Mac) -> PathBuf {
        self.adapter_dir(adapter).join(device.to_colon_upper())
    }

    /// 规范形式的 `info` 路径（仅在需要新建时使用）。
    pub fn info_path(&self, adapter: &Mac, device: &Mac) -> PathBuf {
        self.device_dir(adapter, device).join(INFO_FILE_NAME)
    }

    /// 查找已存在的适配器目录（按 MAC 匹配，忽略大小写与分隔符差异）。
    pub fn find_adapter_dir(&self, adapter: &Mac) -> Result<Option<PathBuf>> {
        find_dir_by_mac(&self.root, adapter)
    }

    /// 查找已存在的设备目录。
    pub fn find_device_dir(&self, adapter: &Mac, device: &Mac) -> Result<Option<PathBuf>> {
        match self.find_adapter_dir(adapter)? {
            Some(adapter_dir) => find_dir_by_mac(&adapter_dir, device),
            None => Ok(None),
        }
    }

    /// 列出所有适配器（按 MAC 升序）。
    pub fn list_adapters(&self) -> Result<Vec<Mac>> {
        list_macs(&self.root)
    }

    /// 列出某个适配器下的所有设备（按 MAC 升序）。
    pub fn list_devices(&self, adapter: &Mac) -> Result<Vec<Mac>> {
        match self.find_adapter_dir(adapter)? {
            Some(adapter_dir) => list_macs(&adapter_dir),
            None => Ok(Vec::new()),
        }
    }

    /// 检测旧版单文件布局；存在则返回其路径。
    pub fn legacy_linkkeys(&self, adapter: &Mac) -> Result<Option<PathBuf>> {
        let Some(adapter_dir) = self.find_adapter_dir(adapter)? else {
            return Ok(None);
        };
        let candidate = adapter_dir.join(LEGACY_LINKKEYS_FILE);
        if candidate.is_file() {
            Ok(Some(candidate))
        } else {
            Ok(None)
        }
    }
}

/// 列出目录下所有"名字可解析为 MAC"的子目录。
fn list_macs(dir: &Path) -> Result<Vec<Mac>> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|source| Error::Io {
        context: "读取目录",
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            context: "读取目录项",
            source,
        })?;
        if !entry.path().is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        // 不是合法 MAC 的条目（例如 cache、settings）一律忽略。
        if let Ok(mac) = Mac::parse(text) {
            out.push(mac);
        }
    }
    out.sort_unstable();
    Ok(out)
}

/// 在目录里查找名字解析后等于目标 MAC 的子目录。
fn find_dir_by_mac(dir: &Path, target: &Mac) -> Result<Option<PathBuf>> {
    let entries = fs::read_dir(dir).map_err(|source| Error::Io {
        context: "读取目录",
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| Error::Io {
            context: "读取目录项",
            source,
        })?;
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(text) = name.to_str() else {
            continue;
        };
        if Mac::parse(text).ok() == Some(*target) {
            return Ok(Some(path));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    #[test]
    fn relative_root_is_rejected() {
        assert!(matches!(
            StateDir::new("var/lib/bluetooth"),
            Err(Error::StateDirNotAbsolute(_))
        ));
    }

    #[test]
    fn system_dir_is_absolute() {
        let state = StateDir::system().expect("默认目录必须可用");
        assert!(state.root().is_absolute());
    }

    #[test]
    fn canonical_paths_come_from_mac_only() {
        let state = StateDir::new("/tmp/bb-test").expect("绝对路径");
        let adapter = mac("aa:bb:cc:dd:ee:ff");
        let device = mac("11:22:33:44:55:66");
        assert_eq!(
            state.adapter_dir(&adapter),
            PathBuf::from("/tmp/bb-test/AA:BB:CC:DD:EE:FF")
        );
        assert_eq!(
            state.info_path(&adapter, &device),
            PathBuf::from("/tmp/bb-test/AA:BB:CC:DD:EE:FF/11:22:33:44:55:66/info")
        );
    }

    #[test]
    fn listing_ignores_non_mac_entries() {
        let temp = tempfile::tempdir().expect("创建临时目录");
        let state = StateDir::new(temp.path()).expect("绝对路径");
        let adapter_dir = state.adapter_dir(&mac("AA:BB:CC:DD:EE:FF"));
        fs::create_dir_all(adapter_dir.join("11:22:33:44:55:66")).expect("创建设备目录");
        fs::create_dir_all(adapter_dir.join("cache")).expect("创建非 MAC 目录");
        fs::create_dir_all(adapter_dir.join("..evil")).expect("创建形似路径穿越的目录");
        fs::write(adapter_dir.join("settings"), b"x").expect("创建普通文件");

        let devices = state
            .list_devices(&mac("AA:BB:CC:DD:EE:FF"))
            .expect("枚举设备");
        assert_eq!(devices, vec![mac("11:22:33:44:55:66")]);
    }

    #[test]
    fn find_matches_existing_style_case_insensitively() {
        let temp = tempfile::tempdir().expect("创建临时目录");
        let state = StateDir::new(temp.path()).expect("绝对路径");
        // 本机既有风格是小写。
        let adapter_dir = temp.path().join("aa:bb:cc:dd:ee:ff");
        fs::create_dir_all(adapter_dir.join("11:22:33:44:55:66")).expect("创建目录");

        let found = state
            .find_device_dir(&mac("AA:BB:CC:DD:EE:FF"), &mac("11:22:33:44:55:66"))
            .expect("查找")
            .expect("必须找到");
        assert_eq!(found, adapter_dir.join("11:22:33:44:55:66"));
    }

    #[test]
    fn legacy_layout_is_detected() {
        let temp = tempfile::tempdir().expect("创建临时目录");
        let state = StateDir::new(temp.path()).expect("绝对路径");
        let adapter = mac("AA:BB:CC:DD:EE:FF");
        fs::create_dir_all(state.adapter_dir(&adapter)).expect("创建适配器目录");
        assert!(state.legacy_linkkeys(&adapter).expect("检测").is_none());

        fs::write(state.adapter_dir(&adapter).join("linkkeys"), b"legacy").expect("写入旧布局");
        assert!(state.legacy_linkkeys(&adapter).expect("检测").is_some());
    }

    #[test]
    fn missing_adapter_yields_no_devices() {
        let temp = tempfile::tempdir().expect("创建临时目录");
        let state = StateDir::new(temp.path()).expect("绝对路径");
        let devices = state
            .list_devices(&mac("AA:BB:CC:DD:EE:FF"))
            .expect("适配器不存在时返回空列表");
        assert!(devices.is_empty());
    }
}
