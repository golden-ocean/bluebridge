//! 内存注册表：跨平台单元测试与无界面状态机测试用。
//!
//! 它模拟 Windows 注册表的两个关键性质：
//! - 键名与值名**大小写不敏感**；
//! - 写操作会被记录到日志里，便于断言"dry-run 零写入"。
//!
//! 准备数据请用 [`FakeRegistry::insert_key`] / [`FakeRegistry::put`]（不计入写日志），
//! 被测代码走 [`RegistryWriter`] trait（计入写日志）。

use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::registry::{RegistryReader, RegistryValue, RegistryWriter, normalize, segments};

/// 一个键。
#[derive(Debug, Clone, Default)]
struct FakeKey {
    /// 本机原始路径（保留大小写）。
    display: String,
    /// 规范化值名 →（原始值名，值）。
    values: BTreeMap<String, (String, RegistryValue)>,
}

/// 内存注册表。
#[derive(Debug, Clone, Default)]
pub struct FakeRegistry {
    /// 规范化路径 → 键。
    keys: BTreeMap<String, FakeKey>,
    /// 写操作日志（脱敏：只有路径与值名，没有值）。
    writes: Vec<String>,
}

impl FakeRegistry {
    /// 空注册表。
    pub fn new() -> Self {
        Self::default()
    }

    /// 测试准备：插入一个空键（连同缺失的父键），不计入写日志。
    pub fn insert_key(&mut self, path: &str) {
        self.ensure_key(path);
    }

    /// 测试准备：写入一个值，不计入写日志。
    pub fn put(&mut self, path: &str, name: &str, value: RegistryValue) {
        let key = self.ensure_key(path);
        key.values
            .insert(name.to_ascii_uppercase(), (name.to_string(), value));
    }

    /// 已发生的写操作条数（dry-run 之后必须为 0）。
    pub fn write_count(&self) -> usize {
        self.writes.len()
    }

    /// 写操作日志（每条只含路径与值名）。
    pub fn writes(&self) -> &[String] {
        &self.writes
    }

    /// 键数量（用于断言没有多余键被创建）。
    pub fn key_count(&self) -> usize {
        self.keys.len()
    }

    /// 确保键存在（连同父键），返回可变引用。
    fn ensure_key(&mut self, path: &str) -> &mut FakeKey {
        let parts: Vec<String> = segments(path)
            .iter()
            .map(|part| (*part).to_string())
            .collect();
        let mut current = String::new();
        for part in &parts {
            current = if current.is_empty() {
                part.clone()
            } else {
                format!("{current}\\{part}")
            };
            let normalized = normalize(&current);
            self.keys.entry(normalized).or_insert_with(|| FakeKey {
                display: current.clone(),
                values: BTreeMap::new(),
            });
        }
        let normalized = normalize(path);
        // 上面已经确保该键存在；这里用 entry 取回，避免在库代码里使用 expect。
        self.keys.entry(normalized).or_default()
    }
}

impl RegistryReader for FakeRegistry {
    fn key_exists(&self, path: &str) -> Result<bool> {
        Ok(self.keys.contains_key(&normalize(path)))
    }

    fn list_subkeys(&self, path: &str) -> Result<Vec<String>> {
        let normalized = normalize(path);
        if !self.keys.contains_key(&normalized) {
            return Err(Error::KeyNotFound(path.to_string()));
        }
        let base: Vec<&str> = normalized.split('\\').collect();
        let mut out = Vec::new();
        for (key_path, key) in &self.keys {
            let parts: Vec<&str> = key_path.split('\\').collect();
            if parts.len() != base.len() + 1 || parts[..base.len()] != base[..] {
                continue;
            }
            // 子键名保持本机原始大小写。
            let display_parts: Vec<&str> = key.display.split('\\').collect();
            let original = display_parts
                .get(base.len())
                .copied()
                .unwrap_or(parts[base.len()]);
            out.push(original.to_string());
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    fn list_values(&self, path: &str) -> Result<Vec<(String, RegistryValue)>> {
        let key = self
            .keys
            .get(&normalize(path))
            .ok_or_else(|| Error::KeyNotFound(path.to_string()))?;
        Ok(key
            .values
            .values()
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect())
    }

    fn read_value(&self, path: &str, name: &str) -> Result<Option<RegistryValue>> {
        let key = self
            .keys
            .get(&normalize(path))
            .ok_or_else(|| Error::KeyNotFound(path.to_string()))?;
        Ok(key
            .values
            .get(&name.to_ascii_uppercase())
            .map(|(_, value)| value.clone()))
    }
}

impl RegistryWriter for FakeRegistry {
    fn create_key(&mut self, path: &str) -> Result<()> {
        self.writes.push(format!("create_key {path}"));
        self.ensure_key(path);
        Ok(())
    }

    fn write_value(&mut self, path: &str, name: &str, value: &RegistryValue) -> Result<()> {
        self.writes.push(format!("write_value {path}\\{name}"));
        let normalized = normalize(path);
        let key = self
            .keys
            .get_mut(&normalized)
            .ok_or_else(|| Error::KeyNotFound(path.to_string()))?;
        key.values
            .insert(name.to_ascii_uppercase(), (name.to_string(), value.clone()));
        Ok(())
    }

    fn delete_value(&mut self, path: &str, name: &str) -> Result<()> {
        self.writes.push(format!("delete_value {path}\\{name}"));
        let normalized = normalize(path);
        // 键不存在时视为成功（与真实实现一致，便于回滚）。
        let Some(key) = self.keys.get_mut(&normalized) else {
            return Ok(());
        };
        key.values.remove(&name.to_ascii_uppercase());
        Ok(())
    }

    fn delete_key(&mut self, path: &str) -> Result<()> {
        self.writes.push(format!("delete_key {path}"));
        let normalized = normalize(path);
        let Some(key) = self.keys.get(&normalized) else {
            return Ok(());
        };
        if !key.values.is_empty() {
            return Err(Error::KeyNotEmpty(path.to_string()));
        }
        let base: Vec<&str> = normalized.split('\\').collect();
        let has_child = self.keys.keys().any(|other| {
            let parts: Vec<&str> = other.split('\\').collect();
            parts.len() > base.len() && parts[..base.len()] == base[..]
        });
        if has_child {
            return Err(Error::KeyNotEmpty(path.to_string()));
        }
        self.keys.remove(&normalized);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: &str = "HKLM\\SYSTEM\\Test";

    #[test]
    fn keys_and_values_are_case_insensitive() {
        let mut registry = FakeRegistry::new();
        registry.put(ROOT, "Value", RegistryValue::from_dword(1));
        assert!(registry.key_exists("hklm\\system\\test").expect("查询"));
        assert_eq!(
            registry
                .read_value(ROOT, "value")
                .expect("读取")
                .and_then(|value| value.dword()),
            Some(1)
        );
    }

    #[test]
    fn setup_helpers_do_not_count_as_writes() {
        let mut registry = FakeRegistry::new();
        registry.insert_key(ROOT);
        registry.put(ROOT, "A", RegistryValue::from_dword(1));
        assert_eq!(registry.write_count(), 0, "准备数据不得计入写日志");
    }

    #[test]
    fn trait_writes_are_logged() {
        let mut registry = FakeRegistry::new();
        registry.insert_key(ROOT);
        registry
            .write_value(ROOT, "A", &RegistryValue::from_dword(2))
            .expect("写入");
        assert_eq!(registry.write_count(), 1);
        assert_eq!(registry.writes()[0], format!("write_value {ROOT}\\A"));
    }

    #[test]
    fn list_subkeys_returns_direct_children_with_original_case() {
        let mut registry = FakeRegistry::new();
        registry.insert_key(&format!("{ROOT}\\Aabbccddeeff"));
        registry.insert_key(&format!("{ROOT}\\nested\\deep"));
        registry.insert_key(&format!("{ROOT}\\112233445566"));
        let mut subkeys = registry.list_subkeys(ROOT).expect("枚举");
        subkeys.sort();
        // 只列直接子键：`nested\deep` 的父键 `nested` 是直接子键，`deep` 不是。
        assert_eq!(subkeys, vec!["112233445566", "Aabbccddeeff", "nested"]);
    }

    #[test]
    fn missing_key_is_reported() {
        let registry = FakeRegistry::new();
        assert!(matches!(
            registry.list_values(ROOT),
            Err(Error::KeyNotFound(_))
        ));
        assert!(matches!(
            registry.read_value(ROOT, "A"),
            Err(Error::KeyNotFound(_))
        ));
        assert!(!registry.key_exists(ROOT).expect("查询"));
    }

    #[test]
    fn write_to_missing_key_fails() {
        let mut registry = FakeRegistry::new();
        assert!(matches!(
            registry.write_value(ROOT, "A", &RegistryValue::from_dword(1)),
            Err(Error::KeyNotFound(_))
        ));
    }

    #[test]
    fn delete_value_is_idempotent() {
        let mut registry = FakeRegistry::new();
        registry.put(ROOT, "A", RegistryValue::from_dword(1));
        registry.delete_value(ROOT, "A").expect("删除");
        registry.delete_value(ROOT, "A").expect("重复删除视为成功");
        assert!(registry.read_value(ROOT, "A").expect("读取").is_none());
    }

    #[test]
    fn delete_key_requires_empty_key() {
        let mut registry = FakeRegistry::new();
        registry.put(ROOT, "A", RegistryValue::from_dword(1));
        assert!(matches!(
            registry.delete_key(ROOT),
            Err(Error::KeyNotEmpty(_))
        ));
        registry.delete_value(ROOT, "A").expect("删除值");
        registry.delete_key(ROOT).expect("删除空键");
        assert!(!registry.key_exists(ROOT).expect("查询"));
        registry.delete_key(ROOT).expect("重复删除视为成功");
    }

    #[test]
    fn delete_key_refuses_key_with_children() {
        let mut registry = FakeRegistry::new();
        registry.insert_key(&format!("{ROOT}\\child"));
        assert!(matches!(
            registry.delete_key(ROOT),
            Err(Error::KeyNotEmpty(_))
        ));
    }

    #[test]
    fn create_key_is_idempotent_and_creates_parents() {
        let mut registry = FakeRegistry::new();
        registry.create_key(&format!("{ROOT}\\a\\b")).expect("创建");
        registry
            .create_key(&format!("{ROOT}\\a\\b"))
            .expect("重复创建");
        assert!(registry.key_exists(&format!("{ROOT}\\a")).expect("父键"));
        assert_eq!(registry.write_count(), 2);
    }
}
