//! 脱敏结构探测：导出注册表结构（键路径、值名、类型、长度），**不导出任何值**。
//!
//! 用途：回填 `docs/formats.md` 的 V1 / V2（Windows 键结构、BLE 值清单与类型）。
//! 输出的文本可以直接贴到 issue 或文档里，因为它只含结构信息。
//!
//! 安全要点：值内容一律不读取到报告里——只记录类型与字节长度，
//! 密钥长度固定为 16 字节，泄露长度不构成密钥泄露。

use crate::error::Result;
use crate::registry::{RegistryReader, ValueKind, join_key};

/// 结构条目类型。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryKind {
    /// 一个键。
    Key,
    /// 一个值（只有名称、类型与长度）。
    Value {
        /// 值名。
        name: String,
        /// 值类型。
        kind: ValueKind,
        /// 字节长度。
        byte_len: usize,
    },
}

/// 一条结构记录。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructureEntry {
    /// 键路径。
    pub path: String,
    /// 条目类型。
    pub kind: EntryKind,
}

/// 从 `root` 出发按深度优先遍历注册表结构。
///
/// - `max_depth`：最多向下几层（`0` 表示只看 `root` 本身）；
/// - `max_entries`：最多返回多少条记录（防止误传根键导致输出爆炸）。
pub fn probe_structure<R: RegistryReader>(
    registry: &R,
    root: &str,
    max_depth: usize,
    max_entries: usize,
) -> Result<Vec<StructureEntry>> {
    let mut out: Vec<StructureEntry> = Vec::new();
    let mut stack: Vec<(String, usize)> = vec![(root.to_string(), 0)];

    while let Some((path, depth)) = stack.pop() {
        if out.len() >= max_entries {
            break;
        }
        if !registry.key_exists(&path)? {
            continue;
        }
        out.push(StructureEntry {
            path: path.clone(),
            kind: EntryKind::Key,
        });

        for (name, value) in registry.list_values(&path)? {
            if out.len() >= max_entries {
                break;
            }
            out.push(StructureEntry {
                path: path.clone(),
                kind: EntryKind::Value {
                    name,
                    kind: value.kind(),
                    byte_len: value.byte_len(),
                },
            });
        }

        if depth < max_depth {
            for subkey in registry.list_subkeys(&path)? {
                stack.push((join_key(&path, &subkey), depth + 1));
            }
        }
    }

    Ok(out)
}

/// 把结构记录渲染成可粘贴的文本。
pub fn render_structure(entries: &[StructureEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        match &entry.kind {
            EntryKind::Key => {
                out.push_str("[KEY] ");
                out.push_str(&entry.path);
                out.push('\n');
            }
            EntryKind::Value {
                name,
                kind,
                byte_len,
            } => {
                out.push_str("  [VALUE] ");
                out.push_str(name);
                out.push_str("  ");
                out.push_str(kind.label());
                out.push_str("  ");
                out.push_str(&byte_len.to_string());
                out.push_str(" bytes\n");
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::FakeRegistry;
    use crate::registry::RegistryValue;

    fn sample() -> FakeRegistry {
        let mut registry = FakeRegistry::new();
        registry.put(
            "HKLM\\Test\\Keys\\AABBCCDDEEFF",
            "112233445566",
            RegistryValue::from_binary(vec![0x11; 16]),
        );
        registry.put(
            "HKLM\\Test\\Keys\\AABBCCDDEEFF\\112233445566",
            "LTK",
            RegistryValue::from_binary(vec![0x22; 16]),
        );
        registry.put(
            "HKLM\\Test\\Keys\\AABBCCDDEEFF\\112233445566",
            "EDIV",
            RegistryValue::from_dword(7),
        );
        registry
    }

    #[test]
    fn probe_lists_keys_and_value_metadata_only() {
        let registry = sample();
        let entries = probe_structure(&registry, "HKLM\\Test\\Keys", 3, 100).expect("探测");

        assert!(entries.iter().any(|entry| {
            entry.path == "HKLM\\Test\\Keys\\AABBCCDDEEFF" && entry.kind == EntryKind::Key
        }));
        assert!(entries.iter().any(|entry| {
            matches!(
                &entry.kind,
                EntryKind::Value { name, kind: ValueKind::Binary, byte_len: 16 }
                    if name == "112233445566"
            )
        }));

        let text = render_structure(&entries);
        assert!(text.contains("[KEY] HKLM\\Test\\Keys\\AABBCCDDEEFF"));
        assert!(text.contains("[VALUE] LTK  REG_BINARY  16 bytes"));
        assert!(text.contains("[VALUE] EDIV  REG_DWORD  4 bytes"));
        // 绝不输出值内容。
        assert!(!text.to_uppercase().contains("1111111111"));
        assert!(!text.to_uppercase().contains("2222222222"));
    }

    #[test]
    fn depth_limit_is_respected() {
        let registry = sample();
        let shallow = probe_structure(&registry, "HKLM\\Test\\Keys", 0, 100).expect("探测");
        assert_eq!(shallow.len(), 1, "深度 0 只看根本身");

        let deeper = probe_structure(&registry, "HKLM\\Test\\Keys", 1, 100).expect("探测");
        assert!(deeper.len() > shallow.len());
    }

    #[test]
    fn entry_limit_is_respected() {
        let registry = sample();
        let limited = probe_structure(&registry, "HKLM\\Test\\Keys", 3, 2).expect("探测");
        assert!(limited.len() <= 2);
    }

    #[test]
    fn missing_root_yields_nothing() {
        let registry = FakeRegistry::new();
        let entries = probe_structure(&registry, "HKLM\\Nope", 3, 10).expect("探测");
        assert!(entries.is_empty());
    }
}
