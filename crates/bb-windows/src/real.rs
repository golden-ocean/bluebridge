//! 真实注册表实现（仅 Windows 编译）。
//!
//! 本模块只做"winreg ↔ [`crate::registry`] 类型"的搬运：
//! - 读取一律用 `enum_keys` / `enum_values`（不依赖 `FromRegValue` 的类型化读取，
//!   避免对未验证的值类型做隐式转换）；
//! - 写入一律用 `set_raw_value`（显式给出类型码与字节），不做隐式类型推断；
//! - 权限：读用 `KEY_READ`，写用 `KEY_WRITE`。读写 `BTHPORT\Parameters\Keys`
//!   需要管理员 / SYSTEM 权限，因此**写能力只应由提权帮助进程调用**。
//!
//! 本项目不使用 `unsafe`：`winreg` 已经提供了安全封装。

use std::borrow::Cow;
use std::io;

use winreg::HKEY;
use winreg::RegKey;
use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_CONFIG, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_READ, KEY_WRITE, RegType,
};

use crate::error::{Error, Result};
use crate::registry::{
    RegistryReader, RegistryValue, RegistryWriter, decode_multi_sz, decode_utf16le, encode_utf16le,
    segments,
};

/// 真实注册表。
#[derive(Debug, Default)]
pub struct WinRegRegistry;

impl WinRegRegistry {
    /// 构造实例（不接触注册表）。
    pub fn new() -> Self {
        Self
    }
}

/// 拆分路径的根键前缀与子路径。
///
/// 返回原始 `HKEY` 而不是 `RegKey`：winreg 0.56 的 `HKLM` 等是 `&RegKey` 常量，
/// 而 `RegKey` 没有 `Clone`，直接返回会与"返回 owned `RegKey`"的签名冲突。
/// 调用方用 `RegKey::predef(hive)` 取得 owned 句柄（它是 `const fn`，无额外开销）。
fn split_root(path: &str) -> Result<(HKEY, String)> {
    let parts = segments(path);
    let Some(hive) = parts.first() else {
        return Err(Error::BadPath(path.to_string()));
    };
    let rest = parts[1..].join("\\");
    let root = match hive.to_ascii_uppercase().as_str() {
        "HKLM" | "HKEY_LOCAL_MACHINE" => HKEY_LOCAL_MACHINE,
        "HKCU" | "HKEY_CURRENT_USER" => HKEY_CURRENT_USER,
        "HKU" | "HKEY_USERS" => HKEY_USERS,
        "HKCR" | "HKEY_CLASSES_ROOT" => HKEY_CLASSES_ROOT,
        "HKCC" | "HKEY_CURRENT_CONFIG" => HKEY_CURRENT_CONFIG,
        _ => return Err(Error::BadPath(path.to_string())),
    };
    Ok((root, rest))
}

/// 以只读权限打开键。
fn open_read(path: &str) -> Result<RegKey> {
    let (hive, rest) = split_root(path)?;
    let root = RegKey::predef(hive);
    if rest.is_empty() {
        return Ok(root);
    }
    root.open_subkey_with_flags(&rest, KEY_READ)
        .map_err(|source| Error::Io {
            context: "打开注册表键（读）",
            source,
        })
}

/// 以写权限打开键。
fn open_write(path: &str) -> Result<RegKey> {
    let (hive, rest) = split_root(path)?;
    let root = RegKey::predef(hive);
    if rest.is_empty() {
        return Ok(root);
    }
    root.open_subkey_with_flags(&rest, KEY_WRITE)
        .map_err(|source| Error::Io {
            context: "打开注册表键（写）",
            source,
        })
}

/// 把 winreg 的原始值转成平台无关的值。
fn convert_value(raw: &winreg::RegValue<'_>, path: &str, name: &str) -> Result<RegistryValue> {
    let vtype = raw.vtype.clone();
    let bytes: Vec<u8> = raw.bytes.to_vec();
    Ok(match vtype {
        RegType::REG_BINARY => RegistryValue::Binary(bytes),
        RegType::REG_DWORD => {
            let array: [u8; 4] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::ValueLength {
                    path: path.to_string(),
                    name: name.to_string(),
                    expected: 4,
                    actual: bytes.len(),
                })?;
            RegistryValue::Dword(u32::from_le_bytes(array))
        }
        RegType::REG_QWORD => {
            let array: [u8; 8] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| Error::ValueLength {
                    path: path.to_string(),
                    name: name.to_string(),
                    expected: 8,
                    actual: bytes.len(),
                })?;
            RegistryValue::Qword(u64::from_le_bytes(array))
        }
        RegType::REG_SZ | RegType::REG_EXPAND_SZ => RegistryValue::Sz(decode_utf16le(&bytes)?),
        RegType::REG_MULTI_SZ => RegistryValue::MultiSz(decode_multi_sz(&bytes)?),
        other => RegistryValue::Other {
            type_code: other as u32,
            bytes,
        },
    })
}

/// 把平台无关的值转成 winreg 的原始值。
fn to_raw(value: &RegistryValue) -> Result<winreg::RegValue<'static>> {
    Ok(match value {
        RegistryValue::Binary(bytes) => winreg::RegValue {
            bytes: Cow::Owned(bytes.clone()),
            vtype: RegType::REG_BINARY,
        },
        RegistryValue::Dword(number) => winreg::RegValue {
            bytes: Cow::Owned(number.to_le_bytes().to_vec()),
            vtype: RegType::REG_DWORD,
        },
        RegistryValue::Qword(number) => winreg::RegValue {
            bytes: Cow::Owned(number.to_le_bytes().to_vec()),
            vtype: RegType::REG_QWORD,
        },
        RegistryValue::Sz(text) => winreg::RegValue {
            bytes: Cow::Owned(encode_utf16le(text)),
            vtype: RegType::REG_SZ,
        },
        RegistryValue::MultiSz(_) => return Err(Error::UnsupportedValueType(7)),
        RegistryValue::Other { type_code, .. } => {
            return Err(Error::UnsupportedValueType(*type_code));
        }
    })
}

impl RegistryReader for WinRegRegistry {
    fn key_exists(&self, path: &str) -> Result<bool> {
        match open_read(path) {
            Ok(_) => Ok(true),
            Err(Error::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(other) => Err(other),
        }
    }

    fn list_subkeys(&self, path: &str) -> Result<Vec<String>> {
        let key = open_read(path)?;
        let mut out = Vec::new();
        for item in key.enum_keys() {
            out.push(item.map_err(|source| Error::Io {
                context: "枚举子键",
                source,
            })?);
        }
        Ok(out)
    }

    fn list_values(&self, path: &str) -> Result<Vec<(String, RegistryValue)>> {
        let key = open_read(path)?;
        let mut out = Vec::new();
        for item in key.enum_values() {
            let (name, raw) = item.map_err(|source| Error::Io {
                context: "枚举值",
                source,
            })?;
            let value = convert_value(&raw, path, &name)?;
            out.push((name, value));
        }
        Ok(out)
    }

    fn read_value(&self, path: &str, name: &str) -> Result<Option<RegistryValue>> {
        let key = open_read(path)?;
        // 值名大小写不敏感；用枚举而不是类型化读取，避免隐式类型转换。
        for item in key.enum_values() {
            let (value_name, raw) = item.map_err(|source| Error::Io {
                context: "枚举值",
                source,
            })?;
            if value_name.eq_ignore_ascii_case(name) {
                return Ok(Some(convert_value(&raw, path, &value_name)?));
            }
        }
        Ok(None)
    }
}

impl RegistryWriter for WinRegRegistry {
    fn create_key(&mut self, path: &str) -> Result<()> {
        let (hive, rest) = split_root(path)?;
        RegKey::predef(hive)
            .create_subkey_with_flags(&rest, KEY_WRITE)
            .map(|_| ())
            .map_err(|source| Error::Io {
                context: "创建注册表键",
                source,
            })
    }

    fn write_value(&mut self, path: &str, name: &str, value: &RegistryValue) -> Result<()> {
        let key = open_write(path)?;
        let raw = to_raw(value)?;
        key.set_raw_value(name, &raw).map_err(|source| Error::Io {
            context: "写入注册表值",
            source,
        })
    }

    fn delete_value(&mut self, path: &str, name: &str) -> Result<()> {
        let key = open_write(path)?;
        match key.delete_value(name) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(Error::Io {
                context: "删除注册表值",
                source,
            }),
        }
    }

    fn delete_key(&mut self, path: &str) -> Result<()> {
        let (hive, rest) = split_root(path)?;
        match RegKey::predef(hive).delete_subkey(&rest) {
            Ok(()) => Ok(()),
            Err(source) if source.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(Error::Io {
                context: "删除注册表键（键必须为空）",
                source,
            }),
        }
    }
}
