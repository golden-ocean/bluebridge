//! 中文字体方案：运行时探测系统字体。
//!
//! 已确认决策：前期以英文为主、中文同时提供；作为小工具**不内嵌**字体
//! （内嵌 CJK 子集会让单个可执行文件增加数 MB）。
//! 因此方案是：启动时按平台探测常见中文字体，找到就注册到 egui，
//! 找不到则界面回退英文并在界面上说明。
//!
//! 安全要点：只读取**固定白名单路径**下的字体文件，并限制文件大小上限，
//! 避免把任意路径交给渲染层。

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};

/// 字体文件大小上限（字节）。CJK 字体通常在 10–30 MB。
pub const MAX_FONT_BYTES: u64 = 64 * 1024 * 1024;

/// 候选字体（路径，说明）。
#[cfg(windows)]
pub const CJK_FONT_CANDIDATES: &[(&str, &str)] = &[
    (r"C:\Windows\Fonts\msyh.ttc", "Microsoft YaHei"),
    (r"C:\Windows\Fonts\msyhbd.ttc", "Microsoft YaHei Bold"),
    (r"C:\Windows\Fonts\simhei.ttf", "SimHei"),
];

/// 候选字体（路径，说明）。
#[cfg(target_os = "linux")]
pub const CJK_FONT_CANDIDATES: &[(&str, &str)] = &[
    (
        "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",
        "Noto Sans CJK",
    ),
    (
        "/usr/share/fonts/truetype/noto/NotoSansCJK-Regular.ttc",
        "Noto Sans CJK",
    ),
    (
        "/usr/share/fonts/google-noto-cjk/NotoSansCJK-Regular.ttc",
        "Noto Sans CJK",
    ),
    (
        "/usr/share/fonts/truetype/wqy/wqy-microhei.ttc",
        "WenQuanYi Micro Hei",
    ),
];

/// 候选字体（路径，说明）。
#[cfg(target_os = "macos")]
pub const CJK_FONT_CANDIDATES: &[(&str, &str)] = &[
    ("/System/Library/Fonts/PingFang.ttc", "PingFang"),
    ("/System/Library/Fonts/STHeiti Light.ttc", "Heiti"),
];

/// 其他平台没有候选字体。
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub const CJK_FONT_CANDIDATES: &[(&str, &str)] = &[];

/// 字体探测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FontPlan {
    /// 找到的字体路径；`None` 表示回退到英文界面。
    pub path: Option<PathBuf>,
    /// 字体说明（界面展示用）。
    pub source: &'static str,
}

impl FontPlan {
    /// 是否找到中文字体。
    pub fn has_cjk(&self) -> bool {
        self.path.is_some()
    }
}

/// 按白名单探测系统中的中文字体。
pub fn detect_cjk_font() -> FontPlan {
    for (path, source) in CJK_FONT_CANDIDATES {
        let candidate = Path::new(path);
        if candidate.is_file() {
            return FontPlan {
                path: Some(candidate.to_path_buf()),
                source,
            };
        }
    }
    FontPlan {
        path: None,
        source: "none",
    }
}

/// 读取字体字节；超过上限或读取失败时报错。
pub fn load_font_bytes(plan: &FontPlan) -> Result<Option<Vec<u8>>> {
    let Some(path) = &plan.path else {
        return Ok(None);
    };
    let meta = fs::metadata(path).map_err(|source| Error::Io {
        context: "读取字体文件元数据",
        source,
    })?;
    if meta.len() > MAX_FONT_BYTES {
        return Err(Error::FontTooLarge {
            size: meta.len(),
            limit: MAX_FONT_BYTES,
        });
    }
    let bytes = fs::read(path).map_err(|source| Error::Io {
        context: "读取字体文件",
        source,
    })?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detection_returns_a_plan() {
        let plan = detect_cjk_font();
        // CI 上通常没有中文字体，两种结果都合法。
        if plan.has_cjk() {
            assert!(plan.path.as_ref().expect("路径").is_file());
        } else {
            assert_eq!(plan.source, "none");
        }
    }

    #[test]
    fn missing_font_yields_no_bytes() {
        let plan = FontPlan {
            path: None,
            source: "none",
        };
        assert!(load_font_bytes(&plan).expect("读取").is_none());
    }

    #[test]
    fn font_bytes_are_loaded_from_given_path() {
        let temp = tempfile::tempdir().expect("临时目录");
        let path = temp.path().join("fake-font.ttc");
        fs::write(&path, b"not a real font").expect("写入");
        let plan = FontPlan {
            path: Some(path),
            source: "test",
        };
        let bytes = load_font_bytes(&plan).expect("读取").expect("有内容");
        assert_eq!(bytes, b"not a real font");
    }

    #[test]
    fn oversized_font_is_rejected() {
        let temp = tempfile::tempdir().expect("临时目录");
        let path = temp.path().join("huge.ttc");
        // 用稀疏文件避免真的写 64 MB。
        let file = fs::File::create(&path).expect("创建");
        file.set_len(MAX_FONT_BYTES + 1).expect("设置长度");
        drop(file);
        let plan = FontPlan {
            path: Some(path),
            source: "test",
        };
        assert!(matches!(
            load_font_bytes(&plan),
            Err(Error::FontTooLarge { .. })
        ));
    }

    #[test]
    fn candidates_are_absolute_paths() {
        for (path, _) in CJK_FONT_CANDIDATES {
            assert!(Path::new(path).is_absolute(), "必须是绝对路径：{path}");
        }
    }
}
