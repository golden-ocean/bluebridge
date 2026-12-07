//! BlueZ `info` 文件的无损 INI 模型（docs/formats.md 3.2 与 V6）。
//!
//! 设计目标：**未改动的内容逐字节原样保留**。
//! - 每一行都保存原始文本（不含行结束符）与它自己的行结束符，
//!   因此 LF / CRLF 混用、末尾有无换行、文件头 BOM 都能往返；
//! - 空行、注释、无法解析的行、未知节与未知键全部原样保留；
//! - 只有被显式 [`InfoDoc::set`] / [`InfoDoc::remove`] 触碰的行才会被重写，
//!   重写为 `Key=Value` 规范形式（去掉原有空白）；
//! - 重复键不做去重：`get` 取第一个，`remove` 删除全部。
//!
//! 安全要点：
//! - 值可能是密钥，因此本类型的 `Debug` **只输出节名与键名**，绝不输出值；
//! - `Drop` 时擦除所有行的文本与值，减少密钥在内存中的残留；
//! - 解析得到的节名 / 键名**永不参与路径拼接**（路径只由 `Mac` 构造）。

use std::fmt;

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};

/// 单行的行结束符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Eol {
    /// `\n`。
    Lf,
    /// `\r\n`。
    CrLf,
    /// 文件末尾没有换行。
    None,
}

impl Eol {
    /// 还原成文本。
    fn as_str(self) -> &'static str {
        match self {
            Self::Lf => "\n",
            Self::CrLf => "\r\n",
            Self::None => "",
        }
    }

    /// 新增行时使用的行结束符：跟随本文件既有风格。
    fn for_new_line(self) -> Self {
        match self {
            Self::CrLf => Self::CrLf,
            Self::Lf | Self::None => Self::Lf,
        }
    }
}

/// 行的分类。
///
/// `text` 始终保存"不含行结束符"的原始内容，未改动的行靠它实现逐字节往返。
#[derive(Clone)]
enum Line {
    /// 空行、注释或无法解析的行：原样保留。
    Raw { text: String, eol: Eol },
    /// `[Section]`。
    Section {
        name: String,
        text: String,
        eol: Eol,
    },
    /// `Key=Value`。
    Entry {
        section: String,
        key: String,
        value: String,
        text: String,
        eol: Eol,
    },
}

impl Line {
    /// 当前行的行结束符。
    fn eol(&self) -> Eol {
        match self {
            Self::Raw { eol, .. } | Self::Section { eol, .. } | Self::Entry { eol, .. } => *eol,
        }
    }

    /// 覆盖行结束符（仅在"末尾无换行但后面又要追加行"时使用）。
    fn set_eol(&mut self, new_eol: Eol) {
        match self {
            Self::Raw { eol, .. } | Self::Section { eol, .. } | Self::Entry { eol, .. } => {
                *eol = new_eol;
            }
        }
    }
}

/// [`InfoDoc::set`] 的结果，用于生成差异报告。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetOutcome {
    /// 覆盖了已存在的键。
    Updated,
    /// 在已存在的节里新增了键。
    Inserted,
    /// 节不存在，已在文件末尾追加新节与键。
    SectionCreated,
}

/// 一份 `info` 文档。
///
/// 构造后即为"未修改"状态；调用 `set` / `remove` 会把它标记为已修改。
pub struct InfoDoc {
    /// 文件头是否有 UTF-8 BOM。
    bom: bool,
    /// 全部行（保持原始顺序）。
    lines: Vec<Line>,
    /// 本文件使用的换行风格（新增行时沿用）。
    style: Eol,
    /// 是否被改动过。
    modified: bool,
}

impl InfoDoc {
    /// 空文档（用于"目标 `info` 文件尚不存在"的情况）。
    pub fn new() -> Self {
        Self {
            bom: false,
            lines: Vec::new(),
            style: Eol::Lf,
            modified: false,
        }
    }

    /// 解析 UTF-8 文本。本函数不做语义校验，只做结构分类。
    pub fn parse(text: &str) -> Self {
        let (bom, body) = match text.strip_prefix('\u{feff}') {
            Some(rest) => (true, rest),
            None => (false, text),
        };

        let mut lines = Vec::new();
        let mut style = Eol::Lf;
        let mut current_section = String::new();

        for (content, eol) in split_lines(body) {
            if eol != Eol::None {
                style = eol;
            }
            let trimmed = content.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                lines.push(Line::Raw { text: content, eol });
            } else if let Some(name) = section_name(trimmed) {
                current_section = name.to_string();
                lines.push(Line::Section {
                    name: current_section.clone(),
                    text: content,
                    eol,
                });
            } else if let Some((key, value)) = split_entry(trimmed) {
                lines.push(Line::Entry {
                    section: current_section.clone(),
                    key: key.to_string(),
                    value: value.to_string(),
                    text: content,
                    eol,
                });
            } else {
                // 既不是节也不是键值：原样保留，绝不丢弃。
                lines.push(Line::Raw { text: content, eol });
            }
        }

        Self {
            bom,
            lines,
            style,
            modified: false,
        }
    }

    /// 解析字节（必须是合法 UTF-8，否则返回 [`Error::NotUtf8`]）。
    pub fn parse_bytes(bytes: &[u8]) -> Result<Self> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::NotUtf8)?;
        Ok(Self::parse(text))
    }

    /// 还原为文本。未改动的行与原文件逐字节一致。
    ///
    /// 注意：返回的 `String` **不受自动擦除保护**（内容可能含密钥），
    /// 写盘请优先使用 [`InfoDoc::to_bytes`]，不要把返回值写入日志。
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        if self.bom {
            out.push('\u{feff}');
        }
        for line in &self.lines {
            let (text, eol) = match line {
                Line::Raw { text, eol }
                | Line::Section { text, eol, .. }
                | Line::Entry { text, eol, .. } => (text, eol),
            };
            out.push_str(text);
            out.push_str(eol.as_str());
        }
        out
    }

    /// 还原为字节。返回 [`Zeroizing`] 包裹的 `Vec`，作用域结束即擦除。
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let text = Zeroizing::new(self.to_text());
        Zeroizing::new(text.as_bytes().to_vec())
    }

    /// 读取某个键的值（节名与键名**区分大小写**；重复键取第一个）。
    ///
    /// 注意：返回值可能包含密钥，调用方不得写入日志。
    pub fn get(&self, section: &str, key: &str) -> Option<&str> {
        for line in &self.lines {
            if let Line::Entry {
                section: line_section,
                key: line_key,
                value,
                ..
            } = line
                && line_section == section
                && line_key == key
            {
                return Some(value.as_str());
            }
        }
        None
    }

    /// 某个节是否存在。
    pub fn has_section(&self, section: &str) -> bool {
        self.lines
            .iter()
            .any(|line| matches!(line, Line::Section { name, .. } if name.as_str() == section))
    }

    /// 按出现顺序列出所有节名（去重）。
    pub fn sections(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for line in &self.lines {
            if let Line::Section { name, .. } = line
                && !out.contains(&name.as_str())
            {
                out.push(name.as_str());
            }
        }
        out
    }

    /// 某个节下的所有键名（按出现顺序，重复键保留）。
    pub fn keys(&self, section: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for line in &self.lines {
            if let Line::Entry {
                section: line_section,
                key,
                ..
            } = line
                && line_section == section
            {
                out.push(key.as_str());
            }
        }
        out
    }

    /// 写入一个键：
    /// - 已存在则覆盖（只改第一个同名键，其余重复键保持原样）；
    /// - 节存在但键不存在则插到该节最后一个条目之后；
    /// - 节不存在则追加到文件末尾（必要时先补一个空行分隔）。
    pub fn set(&mut self, section: &str, key: &str, value: &str) -> SetOutcome {
        // 1) 覆盖已存在的第一个同名键。
        let mut updated = false;
        for line in self.lines.iter_mut() {
            if let Line::Entry {
                section: line_section,
                key: line_key,
                value: slot,
                text,
                ..
            } = line
                && line_section.as_str() == section
                && line_key.as_str() == key
            {
                // 旧值可能是密钥：先擦除再写入，避免旧内容残留在堆上。
                slot.zeroize();
                slot.push_str(value);
                text.zeroize();
                *text = format!("{key}={value}");
                updated = true;
                break;
            }
        }
        if updated {
            self.modified = true;
            return SetOutcome::Updated;
        }

        // 2) 节已存在：插到该节最后一个条目之后（没有条目则紧跟节头）。
        let mut header_index: Option<usize> = None;
        for (index, line) in self.lines.iter().enumerate() {
            if let Line::Section { name, .. } = line
                && name.as_str() == section
            {
                header_index = Some(index);
                break;
            }
        }

        let new_eol = self.style.for_new_line();

        if let Some(header) = header_index {
            let mut insert_at = header + 1;
            for (index, line) in self.lines.iter().enumerate().skip(header + 1) {
                match line {
                    Line::Entry {
                        section: line_section,
                        ..
                    } if line_section.as_str() == section => insert_at = index + 1,
                    Line::Section { .. } => break,
                    // 空行、注释与"其他节的条目"都不打断当前节：
                    // 插入点保持在最后一个属于本节的条目之后。
                    Line::Raw { .. } | Line::Entry { .. } => {}
                }
            }
            self.lines.insert(
                insert_at,
                Line::Entry {
                    section: section.to_string(),
                    key: key.to_string(),
                    value: value.to_string(),
                    text: format!("{key}={value}"),
                    eol: new_eol,
                },
            );
            // 若被插入位置的前一行原本是文件末尾且没有换行，补上换行。
            if insert_at > 0
                && let Some(previous) = self.lines.get_mut(insert_at - 1)
                && previous.eol() == Eol::None
            {
                previous.set_eol(new_eol);
            }
            self.modified = true;
            return SetOutcome::Inserted;
        }

        // 3) 节不存在：追加到文件末尾。
        self.fix_trailing_eol();
        let needs_blank = match self.lines.last() {
            Some(Line::Raw { text, .. }) => !text.trim().is_empty(),
            Some(_) => true,
            None => false,
        };
        if needs_blank {
            self.lines.push(Line::Raw {
                text: String::new(),
                eol: new_eol,
            });
        }
        self.lines.push(Line::Section {
            name: section.to_string(),
            text: format!("[{section}]"),
            eol: new_eol,
        });
        self.lines.push(Line::Entry {
            section: section.to_string(),
            key: key.to_string(),
            value: value.to_string(),
            text: format!("{key}={value}"),
            eol: new_eol,
        });
        self.modified = true;
        SetOutcome::SectionCreated
    }

    /// 删除某个节下的所有同名键，返回删除的数量。
    ///
    /// 被删除的行在移除前会先擦除文本与值（值可能是密钥）。
    pub fn remove(&mut self, section: &str, key: &str) -> usize {
        let mut kept: Vec<Line> = Vec::with_capacity(self.lines.len());
        let mut removed = 0usize;
        for line in self.lines.drain(..) {
            let hit = matches!(
                &line,
                Line::Entry {
                    section: line_section,
                    key: line_key,
                    ..
                } if line_section.as_str() == section && line_key.as_str() == key
            );
            if hit {
                removed += 1;
                zeroize_line(line);
            } else {
                kept.push(line);
            }
        }
        self.lines = kept;
        if removed > 0 {
            self.modified = true;
        }
        removed
    }

    /// 是否被改动过。
    pub fn is_modified(&self) -> bool {
        self.modified
    }

    /// 行数（含空行与注释）。
    pub fn line_count(&self) -> usize {
        self.lines.len()
    }

    /// 追加新行之前，确保最后一行有行结束符。
    fn fix_trailing_eol(&mut self) {
        let style = self.style.for_new_line();
        if let Some(last) = self.lines.last_mut()
            && last.eol() == Eol::None
        {
            last.set_eol(style);
        }
    }
}

/// 擦除一行的全部文本与值（用于被删除或被替换的行）。
fn zeroize_line(mut line: Line) {
    match &mut line {
        Line::Raw { text, .. } => text.zeroize(),
        Line::Section { name, text, .. } => {
            name.zeroize();
            text.zeroize();
        }
        Line::Entry {
            section,
            key,
            value,
            text,
            ..
        } => {
            section.zeroize();
            key.zeroize();
            value.zeroize();
            text.zeroize();
        }
    }
}

impl Default for InfoDoc {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for InfoDoc {
    /// 脱敏：只输出节名与键名，**绝不输出任何值**。
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut entries: Vec<(&str, &str)> = Vec::new();
        for line in &self.lines {
            if let Line::Entry { section, key, .. } = line {
                entries.push((section.as_str(), key.as_str()));
            }
        }
        f.debug_struct("InfoDoc")
            .field("lines", &self.lines.len())
            .field("sections", &self.sections())
            .field("entries", &entries)
            .field("modified", &self.modified)
            .finish()
    }
}

impl Drop for InfoDoc {
    /// 擦除所有行的文本与值（值可能是密钥）。
    fn drop(&mut self) {
        for line in &mut self.lines {
            match line {
                Line::Raw { text, .. } => text.zeroize(),
                Line::Section { name, text, .. } => {
                    name.zeroize();
                    text.zeroize();
                }
                Line::Entry {
                    section,
                    key,
                    value,
                    text,
                    ..
                } => {
                    section.zeroize();
                    key.zeroize();
                    value.zeroize();
                    text.zeroize();
                }
            }
        }
    }
}

/// 解析 `[Section]` 行，返回节名；不是节行时返回 `None`。
fn section_name(trimmed: &str) -> Option<&str> {
    let inner = trimmed.strip_prefix('[')?.strip_suffix(']')?;
    let name = inner.trim();
    if name.is_empty() { None } else { Some(name) }
}

/// 解析 `Key=Value` 行，返回（键，值）；不是键值行时返回 `None`。
fn split_entry(trimmed: &str) -> Option<(&str, &str)> {
    let (key, value) = trimmed.split_once('=')?;
    let key = key.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, value.trim()))
}

/// 按行切分并保留每行自己的行结束符。
fn split_lines(text: &str) -> Vec<(String, Eol)> {
    let mut out = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match rest.find('\n') {
            Some(index) => {
                let (line, tail) = rest.split_at(index);
                let (content, eol) = match line.strip_suffix('\r') {
                    Some(stripped) => (stripped, Eol::CrLf),
                    None => (line, Eol::Lf),
                };
                out.push((content.to_string(), eol));
                rest = &tail[1..];
            }
            None => {
                out.push((rest.to_string(), Eol::None));
                rest = "";
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 覆盖各种语法特性的样例：注释、空行、未知节、重复键、CRLF 混用、末尾无换行。
    const RICH_SAMPLE: &str = "# 伪造样例：仅用于测试\n\
[General]\n\
Name=Fake Keyboard\n\
Trusted=true\n\
\n\
[LinkKey]\n\
Key=00112233445566778899AABBCCDDEEFF\n\
Type=4\n\
; 行内注释样式\n\
Type=5\n\
\n\
[UnknownFutureSection]\n\
  SpacedKey  =  value with spaces  \n\
no-equals-sign-line\n\
[DeviceID]\n\
Vendor=0x1234\n";

    #[test]
    fn roundtrip_is_byte_exact() {
        let doc = InfoDoc::parse(RICH_SAMPLE);
        assert!(!doc.is_modified(), "解析本身不算修改");
        assert_eq!(doc.to_text(), RICH_SAMPLE, "未改动内容必须逐字节还原");
    }

    #[test]
    fn roundtrip_preserves_crlf_and_missing_final_newline() {
        let sample = "[General]\r\nName=Fake\r\n[LinkKey]\r\nKey=00";
        let doc = InfoDoc::parse(sample);
        assert_eq!(doc.to_text(), sample);
    }

    #[test]
    fn roundtrip_preserves_bom() {
        let sample = "\u{feff}[General]\nName=Fake\n";
        let doc = InfoDoc::parse(sample);
        assert!(doc.has_section("General"));
        assert_eq!(doc.to_text(), sample);
    }

    #[test]
    fn empty_input_roundtrips() {
        let doc = InfoDoc::parse("");
        assert_eq!(doc.line_count(), 0);
        assert_eq!(doc.to_text(), "");
    }

    #[test]
    fn get_reads_trimmed_values_and_first_duplicate() {
        let doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(doc.get("General", "Name"), Some("Fake Keyboard"));
        assert_eq!(doc.get("LinkKey", "Type"), Some("4"), "重复键取第一个");
        assert_eq!(
            doc.get("UnknownFutureSection", "SpacedKey"),
            Some("value with spaces"),
            "键值两侧空白必须被去掉"
        );
        assert_eq!(doc.get("General", "Missing"), None);
        assert_eq!(doc.get("NoSuchSection", "Name"), None);
    }

    #[test]
    fn sections_and_keys_are_listed_in_order() {
        let doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(
            doc.sections(),
            vec!["General", "LinkKey", "UnknownFutureSection", "DeviceID"]
        );
        assert_eq!(doc.keys("LinkKey"), vec!["Key", "Type", "Type"]);
        assert!(doc.has_section("DeviceID"));
        assert!(!doc.has_section("deviceid"), "节名区分大小写");
    }

    #[test]
    fn set_updates_existing_key_in_place() {
        let mut doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(doc.set("LinkKey", "Key", "AABB"), SetOutcome::Updated);
        let text = doc.to_text();
        assert!(text.contains("Key=AABB"));
        assert!(!text.contains("00112233445566778899AABBCCDDEEFF"));
        // 只改第一个重复键，第二个 Type 保持原样。
        assert_eq!(doc.set("LinkKey", "Type", "6"), SetOutcome::Updated);
        assert_eq!(doc.get("LinkKey", "Type"), Some("6"));
        assert!(doc.to_text().contains("Type=5"));
        assert!(doc.is_modified());
    }

    #[test]
    fn set_inserts_after_last_entry_of_section() {
        let mut doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(doc.set("LinkKey", "PINLength", "0"), SetOutcome::Inserted);
        let text = doc.to_text();
        let link_key = text.find("[LinkKey]").expect("必须包含 LinkKey 节");
        let pin = text.find("PINLength=0").expect("必须写入新键");
        let next_section = text.find("[UnknownFutureSection]").expect("后续节仍在");
        assert!(link_key < pin && pin < next_section, "新键必须落在本节内");
        // 未知节与无法解析的行必须原样保留。
        assert!(text.contains("no-equals-sign-line"));
        // 注意：Rust 字符串字面量的 `\` 续行会吞掉下一行的前导空白，
        // 因此样例里这行实际没有前导空格；前导空白的保留由
        // `roundtrip_preserves_leading_whitespace` 单独验证。
        assert!(
            text.contains("SpacedKey  =  value with spaces  "),
            "实际输出：\n{text}"
        );
    }

    #[test]
    fn roundtrip_preserves_leading_whitespace() {
        // 显式写出前导空格（不使用 `\` 续行，避免被吞掉）。
        let sample = concat!(
            "[UnknownFutureSection]\n",
            "  LeadingSpaces=kept\n",
            "\tTabbed=kept\n",
            "   \n",
            "  # 缩进注释\n",
        );
        let doc = InfoDoc::parse(sample);
        assert_eq!(doc.to_text(), sample, "前导空白必须逐字节保留");
        // 缩进条目仍可被读取（键名与值会去掉两侧空白）。
        assert_eq!(
            doc.get("UnknownFutureSection", "LeadingSpaces"),
            Some("kept")
        );
        assert_eq!(doc.get("UnknownFutureSection", "Tabbed"), Some("kept"));
    }

    #[test]
    fn set_creates_missing_section_at_end() {
        let mut doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(
            doc.set("LongTermKey", "Key", "AABB"),
            SetOutcome::SectionCreated
        );
        let text = doc.to_text();
        assert!(text.ends_with("[LongTermKey]\nKey=AABB\n"));
        // 追加新节前先补一个空行，与 BlueZ 的既有排版一致。
        assert!(text.contains("Vendor=0x1234\n\n[LongTermKey]"));
    }

    #[test]
    fn appending_to_file_without_final_newline_adds_one() {
        let mut doc = InfoDoc::parse("[General]\nName=Fake");
        doc.set("LinkKey", "Key", "AABB");
        assert_eq!(
            doc.to_text(),
            "[General]\nName=Fake\n\n[LinkKey]\nKey=AABB\n"
        );
    }

    #[test]
    fn set_on_empty_doc_creates_section_without_blank_line() {
        let mut doc = InfoDoc::new();
        assert_eq!(
            doc.set("General", "Name", "Fake"),
            SetOutcome::SectionCreated
        );
        assert_eq!(doc.to_text(), "[General]\nName=Fake\n");
    }

    #[test]
    fn set_keeps_crlf_style_for_new_lines() {
        let mut doc = InfoDoc::parse("[General]\r\nName=Fake\r\n");
        doc.set("LinkKey", "Key", "AABB");
        assert_eq!(
            doc.to_text(),
            "[General]\r\nName=Fake\r\n\r\n[LinkKey]\r\nKey=AABB\r\n"
        );
    }

    #[test]
    fn remove_deletes_every_duplicate() {
        let mut doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(doc.remove("LinkKey", "Type"), 2);
        assert_eq!(doc.get("LinkKey", "Type"), None);
        assert_eq!(doc.remove("LinkKey", "Type"), 0);
        assert!(doc.is_modified());
        // 其余内容仍然原样。
        assert!(
            doc.to_text()
                .contains("Key=00112233445566778899AABBCCDDEEFF")
        );
    }

    #[test]
    fn untouched_lines_survive_a_write() {
        let mut doc = InfoDoc::parse(RICH_SAMPLE);
        doc.set("LinkKey", "Key", "FFEEDDCCBBAA99887766554433221100");
        let text = doc.to_text();
        for expected in [
            "# 伪造样例：仅用于测试",
            "; 行内注释样式",
            "[UnknownFutureSection]",
            "no-equals-sign-line",
            "[DeviceID]",
            "Vendor=0x1234",
        ] {
            assert!(text.contains(expected), "必须保留：{expected}");
        }
    }

    #[test]
    fn debug_never_prints_values() {
        let doc = InfoDoc::parse(RICH_SAMPLE);
        let text = format!("{doc:?}");
        assert!(text.contains("LinkKey"), "节名可以展示");
        assert!(text.contains("\"Key\""), "键名可以展示");
        assert!(!text.contains("00112233445566778899AABBCCDDEEFF"));
        assert!(!text.contains("Fake Keyboard"));
        assert!(!text.contains("value with spaces"));
    }

    #[test]
    fn parse_bytes_rejects_invalid_utf8() {
        assert!(matches!(
            InfoDoc::parse_bytes(&[0xFF, 0xFE, 0x00]),
            Err(Error::NotUtf8)
        ));
    }

    #[test]
    fn to_bytes_matches_to_text() {
        let doc = InfoDoc::parse(RICH_SAMPLE);
        assert_eq!(doc.to_bytes().as_slice(), RICH_SAMPLE.as_bytes());
    }

    #[test]
    fn entry_before_any_section_is_preserved() {
        let sample = "Stray=value\n[General]\nName=Fake\n";
        let doc = InfoDoc::parse(sample);
        assert_eq!(doc.to_text(), sample);
        assert_eq!(doc.get("", "Stray"), Some("value"));
    }
}
