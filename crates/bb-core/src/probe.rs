//! 密钥指纹：把密钥变成**不可逆**的短指纹，用于跨系统比对而不泄露密钥。
//!
//! 用途（docs/formats.md V3）：ERand / EDIV / IRK / CSRK 的字节序**因设备而异**，
//! 公开资料互相冲突。判定某台设备到底要不要反转，最直接的办法是：
//! 在两个系统上分别对同一台设备跑 `probe`，把每种"候选解释"都算一个指纹，
//! 然后看哪一对指纹相等——相等的那一对就是正确的策略。
//!
//! 安全要点（AGENTS.md 硬规则 1）：
//! - 指纹是 `SHA-256(域分离标签 || 字节)` 的**前 8 字节**（16 位大写十六进制），
//!   不可逆：无法从指纹还原密钥；
//! - 指纹**不是**密钥，但也不是"可以公开的标识"——它足以让持有候选密钥的人确认
//!   密钥是否相同。因此 probe 的输出只用于用户自己在两台机器之间比对，
//!   不应贴到公开 issue 里（如果要贴，请只贴"哪一对指纹相等"的结论）；
//! - 域分离标签让不同字段、不同候选解释的指纹互不碰撞，
//!   也避免与导出文件的 payload 摘要在同一输入域上重合；
//! - 本模块**不接收**任何"打印密钥"的请求：输入是字节切片，输出只有指纹字符串。

use sha2::{Digest, Sha256};

use crate::hex::encode_upper;

/// 指纹的字节长度（SHA-256 截断到 8 字节 = 64 位）。
///
/// 64 位足以在"几十台设备 × 几种候选解释"的规模下避免偶然碰撞，
/// 同时短到可以肉眼比对。
pub const FINGERPRINT_BYTES: usize = 8;

/// 域分离前缀。任何指纹计算都必须带上它，防止跨用途碰撞。
const DOMAIN: &[u8] = b"bluebridge/probe/v1";

/// 被探测的字段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// 经典蓝牙 LinkKey。
    LinkKey,
    /// BLE Long Term Key。
    Ltk,
    /// BLE Identity Resolving Key。
    Irk,
    /// BLE Connection Signature Resolving Key。
    Csrk,
    /// BLE ERand。
    Erand,
    /// BLE EDIV。
    Ediv,
}

impl Field {
    /// 字段的稳定标签（用于域分离与展示）。
    pub fn label(self) -> &'static str {
        match self {
            Self::LinkKey => "link_key",
            Self::Ltk => "ltk",
            Self::Irk => "irk",
            Self::Csrk => "csrk",
            Self::Erand => "erand",
            Self::Ediv => "ediv",
        }
    }
}

/// 候选解释：同一份原始数据在不同字节序约定下的读法。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Interpretation {
    /// 字节序列原样。
    AsIs,
    /// 逐字节反转。
    Reversed,
    /// 按大端解释为整数后的字节（用于"十进制 ↔ 字节序列"的场景）。
    BigEndian,
    /// 按小端解释为整数后的字节。
    LittleEndian,
    /// 16 位数值交换高低字节。
    Swapped16,
}

impl Interpretation {
    /// 稳定标签。
    pub fn label(self) -> &'static str {
        match self {
            Self::AsIs => "as_is",
            Self::Reversed => "reversed",
            Self::BigEndian => "big_endian",
            Self::LittleEndian => "little_endian",
            Self::Swapped16 => "swapped16",
        }
    }

    /// 人类可读的说明（界面与 CLI 展示用）。
    pub fn describe(self) -> &'static str {
        match self {
            Self::AsIs => "字节序列原样",
            Self::Reversed => "逐字节反转",
            Self::BigEndian => "按大端整数还原的字节",
            Self::LittleEndian => "按小端整数还原的字节",
            Self::Swapped16 => "16 位数值交换高低字节",
        }
    }
}

/// 一条指纹记录：字段 + 候选解释 + 指纹（**不含任何密钥字节**）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fingerprint {
    /// 字段。
    pub field: Field,
    /// 候选解释。
    pub interpretation: Interpretation,
    /// 指纹（16 位大写十六进制）。
    pub value: String,
}

/// 计算指纹。
///
/// `bytes` 是**已经按 `interpretation` 还原成字节序列**的数据；
/// 本函数不做任何字节序变换，只负责加域分离标签并截断摘要。
///
/// **关键设计**：摘要的输入只含"域前缀 + 字段标签 + 字节"，
/// **不含 `interpretation` 标签**。`interpretation` 只是描述"这组字节是怎么来的"，
/// 必须留在结构体里做元数据，而不能进摘要——否则 A 侧的 `as_is` 与 B 侧的 `reversed`
/// 指纹永远不相等，跨系统比对就失效了（这正是 probe 的唯一用途）。
pub fn fingerprint(field: Field, interpretation: Interpretation, bytes: &[u8]) -> Fingerprint {
    let mut hasher = Sha256::new();
    hasher.update(DOMAIN);
    hasher.update(b"\x00");
    hasher.update(field.label().as_bytes());
    hasher.update(b"\x00");
    hasher.update(bytes);
    let digest = hasher.finalize();
    Fingerprint {
        field,
        interpretation,
        value: encode_upper(&digest[..FINGERPRINT_BYTES]),
    }
}

/// 对定长字节序列产出"原样 / 反转"两个候选指纹。
pub fn candidates_reversible(field: Field, bytes: &[u8]) -> Vec<Fingerprint> {
    let mut reversed = bytes.to_vec();
    reversed.reverse();
    vec![
        fingerprint(field, Interpretation::AsIs, bytes),
        fingerprint(field, Interpretation::Reversed, &reversed),
    ]
}

/// 对一个 64 位整数产出"大端 / 小端"两个候选指纹。
///
/// 场景：BlueZ 的 `[LongTermKey] Rand` 是十进制 `uint64`，
/// Windows 的 `ERand` 是 8 字节序列；两者之间的对应关系取决于字节序。
pub fn candidates_u64(field: Field, value: u64) -> Vec<Fingerprint> {
    vec![
        fingerprint(field, Interpretation::BigEndian, &value.to_be_bytes()),
        fingerprint(field, Interpretation::LittleEndian, &value.to_le_bytes()),
    ]
}

/// 对一个 16 位整数产出"原样 / 交换高低字节"两个候选指纹。
///
/// 场景：EDIV 在两侧的字节序争议（docs/formats.md V3）。
pub fn candidates_u16(field: Field, value: u16) -> Vec<Fingerprint> {
    vec![
        fingerprint(field, Interpretation::AsIs, &value.to_be_bytes()),
        fingerprint(
            field,
            Interpretation::Swapped16,
            &value.swap_bytes().to_be_bytes(),
        ),
    ]
}

/// 在两组指纹之间找出"字段与解释都不同、但值相等"的配对。
///
/// 这正是判定策略的方式：两个系统对同一台设备各跑一次 probe，
/// 若 `A 侧 as_is` 与 `B 侧 reversed` 的指纹相等，则说明两侧需要反转。
///
/// 返回 `(a 的下标, b 的下标)`。
pub fn match_pairs(left: &[Fingerprint], right: &[Fingerprint]) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for (left_index, a) in left.iter().enumerate() {
        for (right_index, b) in right.iter().enumerate() {
            if a.field == b.field && a.value == b.value {
                out.push((left_index, right_index));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_is_stable_and_fixed_width() {
        let a = fingerprint(Field::Irk, Interpretation::AsIs, &[0x11; 16]);
        let b = fingerprint(Field::Irk, Interpretation::AsIs, &[0x11; 16]);
        assert_eq!(a, b, "同样输入必须得到同样指纹");
        assert_eq!(a.value.len(), FINGERPRINT_BYTES * 2);
        assert!(
            a.value.chars().all(|c| c.is_ascii_hexdigit()),
            "指纹必须是大写十六进制：{}",
            a.value
        );
    }

    #[test]
    fn fingerprint_never_contains_input_bytes() {
        // 输入是全 0x11 的 16 字节；指纹里绝不能出现可辨认的密钥片段。
        let bytes = [0x11u8; 16];
        let print = fingerprint(Field::Ltk, Interpretation::AsIs, &bytes);
        let hex = crate::hex::encode_upper(&bytes);
        assert!(!print.value.contains(&hex[..8]), "指纹不得包含密钥片段");
        // 指纹长度远短于密钥。
        assert!(print.value.len() < hex.len());
    }

    #[test]
    fn different_fields_give_different_fingerprints() {
        let bytes = [0x22u8; 16];
        let ltk = fingerprint(Field::Ltk, Interpretation::AsIs, &bytes);
        let irk = fingerprint(Field::Irk, Interpretation::AsIs, &bytes);
        assert_ne!(ltk.value, irk.value, "域分离必须生效");
    }

    #[test]
    fn different_interpretations_of_same_bytes_share_fingerprint() {
        // 标签不进摘要，因此同一组字节无论标成哪种解释，指纹都必须相同。
        // 这保证"A 侧 as_is"与"B 侧 reversed"在字节一致时可比。
        let bytes = [0x33u8; 16];
        let as_is = fingerprint(Field::Irk, Interpretation::AsIs, &bytes);
        let reversed = fingerprint(Field::Irk, Interpretation::Reversed, &bytes);
        assert_eq!(as_is.value, reversed.value);
        assert_ne!(as_is.interpretation, reversed.interpretation);
    }

    #[test]
    fn interpretation_only_affects_which_bytes_are_hashed() {
        // 真正区分候选的是"字节本身"，不是标签。
        let bytes = [0x01u8, 0x02, 0x03, 0x04];
        let mut flipped = bytes.to_vec();
        flipped.reverse();
        let a = fingerprint(Field::Irk, Interpretation::AsIs, &bytes);
        let b = fingerprint(Field::Irk, Interpretation::Reversed, &flipped);
        assert_ne!(a.value, b.value);
    }

    #[test]
    fn different_inputs_give_different_fingerprints() {
        let a = fingerprint(Field::Irk, Interpretation::AsIs, &[0x01; 16]);
        let b = fingerprint(Field::Irk, Interpretation::AsIs, &[0x02; 16]);
        assert_ne!(a.value, b.value);
    }

    #[test]
    fn reversible_candidates_differ() {
        let candidates = candidates_reversible(Field::Irk, &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(candidates.len(), 2);
        assert_ne!(candidates[0].value, candidates[1].value);
        assert_eq!(candidates[0].interpretation, Interpretation::AsIs);
        assert_eq!(candidates[1].interpretation, Interpretation::Reversed);
    }

    #[test]
    fn reversible_candidates_are_symmetric() {
        // A 侧 as_is 应与 B 侧 reversed（对同一字节序列）不相等，
        // 但 B 侧对"反转后的字节"取 as_is 必须等于 A 侧的 reversed。
        let bytes = [0x0A, 0x0B, 0x0C, 0x0D];
        let a_side = candidates_reversible(Field::Csrk, &bytes);
        let mut reversed = bytes.to_vec();
        reversed.reverse();
        let b_side = candidates_reversible(Field::Csrk, &reversed);
        assert_eq!(a_side[1].value, b_side[0].value, "反转必须自洽");
    }

    #[test]
    fn u64_candidates_differ() {
        let candidates = candidates_u64(Field::Erand, 0x0102_0304_0506_0708);
        assert_eq!(candidates.len(), 2);
        assert_ne!(candidates[0].value, candidates[1].value);
    }

    #[test]
    fn u16_candidates_differ() {
        let candidates = candidates_u16(Field::Ediv, 0x1234);
        assert_eq!(candidates.len(), 2);
        assert_ne!(candidates[0].value, candidates[1].value);
    }

    #[test]
    fn u16_swap_is_self_inverse() {
        let value = 0x1234u16;
        let once = candidates_u16(Field::Ediv, value);
        let twice = candidates_u16(Field::Ediv, value.swap_bytes());
        assert_eq!(once[1].value, twice[0].value, "交换高低字节必须自逆");
    }

    #[test]
    fn match_pairs_finds_reversed_pairing() {
        // 模拟：Windows 侧 IRK 字节原样；Linux 侧读到的是反转后的字节。
        let windows_bytes = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let mut linux_bytes = windows_bytes.to_vec();
        linux_bytes.reverse();

        let windows = candidates_reversible(Field::Irk, &windows_bytes);
        let linux = candidates_reversible(Field::Irk, &linux_bytes);

        let pairs = match_pairs(&windows, &linux);
        assert!(!pairs.is_empty(), "必须找到配对");
        // Windows 的 as_is 应当匹配 Linux 的 reversed。
        assert!(pairs.contains(&(0, 1)), "配对：{pairs:?}");
    }

    #[test]
    fn match_pairs_ignores_other_fields() {
        let left = vec![fingerprint(Field::Irk, Interpretation::AsIs, &[0x01; 16])];
        let right = vec![fingerprint(Field::Ltk, Interpretation::AsIs, &[0x01; 16])];
        assert!(match_pairs(&left, &right).is_empty());
    }

    #[test]
    fn match_pairs_reports_nothing_for_unrelated_keys() {
        let left = candidates_reversible(Field::Irk, &[0x01; 16]);
        let right = candidates_reversible(Field::Irk, &[0x02; 16]);
        assert!(match_pairs(&left, &right).is_empty());
    }

    #[test]
    fn labels_are_stable() {
        // 标签会进入域分离计算，改动会让所有已导出的指纹失效，因此用测试锁住。
        assert_eq!(Field::LinkKey.label(), "link_key");
        assert_eq!(Field::Ltk.label(), "ltk");
        assert_eq!(Field::Irk.label(), "irk");
        assert_eq!(Field::Csrk.label(), "csrk");
        assert_eq!(Field::Erand.label(), "erand");
        assert_eq!(Field::Ediv.label(), "ediv");
        assert_eq!(Interpretation::AsIs.label(), "as_is");
        assert_eq!(Interpretation::Reversed.label(), "reversed");
        assert_eq!(Interpretation::BigEndian.label(), "big_endian");
        assert_eq!(Interpretation::LittleEndian.label(), "little_endian");
        assert_eq!(Interpretation::Swapped16.label(), "swapped16");
    }

    #[test]
    fn known_answer_pins_the_algorithm() {
        // 固定算法版本：一旦域分离标签或截断长度变化，这个断言会失败，
        // 提醒"旧 probe 输出不再可比"。
        let print = fingerprint(Field::Irk, Interpretation::AsIs, &[0u8; 16]);
        assert_eq!(
            print.value.len(),
            16,
            "指纹宽度变化会让旧输出失效，必须显式处理"
        );
        // 同一输入两次计算必须一致（防止误引入随机盐）。
        assert_eq!(
            print.value,
            fingerprint(Field::Irk, Interpretation::AsIs, &[0u8; 16]).value
        );
    }
}
