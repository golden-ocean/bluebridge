//! 手动地址映射：把导出文件里的设备地址映射到本机实际使用的地址。
//!
//! 背景（docs/formats.md V8）：同一台 BLE 设备在两个系统里可能以不同地址出现
//! （地址漂移，公开资料提到 ±1 的规律但**未经真机验证**）。本项目**不做自动映射**：
//! 漂移规律未验证，自动猜测会把密钥写到错误的设备上，而且很难排查。
//! 映射只能由用户显式给出。
//!
//! 安全要点：
//! - 映射的键与值都必须是已校验的 [`Mac`]，因此永远不可能把路径引导到别处；
//! - 校验拒绝自映射、重复目标与链式映射（`A -> B` 且 `B -> C`），
//!   避免"映射后的地址又被当成源地址再映射一次"造成不确定行为；
//! - 映射本身不含密钥，可以安全地展示与记录。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::mac::Mac;

/// 手动地址映射：`file_mac`（导出文件里的地址）→ `local_mac`（本机实际地址）。
///
/// 语义：导入时，文件里地址为 `file_mac` 的设备应当写入本机 `local_mac` 对应的位置。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct AddressMap {
    entries: BTreeMap<Mac, Mac>,
}

impl AddressMap {
    /// 空映射（等价于"不做任何映射"）。
    pub fn new() -> Self {
        Self::default()
    }

    /// 由迭代器构造并校验。
    pub fn from_pairs(pairs: impl IntoIterator<Item = (Mac, Mac)>) -> Result<Self> {
        let mut map = Self::new();
        for (from, to) in pairs {
            map.insert(from, to)?;
        }
        Ok(map)
    }

    /// 加入一条映射并校验。重复的源地址会覆盖旧值。
    pub fn insert(&mut self, from: Mac, to: Mac) -> Result<()> {
        if from == to {
            return Err(Error::SelfMapping(from.to_string()));
        }
        // 链式映射有两个方向都要拦：
        // - `to` 已是某条映射的源（`A -> B` 且 `B -> C`）；
        // - `from` 已是某条映射的目标（`A -> B` 且 `B -> C`，同样构成链）。
        if self.entries.contains_key(&to) {
            return Err(Error::ChainedMapping {
                from: from.to_string(),
                to: to.to_string(),
            });
        }
        if self.entries.values().any(|value| *value == from) {
            return Err(Error::ChainedMapping {
                from: from.to_string(),
                to: to.to_string(),
            });
        }
        // 目标地址不能被多条映射共用（否则两台设备会写进同一处）。
        if self.entries.values().any(|value| *value == to) {
            return Err(Error::DuplicateMappingTarget(to.to_string()));
        }
        self.entries.insert(from, to);
        Ok(())
    }

    /// 移除一条映射。
    pub fn remove(&mut self, from: &Mac) -> Option<Mac> {
        self.entries.remove(from)
    }

    /// 查询映射；未映射时返回 `None`（调用方应按原地址处理）。
    pub fn get(&self, from: &Mac) -> Option<Mac> {
        self.entries.get(from).copied()
    }

    /// 解析最终目标地址：未映射则返回原地址。
    pub fn resolve(&self, from: &Mac) -> Mac {
        self.get(from).unwrap_or(*from)
    }

    /// 映射条目数。
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// 全部条目（按源地址升序）。
    pub fn iter(&self) -> impl Iterator<Item = (&Mac, &Mac)> {
        self.entries.iter()
    }

    /// 整体校验（用于反序列化后自检）。
    pub fn validate(&self) -> Result<()> {
        for (from, to) in &self.entries {
            if from == to {
                return Err(Error::SelfMapping(from.to_string()));
            }
            if self.entries.contains_key(to) {
                return Err(Error::ChainedMapping {
                    from: from.to_string(),
                    to: to.to_string(),
                });
            }
            if self.entries.values().any(|value| value == from) {
                return Err(Error::ChainedMapping {
                    from: from.to_string(),
                    to: to.to_string(),
                });
            }
        }
        // 目标地址唯一性（BTreeMap 的值可能重复）。
        let mut targets: Vec<&Mac> = self.entries.values().collect();
        targets.sort_unstable();
        for window in targets.windows(2) {
            if window[0] == window[1] {
                return Err(Error::DuplicateMappingTarget(window[0].to_string()));
            }
        }
        Ok(())
    }
}

/// 一组"看起来像地址漂移"的候选地址（**仅供人工判断，不自动采用**）。
///
/// 规律（⚠️ V8 未经真机验证）：把地址当作 48 位大端整数后 ±1。
/// 这里同时给出"末字节 ±1"与"整体 ±1"两组候选：
/// 前者对应"只有最后一个字节变了一位"，后者对应"进位/借位也传播"。
/// 真机上到底是哪一种（或者根本不是 ±1）需要用户核对。
pub fn drift_candidates(mac: &Mac) -> Vec<Mac> {
    let bytes = *mac.as_bytes();
    let mut out: Vec<Mac> = Vec::new();

    // 整体 ±1（按 48 位大端整数）。
    let value = u64::from_be_bytes([
        0, 0, bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5],
    ]);
    for delta in [-1i64, 1i64] {
        let next = value as i64 + delta;
        if (0..=0xFFFF_FFFF_FFFF).contains(&next) {
            let wide = (next as u64).to_be_bytes();
            out.push(Mac::from_bytes([
                wide[2], wide[3], wide[4], wide[5], wide[6], wide[7],
            ]));
        }
    }

    // 末字节 ±1（不传播进位/借位）。
    let last = bytes[5];
    for delta in [-1i16, 1i16] {
        let next = last as i16 + delta;
        if (0..=255).contains(&next) {
            let mut copy = bytes;
            copy[5] = next as u8;
            out.push(Mac::from_bytes(copy));
        }
    }

    // 去重并排除自身。
    out.sort_unstable();
    out.dedup();
    out.retain(|candidate| candidate != mac);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> Mac {
        Mac::parse(text).expect("测试用 MAC")
    }

    #[test]
    fn empty_map_resolves_to_self() {
        let map = AddressMap::new();
        let address = mac("11:22:33:44:55:66");
        assert!(map.is_empty());
        assert_eq!(map.resolve(&address), address);
        assert_eq!(map.get(&address), None);
    }

    #[test]
    fn insert_and_resolve() {
        let mut map = AddressMap::new();
        map.insert(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))
            .expect("合法映射");
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.resolve(&mac("11:22:33:44:55:66")),
            mac("11:22:33:44:55:67")
        );
        // 未映射的地址原样返回。
        assert_eq!(
            map.resolve(&mac("AA:BB:CC:DD:EE:FF")),
            mac("AA:BB:CC:DD:EE:FF")
        );
    }

    #[test]
    fn self_mapping_is_rejected() {
        let mut map = AddressMap::new();
        let address = mac("11:22:33:44:55:66");
        assert!(matches!(
            map.insert(address, address),
            Err(Error::SelfMapping(_))
        ));
    }

    #[test]
    fn duplicate_target_is_rejected() {
        let mut map = AddressMap::new();
        map.insert(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))
            .expect("第一条");
        assert!(matches!(
            map.insert(mac("11:22:33:44:55:68"), mac("11:22:33:44:55:67")),
            Err(Error::DuplicateMappingTarget(_))
        ));
    }

    #[test]
    fn chained_mapping_is_rejected() {
        let mut map = AddressMap::new();
        map.insert(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))
            .expect("第一条");
        // 67 已经是目标，不能再作为源。
        assert!(matches!(
            map.insert(mac("11:22:33:44:55:67"), mac("11:22:33:44:55:68")),
            Err(Error::ChainedMapping { .. })
        ));
        // 反向（68 -> 66）同样非法：66 已是源。
        assert!(matches!(
            map.insert(mac("11:22:33:44:55:68"), mac("11:22:33:44:55:66")),
            Err(Error::ChainedMapping { .. })
        ));
    }

    #[test]
    fn reinserting_same_source_overwrites() {
        let mut map = AddressMap::new();
        map.insert(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))
            .expect("第一条");
        map.insert(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:68"))
            .expect("覆盖同一源地址");
        assert_eq!(map.len(), 1);
        assert_eq!(
            map.resolve(&mac("11:22:33:44:55:66")),
            mac("11:22:33:44:55:68")
        );
    }

    #[test]
    fn remove_works() {
        let mut map = AddressMap::new();
        let from = mac("11:22:33:44:55:66");
        map.insert(from, mac("11:22:33:44:55:67")).expect("插入");
        assert!(map.remove(&from).is_some());
        assert!(map.is_empty());
        assert!(map.remove(&from).is_none());
    }

    #[test]
    fn from_pairs_validates() {
        let map = AddressMap::from_pairs([
            (mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67")),
            (mac("11:22:33:44:55:68"), mac("11:22:33:44:55:69")),
        ])
        .expect("合法");
        assert_eq!(map.len(), 2);

        assert!(
            AddressMap::from_pairs([(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:66"))]).is_err()
        );
    }

    #[test]
    fn validate_accepts_constructed_map() {
        let map = AddressMap::from_pairs([
            (mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67")),
            (mac("11:22:33:44:55:68"), mac("11:22:33:44:55:69")),
        ])
        .expect("合法");
        map.validate().expect("自检必须通过");
    }

    #[test]
    fn serde_roundtrip_uses_mac_strings() {
        let map = AddressMap::from_pairs([(mac("11:22:33:44:55:66"), mac("11:22:33:44:55:67"))])
            .expect("合法");
        let json = serde_json::to_string(&map).expect("序列化");
        assert_eq!(json, r#"{"11:22:33:44:55:66":"11:22:33:44:55:67"}"#);
        let back: AddressMap = serde_json::from_str(&json).expect("反序列化");
        assert_eq!(back, map);
    }

    #[test]
    fn deserialization_rejects_bad_mac() {
        // 路径穿越样式的"地址"必须在反序列化阶段就被拒绝。
        assert!(
            serde_json::from_str::<AddressMap>(r#"{"../../etc":"11:22:33:44:55:67"}"#).is_err()
        );
    }

    #[test]
    fn drift_candidates_cover_plus_minus_one() {
        let address = mac("11:22:33:44:55:66");
        let candidates = drift_candidates(&address);
        assert!(candidates.contains(&mac("11:22:33:44:55:65")));
        assert!(candidates.contains(&mac("11:22:33:44:55:67")));
        assert!(!candidates.contains(&address), "候选不得包含自身");
    }

    #[test]
    fn drift_candidates_propagate_carry() {
        // 末字节为 0x00 时，整体 -1 应借位到前一个字节。
        let address = mac("11:22:33:44:55:00");
        let candidates = drift_candidates(&address);
        assert!(candidates.contains(&mac("11:22:33:44:54:FF")));
    }

    #[test]
    fn drift_candidates_do_not_underflow_or_overflow() {
        let lowest = Mac::from_bytes([0, 0, 0, 0, 0, 0]);
        let highest = Mac::from_bytes([0xFF; 6]);
        for address in [lowest, highest] {
            let candidates = drift_candidates(&address);
            assert!(!candidates.contains(&address));
            // 不应出现重复。
            let mut sorted = candidates.clone();
            sorted.sort_unstable();
            sorted.dedup();
            assert_eq!(sorted.len(), candidates.len());
        }
    }
}
