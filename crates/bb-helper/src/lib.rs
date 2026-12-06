//! bb-helper：特权帮助程序的请求/响应协议与处理逻辑。
//!
//! 形态（已确认决策）：**不单独分发帮助程序二进制**，而是同一个可执行文件的
//! `--helper` 子命令。GUI 以普通权限运行，只在需要读写系统蓝牙数据时通过
//! `pkexec`（Linux）/ UAC（Windows）拉起同一可执行文件的 `--helper`。
//!
//! 安全要求：
//! - 接口最小化：只接受"读出本机配对密钥 / 写入本机配对密钥 / 备份与回滚"；
//! - 只读请求在代码层面不得触达任何写路径（不共享写函数）；
//! - 响应与日志中绝不出现密钥明文，错误信息同样脱敏。
//!
//! 当前阶段：M1 骨架；M5 实现协议与权限校验。

// 库 crate 禁止 unwrap/expect 与标准输出打印（测试除外）。
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::print_stdout)
)]

/// 触发帮助程序模式的子命令名。
pub const HELPER_SUBCOMMAND: &str = "--helper";

/// 本 crate 的请求/响应协议版本；GUI 与 helper 版本不一致时必须拒绝协作。
pub const PROTOCOL_VERSION: u32 = 1;

#[cfg(test)]
mod tests {
    use super::{HELPER_SUBCOMMAND, PROTOCOL_VERSION};

    #[test]
    fn helper_subcommand_is_flag_style() {
        // 占位测试：子命令必须是长选项形式，避免与正常参数混淆。
        assert!(HELPER_SUBCOMMAND.starts_with("--"));
    }

    #[test]
    fn protocol_version_is_one() {
        assert_eq!(PROTOCOL_VERSION, 1);
    }
}
