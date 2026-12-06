//! bluebridge-cli：极薄的命令行外壳，仅用于测试与调试。
//!
//! 约束：
//! - 不承载业务逻辑，只做参数解析与调用；
//! - 同样提供 `--helper` 入口（与 GUI 可执行文件共用 bb-helper 的协议），
//!   便于在无界面环境下调试特权路径；
//! - 任何输出都不得包含密钥明文。
//!
//! 当前阶段：M1 骨架；后续阶段逐步接上子命令。

use std::process::ExitCode;

/// 包名（`CARGO_PKG_NAME`）；对外的二进制名由 `[[bin]]` 指定为 `bluebridge-cli`。
const PROGRAM: &str = env!("CARGO_PKG_NAME");

fn main() -> ExitCode {
    // M1 骨架：只打印名称与版本，真正的子命令在后续阶段加入。
    println!("{PROGRAM} {}", env!("CARGO_PKG_VERSION"));
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::PROGRAM;

    #[test]
    fn program_name_is_cli_package() {
        // 占位测试：确认包名符合约定（对外二进制名为 bluebridge-cli）。
        assert_eq!(PROGRAM, "bb-cli");
    }
}
