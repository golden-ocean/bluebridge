//! bluebridge-cli：极薄的命令行外壳，仅用于测试与调试。
//!
//! 约束：
//! - 不承载业务逻辑，只做参数解析与调用；
//! - 提供 `--helper` 入口（与 GUI 可执行文件共用 bb-helper 的协议），
//!   便于在无界面环境下调试特权路径：
//!   `printf '%s' "$REQUEST_JSON" | pkexec bluebridge-cli --helper`；
//! - 任何输出都不得包含密钥明文（helper 的响应里可能含密钥，**不要重定向到文件**）。

use std::process::ExitCode;

use anyhow::Result;

/// 包名（`CARGO_PKG_NAME`）；对外的二进制名由 `[[bin]]` 指定为 `bluebridge-cli`。
const PROGRAM: &str = env!("CARGO_PKG_NAME");

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{PROGRAM}: {error:#}");
            ExitCode::from(2)
        }
    }
}

/// 解析参数并分发。
fn run() -> Result<ExitCode> {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == bb_helper::HELPER_SUBCOMMAND) {
        return run_helper();
    }

    println!("{PROGRAM} {}", env!("CARGO_PKG_VERSION"));
    println!("用法：");
    println!("  {PROGRAM} --helper    读取 stdin 的 JSON 请求并把响应写到 stdout（需提权）");
    Ok(ExitCode::SUCCESS)
}

/// 特权帮助程序模式：一次请求、一次响应、随即退出。
fn run_helper() -> Result<ExitCode> {
    let response = bb_helper::run_stdio()?;
    if response.ok {
        Ok(ExitCode::SUCCESS)
    } else {
        // 错误信息已脱敏，可以安全打印。
        let message = response.error.unwrap_or_else(|| "未知错误".to_string());
        eprintln!("{PROGRAM} --helper: {message}");
        Ok(ExitCode::from(1))
    }
}

#[cfg(test)]
mod tests {
    use super::PROGRAM;

    #[test]
    fn program_name_is_cli_package() {
        // 确认包名符合约定（对外二进制名为 bluebridge-cli）。
        assert_eq!(PROGRAM, "bb-cli");
    }

    #[test]
    fn helper_subcommand_is_shared_constant() {
        assert_eq!(bb_helper::HELPER_SUBCOMMAND, "--helper");
    }
}
