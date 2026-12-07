//! bluebridge：图形界面入口。
//!
//! - 普通模式：启动 egui 向导界面（GUI 以普通权限运行，不常驻高权限）；
//! - `--helper`：特权帮助程序模式（由 `pkexec` / UAC 调起），
//!   从 stdin 读一次 JSON 请求、把响应写到 stdout。
//!
//! 任何输出都不得包含密钥明文：helper 的响应可能含密钥，**不要重定向到文件**。

mod view;

use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == bb_helper::HELPER_SUBCOMMAND) {
        return run_helper();
    }

    match view::run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("bluebridge: {error:#}");
            ExitCode::from(2)
        }
    }
}

/// 特权帮助程序模式：一次请求、一次响应、随即退出。
fn run_helper() -> ExitCode {
    match bb_helper::run_stdio() {
        Ok(response) if response.ok => ExitCode::SUCCESS,
        Ok(response) => {
            let message = response.error.unwrap_or_else(|| "未知错误".to_string());
            eprintln!("bluebridge --helper: {message}");
            ExitCode::from(1)
        }
        Err(error) => {
            eprintln!("bluebridge --helper: {error}");
            ExitCode::from(2)
        }
    }
}
