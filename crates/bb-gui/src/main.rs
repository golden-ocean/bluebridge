//! bluebridge：图形界面入口。
//!
//! - 普通模式：启动 egui 向导界面（GUI 以普通权限运行，不常驻高权限）；
//! - `--helper`：特权帮助程序模式（由 `pkexec` / UAC 调起），
//!   从 stdin 读一次 JSON 请求、把响应写到 stdout；
//! - `--no-elevation`：**仅供调试**。不通过 `pkexec` / UAC 提权，直接以当前权限
//!   调起 `--helper`。Windows 侧提权 + 管道 IPC 本期未实现，因此这是目前唯一能在
//!   Windows 上端到端跑通读写流程的方式——前提是**自己以管理员权限运行整个程序**，
//!   否则读 `BTHPORT` 会因权限不足而失败（这是预期行为，不是缺陷）。
//!
//! 任何输出都不得包含密钥明文：helper 的响应可能含密钥，**不要重定向到文件**。

mod view;

use std::process::ExitCode;

use bb_gui::Elevation;

/// 调试用开关：不提权，直接以当前权限调起 `--helper`。
const NO_ELEVATION_FLAG: &str = "--no-elevation";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|arg| arg == bb_helper::HELPER_SUBCOMMAND) {
        return run_helper();
    }

    let no_elevation = args.iter().any(|arg| arg == NO_ELEVATION_FLAG);
    let elevation = if no_elevation {
        eprintln!(
            "bluebridge: {NO_ELEVATION_FLAG} 仅供调试：不会提权，读写系统蓝牙数据需要你自己以管理员 / root 权限运行本程序。"
        );
        Elevation::None
    } else if cfg!(target_os = "linux") {
        Elevation::Pkexec
    } else {
        // Windows 提权 + 管道 IPC 本期未实现（见 docs/formats.md 3.7 / 3.8）。
        // 需要在 Windows 上实测时，请以管理员身份运行并加 `--no-elevation`。
        Elevation::WindowsRunas
    };

    match view::run(elevation) {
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
