//! bluebridge-cli：极薄的命令行外壳，仅用于测试与调试。
//!
//! 约束：
//! - 不承载业务逻辑，只做参数解析与调用；
//! - 提供 `--helper` 入口（与 GUI 可执行文件共用 bb-helper 的协议），
//!   便于在无界面环境下调试特权路径：
//!   `printf '%s' "$REQUEST_JSON" | pkexec bluebridge-cli --helper`；
//! - 提供 `probe` 子命令：在两个系统上各跑一次，把**不可逆指纹**逐行比对，
//!   以确定 docs/formats.md V3 的字节序策略；
//! - 任何输出都不得包含密钥明文（helper 的响应里可能含密钥，**不要重定向到文件**）。

use std::process::ExitCode;

use anyhow::{Context, Result, bail};

/// 对外显示的程序名。用 `CARGO_BIN_NAME`（`[[bin]]` 指定的 `bluebridge-cli`）
/// 而不是包名 `bb-cli`：用法说明里必须出现用户实际敲的命令名。
const PROGRAM: &str = env!("CARGO_BIN_NAME");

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

    match args.first().map(String::as_str) {
        Some("probe") => run_probe(&args[1..]),
        Some("help" | "--help" | "-h") | None => {
            print_usage();
            Ok(ExitCode::SUCCESS)
        }
        Some(other) => {
            print_usage();
            bail!("未知参数：{other}");
        }
    }
}

/// 打印用法。
fn print_usage() {
    println!("{PROGRAM} {}", env!("CARGO_PKG_VERSION"));
    println!("用法：");
    println!("  {PROGRAM} --helper           读取 stdin 的 JSON 请求并把响应写到 stdout（需提权）");
    println!("  {PROGRAM} probe [--adapter <MAC>]");
    println!("      计算本机密钥指纹（不可逆，不含密钥），用于确定字节序策略。");
    println!("      在 Windows 与 Linux 上各跑一次，逐行比对两侧输出；");
    println!("      值相等的那一对即为该设备所需的策略。");
    println!("      指纹仍可用于确认两把密钥是否相同，请勿贴到公开 issue。");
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

/// `probe` 子命令：调起特权帮助程序取回指纹并打印。
///
/// Linux 下用 `pkexec` 提权；其他平台直接调用（多半因权限不足而失败，
/// 这是预期行为——错误信息会明确指出需要提权）。
fn run_probe(args: &[String]) -> Result<ExitCode> {
    let mut adapter: Option<bb_core::Mac> = None;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--adapter" => {
                let value = args.get(index + 1).context("--adapter 需要一个 MAC 参数")?;
                adapter = Some(
                    bb_core::Mac::parse(value)
                        .with_context(|| format!("适配器 MAC 格式非法：{value}"))?,
                );
                index += 2;
            }
            other => bail!("probe 的未知参数：{other}"),
        }
    }

    let request = bb_helper::HelperRequest {
        protocol: bb_helper::PROTOCOL_VERSION,
        operation: bb_helper::Operation::ProbeKeys,
        adapter,
        device: None,
        export: None,
        linux_policy: None,
        windows_policy: None,
        mapping: None,
        dry_run: false,
    };

    let program = std::env::current_exe().context("无法确定自身路径")?;
    let response = call_helper(&program, &request)?;

    if !response.ok {
        let message = response.error.unwrap_or_else(|| "未知错误".to_string());
        eprintln!("{PROGRAM} probe: {message}");
        return Ok(ExitCode::from(1));
    }

    let probes = response.probe.unwrap_or_default();
    if probes.is_empty() {
        println!("本机没有可探测的配对密钥。");
        return Ok(ExitCode::SUCCESS);
    }

    println!("# BlueBridge 密钥指纹");
    println!("# 指纹不可逆、不含密钥，但足以确认两把密钥是否相同；请勿贴到公开 issue。");
    println!("# 在另一系统运行同样的命令，逐行比对：值相等的那一对即所需策略。");
    for probe in &probes {
        println!("\n[{}]", probe.mac);
        for print in &probe.fingerprints {
            println!(
                "  {:<10} {:<13} {}",
                print.field, print.interpretation, print.value
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// 通过管道调用同一可执行文件的 `--helper`。
fn call_helper(
    program: &std::path::Path,
    request: &bb_helper::HelperRequest,
) -> Result<bb_helper::HelperResponse> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    let mut command = if cfg!(target_os = "linux") {
        let mut command = Command::new("pkexec");
        command.arg(program);
        command
    } else {
        Command::new(program)
    };
    command
        .arg(bb_helper::HELPER_SUBCOMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = command
        .spawn()
        .context("启动特权帮助程序失败（Linux 需要 pkexec；其他平台需要自行提权）")?;

    // 请求体可能含密钥：只在管道里传输。
    let payload = serde_json::to_string(request).context("序列化请求失败")?;
    {
        let stdin = child.stdin.as_mut().context("无法写入帮助程序的 stdin")?;
        stdin
            .write_all(payload.as_bytes())
            .context("写入帮助程序请求失败")?;
    }

    let output = child.wait_with_output().context("等待特权帮助程序失败")?;
    if output.stdout.is_empty() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        bail!(
            "帮助程序没有返回响应（退出码 {:?}）：{}",
            output.status.code(),
            stderr.trim()
        );
    }
    serde_json::from_slice(&output.stdout).context("解析帮助程序响应失败")
}

#[cfg(test)]
mod tests {
    use super::PROGRAM;

    #[test]
    fn program_name_is_binary_name() {
        // 用法说明里出现的必须是用户实际敲的命令名，而不是包名。
        assert_eq!(PROGRAM, "bluebridge-cli");
    }

    #[test]
    fn helper_subcommand_is_shared_constant() {
        assert_eq!(bb_helper::HELPER_SUBCOMMAND, "--helper");
    }

    #[test]
    fn probe_request_is_well_formed() {
        let request = bb_helper::HelperRequest {
            protocol: bb_helper::PROTOCOL_VERSION,
            operation: bb_helper::Operation::ProbeKeys,
            adapter: None,
            device: None,
            export: None,
            linux_policy: None,
            windows_policy: None,
            mapping: None,
            dry_run: false,
        };
        // 必须能序列化（否则 helper 收不到请求）。
        let text = serde_json::to_string(&request).expect("序列化");
        assert!(text.contains("probe_keys"));
        // 探测请求不含任何密钥字段。
        assert!(!text.contains("export"));
    }

    #[test]
    fn probe_request_rejects_unknown_fields() {
        // 协议必须拒绝未知字段，避免"看起来生效、实际被忽略"。
        let text = r#"{"protocol":1,"operation":"probe_keys","dry_run":false,"sneaky":1}"#;
        assert!(serde_json::from_str::<bb_helper::HelperRequest>(text).is_err());
    }
}
