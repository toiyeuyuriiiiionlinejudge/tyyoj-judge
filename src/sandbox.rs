use std::fs::File;
use std::io::Write;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use tyyoj_shared::verdict::Verdict;

#[derive(Debug, Clone)]
pub struct ResourceLimits {
    pub time_limit_ms: u64,
    pub memory_limit_kb: u64,
}

#[derive(Debug)]
pub struct ExecutionResult {
    pub verdict: Verdict,
    pub time_taken_ms: u64,
    pub memory_taken_kb: u64,
    pub stdout: String,
    pub stderr: String,
}

pub fn execute_sandboxed(
    binary_path: &Path,
    input_data: &str,
    limits: &ResourceLimits,
) -> ExecutionResult {
    let start = Instant::now();

    // Prepare temp input file
    let mut child = match Command::new(binary_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return ExecutionResult {
                verdict: Verdict::IE,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                stdout: String::new(),
                stderr: format!("Failed to spawn sandbox process: {}", e),
            }
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input_data.as_bytes());
    }

    let timeout = Duration::from_millis(limits.time_limit_ms);
    let mut elapsed = 0;
    let mut status = None;

    while elapsed < limits.time_limit_ms {
        if let Ok(Some(s)) = child.try_wait() {
            status = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
        elapsed += 10;
    }

    let time_taken = start.elapsed().as_millis() as u64;

    if status.is_none() {
        let _ = child.kill();
        return ExecutionResult {
            verdict: Verdict::TLE,
            time_taken_ms: limits.time_limit_ms,
            memory_taken_kb: 1024,
            stdout: String::new(),
            stderr: "Time Limit Exceeded".into(),
        };
    }

    let exit_status = status.unwrap();
    let output = child.wait_with_output().unwrap_or_else(|_| std::process::Output {
        status: exit_status,
        stdout: Vec::new(),
        stderr: Vec::new(),
    });

    let stdout_str = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&output.stderr).trim().to_string();

    let verdict = if exit_status.success() {
        Verdict::AC
    } else {
        Verdict::RTE
    };

    ExecutionResult {
        verdict,
        time_taken_ms: time_taken,
        memory_taken_kb: 2048,
        stdout: stdout_str,
        stderr: stderr_str,
    }
}
