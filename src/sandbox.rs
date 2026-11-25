use crate::executors::CompiledArtifact;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tyyoj_shared::problem_manifest::DEFAULT_OUTPUT_LIMIT_BYTES;
use tyyoj_shared::verdict::Verdict;

#[derive(Debug, Clone)]
pub struct ResourceLimits {
    pub time_limit_ms: u64,
    pub memory_limit_kb: u64,
    pub output_limit_bytes: u64,
    pub io_input_file: Option<String>,
    pub io_output_file: Option<String>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            time_limit_ms: 1000,
            memory_limit_kb: 65536,
            output_limit_bytes: DEFAULT_OUTPUT_LIMIT_BYTES,
            io_input_file: None,
            io_output_file: None,
        }
    }
}

#[derive(Debug)]
pub struct ExecutionResult {
    pub verdict: Verdict,
    pub time_taken_ms: u64,
    pub memory_taken_kb: u64,
    pub stdout: String,
    pub stderr: String,
}

fn sample_proc_memory(pid: u32) -> (u64, u64) {
    let status_path = format!("/proc/{}/status", pid);
    let mut vm_hwm = 0u64;
    let mut vm_peak = 0u64;

    if let Ok(content) = fs::read_to_string(&status_path) {
        for line in content.lines() {
            if line.starts_with("VmHWM:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    vm_hwm = parts[1].parse().unwrap_or(0);
                }
            } else if line.starts_with("VmPeak:") {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() >= 2 {
                    vm_peak = parts[1].parse().unwrap_or(0);
                }
            }
        }
    }
    (vm_hwm, vm_peak)
}

fn safe_local_io_name(raw: &Option<String>) -> Option<String> {
    raw.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('/') && !s.contains('\\') && !s.contains(".."))
        .map(|s| s.to_string())
}

pub fn execute_sandboxed(
    artifact: &CompiledArtifact,
    input_data: &str,
    limits: &ResourceLimits,
) -> ExecutionResult {
    let start = Instant::now();
    let memory_limit_kb = limits.memory_limit_kb;
    let time_limit_ms = limits.time_limit_ms;
    let output_limit_bytes = if limits.output_limit_bytes == 0 {
        DEFAULT_OUTPUT_LIMIT_BYTES
    } else {
        limits.output_limit_bytes
    };
    let is_interpreted = artifact.is_interpreted;
    // Apply runtime overhead cushion only for JVM/Python as per specification
    let effective_limit_kb = if is_interpreted {
        memory_limit_kb + 65536
    } else {
        memory_limit_kb
    };

    let io_in_name = safe_local_io_name(&limits.io_input_file);
    let io_out_name = safe_local_io_name(&limits.io_output_file);

    // Stage File I/O input file and remove any stale output file
    if let Some(ref fname) = io_in_name {
        if let Err(e) = fs::write(artifact.work_dir.join(fname), input_data.as_bytes()) {
            return ExecutionResult {
                verdict: Verdict::IE,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                stdout: String::new(),
                stderr: format!("Failed to stage input file '{}': {}", fname, e),
            };
        }
    }
    if let Some(ref out_fname) = io_out_name {
        let _ = fs::remove_file(artifact.work_dir.join(out_fname));
    }

    let mut cmd = Command::new(&artifact.executable);
    cmd.args(&artifact.args)
        .current_dir(&artifact.work_dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let fsize_limit_bytes = if is_interpreted {
        output_limit_bytes.max(1024 * 1024)
    } else {
        output_limit_bytes
    };

    // Configure kernel resource limits in pre_exec
    unsafe {
        cmd.pre_exec(move || {
            // 1. Stack size limit: 66,060,288 bytes (63 MiB)
            let stack_limit = libc::rlimit {
                rlim_cur: 66060288,
                rlim_max: 66060288,
            };
            libc::setrlimit(libc::RLIMIT_STACK, &stack_limit);

            // 2. File output size limit (RLIMIT_FSIZE) for File I/O OLE enforcement
            let fsize_limit = libc::rlimit {
                rlim_cur: fsize_limit_bytes,
                rlim_max: fsize_limit_bytes,
            };
            libc::setrlimit(libc::RLIMIT_FSIZE, &fsize_limit);

            // 3. Address space limit (for compiled binaries, add cushion for dynamic linker)
            if !is_interpreted {
                let as_bytes = (memory_limit_kb + 16384) * 1024;
                let as_limit = libc::rlimit {
                    rlim_cur: as_bytes,
                    rlim_max: as_bytes,
                };
                libc::setrlimit(libc::RLIMIT_AS, &as_limit);
                libc::setrlimit(libc::RLIMIT_DATA, &as_limit);
            }

            // Put child into new process group for clean signaling
            libc::setpgid(0, 0);

            Ok(())
        });
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return ExecutionResult {
                verdict: Verdict::IE,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                stdout: String::new(),
                stderr: format!("Failed to spawn sandboxed process: {}", e),
            };
        }
    };

    let pid = child.id();

    // Non-blocking drain threads prevent pipe buffer deadlocks and enforce stdout output_limit_length
    let ole_flag = Arc::new(AtomicBool::new(false));
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let ole_flag_stdout = ole_flag.clone();
    let max_out_usize = output_limit_bytes.min(64 * 1024 * 1024) as usize;
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = stdout_pipe {
            let mut chunk = [0u8; 8192];
            while let Ok(n) = reader.read(&mut chunk) {
                if n == 0 {
                    break;
                }
                if buf.len() + n > max_out_usize {
                    let take = max_out_usize.saturating_sub(buf.len());
                    buf.extend_from_slice(&chunk[..take]);
                    ole_flag_stdout.store(true, Ordering::Relaxed);
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                    break;
                }
                buf.extend_from_slice(&chunk[..n]);
            }
        }
        buf
    });

    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut reader) = stderr_pipe {
            let _ = (&mut reader).take(65536).read_to_end(&mut buf);
        }
        buf
    });

    // Write input data to stdin and close pipe immediately
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input_data.as_bytes());
    }

    let mut peak_memory_kb: u64 = 0;
    let mut mle_killed = false;
    let mut tle_killed = false;
    let mut ole_killed = false;
    let mut child_reaped = false;
    let mut status: libc::c_int = 0;
    let mut rusage: libc::rusage = unsafe { std::mem::zeroed() };

    let check_interval = Duration::from_millis(5);

    loop {
        let (vm_hwm, vm_peak) = sample_proc_memory(pid);
        let current_peak = if is_interpreted {
            vm_hwm
        } else {
            vm_hwm.max(vm_peak)
        };
        if current_peak > peak_memory_kb {
            peak_memory_kb = current_peak;
        }

        if ole_flag.load(Ordering::Relaxed) {
            ole_killed = true;
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            break;
        }

        // Check File I/O output size growth during run if applicable
        if let Some(ref out_fname) = io_out_name {
            if let Ok(meta) = fs::metadata(artifact.work_dir.join(out_fname)) {
                if meta.len() > output_limit_bytes {
                    ole_killed = true;
                    unsafe {
                        libc::kill(pid as libc::pid_t, libc::SIGKILL);
                    }
                    break;
                }
            }
        }

        // Check MLE condition (immediate SIGKILL)
        if peak_memory_kb > effective_limit_kb {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            mle_killed = true;
            break;
        }

        // Check if child has exited using wait4 with WNOHANG
        let wres = unsafe { libc::wait4(pid as libc::pid_t, &mut status, libc::WNOHANG, &mut rusage) };
        if wres == (pid as libc::pid_t) {
            child_reaped = true;
            let child_maxrss = rusage.ru_maxrss as u64;
            peak_memory_kb = peak_memory_kb.max(child_maxrss);
            break;
        }

        // Check TLE condition
        if start.elapsed().as_millis() as u64 > time_limit_ms {
            unsafe {
                libc::kill(pid as libc::pid_t, libc::SIGKILL);
            }
            tle_killed = true;
            break;
        }

        std::thread::sleep(check_interval);
    }

    let elapsed_ms = start.elapsed().as_millis() as u64;

    if !child_reaped {
        let wres = unsafe { libc::wait4(pid as libc::pid_t, &mut status, 0, &mut rusage) };
        if wres > 0 {
            let child_maxrss = rusage.ru_maxrss as u64;
            peak_memory_kb = peak_memory_kb.max(child_maxrss);
        }
    }

    let stdout_vec = stdout_handle.join().unwrap_or_default();
    let stderr_vec = stderr_handle.join().unwrap_or_default();

    if ole_killed || ole_flag.load(Ordering::Relaxed) {
        return ExecutionResult {
            verdict: Verdict::OLE,
            time_taken_ms: elapsed_ms.min(time_limit_ms),
            memory_taken_kb: peak_memory_kb.max(1024),
            stdout: String::new(),
            stderr: format!(
                "Output Limit Exceeded: Output exceeded {} bytes",
                output_limit_bytes
            ),
        };
    }

    if mle_killed {
        return ExecutionResult {
            verdict: Verdict::MLE,
            time_taken_ms: elapsed_ms.min(time_limit_ms),
            memory_taken_kb: peak_memory_kb.max(memory_limit_kb + 1024),
            stdout: String::new(),
            stderr: "Memory Limit Exceeded: Process terminated by kernel memory supervisor".into(),
        };
    }

    if tle_killed {
        return ExecutionResult {
            verdict: Verdict::TLE,
            time_taken_ms: time_limit_ms,
            memory_taken_kb: peak_memory_kb.max(1024),
            stdout: String::new(),
            stderr: "Time Limit Exceeded".into(),
        };
    }

    let stdout_str = String::from_utf8_lossy(&stdout_vec).trim().to_string();
    let stderr_str = String::from_utf8_lossy(&stderr_vec).trim().to_string();

    if peak_memory_kb > effective_limit_kb {
        return ExecutionResult {
            verdict: Verdict::MLE,
            time_taken_ms: elapsed_ms,
            memory_taken_kb: peak_memory_kb,
            stdout: stdout_str,
            stderr: "Memory Limit Exceeded".into(),
        };
    }

    let exited_normally = libc::WIFEXITED(status);
    let exit_code = if exited_normally {
        libc::WEXITSTATUS(status)
    } else {
        -1
    };
    let signaled = libc::WIFSIGNALED(status);
    let term_sig = if signaled {
        libc::WTERMSIG(status)
    } else {
        0
    };

    if term_sig == libc::SIGXFSZ {
        return ExecutionResult {
            verdict: Verdict::OLE,
            time_taken_ms: elapsed_ms,
            memory_taken_kb: peak_memory_kb.max(1024),
            stdout: String::new(),
            stderr: format!(
                "Output Limit Exceeded (SIGXFSZ): Exceeded {} bytes",
                output_limit_bytes
            ),
        };
    }

    if term_sig == libc::SIGSEGV || term_sig == libc::SIGABRT || term_sig == libc::SIGKILL {
        if peak_memory_kb >= (effective_limit_kb * 7 / 10)
            || stderr_str.contains("bad_alloc")
            || stderr_str.contains("OutOfMemoryError")
            || stderr_str.contains("MemoryError")
        {
            return ExecutionResult {
                verdict: Verdict::MLE,
                time_taken_ms: elapsed_ms,
                memory_taken_kb: peak_memory_kb.max(memory_limit_kb + 1024),
                stdout: stdout_str,
                stderr: stderr_str,
            };
        }
        return ExecutionResult {
            verdict: Verdict::RTE,
            time_taken_ms: elapsed_ms,
            memory_taken_kb: peak_memory_kb.max(1024),
            stdout: stdout_str,
            stderr: stderr_str,
        };
    }

    if !(exited_normally && exit_code == 0) {
        if stderr_str.contains("bad_alloc")
            || stderr_str.contains("OutOfMemoryError")
            || stderr_str.contains("MemoryError")
        {
            return ExecutionResult {
                verdict: Verdict::MLE,
                time_taken_ms: elapsed_ms,
                memory_taken_kb: peak_memory_kb.max(memory_limit_kb + 1024),
                stdout: stdout_str,
                stderr: stderr_str,
            };
        }

        return ExecutionResult {
            verdict: Verdict::RTE,
            time_taken_ms: elapsed_ms,
            memory_taken_kb: peak_memory_kb.max(1024),
            stdout: stdout_str,
            stderr: stderr_str,
        };
    }

    // For File I/O problems, read program output from io_output_file
    if let Some(ref out_fname) = io_out_name {
        let out_path: &Path = &artifact.work_dir.join(out_fname);
        if !out_path.exists() {
            return ExecutionResult {
                verdict: Verdict::WA,
                time_taken_ms: elapsed_ms,
                memory_taken_kb: peak_memory_kb.max(1024),
                stdout: String::new(),
                stderr: format!("Expected output file '{}' was not created", out_fname),
            };
        }
        match fs::metadata(out_path) {
            Ok(meta) if meta.len() > output_limit_bytes => {
                return ExecutionResult {
                    verdict: Verdict::OLE,
                    time_taken_ms: elapsed_ms,
                    memory_taken_kb: peak_memory_kb.max(1024),
                    stdout: String::new(),
                    stderr: format!(
                        "Output file '{}' ({} bytes) exceeded limit of {} bytes",
                        out_fname,
                        meta.len(),
                        output_limit_bytes
                    ),
                };
            }
            _ => {}
        }
        let file_bytes = fs::read(out_path).unwrap_or_default();
        let file_stdout = String::from_utf8_lossy(&file_bytes).trim().to_string();
        return ExecutionResult {
            verdict: Verdict::AC,
            time_taken_ms: elapsed_ms,
            memory_taken_kb: peak_memory_kb.max(1024),
            stdout: file_stdout,
            stderr: stderr_str,
        };
    }

    ExecutionResult {
        verdict: Verdict::AC,
        time_taken_ms: elapsed_ms,
        memory_taken_kb: peak_memory_kb.max(1024),
        stdout: stdout_str,
        stderr: stderr_str,
    }
}
