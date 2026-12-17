//! Dedicated isolated HTTP execution runner service (`tyyoj-ide-runner`) for
//! TYYOJ Live IDE snippets and up-to-10-testcase runs, listening internally on port 8090.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tracing::{error, info, warn};
use tyyoj_shared::safety::{constant_time_str_eq, truncate_utf8_preview};
use tyyoj_shared::verdict::Verdict;

mod executors;
mod sandbox;
mod shutdown;

use executors::{CompileFailure, compile_checker_file, compile_source_detailed};
use sandbox::{ResourceLimits, execute_sandboxed};

const MAX_CHECKER_CODE_BYTES: usize = 2 * 1024 * 1024;
const CHECKER_COMPILE_TIMEOUT_SECS: u64 = 20;

fn default_checker_filename() -> String {
    "check.cpp".to_string()
}

#[derive(Debug, Deserialize)]
struct CompileCheckerRequest {
    #[serde(default = "default_checker_filename")]
    filename: String,
    source_code: String,
}

#[derive(Debug, Serialize)]
struct CompileCheckerResponse {
    valid: bool,
    status: String,
    compile_time_ms: u64,
    compiler_output: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    binary_hex: Option<String>,
}

const MAX_CODE_BYTES: usize = 128 * 1024;
const MAX_INPUT_BYTES: usize = 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_BATCH_CASES: usize = 10;
const MAX_HTTP_BODY_BYTES: usize = 12 * 1024 * 1024;
const DEFAULT_PORT: u16 = 8090;

#[derive(Debug, Deserialize)]
struct RunnerTestInput {
    id: Option<String>,
    #[serde(default)]
    input: String,
}

#[derive(Debug, Deserialize)]
struct RunnerRunRequest {
    language: String,
    code: String,
    #[serde(default)]
    time_limit_ms: Option<u64>,
    #[serde(default)]
    memory_limit_mb: Option<u64>,
    #[serde(default)]
    input: Option<String>,
    #[serde(default)]
    tests: Option<Vec<RunnerTestInput>>,
}

#[derive(Debug, Serialize)]
struct RunnerCaseResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    status: String,
    stdout: String,
    stderr: String,
    compile_output: String,
    time_ms: u64,
    memory_kb: u64,
    exit_code: i32,
}

#[derive(Debug, Serialize)]
struct RunnerRunResponse {
    status: String,
    stdout: String,
    stderr: String,
    compile_output: String,
    time_ms: u64,
    memory_kb: u64,
    exit_code: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    results: Option<Vec<RunnerCaseResponse>>,
}

struct TempWorkDirGuard(PathBuf);

impl Drop for TempWorkDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn resolve_work_root() -> PathBuf {
    if let Ok(raw) = std::env::var("IDE_RUNNER_WORK_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    let container_work = Path::new("/work");
    if container_work.is_dir() {
        return container_work.to_path_buf();
    }
    std::env::temp_dir().join("tyyoj_ide_runner_work")
}

fn resolve_shared_secret() -> Result<String, &'static str> {
    let secret = std::env::var("IDE_RUNNER_SECRET")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());
    match secret {
        Some(s) => Ok(s),
        None => {
            let env_mode = std::env::var("TYYOJ_ENV")
                .or_else(|_| std::env::var("APP_ENV"))
                .unwrap_or_default()
                .to_ascii_lowercase();
            if env_mode == "production" || env_mode == "prod" {
                Err("IDE_RUNNER_SECRET is required in production mode")
            } else {
                Ok("tyyoj-dev-ide-runner-secret".to_string())
            }
        }
    }
}

fn map_verdict_to_runner_status(v: Verdict) -> &'static str {
    match v {
        Verdict::AC => "OK",
        Verdict::CE => "CE",
        Verdict::TLE => "TLE",
        Verdict::MLE => "MLE",
        Verdict::OLE => "OLE",
        Verdict::IE => "IE",
        _ => "RE",
    }
}

fn sanitize_utf8_cap(raw: &str, max_bytes: usize) -> String {
    if raw.len() <= max_bytes {
        raw.to_string()
    } else {
        truncate_utf8_preview(raw, max_bytes)
    }
}

fn make_request_workdir(root: &Path) -> std::io::Result<TempWorkDirGuard> {
    fs::create_dir_all(root)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tid = std::thread::current().id();
    let dir = root.join(
        format!("run_{}_{:?}_{}", std::process::id(), tid, nanos)
            .replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_"),
    );
    fs::create_dir_all(&dir)?;
    Ok(TempWorkDirGuard(dir))
}

fn execute_compile_checker_blocking(
    req: CompileCheckerRequest,
    work_root: PathBuf,
) -> CompileCheckerResponse {
    if req.source_code.len() > MAX_CHECKER_CODE_BYTES {
        return CompileCheckerResponse {
            valid: false,
            status: "error".to_string(),
            compile_time_ms: 0,
            compiler_output: "Checker source code exceeds 2 MiB limit.".to_string(),
            binary_hex: None,
        };
    }

    let safe_name = match tyyoj_shared::safety::sanitize_single_filename(&req.filename, 128, false)
    {
        Ok(name) if !name.is_empty() => name,
        _ => "check.cpp".to_string(),
    };
    let lower = safe_name.to_ascii_lowercase();
    let allowed = lower.ends_with(".cpp")
        || lower.ends_with(".cc")
        || lower.ends_with(".cxx")
        || lower.ends_with(".c")
        || lower.ends_with(".pas")
        || lower.ends_with(".pp");
    if !allowed {
        return CompileCheckerResponse {
            valid: false,
            status: "error".to_string(),
            compile_time_ms: 0,
            compiler_output:
                "Unsupported checker extension; allowed: .cpp, .cc, .cxx, .c, .pas, .pp".to_string(),
            binary_hex: None,
        };
    }

    let work_guard = match make_request_workdir(&work_root) {
        Ok(g) => g,
        Err(e) => {
            return CompileCheckerResponse {
                valid: false,
                status: "error".to_string(),
                compile_time_ms: 0,
                compiler_output: format!("Failed creating checker workdir: {}", e),
                binary_hex: None,
            };
        }
    };

    let src_path = work_guard.0.join(&safe_name);
    let bin_path = work_guard.0.join("checker_bin");
    if let Err(e) = fs::write(&src_path, req.source_code.as_bytes()) {
        return CompileCheckerResponse {
            valid: false,
            status: "error".to_string(),
            compile_time_ms: 0,
            compiler_output: format!("Failed writing checker source: {}", e),
            binary_hex: None,
        };
    }

    match compile_checker_file(
        &src_path,
        &bin_path,
        None,
        &work_guard.0,
        CHECKER_COMPILE_TIMEOUT_SECS,
    ) {
        Ok(ok) => match fs::read(&bin_path) {
            Ok(bytes) => CompileCheckerResponse {
                valid: true,
                status: "compiled".to_string(),
                compile_time_ms: ok.compile_time_ms,
                compiler_output: truncate_utf8_preview(&ok.compiler_output, 8192),
                binary_hex: Some(tyyoj_shared::safety::encode_hex(&bytes)),
            },
            Err(e) => CompileCheckerResponse {
                valid: false,
                status: "error".to_string(),
                compile_time_ms: ok.compile_time_ms,
                compiler_output: format!("Failed reading compiled checker binary: {}", e),
                binary_hex: None,
            },
        },
        Err(err) => CompileCheckerResponse {
            valid: false,
            status: "error".to_string(),
            compile_time_ms: err.compile_time_ms,
            compiler_output: truncate_utf8_preview(&err.compiler_output, 8192),
            binary_hex: None,
        },
    }
}

fn execute_run_blocking(
    req: RunnerRunRequest,
    work_root: PathBuf,
    unshare_net: bool,
) -> RunnerRunResponse {
    if req.code.len() > MAX_CODE_BYTES {
        return RunnerRunResponse {
            status: "CE".to_string(),
            stdout: String::new(),
            stderr: "Source code exceeds 128 KiB limit.".to_string(),
            compile_output: "Source code exceeds 128 KiB limit.".to_string(),
            time_ms: 0,
            memory_kb: 0,
            exit_code: 1,
            results: None,
        };
    }

    if let Some(ref tests) = req.tests
        && tests.len() > MAX_BATCH_CASES
    {
        return RunnerRunResponse {
            status: "IE".to_string(),
            stdout: String::new(),
            stderr: "Batch execution exceeds 10 testcases limit.".to_string(),
            compile_output: String::new(),
            time_ms: 0,
            memory_kb: 0,
            exit_code: -1,
            results: None,
        };
    }

    let time_limit_ms = req.time_limit_ms.unwrap_or(2000).clamp(250, 10000);
    let memory_limit_mb = req.memory_limit_mb.unwrap_or(256).clamp(16, 512);
    let memory_limit_kb = memory_limit_mb * 1024;

    let work_guard = match make_request_workdir(&work_root) {
        Ok(g) => g,
        Err(e) => {
            return RunnerRunResponse {
                status: "IE".to_string(),
                stdout: String::new(),
                stderr: format!("Failed to create IDE workdir in {:?}: {}", work_root, e),
                compile_output: String::new(),
                time_ms: 0,
                memory_kb: 0,
                exit_code: -1,
                results: None,
            };
        }
    };

    let artifact =
        match compile_source_detailed(&req.language, &req.code, &work_guard.0, memory_limit_kb) {
            Ok(art) => art,
            Err(CompileFailure::CompileError(msg)) => {
                let trimmed = sanitize_utf8_cap(&msg, MAX_OUTPUT_BYTES);
                let batch_res = req.tests.as_ref().map(|tests| {
                    tests
                        .iter()
                        .enumerate()
                        .map(|(i, t)| RunnerCaseResponse {
                            id: Some(t.id.clone().unwrap_or_else(|| format!("test-{}", i + 1))),
                            status: "CE".to_string(),
                            stdout: String::new(),
                            stderr: trimmed.clone(),
                            compile_output: trimmed.clone(),
                            time_ms: 0,
                            memory_kb: 0,
                            exit_code: 1,
                        })
                        .collect()
                });
                return RunnerRunResponse {
                    status: "CE".to_string(),
                    stdout: String::new(),
                    stderr: trimmed.clone(),
                    compile_output: trimmed,
                    time_ms: 0,
                    memory_kb: 0,
                    exit_code: 1,
                    results: batch_res,
                };
            }
            Err(CompileFailure::InternalError(msg)) => {
                return RunnerRunResponse {
                    status: "IE".to_string(),
                    stdout: String::new(),
                    stderr: sanitize_utf8_cap(&msg, MAX_OUTPUT_BYTES),
                    compile_output: String::new(),
                    time_ms: 0,
                    memory_kb: 0,
                    exit_code: -1,
                    results: None,
                };
            }
        };

    let limits = ResourceLimits {
        time_limit_ms,
        memory_limit_kb,
        output_limit_bytes: MAX_OUTPUT_BYTES as u64,
        io_input_file: None,
        io_output_file: None,
        unshare_network: unshare_net,
        preserve_raw_output: true,
    };

    if let Some(tests) = req.tests.filter(|t| !t.is_empty()) {
        let mut results = Vec::with_capacity(tests.len());
        let mut overall_status = "OK".to_string();
        let mut max_time = 0u64;
        let mut max_mem = 0u64;

        for (idx, tc) in tests.into_iter().enumerate() {
            let id = tc.id.unwrap_or_else(|| format!("test-{}", idx + 1));
            if tc.input.len() > MAX_INPUT_BYTES {
                return RunnerRunResponse {
                    status: "IE".to_string(),
                    stdout: String::new(),
                    stderr: format!("Testcase '{}' input exceeds 1 MiB limit", id),
                    compile_output: String::new(),
                    time_ms: 0,
                    memory_kb: 0,
                    exit_code: -1,
                    results: None,
                };
            }
            let exec = execute_sandboxed(&artifact, &tc.input, &limits);
            let st = map_verdict_to_runner_status(exec.verdict);
            if st == "IE" {
                return RunnerRunResponse {
                    status: "IE".to_string(),
                    stdout: String::new(),
                    stderr: sanitize_utf8_cap(&exec.stderr, MAX_OUTPUT_BYTES),
                    compile_output: String::new(),
                    time_ms: exec.time_taken_ms,
                    memory_kb: exec.memory_taken_kb,
                    exit_code: exec.exit_code,
                    results: None,
                };
            }
            max_time = max_time.max(exec.time_taken_ms);
            max_mem = max_mem.max(exec.memory_taken_kb);
            if overall_status == "OK" && st != "OK" {
                overall_status = st.to_string();
            }
            results.push(RunnerCaseResponse {
                id: Some(id),
                status: st.to_string(),
                stdout: sanitize_utf8_cap(&exec.stdout, MAX_OUTPUT_BYTES),
                stderr: sanitize_utf8_cap(&exec.stderr, MAX_OUTPUT_BYTES),
                compile_output: String::new(),
                time_ms: exec.time_taken_ms,
                memory_kb: exec.memory_taken_kb,
                exit_code: exec.exit_code,
            });
        }

        let first = &results[0];
        return RunnerRunResponse {
            status: overall_status,
            stdout: first.stdout.clone(),
            stderr: first.stderr.clone(),
            compile_output: String::new(),
            time_ms: max_time,
            memory_kb: max_mem,
            exit_code: first.exit_code,
            results: Some(results),
        };
    }

    let single_input = req.input.unwrap_or_default();
    if single_input.len() > MAX_INPUT_BYTES {
        return RunnerRunResponse {
            status: "IE".to_string(),
            stdout: String::new(),
            stderr: "Input exceeds 1 MiB limit.".to_string(),
            compile_output: String::new(),
            time_ms: 0,
            memory_kb: 0,
            exit_code: -1,
            results: None,
        };
    }

    let exec = execute_sandboxed(&artifact, &single_input, &limits);
    RunnerRunResponse {
        status: map_verdict_to_runner_status(exec.verdict).to_string(),
        stdout: sanitize_utf8_cap(&exec.stdout, MAX_OUTPUT_BYTES),
        stderr: sanitize_utf8_cap(&exec.stderr, MAX_OUTPUT_BYTES),
        compile_output: String::new(),
        time_ms: exec.time_taken_ms,
        memory_kb: exec.memory_taken_kb,
        exit_code: exec.exit_code,
        results: None,
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    body_json: &str,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_code,
        reason,
        body_json.len()
    );
    stream.write_all(header.as_bytes()).await?;
    stream.write_all(body_json.as_bytes()).await?;
    stream.flush().await
}

async fn read_http_request(
    stream: &mut TcpStream,
) -> Result<(String, String, HashMap<String, String>, Vec<u8>), (u16, &'static str, &'static str)> {
    let mut buf = Vec::with_capacity(4096);
    let mut header_end: Option<usize> = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);

    loop {
        if buf.len() > 32 * 1024 && header_end.is_none() {
            return Err((
                431,
                "Request Header Fields Too Large",
                "HTTP headers too large",
            ));
        }
        let mut tmp = [0u8; 4096];
        let read_res = tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await;
        let n = match read_res {
            Ok(Ok(n)) => n,
            Ok(Err(_)) => return Err((400, "Bad Request", "Socket read failed")),
            Err(_) => return Err((408, "Request Timeout", "Timed out reading request")),
        };
        if n == 0 {
            return Err((400, "Bad Request", "Unexpected EOF"));
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            header_end = Some(pos);
            break;
        }
    }

    let split = header_end.unwrap();
    let head_str = String::from_utf8_lossy(&buf[..split]);
    let mut lines = head_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let path = parts
        .next()
        .unwrap_or("/")
        .split('?')
        .next()
        .unwrap_or("/")
        .to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_HTTP_BODY_BYTES {
        return Err((413, "Payload Too Large", "Payload exceeds limit"));
    }

    let mut body = buf[split + 4..].to_vec();
    while body.len() < content_len {
        let mut tmp = vec![0u8; (content_len - body.len()).min(65536)];
        let n = match tokio::time::timeout_at(deadline, stream.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => n,
            _ => return Err((400, "Bad Request", "Truncated request body")),
        };
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_len);
    Ok((method, path, headers, body))
}

async fn handle_client(
    mut stream: TcpStream,
    expected_secret: Arc<String>,
    work_root: Arc<PathBuf>,
    semaphore: Arc<Semaphore>,
    unshare_net: bool,
) {
    let (method, path, headers, body) = match read_http_request(&mut stream).await {
        Ok(parsed) => parsed,
        Err((code, reason, msg)) => {
            let payload = serde_json::json!({ "status": "IE", "error": msg }).to_string();
            let _ = write_http_response(&mut stream, code, reason, &payload).await;
            return;
        }
    };

    if method == "GET" && path == "/health" {
        let payload = serde_json::json!({
            "status": "ok",
            "service": "tyyoj-ide-runner",
            "work_root_ready": work_root.is_dir(),
            "supported_languages": executors::SUPPORTED_LANGUAGES
        })
        .to_string();
        let _ = write_http_response(&mut stream, 200, "OK", &payload).await;
        return;
    }

    if method != "POST" || (path != "/run" && path != "/compile-checker") {
        let payload = serde_json::json!({ "status": "IE", "error": "Not Found" }).to_string();
        let _ = write_http_response(&mut stream, 404, "Not Found", &payload).await;
        return;
    }

    let presented = headers
        .get("x-ide-runner-secret")
        .map(String::as_str)
        .unwrap_or("");
    if !constant_time_str_eq(presented, expected_secret.as_str()) {
        let payload = serde_json::json!({ "status": "IE", "error": "Unauthorized" }).to_string();
        let _ = write_http_response(&mut stream, 401, "Unauthorized", &payload).await;
        return;
    }

    if path == "/compile-checker" {
        let parsed_req: CompileCheckerRequest = match serde_json::from_slice(&body) {
            Ok(r) => r,
            Err(e) => {
                let payload = serde_json::json!({
                    "valid": false,
                    "status": "error",
                    "compile_time_ms": 0,
                    "compiler_output": format!("Invalid checker compilation JSON payload: {}", e),
                })
                .to_string();
                let _ = write_http_response(&mut stream, 400, "Bad Request", &payload).await;
                return;
            }
        };

        let permit = match tokio::time::timeout(Duration::from_secs(15), semaphore.acquire()).await
        {
            Ok(Ok(p)) => p,
            _ => {
                let payload = serde_json::json!({
                    "valid": false,
                    "status": "error",
                    "compile_time_ms": 0,
                    "compiler_output": "IDE runner execution queue saturated",
                })
                .to_string();
                let _ =
                    write_http_response(&mut stream, 503, "Service Unavailable", &payload).await;
                return;
            }
        };

        let wr = (*work_root).clone();
        let res =
            tokio::task::spawn_blocking(move || execute_compile_checker_blocking(parsed_req, wr))
                .await;
        drop(permit);
        match res {
            Ok(resp_obj) => {
                let body_str = serde_json::to_string(&resp_obj).unwrap_or_else(|_| {
                    r#"{"valid":false,"status":"error","compile_time_ms":0,"compiler_output":"Failed serializing checker result"}"#.to_string()
                });
                let _ = write_http_response(&mut stream, 200, "OK", &body_str).await;
            }
            Err(e) => {
                let payload = serde_json::json!({
                    "valid": false,
                    "status": "error",
                    "compile_time_ms": 0,
                    "compiler_output": format!("Checker compilation task panicked: {}", e),
                })
                .to_string();
                let _ =
                    write_http_response(&mut stream, 500, "Internal Server Error", &payload).await;
            }
        }
        return;
    }

    let parsed_req: RunnerRunRequest = match serde_json::from_slice(&body) {
        Ok(r) => r,
        Err(e) => {
            let payload = serde_json::json!({
                "status": "IE",
                "error": format!("Invalid runner JSON payload: {}", e)
            })
            .to_string();
            let _ = write_http_response(&mut stream, 400, "Bad Request", &payload).await;
            return;
        }
    };

    let permit = match tokio::time::timeout(Duration::from_secs(15), semaphore.acquire()).await {
        Ok(Ok(p)) => p,
        _ => {
            let payload = serde_json::json!({
                "status": "IE",
                "stderr": "IDE runner execution queue saturated",
                "compile_output": "",
                "stdout": "",
                "time_ms": 0,
                "memory_kb": 0,
                "exit_code": -1
            })
            .to_string();
            let _ = write_http_response(&mut stream, 503, "Service Unavailable", &payload).await;
            return;
        }
    };

    let wr = (*work_root).clone();
    let exec_res =
        tokio::task::spawn_blocking(move || execute_run_blocking(parsed_req, wr, unshare_net))
            .await;
    drop(permit);

    match exec_res {
        Ok(resp_obj) => {
            let body_str = serde_json::to_string(&resp_obj).unwrap_or_else(|_| {
                r#"{"status":"IE","stderr":"Failed serializing runner output","stdout":"","compile_output":"","time_ms":0,"memory_kb":0,"exit_code":-1}"#.to_string()
            });
            let _ = write_http_response(&mut stream, 200, "OK", &body_str).await;
        }
        Err(e) => {
            error!("IDE runner worker task panicked: {}", e);
            let payload = serde_json::json!({
                "status": "IE",
                "stdout": "",
                "stderr": format!("IDE runner execution panicked: {}", e),
                "compile_output": "",
                "time_ms": 0,
                "memory_kb": 0,
                "exit_code": -1
            })
            .to_string();
            let _ = write_http_response(&mut stream, 500, "Internal Server Error", &payload).await;
        }
    }
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let secret = match resolve_shared_secret() {
        Ok(s) => Arc::new(s),
        Err(msg) => {
            error!("Startup refused: {}", msg);
            std::process::exit(1);
        }
    };

    let bind_host = std::env::var("IDE_RUNNER_BIND").unwrap_or_else(|_| "0.0.0.0".to_string());
    let port: u16 = std::env::var("IDE_RUNNER_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_PORT);
    let concurrency: usize = std::env::var("IDE_RUNNER_CONCURRENCY")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8)
        .clamp(1, 32);

    let in_container = Path::new("/run/.containerenv").exists();
    let unshare_net = match std::env::var("IDE_RUNNER_UNSHARE_NET") {
        Ok(v) => matches!(v.trim(), "1" | "true" | "yes"),
        Err(_) => !in_container,
    };

    let work_root = Arc::new(resolve_work_root());
    if let Err(e) = fs::create_dir_all(&*work_root) {
        warn!("Failed pre-creating work root {:?}: {}", *work_root, e);
    }

    let addr = format!("{}:{}", bind_host, port);
    let listener = match TcpListener::bind(&addr).await {
        Ok(l) => l,
        Err(e) => {
            error!("Failed binding tyyoj-ide-runner on {}: {}", addr, e);
            std::process::exit(1);
        }
    };
    info!(
        "tyyoj-ide-runner listening on http://{} (concurrency={}, work_root={:?}, unshare_net={})",
        addr, concurrency, *work_root, unshare_net
    );

    let semaphore = Arc::new(Semaphore::new(concurrency));
    let shutdown = shutdown::requested().expect("register shutdown signals");
    tokio::pin!(shutdown);
    let mut clients = tokio::task::JoinSet::new();
    loop {
        let accepted = tokio::select! {
            biased;
            _ = &mut shutdown => break,
            Some(result) = clients.join_next() => {
                if let Err(e) = result {
                    error!("IDE request task failed: {}", e);
                }
                continue;
            }
            result = listener.accept() => result,
        };
        match accepted {
            Ok((stream, _peer)) => {
                let sec = secret.clone();
                let wr = work_root.clone();
                let sem = semaphore.clone();
                clients.spawn(async move {
                    handle_client(stream, sec, wr, sem, unshare_net).await;
                });
            }
            Err(e) => {
                warn!("Accept error on tyyoj-ide-runner: {}", e);
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    drop(listener);
    info!("Draining {} active IDE requests", clients.len());
    while let Some(result) = clients.join_next().await {
        if let Err(e) = result {
            error!("IDE request task failed during shutdown: {}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn executes_python_cpp_and_maps_verdicts() {
        let work_root = std::env::temp_dir().join("tyyoj_ide_runner_unit_tests");
        let py_res = execute_run_blocking(
            RunnerRunRequest {
                language: "PY3".to_string(),
                code: "a, b = map(int, input().split()); print(a + b)".to_string(),
                time_limit_ms: Some(2000),
                memory_limit_mb: Some(128),
                input: Some("12 30".to_string()),
                tests: None,
            },
            work_root.clone(),
            true,
        );
        assert_eq!(py_res.status, "OK");
        assert_eq!(py_res.stdout.trim(), "42");
        assert_eq!(py_res.exit_code, 0);

        let ce_res = execute_run_blocking(
            RunnerRunRequest {
                language: "CPP14".to_string(),
                code: "int main() { broken_token }".to_string(),
                time_limit_ms: Some(2000),
                memory_limit_mb: Some(128),
                input: Some(String::new()),
                tests: None,
            },
            work_root,
            true,
        );
        assert_eq!(ce_res.status, "CE");
        assert_ne!(ce_res.exit_code, 0);
        assert!(!ce_res.compile_output.is_empty());

        let themis_res = execute_run_blocking(
            RunnerRunRequest {
                language: "cpp_themis".to_string(),
                code: "#include <cmath>\n#include <iostream>\nint main(){\n#ifndef THEMIS\nreturn 2;\n#endif\nstd::cout << __cplusplus << \" \" << (int)std::sqrt(81.0) << \"\\n\";\n}\n"
                    .to_string(),
                time_limit_ms: Some(3000),
                memory_limit_mb: Some(128),
                input: Some(String::new()),
                tests: None,
            },
            std::env::temp_dir().join("tyyoj_ide_runner_themis_unit_test"),
            true,
        );
        assert_eq!(themis_res.status, "OK", "stderr: {} compile: {}", themis_res.stderr, themis_res.compile_output);
        assert_eq!(themis_res.stdout.trim(), "201402 9");
        assert_eq!(themis_res.exit_code, 0);
    }

    #[test]
    fn compiles_valid_testlib_checker_and_rejects_broken_checker() {
        let work_root = std::env::temp_dir().join("tyyoj_ide_runner_checker_unit_tests");
        let valid_cpp = r#"
#include "testlib.h"
int main(int argc, char* argv[]) {
    registerTestlibCmd(argc, argv);
    int a = ouf.readInt();
    int b = ans.readInt();
    if (a == b) quitf(_ok, "OK");
    quitp(50.0, "Half -> 50.0000%%");
}
"#;
        let ok_res = execute_compile_checker_blocking(
            CompileCheckerRequest {
                filename: "checker.cpp".to_string(),
                source_code: valid_cpp.to_string(),
            },
            work_root.clone(),
        );
        assert!(ok_res.valid, "compiler output: {}", ok_res.compiler_output);
        assert_eq!(ok_res.status, "compiled");
        assert!(ok_res.binary_hex.as_ref().is_some_and(|h| !h.is_empty()));

        let bad_res = execute_compile_checker_blocking(
            CompileCheckerRequest {
                filename: "broken.cpp".to_string(),
                source_code: "#include \"testlib.h\"\nint main() { syntax_error_here; }"
                    .to_string(),
            },
            work_root.clone(),
        );
        assert!(!bad_res.valid);
        assert_eq!(bad_res.status, "error");
        assert!(bad_res.binary_hex.is_none());
        assert!(!bad_res.compiler_output.is_empty());
        let _ = fs::remove_dir_all(&work_root);
    }
}
