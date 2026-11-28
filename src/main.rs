//! Standalone TYYOJ judge worker daemon connecting to the backend TCP bridge,
//! compiling user submissions cleanly, executing test cases in an isolated
//! Linux resource sandbox, and streaming grading verdicts back over the bridge.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{error, info, warn};
use tyyoj_shared::bridge::{
    decode_packet, encode_packet, read_packet_from_slice, BridgeMessage, SubmissionJob,
    SubmissionResult, TestCaseResult,
};
use tyyoj_shared::problem_manifest::{ProblemInitManifest, DEFAULT_OUTPUT_LIMIT_BYTES};
use tyyoj_shared::safety::sanitize_relative_path;
use tyyoj_shared::verdict::Verdict;

mod executors;
mod graders;
mod sandbox;

use executors::compile_source;
use graders::{check_output, compile_custom_checker};
use sandbox::{execute_sandboxed, ResourceLimits};

/// Resolves the root directory holding mounted problem archives and `init.yml` files.
fn problems_root() -> PathBuf {
    let raw = std::env::var("TYYOJ_PROBLEMS_DIR").unwrap_or_else(|_| "/var/problems".to_string());
    PathBuf::from(raw)
}

/// Safely reads a relative test-data file under `problem_dir`, rejecting traversal.
fn read_problem_rel_file(problem_dir: &Path, rel: &str) -> Result<String, String> {
    let clean = sanitize_relative_path(rel).map_err(|e| format!("Unsafe testcase file path: {}", e))?;
    if clean.is_empty() {
        return Err("Unsafe testcase file path".into());
    }
    let path = problem_dir.join(&clean);
    let bytes = fs::read(&path)
        .map_err(|e| format!("Missing testcase data file '{}': {}", clean, e))?;
    Ok(String::from_utf8_lossy(&bytes).to_string())
}

/// Assigns severity ordering so the worst non-AC verdict dominates a multi-case run.
fn verdict_priority(v: Verdict) -> u8 {
    match v {
        Verdict::AC => 0,
        Verdict::WA => 1,
        Verdict::IR => 2,
        Verdict::OLE => 3,
        Verdict::RTE => 4,
        Verdict::TLE => 5,
        Verdict::MLE => 6,
        Verdict::CE => 7,
        Verdict::IE => 8,
        _ => 1,
    }
}

/// Combines two test-case verdicts by keeping whichever has higher severity.
fn merge_verdict(current: Verdict, candidate: Verdict) -> Verdict {
    if verdict_priority(candidate) > verdict_priority(current) {
        candidate
    } else {
        current
    }
}

/// Compiles, executes, checks, and aggregates all test cases for one [`SubmissionJob`].
async fn handle_job(mut job: SubmissionJob) -> SubmissionResult {
    info!(
        "Judging submission #{} for problem '{}' ({}, io={}, checker={})",
        job.submission_id, job.problem_code, job.language, job.io_method, job.checker
    );

    let temp_dir_name = format!("tyyoj_sub_{}_{}", job.submission_id, std::process::id());
    let work_dir = std::env::temp_dir().join(temp_dir_name);
    let _ = fs::create_dir_all(&work_dir);

    let prob_dir = problems_root().join(&job.problem_code);

    // Sync problem runtime config from /var/problems/<code>/init.yml when present
    if job.use_problem_dir {
        let init_path = prob_dir.join("init.yml");
        if let Ok(yaml_str) = fs::read_to_string(&init_path)
            && let Ok(manifest) = ProblemInitManifest::from_yaml(&yaml_str)
        {
            job.grader = manifest.grader;
            job.io_method = manifest.io_method;
            job.io_input_file = manifest.io_input_file;
            job.io_output_file = manifest.io_output_file;
            job.checker = manifest.checker;
            job.checker_args = manifest.checker_args;
            job.custom_checker_file = manifest.custom_checker_file;
            job.output_limit_length = manifest.output_limit_length.map(|v| v.max(1) as u64);
            job.short_circuit = manifest.short_circuit;
            job.partial_points = manifest.partial_points;
        }
    }

    // 1. Compile user source code
    let artifact = match compile_source(
        &job.language,
        &job.source_code,
        &work_dir,
        job.memory_limit_kb,
    ) {
        Ok(art) => art,
        Err(compile_err) => {
            info!("Submission #{}: Compilation failed (CE)", job.submission_id);
            let _ = fs::remove_dir_all(&work_dir);
            return SubmissionResult {
                submission_id: job.submission_id,
                verdict: "CE".to_string(),
                points: 0.0,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                testcases: Vec::new(),
                compile_error: Some(compile_err),
            };
        }
    };

    // 2. Compile custom checker once if needed
    let compiled_checker = if (job.checker == "bridged" || job.checker == "themis")
        && !job.custom_checker_file.trim().is_empty()
    {
        match compile_custom_checker(&prob_dir, &job.custom_checker_file, &work_dir) {
            Ok(bin_opt) => bin_opt,
            Err(e) => {
                error!("Submission #{}: {}", job.submission_id, e);
                let _ = fs::remove_dir_all(&work_dir);
                return SubmissionResult {
                    submission_id: job.submission_id,
                    verdict: "IE".to_string(),
                    points: 0.0,
                    time_taken_ms: 0,
                    memory_taken_kb: 0,
                    testcases: Vec::new(),
                    compile_error: Some(e),
                };
            }
        }
    } else {
        None
    };

    let output_limit_bytes = job
        .output_limit_length
        .unwrap_or(DEFAULT_OUTPUT_LIMIT_BYTES);

    let limits = ResourceLimits {
        time_limit_ms: job.time_limit_ms,
        memory_limit_kb: job.memory_limit_kb,
        output_limit_bytes,
        io_input_file: if job.io_method == "file" && !job.io_input_file.is_empty() {
            Some(job.io_input_file.clone())
        } else {
            None
        },
        io_output_file: if job.io_method == "file" && !job.io_output_file.is_empty() {
            Some(job.io_output_file.clone())
        } else {
            None
        },
    };

    // Count cases per batch so passing batches distribute batch_points cleanly
    let mut batch_case_counts: HashMap<i32, usize> = HashMap::new();
    let mut batch_points_map: HashMap<i32, f64> = HashMap::new();
    for tc in &job.testcases {
        if tc.batch_number > 0 {
            *batch_case_counts.entry(tc.batch_number).or_insert(0) += 1;
            batch_points_map
                .entry(tc.batch_number)
                .or_insert(tc.batch_points);
        }
    }

    let mut failed_batches: HashSet<i32> = HashSet::new();
    let mut passed_batches: HashMap<i32, Vec<usize>> = HashMap::new();
    let mut testcase_results = Vec::new();
    let mut total_points = 0.0;
    let mut total_time_ms = 0u64;
    let mut max_memory_kb = 0u64;
    let mut final_verdict = Verdict::AC;

    let has_any_batch = job.testcases.iter().any(|tc| tc.batch_number > 0);
    let testcase_count = job.testcases.len();

    for (idx, tc) in job.testcases.iter().enumerate() {
        // Skip remaining cases inside a failed batch as SC
        if tc.batch_number > 0 && failed_batches.contains(&tc.batch_number) {
            testcase_results.push(TestCaseResult {
                testcase_id: tc.id,
                verdict: "SC".to_string(),
                points: 0.0,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                stdout: String::new(),
                stderr: "Short-circuited due to failure in batch".into(),
            });
            continue;
        }

        let (input_text, expected_text) = if !tc.input_file.is_empty() || !tc.output_file.is_empty() {
            let in_res = if !tc.input_file.is_empty() {
                read_problem_rel_file(&prob_dir, &tc.input_file)
            } else {
                Ok(tc.input_data.clone())
            };
            let out_res = if !tc.output_file.is_empty() {
                read_problem_rel_file(&prob_dir, &tc.output_file)
            } else {
                Ok(tc.output_data.clone())
            };
            match (in_res, out_res) {
                (Ok(i), Ok(o)) => (i, o),
                (Err(e), _) | (_, Err(e)) => {
                    error!("Submission #{}: {}", job.submission_id, e);
                    final_verdict = merge_verdict(final_verdict, Verdict::IE);
                    testcase_results.push(TestCaseResult {
                        testcase_id: tc.id,
                        verdict: "IE".to_string(),
                        points: 0.0,
                        time_taken_ms: 0,
                        memory_taken_kb: 0,
                        stdout: String::new(),
                        stderr: e,
                    });
                    if tc.batch_number > 0 {
                        failed_batches.insert(tc.batch_number);
                    }
                    continue;
                }
            }
        } else {
            (tc.input_data.clone(), tc.output_data.clone())
        };

        let exec_res = execute_sandboxed(&artifact, &input_text, &limits);

        total_time_ms += exec_res.time_taken_ms;
        if exec_res.memory_taken_kb > max_memory_kb {
            max_memory_kb = exec_res.memory_taken_kb;
        }

        let mut tc_verdict = exec_res.verdict;
        let mut tc_points = 0.0;

        if tc_verdict == Verdict::AC {
            tc_verdict = check_output(
                &job.checker,
                &job.checker_args,
                compiled_checker.as_deref(),
                &input_text,
                &exec_res.stdout,
                &expected_text,
                &work_dir,
            );
            if tc_verdict == Verdict::AC && tc.batch_number == 0 {
                tc_points = tc.points;
                total_points += tc_points;
            }
        }

        let res_idx = testcase_results.len();
        testcase_results.push(TestCaseResult {
            testcase_id: tc.id,
            verdict: tc_verdict.to_string(),
            points: tc_points,
            time_taken_ms: exec_res.time_taken_ms,
            memory_taken_kb: exec_res.memory_taken_kb,
            stdout: exec_res.stdout,
            stderr: exec_res.stderr,
        });

        if tc.batch_number > 0 {
            if tc_verdict == Verdict::AC {
                passed_batches.entry(tc.batch_number).or_default().push(res_idx);
            } else {
                failed_batches.insert(tc.batch_number);
                final_verdict = merge_verdict(final_verdict, tc_verdict);
                // Zero out any earlier cases in the failed batch
                if let Some(prev_indices) = passed_batches.remove(&tc.batch_number) {
                    for pi in prev_indices {
                        testcase_results[pi].points = 0.0;
                    }
                }
                if job.short_circuit || tc_verdict == Verdict::MLE {
                    for rem_tc in &job.testcases[idx + 1..] {
                        testcase_results.push(TestCaseResult {
                            testcase_id: rem_tc.id,
                            verdict: "SC".to_string(),
                            points: 0.0,
                            time_taken_ms: 0,
                            memory_taken_kb: 0,
                            stdout: String::new(),
                            stderr: "Short-circuited due to previous testcase failure".into(),
                        });
                    }
                    break;
                }
            }
        } else if tc_verdict != Verdict::AC {
            final_verdict = merge_verdict(final_verdict, tc_verdict);
            info!(
                "Submission #{}: Testcase {}/{} failed with verdict {} (memory: {} kB, time: {} ms)",
                job.submission_id,
                idx + 1,
                testcase_count,
                tc_verdict,
                exec_res.memory_taken_kb,
                exec_res.time_taken_ms
            );

            // Short-circuit remaining unbatched testcases if configured, on MLE, or legacy non-batch mode
            if job.short_circuit || tc_verdict == Verdict::MLE || !has_any_batch {
                for rem_tc in &job.testcases[idx + 1..] {
                    testcase_results.push(TestCaseResult {
                        testcase_id: rem_tc.id,
                        verdict: "SC".to_string(),
                        points: 0.0,
                        time_taken_ms: 0,
                        memory_taken_kb: 0,
                        stdout: String::new(),
                        stderr: "Short-circuited due to previous testcase failure".into(),
                    });
                }
                break;
            }
        }
    }

    // Award points for fully-passing batches
    for (batch_num, indices) in passed_batches {
        if failed_batches.contains(&batch_num) {
            continue;
        }
        let expected_count = *batch_case_counts.get(&batch_num).unwrap_or(&0);
        if expected_count > 0 && indices.len() == expected_count {
            let bpts = *batch_points_map.get(&batch_num).unwrap_or(&0.0);
            total_points += bpts;
            let per_case = bpts / indices.len() as f64;
            for (k, res_idx) in indices.iter().enumerate() {
                if k + 1 == indices.len() {
                    testcase_results[*res_idx].points = bpts - per_case * (indices.len() - 1) as f64;
                } else {
                    testcase_results[*res_idx].points = per_case;
                }
            }
        }
    }

    if !job.partial_points && final_verdict != Verdict::AC && !has_any_batch {
        total_points = 0.0;
        for tc in &mut testcase_results {
            tc.points = 0.0;
        }
    }

    let _ = fs::remove_dir_all(&work_dir);

    info!(
        "Submission #{} finished: Verdict={}, Points={}, MaxMemory={} kB, TotalTime={} ms",
        job.submission_id, final_verdict, total_points, max_memory_kb, total_time_ms
    );

    SubmissionResult {
        submission_id: job.submission_id,
        verdict: final_verdict.to_string(),
        points: total_points,
        time_taken_ms: total_time_ms,
        memory_taken_kb: max_memory_kb,
        testcases: testcase_results,
        compile_error: None,
    }
}

/// Resolves normalized runtime environment name from `TYYOJ_ENV` or `TYYOJ_ENVIRONMENT`.
fn current_runtime_env() -> String {
    let raw = std::env::var("TYYOJ_ENV")
        .or_else(|_| std::env::var("TYYOJ_ENVIRONMENT"))
        .unwrap_or_else(|_| "development".into());
    match raw.trim().to_ascii_lowercase().as_str() {
        "production" | "prod" => "production".into(),
        "test" | "testing" => "test".into(),
        _ => "development".into(),
    }
}

/// Resolves the bridge authentication key from `TYYOJ_BRIDGE_AUTH_KEY` or `BRIDGE_HMAC_SECRET`,
/// refusing empty, default, or placeholder secrets when running in `production`.
fn resolve_bridge_auth_key(
    is_prod: bool,
    primary: Option<&str>,
    fallback: Option<&str>,
) -> Result<String, String> {
    let resolved = primary
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| fallback.map(str::trim).filter(|s| !s.is_empty()));

    if is_prod {
        let Some(key) = resolved else {
            return Err("Refusing to start tyyoj-judge in production without TYYOJ_BRIDGE_AUTH_KEY or BRIDGE_HMAC_SECRET".into());
        };
        if matches!(key, "tyyoj-default-key" | "judge-secret-key-tyyoj")
            || key.contains("CHANGE_ME")
            || key.contains("REPLACE_WITH")
        {
            return Err("Refusing to start tyyoj-judge in production with a default or placeholder bridge auth key".into());
        }
        return Ok(key.to_string());
    }

    Ok(resolved.unwrap_or("tyyoj-default-key").to_string())
}

/// Connects to the backend bridge, announces locally cached problems, and loops
/// dispatching incoming grading jobs until shutdown.
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let runtime_env = current_runtime_env();
    let is_prod = runtime_env == "production";
    let bridge_host = std::env::var("TYYOJ_BRIDGE_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let bridge_port = std::env::var("TYYOJ_BRIDGE_PORT").unwrap_or_else(|_| "9999".into());
    let bridge_addr = format!("{}:{}", bridge_host, bridge_port);
    let judge_name = std::env::var("TYYOJ_JUDGE_NAME").unwrap_or_else(|_| "tyyoj-judge-1".into());
    let primary_key = std::env::var("TYYOJ_BRIDGE_AUTH_KEY").ok();
    let fallback_key = std::env::var("BRIDGE_HMAC_SECRET").ok();
    let judge_key =
        resolve_bridge_auth_key(is_prod, primary_key.as_deref(), fallback_key.as_deref())?;

    info!(
        "Starting TYYOJ Judge Daemon [{}] connecting to {} (problems_dir={})",
        judge_name,
        bridge_addr,
        problems_root().display()
    );

    loop {
        match TcpStream::connect(&bridge_addr).await {
            Ok(mut stream) => {
                info!("Connected to TYYOJ Backend Bridge!");

                let mut known_problems: Vec<String> = vec!["aplusb".into(), "fibonacci".into()];
                if let Ok(entries) = fs::read_dir(problems_root()) {
                    for entry in entries.flatten() {
                        if entry.path().is_dir()
                            && let Some(name) = entry.file_name().to_str()
                            && !known_problems.iter().any(|p| p == name)
                        {
                            known_problems.push(name.to_string());
                        }
                    }
                }

                let handshake = BridgeMessage::Handshake {
                    name: judge_name.clone(),
                    key: judge_key.clone(),
                    problems: known_problems,
                };

                match encode_packet(&handshake) {
                    Ok(pkt) => {
                        if let Err(e) = stream.write_all(&pkt).await {
                            error!("Failed to send handshake: {}", e);
                            tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
                            continue;
                        }
                    }
                    Err(e) => {
                        error!("Failed to encode handshake: {}", e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
                        continue;
                    }
                }

                let mut stream_buf = Vec::new();
                let mut temp_buf = [0u8; 65536];

                loop {
                    match stream.read(&mut temp_buf).await {
                        Ok(0) => {
                            info!("Bridge connection closed by remote.");
                            break;
                        }
                        Ok(n) => {
                            stream_buf.extend_from_slice(&temp_buf[..n]);

                            while let Ok(Some((consumed, payload))) =
                                read_packet_from_slice(&stream_buf)
                            {
                                stream_buf.drain(..consumed);

                                match decode_packet::<BridgeMessage>(&payload) {
                                    Ok(BridgeMessage::HandshakeResponse { status, message }) => {
                                        info!("Bridge Handshake: {} - {}", status, message);
                                    }
                                    Ok(BridgeMessage::ProblemUpdated { problem_code }) => {
                                        info!(
                                            "Received ProblemUpdated notification for '{}'; next job will load fresh init.yml/testcases",
                                            problem_code
                                        );
                                    }
                                    Ok(BridgeMessage::DispatchJob(job)) => {
                                        let result = handle_job(job).await;
                                        let res_msg = BridgeMessage::JobResult(result);
                                        if let Ok(pkt) = encode_packet(&res_msg)
                                            && let Err(e) = stream.write_all(&pkt).await
                                        {
                                            error!("Failed to send job result: {}", e);
                                            break;
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(e) => {
                                        warn!("Ignoring unrecognized bridge packet: {}", e);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            error!("Error reading from bridge: {}", e);
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                info!("Bridge not reachable ({}), retrying in 3 seconds...", e);
            }
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridge_key_validation_blocks_defaults_in_production() {
        assert!(resolve_bridge_auth_key(true, None, None).is_err());
        assert!(resolve_bridge_auth_key(true, Some(""), None).is_err());
        assert!(resolve_bridge_auth_key(true, Some("tyyoj-default-key"), None).is_err());
        assert!(resolve_bridge_auth_key(true, Some("judge-secret-key-tyyoj"), None).is_err());
        assert!(resolve_bridge_auth_key(true, Some("CHANGE_ME_key"), None).is_err());
        assert_eq!(
            resolve_bridge_auth_key(true, None, Some("prod-hmac-secret")).unwrap(),
            "prod-hmac-secret"
        );
        assert_eq!(
            resolve_bridge_auth_key(false, None, None).unwrap(),
            "tyyoj-default-key"
        );
    }
}
