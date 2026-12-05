//! Standalone TYYOJ judge worker daemon connecting to the backend TCP bridge,
//! compiling user submissions cleanly, executing test cases in an isolated
//! Linux resource sandbox, and streaming grading verdicts back over the bridge.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{error, info, warn};
use tyyoj_shared::bridge::{
    decode_packet, encode_packet, read_packet_from_slice, BridgeMessage, SubmissionJob,
    SubmissionResult, TestCaseJob, TestCaseResult,
};
use tyyoj_shared::problem_manifest::{
    InitTestCaseEntry, ProblemInitManifest, DEFAULT_OUTPUT_LIMIT_BYTES,
};
use tyyoj_shared::safety::{sanitize_relative_path, truncate_utf8_preview};
use tyyoj_shared::verdict::Verdict;

mod executors;
mod graders;
mod sandbox;

use executors::{compile_source_detailed, CompileFailure};
use graders::{check_output_detailed, compile_custom_checker};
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

/// Emits an intermediate judge progress packet when a live bridge stream channel is attached.
fn emit_progress(tx: &Option<mpsc::UnboundedSender<BridgeMessage>>, msg: BridgeMessage) {
    if let Some(sender) = tx {
        let _ = sender.send(msg);
    }
}

/// Computes the raw testcase weight total across unbatched cases and distinct scoring batches.
fn compute_job_case_total(testcases: &[TestCaseJob]) -> f64 {
    let mut seen_batches: HashSet<i32> = HashSet::new();
    let mut total = 0.0;
    for tc in testcases {
        if tc.batch_number > 0 {
            if seen_batches.insert(tc.batch_number) {
                total += tc.batch_points.max(0.0);
            }
        } else {
            total += tc.points.max(0.0);
        }
    }
    total
}

fn default_execution_feedback(verdict: Verdict, stderr: &str) -> String {
    let trimmed = stderr.trim();
    if !trimmed.is_empty() {
        return truncate_utf8_preview(trimmed, 512);
    }
    match verdict {
        Verdict::TLE => "Time limit exceeded".to_string(),
        Verdict::MLE => "Memory limit exceeded".to_string(),
        Verdict::OLE => "Output limit exceeded".to_string(),
        Verdict::RTE => "Runtime error".to_string(),
        Verdict::IR => "Invalid return status".to_string(),
        Verdict::IE => "Internal judge error".to_string(),
        _ => String::new(),
    }
}

/// Compiles, executes, checks, and aggregates all test cases for one [`SubmissionJob`],
/// streaming incremental progress packets over `progress_tx`.
async fn handle_job_with_progress(
    mut job: SubmissionJob,
    progress_tx: Option<mpsc::UnboundedSender<BridgeMessage>>,
    judge_name: &str,
) -> SubmissionResult {
    info!(
        "Judging submission #{} for problem '{}' ({}, io={}, checker={}, short_circuit={})",
        job.submission_id, job.problem_code, job.language, job.io_method, job.checker, job.short_circuit
    );

    let temp_dir_name = format!("tyyoj_sub_{}_{}", job.submission_id, std::process::id());
    let work_dir = std::env::temp_dir().join(temp_dir_name);
    let _ = fs::remove_dir_all(&work_dir);
    let _ = fs::create_dir_all(&work_dir);

    let prob_dir = problems_root().join(&job.problem_code);

    // Sync problem runtime config & optional per-batch short-circuit overrides from init.yml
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

            let mut batch_sc_map: HashMap<i32, bool> = HashMap::new();
            let mut next_batch_ord = 1i32;
            for entry in &manifest.test_cases {
                if let InitTestCaseEntry::Batched {
                    batch_number,
                    short_circuit: b_sc,
                    ..
                } = entry
                {
                    let bnum = batch_number.unwrap_or(next_batch_ord);
                    next_batch_ord = bnum + 1;
                    if *b_sc {
                        batch_sc_map.insert(bnum, true);
                    }
                }
            }
            for tc in &mut job.testcases {
                if tc.batch_number > 0
                    && batch_sc_map.get(&tc.batch_number).copied().unwrap_or(false)
                {
                    tc.batch_short_circuit = true;
                }
            }
        }
    }

    let total_cases_i32 = job.testcases.len() as i32;
    let case_total = compute_job_case_total(&job.testcases);
    let sub_id_i64 = i64::from(job.submission_id);
    emit_progress(
        &progress_tx,
        BridgeMessage::GradingBegin {
            submission_id: sub_id_i64,
            total_cases: total_cases_i32,
            max_points: case_total,
            case_total,
        },
    );

    // 1. Compile user source code
    let artifact = match compile_source_detailed(
        &job.language,
        &job.source_code,
        &work_dir,
        job.memory_limit_kb,
    ) {
        Ok(art) => {
            emit_progress(
                &progress_tx,
                BridgeMessage::CompileMessage {
                    submission_id: sub_id_i64,
                    log: String::new(),
                    is_error: false,
                },
            );
            art
        }
        Err(failure) => {
            let (verdict_str, compile_err) = match failure {
                CompileFailure::CompileError(msg) => {
                    info!("Submission #{}: Compilation failed (CE)", job.submission_id);
                    ("CE", msg)
                }
                CompileFailure::InternalError(msg) => {
                    error!("Submission #{}: Compiler toolchain/workspace error (IE): {}", job.submission_id, msg);
                    ("IE", msg)
                }
            };
            emit_progress(
                &progress_tx,
                BridgeMessage::CompileMessage {
                    submission_id: sub_id_i64,
                    log: compile_err.clone(),
                    is_error: true,
                },
            );
            emit_progress(
                &progress_tx,
                BridgeMessage::GradingEnd {
                    submission_id: sub_id_i64,
                    verdict: verdict_str.to_string(),
                    points: 0.0,
                    max_points: case_total,
                    case_total,
                    time_ms: 0.0,
                    memory_kb: 0,
                    total_cases: total_cases_i32,
                    passed_cases: 0,
                    compile_error: compile_err.clone(),
                },
            );
            let _ = fs::remove_dir_all(&work_dir);
            return SubmissionResult {
                submission_id: job.submission_id,
                verdict: verdict_str.to_string(),
                points: 0.0,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                testcases: Vec::new(),
                compile_error: Some(compile_err),
                judge_name: judge_name.to_string(),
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
                emit_progress(
                    &progress_tx,
                    BridgeMessage::GradingEnd {
                        submission_id: sub_id_i64,
                        verdict: "IE".to_string(),
                        points: 0.0,
                        max_points: case_total,
                        case_total,
                        time_ms: 0.0,
                        memory_kb: 0,
                        total_cases: total_cases_i32,
                        passed_cases: 0,
                        compile_error: e.clone(),
                    },
                );
                let _ = fs::remove_dir_all(&work_dir);
                return SubmissionResult {
                    submission_id: job.submission_id,
                    verdict: "IE".to_string(),
                    points: 0.0,
                    time_taken_ms: 0,
                    memory_taken_kb: 0,
                    testcases: Vec::new(),
                    compile_error: Some(e),
                    judge_name: judge_name.to_string(),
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
        ..ResourceLimits::default()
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
    let mut completed_batches: HashSet<i32> = HashSet::new();
    let mut batch_evaluated_counts: HashMap<i32, usize> = HashMap::new();
    let mut batch_worst_verdict: HashMap<i32, Verdict> = HashMap::new();
    let mut passed_batches: HashMap<i32, Vec<usize>> = HashMap::new();
    let mut testcase_results = Vec::new();
    let mut total_points = 0.0;
    let mut live_batch_points = 0.0;
    let mut total_time_ms = 0u64;
    let mut max_memory_kb = 0u64;
    let mut passed_cases_count = 0i32;
    let mut final_verdict = Verdict::AC;

    let testcase_count = job.testcases.len();

    for (idx, tc) in job.testcases.iter().enumerate() {
        let case_num = (idx + 1) as i32;
        let case_max_pts = if tc.batch_number > 0 { 0.0 } else { tc.points };

        // Skip remaining cases in a failed batch ONLY when explicit short-circuit is enabled
        if tc.batch_number > 0
            && failed_batches.contains(&tc.batch_number)
            && (job.short_circuit || tc.batch_short_circuit)
        {
            testcase_results.push(TestCaseResult {
                testcase_id: tc.id,
                verdict: "SC".to_string(),
                points: 0.0,
                time_taken_ms: 0,
                memory_taken_kb: 0,
                stdout: String::new(),
                stderr: "Short-circuited due to earlier failure in batch".into(),
                case_number: case_num,
                batch_id: tc.batch_number,
                max_points: case_max_pts,
                checker_feedback: "Short-circuited due to earlier failure in batch".into(),
                input_preview: String::new(),
                expected_preview: String::new(),
                output_preview: String::new(),
            });
            *batch_evaluated_counts.entry(tc.batch_number).or_insert(0) += 1;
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
                    let err_preview = truncate_utf8_preview(&e, 512);
                    testcase_results.push(TestCaseResult {
                        testcase_id: tc.id,
                        verdict: "IE".to_string(),
                        points: 0.0,
                        time_taken_ms: 0,
                        memory_taken_kb: 0,
                        stdout: String::new(),
                        stderr: e,
                        case_number: case_num,
                        batch_id: tc.batch_number,
                        max_points: case_max_pts,
                        checker_feedback: err_preview,
                        input_preview: String::new(),
                        expected_preview: String::new(),
                        output_preview: String::new(),
                    });
                    let ie_awarded = if job.partial_points {
                        total_points + live_batch_points
                    } else {
                        0.0
                    };
                    emit_progress(
                        &progress_tx,
                        BridgeMessage::TestCaseStatus {
                            submission_id: sub_id_i64,
                            case_num,
                            total_cases: total_cases_i32,
                            passed_cases: passed_cases_count,
                            verdict: "IE".to_string(),
                            time_ms: 0.0,
                            memory_kb: 0,
                            batch_points: Some(ie_awarded),
                            case_points: Some(ie_awarded),
                        },
                    );
                    if tc.batch_number > 0 {
                        failed_batches.insert(tc.batch_number);
                        *batch_evaluated_counts.entry(tc.batch_number).or_insert(0) += 1;
                        let worst = batch_worst_verdict
                            .get(&tc.batch_number)
                            .copied()
                            .unwrap_or(Verdict::AC);
                        batch_worst_verdict.insert(tc.batch_number, merge_verdict(worst, Verdict::IE));
                        let expected_count = *batch_case_counts.get(&tc.batch_number).unwrap_or(&0);
                        let done_count = *batch_evaluated_counts.get(&tc.batch_number).unwrap_or(&0);
                        if (done_count >= expected_count || job.short_circuit || tc.batch_short_circuit)
                            && completed_batches.insert(tc.batch_number)
                        {
                            emit_progress(
                                &progress_tx,
                                BridgeMessage::BatchEnd {
                                    submission_id: sub_id_i64,
                                    batch_num: tc.batch_number,
                                    points: ie_awarded,
                                    max_points: case_total,
                                    case_total,
                                    verdict: "IE".to_string(),
                                },
                            );
                        }
                    }
                    if job.short_circuit {
                        for (rem_offset, rem_tc) in job.testcases[idx + 1..].iter().enumerate() {
                            let rem_max = if rem_tc.batch_number > 0 { 0.0 } else { rem_tc.points };
                            testcase_results.push(TestCaseResult {
                                testcase_id: rem_tc.id,
                                verdict: "SC".to_string(),
                                points: 0.0,
                                time_taken_ms: 0,
                                memory_taken_kb: 0,
                                stdout: String::new(),
                                stderr: "Short-circuited due to previous testcase failure".into(),
                                case_number: (idx + 2 + rem_offset) as i32,
                                batch_id: rem_tc.batch_number,
                                max_points: rem_max,
                                checker_feedback: "Short-circuited due to previous testcase failure".into(),
                                input_preview: String::new(),
                                expected_preview: String::new(),
                                output_preview: String::new(),
                            });
                        }
                        break;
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
        let checker_feedback = if tc_verdict == Verdict::AC {
            let (checked_v, fb) = check_output_detailed(
                &job.checker,
                &job.checker_args,
                compiled_checker.as_deref(),
                &input_text,
                &exec_res.stdout,
                &expected_text,
                &work_dir,
            );
            tc_verdict = checked_v;
            if tc_verdict == Verdict::AC {
                passed_cases_count += 1;
                if tc.batch_number == 0 {
                    tc_points = tc.points;
                    total_points += tc_points;
                }
            }
            fb
        } else {
            default_execution_feedback(tc_verdict, &exec_res.stderr)
        };

        if tc_verdict != Verdict::AC {
            final_verdict = merge_verdict(final_verdict, tc_verdict);
        }

        let input_preview = truncate_utf8_preview(&input_text, 512);
        let expected_preview = truncate_utf8_preview(&expected_text, 512);
        let output_preview = truncate_utf8_preview(&exec_res.stdout, 512);

        let res_idx = testcase_results.len();
        testcase_results.push(TestCaseResult {
            testcase_id: tc.id,
            verdict: tc_verdict.to_string(),
            points: tc_points,
            time_taken_ms: exec_res.time_taken_ms,
            memory_taken_kb: exec_res.memory_taken_kb,
            stdout: exec_res.stdout,
            stderr: exec_res.stderr,
            case_number: case_num,
            batch_id: tc.batch_number,
            max_points: case_max_pts,
            checker_feedback,
            input_preview,
            expected_preview,
            output_preview,
        });

        let mut finished_batch_event: Option<(i32, String)> = None;
        if tc.batch_number > 0 {
            let eval_count = batch_evaluated_counts.entry(tc.batch_number).or_insert(0);
            *eval_count += 1;
            let eval_done = *eval_count;
            let expected_count = *batch_case_counts.get(&tc.batch_number).unwrap_or(&0);
            let cur_worst = batch_worst_verdict
                .get(&tc.batch_number)
                .copied()
                .unwrap_or(Verdict::AC);
            let next_worst = merge_verdict(cur_worst, tc_verdict);
            batch_worst_verdict.insert(tc.batch_number, next_worst);

            if tc_verdict == Verdict::AC {
                if !failed_batches.contains(&tc.batch_number) {
                    let batch_list = passed_batches.entry(tc.batch_number).or_default();
                    batch_list.push(res_idx);
                    if expected_count > 0
                        && batch_list.len() == expected_count
                        && completed_batches.insert(tc.batch_number)
                    {
                        live_batch_points += *batch_points_map.get(&tc.batch_number).unwrap_or(&0.0);
                        finished_batch_event = Some((tc.batch_number, "AC".to_string()));
                    }
                } else if eval_done >= expected_count && completed_batches.insert(tc.batch_number) {
                    finished_batch_event = Some((tc.batch_number, next_worst.to_string()));
                }
            } else {
                failed_batches.insert(tc.batch_number);
                // Zero out any earlier cases in the failed batch
                if let Some(prev_indices) = passed_batches.remove(&tc.batch_number) {
                    for pi in prev_indices {
                        testcase_results[pi].points = 0.0;
                    }
                }
                if (eval_done >= expected_count || job.short_circuit || tc.batch_short_circuit)
                    && completed_batches.insert(tc.batch_number)
                {
                    finished_batch_event = Some((tc.batch_number, next_worst.to_string()));
                }
            }
        }

        let raw_live_awarded =
            if !job.partial_points && (final_verdict != Verdict::AC || tc_verdict != Verdict::AC) {
                0.0
            } else {
                total_points + live_batch_points
            };
        let live_case_pts = if raw_live_awarded > 0.0 || tc.batch_number > 0 || job.partial_points {
            Some(raw_live_awarded)
        } else {
            None
        };
        emit_progress(
            &progress_tx,
            BridgeMessage::TestCaseStatus {
                submission_id: sub_id_i64,
                case_num,
                total_cases: total_cases_i32,
                passed_cases: passed_cases_count,
                verdict: tc_verdict.to_string(),
                time_ms: exec_res.time_taken_ms as f64,
                memory_kb: exec_res.memory_taken_kb as i64,
                batch_points: live_case_pts,
                case_points: live_case_pts,
            },
        );
        if let Some((bnum, bverdict)) = finished_batch_event {
            emit_progress(
                &progress_tx,
                BridgeMessage::BatchEnd {
                    submission_id: sub_id_i64,
                    batch_num: bnum,
                    points: raw_live_awarded,
                    max_points: case_total,
                    case_total,
                    verdict: bverdict,
                },
            );
        }

        if tc_verdict != Verdict::AC {
            info!(
                "Submission #{}: Testcase {}/{} failed with verdict {} (memory: {} kB, time: {} ms)",
                job.submission_id,
                idx + 1,
                testcase_count,
                tc_verdict,
                exec_res.memory_taken_kb,
                exec_res.time_taken_ms
            );

            // Halt remaining problem testcases strictly when explicit short_circuit is enabled
            if job.short_circuit {
                for (rem_offset, rem_tc) in job.testcases[idx + 1..].iter().enumerate() {
                    let rem_max = if rem_tc.batch_number > 0 { 0.0 } else { rem_tc.points };
                    testcase_results.push(TestCaseResult {
                        testcase_id: rem_tc.id,
                        verdict: "SC".to_string(),
                        points: 0.0,
                        time_taken_ms: 0,
                        memory_taken_kb: 0,
                        stdout: String::new(),
                        stderr: "Short-circuited due to previous testcase failure".into(),
                        case_number: (idx + 2 + rem_offset) as i32,
                        batch_id: rem_tc.batch_number,
                        max_points: rem_max,
                        checker_feedback: "Short-circuited due to previous testcase failure".into(),
                        input_preview: String::new(),
                        expected_preview: String::new(),
                        output_preview: String::new(),
                    });
                }
                break;
            }
        }
        tokio::task::yield_now().await;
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

    if !job.partial_points && final_verdict != Verdict::AC {
        total_points = 0.0;
        for tc in &mut testcase_results {
            tc.points = 0.0;
        }
    }

    let _ = fs::remove_dir_all(&work_dir);

    info!(
        "Submission #{} finished: Verdict={}, RawPoints={}/{}, MaxMemory={} kB, TotalTime={} ms",
        job.submission_id, final_verdict, total_points, case_total, max_memory_kb, total_time_ms
    );

    emit_progress(
        &progress_tx,
        BridgeMessage::GradingEnd {
            submission_id: sub_id_i64,
            verdict: final_verdict.to_string(),
            points: total_points,
            max_points: case_total,
            case_total,
            time_ms: total_time_ms as f64,
            memory_kb: max_memory_kb as i64,
            total_cases: total_cases_i32,
            passed_cases: passed_cases_count,
            compile_error: String::new(),
        },
    );

    SubmissionResult {
        submission_id: job.submission_id,
        verdict: final_verdict.to_string(),
        points: total_points,
        time_taken_ms: total_time_ms,
        memory_taken_kb: max_memory_kb,
        testcases: testcase_results,
        compile_error: None,
        judge_name: judge_name.to_string(),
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
                                        let (progress_tx, mut progress_rx) =
                                            mpsc::unbounded_channel::<BridgeMessage>();
                                        let jname = judge_name.clone();
                                        let job_handle = tokio::spawn(async move {
                                            handle_job_with_progress(job, Some(progress_tx), &jname)
                                                .await
                                        });
                                        let mut write_failed = false;
                                        while let Some(progress_msg) = progress_rx.recv().await {
                                            if let Ok(pkt) = encode_packet(&progress_msg)
                                                && let Err(e) = stream.write_all(&pkt).await
                                            {
                                                error!("Failed to send judge progress packet: {}", e);
                                                write_failed = true;
                                                break;
                                            }
                                        }
                                        if write_failed {
                                            job_handle.abort();
                                            break;
                                        }
                                        match job_handle.await {
                                            Ok(result) => {
                                                let res_msg = BridgeMessage::JobResult(result);
                                                if let Ok(pkt) = encode_packet(&res_msg)
                                                    && let Err(e) = stream.write_all(&pkt).await
                                                {
                                                    error!("Failed to send job result: {}", e);
                                                    break;
                                                }
                                            }
                                            Err(e) => {
                                                error!("Judge job task failed: {}", e);
                                                break;
                                            }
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

    #[test]
    fn compute_job_case_total_sums_batches_and_unbatched() {
        let cases = vec![
            TestCaseJob {
                id: 1,
                input_file: String::new(),
                output_file: String::new(),
                input_data: "1\n".into(),
                output_data: "1\n".into(),
                points: 20.0,
                case_type: "normal".into(),
                is_pretest: false,
                batch_number: 1,
                batch_points: 40.0,
                batch_short_circuit: false,
            },
            TestCaseJob {
                id: 2,
                input_file: String::new(),
                output_file: String::new(),
                input_data: "2\n".into(),
                output_data: "2\n".into(),
                points: 20.0,
                case_type: "normal".into(),
                is_pretest: false,
                batch_number: 1,
                batch_points: 40.0,
                batch_short_circuit: false,
            },
            TestCaseJob {
                id: 3,
                input_file: String::new(),
                output_file: String::new(),
                input_data: "3\n".into(),
                output_data: "3\n".into(),
                points: 60.0,
                case_type: "normal".into(),
                is_pretest: false,
                batch_number: 0,
                batch_points: 0.0,
                batch_short_circuit: false,
            },
        ];
        assert!((compute_job_case_total(&cases) - 100.0).abs() < 1e-9);
        assert!((compute_job_case_total(&[]) - 0.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn handle_job_with_progress_emits_ce_telemetry() {
        let job = SubmissionJob {
            submission_id: 99991,
            problem_code: "nonexistent-ce-probe".into(),
            language: "CPP14".into(),
            source_code: "int main( { return 0; }".into(),
            time_limit_ms: 1000,
            memory_limit_kb: 65536,
            checker: "standard".into(),
            checker_args: String::new(),
            custom_checker_file: String::new(),
            grader: "standard".into(),
            io_method: "standard".into(),
            io_input_file: String::new(),
            io_output_file: String::new(),
            output_limit_length: None,
            short_circuit: false,
            partial_points: true,
            use_problem_dir: false,
            testcases: vec![TestCaseJob {
                id: 1,
                input_file: String::new(),
                output_file: String::new(),
                input_data: "1 2\n".into(),
                output_data: "3\n".into(),
                points: 50.0,
                case_type: "normal".into(),
                is_pretest: false,
                batch_number: 0,
                batch_points: 0.0,
                batch_short_circuit: false,
            }],
        };

        let (tx, mut rx) = mpsc::unbounded_channel();
        let res = handle_job_with_progress(job, Some(tx), "test-judge").await;
        assert_eq!(res.verdict, "CE");
        assert!(res.compile_error.as_deref().is_some_and(|s| !s.is_empty()));

        let mut packets = Vec::new();
        while let Ok(pkt) = rx.try_recv() {
            packets.push(pkt);
        }
        assert!(matches!(
            packets.first(),
            Some(BridgeMessage::GradingBegin {
                submission_id: 99991,
                total_cases: 1,
                ..
            })
        ));
        assert!(packets.iter().any(|p| matches!(
            p,
            BridgeMessage::CompileMessage {
                submission_id: 99991,
                is_error: true,
                ..
            }
        )));
        assert!(matches!(
            packets.last(),
            Some(BridgeMessage::GradingEnd {
                submission_id: 99991,
                verdict,
                total_cases: 1,
                passed_cases: 0,
                ..
            }) if verdict == "CE"
        ));
    }

    fn make_echo_tc(id: i32, val: i32, points: f64, batch_number: i32, batch_points: f64) -> TestCaseJob {
        TestCaseJob {
            id,
            input_file: String::new(),
            output_file: String::new(),
            input_data: format!("{}\n", val),
            output_data: format!("{}\n", val),
            points,
            case_type: "normal".into(),
            is_pretest: false,
            batch_number,
            batch_points,
            batch_short_circuit: false,
        }
    }

    #[tokio::test]
    async fn handle_job_no_implicit_sc_grades_all_unbatched_cases() {
        let job = SubmissionJob {
            submission_id: 99992,
            problem_code: "no-sc-probe".into(),
            language: "CPP14".into(),
            source_code: "#include <iostream>\nint main(){int x; std::cin>>x; std::cout<<(x==1?-1:x)<<'\\n'; return 0;}\n".into(),
            time_limit_ms: 2000,
            memory_limit_kb: 65536,
            checker: "standard".into(),
            checker_args: String::new(),
            custom_checker_file: String::new(),
            grader: "standard".into(),
            io_method: "standard".into(),
            io_input_file: String::new(),
            io_output_file: String::new(),
            output_limit_length: None,
            short_circuit: false,
            partial_points: true,
            use_problem_dir: false,
            testcases: vec![
                make_echo_tc(1, 1, 25.0, 0, 0.0),
                make_echo_tc(2, 2, 25.0, 0, 0.0),
                make_echo_tc(3, 3, 50.0, 0, 0.0),
            ],
        };

        let res = handle_job_with_progress(job, None, "test-judge").await;
        assert_eq!(res.judge_name, "test-judge");
        assert_eq!(res.verdict, "WA");
        assert_eq!(res.testcases.len(), 3);
        assert!(res.testcases.iter().all(|tc| tc.verdict != "SC"));
        assert_eq!(res.testcases[0].verdict, "WA");
        assert_eq!(res.testcases[1].verdict, "AC");
        assert_eq!(res.testcases[2].verdict, "AC");
        assert!((res.points - 75.0).abs() < 1e-9);
        assert!(!res.testcases[0].checker_feedback.is_empty());
        assert_eq!(res.testcases[0].input_preview.trim(), "1");
        assert_eq!(res.testcases[0].expected_preview.trim(), "1");
        assert_eq!(res.testcases[0].output_preview.trim(), "-1");
    }

    #[tokio::test]
    async fn handle_job_no_sc_inside_batch_grades_all_cases_and_awards_zero_batch_points() {
        let job = SubmissionJob {
            submission_id: 99993,
            problem_code: "no-sc-batch-probe".into(),
            language: "CPP14".into(),
            source_code: "#include <iostream>\nint main(){int x; std::cin>>x; std::cout<<(x==1?-1:x)<<'\\n'; return 0;}\n".into(),
            time_limit_ms: 2000,
            memory_limit_kb: 65536,
            checker: "standard".into(),
            checker_args: String::new(),
            custom_checker_file: String::new(),
            grader: "standard".into(),
            io_method: "standard".into(),
            io_input_file: String::new(),
            io_output_file: String::new(),
            output_limit_length: None,
            short_circuit: false,
            partial_points: true,
            use_problem_dir: false,
            testcases: vec![
                make_echo_tc(1, 1, 0.0, 1, 40.0),
                make_echo_tc(2, 2, 0.0, 1, 40.0),
                make_echo_tc(3, 3, 0.0, 2, 60.0),
            ],
        };

        let res = handle_job_with_progress(job, None, "test-judge").await;
        assert_eq!(res.verdict, "WA");
        assert_eq!(res.testcases.len(), 3);
        assert!(res.testcases.iter().all(|tc| tc.verdict != "SC"));
        assert_eq!(res.testcases[0].verdict, "WA");
        assert_eq!(res.testcases[1].verdict, "AC");
        assert_eq!(res.testcases[1].points, 0.0);
        assert_eq!(res.testcases[2].verdict, "AC");
        assert!((res.points - 60.0).abs() < 1e-9);
    }

    #[tokio::test]
    async fn handle_job_explicit_short_circuit_stops_on_first_failure() {
        let job = SubmissionJob {
            submission_id: 99994,
            problem_code: "sc-enabled-probe".into(),
            language: "CPP14".into(),
            source_code: "#include <iostream>\nint main(){int x; std::cin>>x; std::cout<<(x==1?-1:x)<<'\\n'; return 0;}\n".into(),
            time_limit_ms: 2000,
            memory_limit_kb: 65536,
            checker: "standard".into(),
            checker_args: String::new(),
            custom_checker_file: String::new(),
            grader: "standard".into(),
            io_method: "standard".into(),
            io_input_file: String::new(),
            io_output_file: String::new(),
            output_limit_length: None,
            short_circuit: true,
            partial_points: true,
            use_problem_dir: false,
            testcases: vec![
                make_echo_tc(1, 1, 50.0, 0, 0.0),
                make_echo_tc(2, 2, 50.0, 0, 0.0),
            ],
        };

        let res = handle_job_with_progress(job, None, "test-judge").await;
        assert_eq!(res.verdict, "WA");
        assert_eq!(res.testcases.len(), 2);
        assert_eq!(res.testcases[0].verdict, "WA");
        assert_eq!(res.testcases[1].verdict, "SC");
        assert_eq!(res.points, 0.0);
    }
}
