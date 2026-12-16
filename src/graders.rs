//! Output verification checkers (`standard`, `identical`, `floats*`, and
//! compiled custom C++/Pascal Testlib/Themis checkers) for the TYYOJ judge.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tyyoj_shared::safety::{sanitize_relative_path, truncate_utf8_preview};
use tyyoj_shared::verdict::Verdict;

/// Extracts a positive floating-point epsilon tolerance from `checker_args`
/// (defaulting to `1e-6`).
fn parse_float_tolerance(args: &str) -> f64 {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return 1e-6;
    }
    if let Ok(v) = trimmed.parse::<f64>() {
        if v > 0.0 && v < 1.0 {
            return v;
        }
        if (1.0..=15.0).contains(&v) && v.fract() == 0.0 {
            return 10f64.powi(-(v as i32));
        }
    }
    for token in trimmed.split(|c: char| c.is_whitespace() || c == '=' || c == ',') {
        if let Ok(v) = token.parse::<f64>()
            && v > 0.0
            && v < 1.0
        {
            return v;
        }
    }
    1e-6
}

/// Token-wise floating-point comparator supporting absolute, relative, and hybrid tolerances.
fn check_floats(
    user_output: &str,
    expected_output: &str,
    mode: &str,
    eps: f64,
) -> (Verdict, String) {
    let user_tokens: Vec<&str> = user_output.split_whitespace().collect();
    let expected_tokens: Vec<&str> = expected_output.split_whitespace().collect();
    if user_tokens.len() != expected_tokens.len() {
        return (
            Verdict::WA,
            truncate_utf8_preview(
                &format!(
                    "Wrong answer: expected {} token(s), found {}",
                    expected_tokens.len(),
                    user_tokens.len()
                ),
                512,
            ),
        );
    }

    for (idx, (u_str, e_str)) in user_tokens.iter().zip(expected_tokens.iter()).enumerate() {
        if let (Ok(u), Ok(e)) = (u_str.parse::<f64>(), e_str.parse::<f64>()) {
            if !u.is_finite() || !e.is_finite() {
                return (
                    Verdict::WA,
                    truncate_utf8_preview(
                        &format!("Non-finite floating-point value at token #{}", idx + 1),
                        512,
                    ),
                );
            }
            let diff = (u - e).abs();
            let ok = match mode {
                "floatsabs" => diff <= eps,
                "floatsrel" => {
                    if e.abs() == 0.0 {
                        diff <= eps
                    } else {
                        diff / e.abs() <= eps
                    }
                }
                _ => diff <= eps * e.abs().max(1.0),
            };
            if !ok {
                return (
                    Verdict::WA,
                    truncate_utf8_preview(
                        &format!(
                            "Float mismatch at token #{}: expected {}, got {} (tol {:.2e})",
                            idx + 1,
                            e_str,
                            u_str,
                            eps
                        ),
                        512,
                    ),
                );
            }
        } else if u_str != e_str {
            return (
                Verdict::WA,
                truncate_utf8_preview(
                    &format!(
                        "Token #{} mismatch: expected '{}', got '{}'",
                        idx + 1,
                        e_str,
                        u_str
                    ),
                    512,
                ),
            );
        }
    }

    (Verdict::AC, String::new())
}

/// Result of checking a single testcase output including optional fractional score (`[0.0, 1.0]`).
#[derive(Debug, Clone, PartialEq)]
pub struct CheckOutcome {
    /// Final verdict (`AC`, `PA`, `WA`, `IE`).
    pub verdict: Verdict,
    /// Fraction of testcase points awarded (`1.0` for `AC`, `0.0..1.0` for `PA`, `0.0` otherwise).
    pub score_ratio: f64,
    /// Checker diagnostic message (stderr/stdout excerpt, truncated to 512 chars).
    pub feedback: String,
}

/// Parses the partial score ratio `[0.0, 1.0]` emitted by a `testlib.h` `quitp` invocation
/// (exit code `7`, e.g. `points 0.5 ...` or `points 0.5 ... -> 0.5000%`).
pub fn parse_testlib_quitp_ratio(checker_args: &str, msg: &str) -> Option<f64> {
    let mut tokens = msg.split_whitespace();
    let first = tokens.next()?;
    let raw_tok = if first.eq_ignore_ascii_case("points") {
        tokens.next()?
    } else {
        first
    };
    let cleaned = raw_tok.trim_matches(|c: char| matches!(c, ',' | '%' | ';' | ':'));
    let raw_val = cleaned.parse::<f64>().ok()?;
    if !raw_val.is_finite() || raw_val < 0.0 {
        return None;
    }

    let args_lower = checker_args.to_ascii_lowercase();
    let uses_percent_scale = args_lower.contains("percent") || msg.contains('%') || raw_val > 1.0;
    let ratio = if uses_percent_scale {
        raw_val / 100.0
    } else {
        raw_val
    };
    Some(ratio.clamp(0.0, 1.0))
}

/// Compiles a problem-supplied custom checker source file (C++ or Free Pascal)
/// once per submission job after validating its relative path against traversal.
///
/// Reuses precompiled `checker_bin` inside `problem_dir` when present and up-to-date
/// relative to the source file; otherwise compiles using bundled `testlib.h` support.
///
/// # Arguments
/// * `problem_dir` - Root directory for the problem's test data and headers (e.g., `testlib.h`).
/// * `checker_rel` - Relative path to the checker source file under `problem_dir`.
/// * `work_dir` - Temporary submission workspace where `tyyoj_checker.bin` is placed.
///
/// # Returns
/// `Ok(Some(path))` if ready, or `Ok(None)` when the configured checker file does not exist.
///
/// # Errors
/// Returns compiler stderr if invoking `g++`, `gcc`, or `fpc` fails.
pub fn compile_custom_checker(
    problem_dir: &Path,
    checker_rel: &str,
    work_dir: &Path,
) -> Result<Option<PathBuf>, String> {
    let clean_rel = match sanitize_relative_path(checker_rel.trim()) {
        Ok(rel) if !rel.is_empty() => rel,
        _ => return Ok(None),
    };
    let src_path = problem_dir.join(&clean_rel);
    if !src_path.exists() {
        return Ok(None);
    }

    let bin_path = work_dir.join("tyyoj_checker.bin");
    let precompiled = problem_dir.join("checker_bin");
    if precompiled.is_file() {
        let pre_mtime = precompiled.metadata().and_then(|m| m.modified()).ok();
        let src_mtime = src_path.metadata().and_then(|m| m.modified()).ok();
        let fresh = matches!((pre_mtime, src_mtime), (Some(p), Some(s)) if p >= s);
        if fresh && fs::copy(&precompiled, &bin_path).is_ok() {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755));
            }
            return Ok(Some(bin_path));
        }
    }

    crate::executors::compile_checker_file(&src_path, &bin_path, Some(problem_dir), work_dir, 20)
        .map(|out| {
            tracing::info!(
                checker = %clean_rel,
                compile_time_ms = out.compile_time_ms,
                "Compiled custom checker on judge"
            );
            Some(bin_path)
        })
        .map_err(|err| {
            format!(
                "Custom checker compilation failed ({} ms): {}",
                err.compile_time_ms, err.compiler_output
            )
        })
}

/// Evaluates a contestant's output against expected data using the configured
/// checker mode (`standard`, `identical`, `floats*`, or custom binary), returning
/// the verdict, partial score ratio `[0.0, 1.0]`, and truncated diagnostic message.
pub fn check_output_with_score(
    checker: &str,
    checker_args: &str,
    compiled_checker: Option<&Path>,
    input_data: &str,
    user_output: &str,
    expected_output: &str,
    work_dir: &Path,
) -> CheckOutcome {
    let checker_norm = checker.trim().to_ascii_lowercase();
    match checker_norm.as_str() {
        "identical" => {
            let norm_u = user_output.replace("\r\n", "\n");
            let norm_e = expected_output.replace("\r\n", "\n");
            if norm_u.trim_end_matches('\n') == norm_e.trim_end_matches('\n') {
                CheckOutcome {
                    verdict: Verdict::AC,
                    score_ratio: 1.0,
                    feedback: String::new(),
                }
            } else {
                CheckOutcome {
                    verdict: Verdict::WA,
                    score_ratio: 0.0,
                    feedback: "Output mismatch under strict identical byte comparison".to_string(),
                }
            }
        }
        "floats" | "floatsabs" | "floatsrel" => {
            let eps = parse_float_tolerance(checker_args);
            let (verdict, feedback) =
                check_floats(user_output, expected_output, &checker_norm, eps);
            CheckOutcome {
                verdict,
                score_ratio: if verdict == Verdict::AC { 1.0 } else { 0.0 },
                feedback,
            }
        }
        "custom" | "bridged" | "themis" => {
            let Some(bin) = compiled_checker else {
                // Never silently downgrade a configured custom checker to standard diff.
                return CheckOutcome {
                    verdict: Verdict::IE,
                    score_ratio: 0.0,
                    feedback: "Custom checker binary is missing or uncompiled".to_string(),
                };
            };
            let inf = work_dir.join("_chk_in.txt");
            let ouf = work_dir.join("_chk_out.txt");
            let ans = work_dir.join("_chk_ans.txt");
            if fs::write(&inf, input_data.as_bytes()).is_err()
                || fs::write(&ouf, user_output.as_bytes()).is_err()
                || fs::write(&ans, expected_output.as_bytes()).is_err()
            {
                return CheckOutcome {
                    verdict: Verdict::IE,
                    score_ratio: 0.0,
                    feedback: "Failed staging checker files".to_string(),
                };
            }
            let res = Command::new(bin).args([&inf, &ouf, &ans]).output();
            let _ = fs::remove_file(&inf);
            let _ = fs::remove_file(&ouf);
            let _ = fs::remove_file(&ans);
            match res {
                Ok(o) => {
                    let stderr_txt = String::from_utf8_lossy(&o.stderr).trim().to_string();
                    let stdout_txt = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    let msg = if !stderr_txt.is_empty() {
                        stderr_txt
                    } else {
                        stdout_txt
                    };
                    let fb = truncate_utf8_preview(&msg, 512);
                    match o.status.code() {
                        Some(0) => CheckOutcome {
                            verdict: Verdict::AC,
                            score_ratio: 1.0,
                            feedback: fb,
                        },
                        Some(1) => CheckOutcome {
                            verdict: Verdict::WA,
                            score_ratio: 0.0,
                            feedback: fb,
                        },
                        Some(2) | Some(4) => CheckOutcome {
                            verdict: Verdict::WA,
                            score_ratio: 0.0,
                            feedback: if fb.is_empty() {
                                "Wrong output format (Presentation Error)".to_string()
                            } else {
                                fb
                            },
                        },
                        Some(3) => CheckOutcome {
                            verdict: Verdict::IE,
                            score_ratio: 0.0,
                            feedback: if fb.is_empty() {
                                "Custom checker failed internally (_fail)".to_string()
                            } else {
                                fb
                            },
                        },
                        Some(7) => match parse_testlib_quitp_ratio(checker_args, &msg) {
                            Some(ratio) if ratio >= 1.0 - 1e-9 => CheckOutcome {
                                verdict: Verdict::AC,
                                score_ratio: 1.0,
                                feedback: fb,
                            },
                            Some(ratio) if ratio <= 1e-9 => CheckOutcome {
                                verdict: Verdict::WA,
                                score_ratio: 0.0,
                                feedback: fb,
                            },
                            Some(ratio) => CheckOutcome {
                                verdict: Verdict::PA,
                                score_ratio: ratio,
                                feedback: fb,
                            },
                            None => CheckOutcome {
                                verdict: Verdict::IE,
                                score_ratio: 0.0,
                                feedback: format!("Unparseable testlib quitp score output: {}", fb),
                            },
                        },
                        Some(code) if code >= 16 => {
                            let ratio = parse_testlib_quitp_ratio(checker_args, &msg)
                                .unwrap_or_else(|| ((code - 16) as f64 / 200.0).clamp(0.0, 1.0));
                            let verdict = if ratio >= 1.0 - 1e-9 {
                                Verdict::AC
                            } else if ratio <= 1e-9 {
                                Verdict::WA
                            } else {
                                Verdict::PA
                            };
                            CheckOutcome {
                                verdict,
                                score_ratio: ratio,
                                feedback: fb,
                            }
                        }
                        _ => CheckOutcome {
                            verdict: Verdict::WA,
                            score_ratio: 0.0,
                            feedback: fb,
                        },
                    }
                }
                Err(e) => CheckOutcome {
                    verdict: Verdict::IE,
                    score_ratio: 0.0,
                    feedback: truncate_utf8_preview(
                        &format!("Checker invocation failed: {}", e),
                        512,
                    ),
                },
            }
        }
        _ => {
            if compiled_checker.is_some() {
                return check_output_with_score(
                    "custom",
                    checker_args,
                    compiled_checker,
                    input_data,
                    user_output,
                    expected_output,
                    work_dir,
                );
            }
            let (verdict, feedback) = check_standard_detailed(user_output, expected_output);
            CheckOutcome {
                verdict,
                score_ratio: if verdict == Verdict::AC { 1.0 } else { 0.0 },
                feedback,
            }
        }
    }
}

/// Evaluates a contestant's output against expected data using the configured
/// checker mode (`standard`, `identical`, `floats*`, or custom binary), returning
/// both the verdict and a truncated diagnostic message.
pub fn check_output_detailed(
    checker: &str,
    checker_args: &str,
    compiled_checker: Option<&Path>,
    input_data: &str,
    user_output: &str,
    expected_output: &str,
    work_dir: &Path,
) -> (Verdict, String) {
    let out = check_output_with_score(
        checker,
        checker_args,
        compiled_checker,
        input_data,
        user_output,
        expected_output,
        work_dir,
    );
    (out.verdict, out.feedback)
}

/// Evaluates a contestant's output against expected data using the configured
/// checker mode (`standard`, `identical`, `floats*`, or custom binary).
#[allow(dead_code)]
pub fn check_output(
    checker: &str,
    checker_args: &str,
    compiled_checker: Option<&Path>,
    input_data: &str,
    user_output: &str,
    expected_output: &str,
    work_dir: &Path,
) -> Verdict {
    check_output_detailed(
        checker,
        checker_args,
        compiled_checker,
        input_data,
        user_output,
        expected_output,
        work_dir,
    )
    .0
}

fn check_standard_detailed(user_output: &str, expected_output: &str) -> (Verdict, String) {
    let clean_user: Vec<&str> = user_output.split_whitespace().collect();
    let clean_expected: Vec<&str> = expected_output.split_whitespace().collect();

    if clean_user == clean_expected {
        return (Verdict::AC, String::new());
    }
    if clean_user.len() != clean_expected.len() {
        return (
            Verdict::WA,
            truncate_utf8_preview(
                &format!(
                    "Expected {} token(s), found {}",
                    clean_expected.len(),
                    clean_user.len()
                ),
                512,
            ),
        );
    }
    for (idx, (u, e)) in clean_user.iter().zip(clean_expected.iter()).enumerate() {
        if u != e {
            return (
                Verdict::WA,
                truncate_utf8_preview(
                    &format!(
                        "Token #{} mismatch: expected '{}', found '{}'",
                        idx + 1,
                        e,
                        u
                    ),
                    512,
                ),
            );
        }
    }
    (Verdict::WA, "Output mismatch".to_string())
}

/// Compares outputs token-by-token, ignoring trailing spaces and blank lines.
#[allow(dead_code)]
pub fn check_standard(user_output: &str, expected_output: &str) -> Verdict {
    check_standard_detailed(user_output, expected_output).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_standard_checker() {
        assert_eq!(check_standard("42", "42"), Verdict::AC);
        assert_eq!(check_standard("42\n", "42"), Verdict::AC);
        assert_eq!(check_standard("  42  \n  ", "42"), Verdict::AC);
        assert_eq!(check_standard("43", "42"), Verdict::WA);
    }

    #[test]
    fn test_float_checkers() {
        assert_eq!(
            check_floats("3.1415926", "3.141593", "floats", 1e-5).0,
            Verdict::AC
        );
        assert_eq!(
            check_floats("3.14", "3.15", "floatsabs", 1e-3).0,
            Verdict::WA
        );
    }

    #[test]
    fn test_custom_checker_never_falls_back_when_missing() {
        let tmp = std::env::temp_dir().join("tyyoj_chk_missing_test");
        let _ = fs::create_dir_all(&tmp);
        let outcome = check_output_with_score("bridged", "", None, "1", "1", "1", &tmp);
        assert_eq!(outcome.verdict, Verdict::IE);
        assert_eq!(outcome.score_ratio, 0.0);
        let outcome2 = check_output_with_score("custom", "", None, "1", "1", "1", &tmp);
        assert_eq!(outcome2.verdict, Verdict::IE);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_parse_quitp_ratio_modes() {
        assert!(
            (parse_testlib_quitp_ratio("", "points 0.5 Half credit").unwrap() - 0.5).abs() < 1e-9
        );
        assert!(
            (parse_testlib_quitp_ratio("", "points 0.5 Matched x -> 0.5000%").unwrap() - 0.005)
                .abs()
                < 1e-9
        );
        assert!(
            (parse_testlib_quitp_ratio("", "points 50 Matched -> 50.0000%").unwrap() - 0.5).abs()
                < 1e-9
        );
        assert!(
            (parse_testlib_quitp_ratio("percent", "points 25 ok").unwrap() - 0.25).abs() < 1e-9
        );
    }

    #[test]
    fn test_real_testlib_cpp_checker_compile_and_quitp_execution() {
        let tmp = std::env::temp_dir().join("tyyoj_real_testlib_chk_test");
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("create temp testlib dir");

        let chk_src = r#"
#include "testlib.h"
int main(int argc, char* argv[]) {
    registerTestlibCmd(argc, argv);
    int a = ouf.readInt();
    int b = ans.readInt();
    if (a == b) quitf(_ok, "Exact match");
    if (a == 42) quitp(0.5, "Half percent -> 0.5000%%");
    quitf(_wa, "Mismatch");
}
"#;
        fs::write(tmp.join("check.cpp"), chk_src).expect("write checker source");
        let bin = compile_custom_checker(&tmp, "check.cpp", &tmp)
            .expect("compile testlib checker")
            .expect("binary path");

        let ac = check_output_with_score("bridged", "", Some(&bin), "0\n", "10\n", "10\n", &tmp);
        assert_eq!(ac.verdict, Verdict::AC);
        assert!((ac.score_ratio - 1.0).abs() < 1e-9);

        let pa = check_output_with_score("bridged", "", Some(&bin), "0\n", "42\n", "10\n", &tmp);
        assert_eq!(pa.verdict, Verdict::PA);
        assert!(
            (pa.score_ratio - 0.005).abs() < 1e-9,
            "feedback: {}",
            pa.feedback
        );

        let wa = check_output_with_score("bridged", "", Some(&bin), "0\n", "99\n", "10\n", &tmp);
        assert_eq!(wa.verdict, Verdict::WA);
        assert_eq!(wa.score_ratio, 0.0);

        let _ = fs::remove_dir_all(&tmp);
    }
}
