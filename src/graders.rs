//! Output verification checkers (`standard`, `identical`, `floats*`, and
//! compiled custom C++/Pascal Testlib/Themis checkers) for the TYYOJ judge.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use tyyoj_shared::safety::sanitize_relative_path;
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
fn check_floats(user_output: &str, expected_output: &str, mode: &str, eps: f64) -> Verdict {
    let user_tokens: Vec<&str> = user_output.split_whitespace().collect();
    let expected_tokens: Vec<&str> = expected_output.split_whitespace().collect();
    if user_tokens.len() != expected_tokens.len() {
        return Verdict::WA;
    }

    for (u_str, e_str) in user_tokens.iter().zip(expected_tokens.iter()) {
        if let (Ok(u), Ok(e)) = (u_str.parse::<f64>(), e_str.parse::<f64>()) {
            if !u.is_finite() || !e.is_finite() {
                return Verdict::WA;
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
                return Verdict::WA;
            }
        } else if u_str != e_str {
            return Verdict::WA;
        }
    }

    Verdict::AC
}

/// Compiles a problem-supplied custom checker source file (C++ or Free Pascal)
/// once per submission job after validating its relative path against traversal.
///
/// # Arguments
/// * `problem_dir` - Root directory for the problem's test data and headers (e.g., `testlib.h`).
/// * `checker_rel` - Relative path to the checker source file under `problem_dir`.
/// * `work_dir` - Temporary submission workspace where `tyyoj_checker.bin` is placed.
///
/// # Returns
/// `Ok(Some(path))` if compiled successfully, or `Ok(None)` when no valid checker file exists.
///
/// # Errors
/// Returns compiler stderr if invoking `g++` or `fpc` fails.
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
    let lower = clean_rel.to_ascii_lowercase();

    let output = if lower.ends_with(".pas") || lower.ends_with(".pp") {
        Command::new("fpc")
            .arg("-O2")
            .arg("-XS")
            .arg(&src_path)
            .arg(format!("-o{}", bin_path.to_string_lossy()))
            .output()
            .map_err(|e| format!("Failed invoking fpc for checker: {}", e))?
    } else {
        Command::new("g++")
            .arg("-O2")
            .arg("-std=c++17")
            .arg(format!("-I{}", problem_dir.to_string_lossy()))
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .map_err(|e| format!("Failed invoking g++ for checker: {}", e))?
    };

    if output.status.success() && bin_path.exists() {
        Ok(Some(bin_path))
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("Custom checker compilation failed: {}", stderr))
    }
}

/// Evaluates a contestant's output against expected data using the configured
/// checker mode (`standard`, `identical`, `floats*`, or custom binary).
pub fn check_output(
    checker: &str,
    checker_args: &str,
    compiled_checker: Option<&Path>,
    input_data: &str,
    user_output: &str,
    expected_output: &str,
    work_dir: &Path,
) -> Verdict {
    match checker {
        "identical" => {
            let norm_u = user_output.replace("\r\n", "\n");
            let norm_e = expected_output.replace("\r\n", "\n");
            if norm_u.trim_end_matches('\n') == norm_e.trim_end_matches('\n') {
                Verdict::AC
            } else {
                Verdict::WA
            }
        }
        "floats" | "floatsabs" | "floatsrel" => {
            let eps = parse_float_tolerance(checker_args);
            check_floats(user_output, expected_output, checker, eps)
        }
        "bridged" | "themis" => {
            if let Some(bin) = compiled_checker {
                let inf = work_dir.join("_chk_in.txt");
                let ouf = work_dir.join("_chk_out.txt");
                let ans = work_dir.join("_chk_ans.txt");
                if fs::write(&inf, input_data.as_bytes()).is_err()
                    || fs::write(&ouf, user_output.as_bytes()).is_err()
                    || fs::write(&ans, expected_output.as_bytes()).is_err()
                {
                    return Verdict::IE;
                }
                let res = Command::new(bin).args([&inf, &ouf, &ans]).output();
                let _ = fs::remove_file(&inf);
                let _ = fs::remove_file(&ouf);
                let _ = fs::remove_file(&ans);
                match res {
                    Ok(o) => match o.status.code() {
                        Some(0) => Verdict::AC,
                        Some(3) => Verdict::IE,
                        _ => Verdict::WA,
                    },
                    Err(_) => Verdict::IE,
                }
            } else {
                check_standard(user_output, expected_output)
            }
        }
        _ => check_standard(user_output, expected_output),
    }
}

/// Compares outputs token-by-token, ignoring trailing spaces and blank lines.
pub fn check_standard(user_output: &str, expected_output: &str) -> Verdict {
    let clean_user: Vec<&str> = user_output.split_whitespace().collect();
    let clean_expected: Vec<&str> = expected_output.split_whitespace().collect();

    if clean_user == clean_expected {
        Verdict::AC
    } else {
        Verdict::WA
    }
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
        assert_eq!(check_floats("3.1415926", "3.141593", "floats", 1e-5), Verdict::AC);
        assert_eq!(check_floats("3.14", "3.15", "floatsabs", 1e-3), Verdict::WA);
    }
}
