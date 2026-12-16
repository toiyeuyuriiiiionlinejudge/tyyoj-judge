//! Language compilation and runtime invocation builders for the TYYOJ judge
//! daemon (`CPP14`/`20`/`23`, `C11`, `PAS`/`PP`, `PY3`, `JAVA21`).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Compiled binary or interpreter command ready for sandbox execution.
pub struct CompiledArtifact {
    /// Path or binary name executed inside [`Self::work_dir`].
    pub executable: String,
    /// Fixed positional arguments passed before execution.
    pub args: Vec<String>,
    /// Isolated temporary directory holding source, binaries, and File I/O files.
    pub work_dir: PathBuf,
    /// `true` for VM/interpreted languages requiring an extra RSS/address-space cushion.
    pub is_interpreted: bool,
}

/// Distinguishes user syntax/compile failures (`CompileError` -> `CE`) from
/// host/toolchain failures (`InternalError` -> `IE`).
#[derive(Debug, Clone)]
pub enum CompileFailure {
    CompileError(String),
    InternalError(String),
}

/// Detects whether Java source declares `Main` or falls back to `Solution`.
fn detect_java_class_name(source_code: &str) -> &'static str {
    for line in source_code.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('*') {
            continue;
        }
        if trimmed.contains("public class Main")
            || trimmed.starts_with("class Main")
            || trimmed.contains(" class Main ")
            || trimmed.contains(" class Main{")
        {
            return "Main";
        }
    }
    "Solution"
}

/// Compiles Free Pascal sources (`.pas` or `.pp`) with uniform TYYOJ judge flags.
fn compile_fpc(
    src_filename: &str,
    source_code: &str,
    work_dir: &Path,
) -> Result<CompiledArtifact, CompileFailure> {
    let src_file = work_dir.join(src_filename);
    let out_file = work_dir.join("solution.bin");
    fs::write(&src_file, source_code).map_err(|e| CompileFailure::InternalError(e.to_string()))?;

    let output = Command::new("fpc")
        .arg("-O2")
        .arg("-XS")
        .arg("-Sg")
        .arg("-Cs66060288")
        .arg(&src_file)
        .arg(format!("-o{}", out_file.to_string_lossy()))
        .output()
        .map_err(|e| CompileFailure::InternalError(format!("fpc execution error: {}", e)))?;

    if output.status.success() && out_file.exists() {
        Ok(CompiledArtifact {
            executable: out_file.to_string_lossy().to_string(),
            args: Vec::new(),
            work_dir: work_dir.to_path_buf(),
            is_interpreted: false,
        })
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).to_string();
        Err(CompileFailure::CompileError(
            format!("{}\n{}", stdout, stderr).trim().to_string(),
        ))
    }
}

/// Compiles source code and classifies toolchain/OS errors separately from syntax `CE`.
pub fn compile_source_detailed(
    language: &str,
    source_code: &str,
    work_dir: &Path,
    memory_limit_kb: u64,
) -> Result<CompiledArtifact, CompileFailure> {
    let lang = language.to_uppercase();
    match lang.as_str() {
        // 1. CPP (C++14/17/20/23)
        "CPP14" | "CPP17" | "CPP" | "CPP20" | "CPP23" | "C++" => {
            let src_file = work_dir.join("solution.cpp");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code)
                .map_err(|e| CompileFailure::InternalError(e.to_string()))?;

            let mut cmd = Command::new("g++");
            if lang == "CPP14" || lang == "CPP" || lang == "C++" {
                cmd.arg("-std=c++14");
            } else if lang == "CPP17" {
                cmd.arg("-std=c++17");
            } else if lang == "CPP20" {
                cmd.arg("-std=c++20");
            } else {
                cmd.arg("-std=c++23");
            }

            cmd.arg("-pipe")
                .arg("-O2")
                .arg("-s")
                .arg("-static")
                .arg("-lm")
                .arg(&src_file)
                .arg("-o")
                .arg(&out_file);

            let output = cmd.output().map_err(|e| {
                CompileFailure::InternalError(format!("g++ execution error: {}", e))
            })?;

            if output.status.success() {
                Ok(CompiledArtifact {
                    executable: out_file.to_string_lossy().to_string(),
                    args: Vec::new(),
                    work_dir: work_dir.to_path_buf(),
                    is_interpreted: false,
                })
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                Err(CompileFailure::CompileError(if stderr.is_empty() {
                    "Compilation failed".into()
                } else {
                    stderr
                }))
            }
        }

        // 2. C11 (C11)
        "C11" | "C" => {
            let src_file = work_dir.join("solution.c");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code)
                .map_err(|e| CompileFailure::InternalError(e.to_string()))?;

            let output = Command::new("gcc")
                .arg("-std=c11")
                .arg("-pipe")
                .arg("-O2")
                .arg("-s")
                .arg("-static")
                .arg("-lm")
                .arg(&src_file)
                .arg("-o")
                .arg(&out_file)
                .output()
                .map_err(|e| {
                    CompileFailure::InternalError(format!("gcc execution error: {}", e))
                })?;

            if output.status.success() {
                Ok(CompiledArtifact {
                    executable: out_file.to_string_lossy().to_string(),
                    args: Vec::new(),
                    work_dir: work_dir.to_path_buf(),
                    is_interpreted: false,
                })
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                Err(CompileFailure::CompileError(if stderr.is_empty() {
                    "Compilation failed".into()
                } else {
                    stderr
                }))
            }
        }

        // 3 & 4. Free Pascal (.pas / .pp)
        "PAS" | "PASCAL" => compile_fpc("solution.pas", source_code, work_dir),
        "PP" => compile_fpc("solution.pp", source_code, work_dir),

        // 5. PY3 (Python 3)
        "PY3" | "PYTHON" | "PY" | "PYTHON3" | "PYPY3" => {
            let src_file = work_dir.join("solution.py");
            fs::write(&src_file, source_code)
                .map_err(|e| CompileFailure::InternalError(e.to_string()))?;

            let check_output = Command::new("python3")
                .arg("-B")
                .arg("-m")
                .arg("py_compile")
                .arg(&src_file)
                .output()
                .map_err(|e| {
                    CompileFailure::InternalError(format!("python3 py_compile error: {}", e))
                })?;

            if !check_output.status.success() {
                let stderr = String::from_utf8_lossy(&check_output.stderr).to_string();
                return Err(CompileFailure::CompileError(format!(
                    "Python Syntax Error:\n{}",
                    stderr
                )));
            }

            Ok(CompiledArtifact {
                executable: "python3".to_string(),
                args: vec!["-B".to_string(), src_file.to_string_lossy().to_string()],
                work_dir: work_dir.to_path_buf(),
                is_interpreted: true,
            })
        }

        // 6. JAVA (Java 21)
        "JAVA" | "JAVA21" => {
            let main_class = detect_java_class_name(source_code);
            let src_file = work_dir.join(format!("{}.java", main_class));
            fs::write(&src_file, source_code)
                .map_err(|e| CompileFailure::InternalError(e.to_string()))?;

            let compile_output = Command::new("javac")
                .arg("-encoding")
                .arg("UTF-8")
                .arg(&src_file)
                .output()
                .map_err(|e| {
                    CompileFailure::InternalError(format!("javac execution error: {}", e))
                })?;

            if !compile_output.status.success() {
                let stderr = String::from_utf8_lossy(&compile_output.stderr).to_string();
                return Err(CompileFailure::CompileError(format!(
                    "Java Compilation Error:\n{}",
                    stderr
                )));
            }

            let max_heap_mb = (memory_limit_kb / 1024).max(64);
            Ok(CompiledArtifact {
                executable: "java".to_string(),
                args: vec![
                    format!("-Xmx{}m", max_heap_mb),
                    "-Xss64m".to_string(),
                    "-cp".to_string(),
                    work_dir.to_string_lossy().to_string(),
                    main_class.to_string(),
                ],
                work_dir: work_dir.to_path_buf(),
                is_interpreted: true,
            })
        }

        _ => Err(CompileFailure::InternalError(format!(
            "Unsupported language: {}",
            language
        ))),
    }
}

/// Ensures an include directory containing `testlib.h` exists locally when running outside
/// container images that pre-bake `/usr/local/include/testlib.h`.
pub fn ensure_testlib_include_dir(work_dir: &Path) -> PathBuf {
    let sys_header = Path::new("/usr/local/include/testlib.h");
    if sys_header.is_file() {
        return PathBuf::from("/usr/local/include");
    }
    let inc_dir = work_dir.join("_include");
    let _ = fs::create_dir_all(&inc_dir);
    let target = inc_dir.join("testlib.h");
    if !target.is_file() {
        let _ = fs::write(&target, tyyoj_shared::BUNDLED_TESTLIB_H);
    }
    inc_dir
}

/// Outcome returned after compiling a custom C++/C/Pascal checker binary.
#[derive(Debug, Clone)]
pub struct CheckerCompileOutput {
    /// Elapsed compilation duration in milliseconds.
    pub compile_time_ms: u64,
    /// Compiler stderr/stdout diagnostic output.
    pub compiler_output: String,
}

/// Compiles `src_path` into `bin_path` (supporting `.cpp`/`.cc`/`.cxx`, `.c`, `.pas`/`.pp`),
/// attaching bundled `testlib.h` include paths and enforcing a strict `timeout_secs` deadline.
pub fn compile_checker_file(
    src_path: &Path,
    bin_path: &Path,
    extra_include_dir: Option<&Path>,
    work_dir: &Path,
    timeout_secs: u64,
) -> Result<CheckerCompileOutput, CheckerCompileOutput> {
    let start = std::time::Instant::now();
    let lower = src_path
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let fallback_inc = ensure_testlib_include_dir(work_dir);

    let out_log = work_dir.join("_checker_stdout.log");
    let err_log = work_dir.join("_checker_stderr.log");
    let out_file = fs::File::create(&out_log).map_err(|e| CheckerCompileOutput {
        compile_time_ms: start.elapsed().as_millis() as u64,
        compiler_output: format!("Failed creating compiler log: {}", e),
    })?;
    let err_file = fs::File::create(&err_log).map_err(|e| CheckerCompileOutput {
        compile_time_ms: start.elapsed().as_millis() as u64,
        compiler_output: format!("Failed creating compiler error log: {}", e),
    })?;

    let mut cmd = if lower.ends_with(".pas") || lower.ends_with(".pp") {
        let mut c = Command::new("fpc");
        c.arg("-O2")
            .arg("-XS")
            .arg(src_path)
            .arg(format!("-o{}", bin_path.to_string_lossy()));
        c
    } else if lower.ends_with(".c") {
        let mut c = Command::new("gcc");
        c.arg("-O2");
        if let Some(inc) = extra_include_dir {
            c.arg("-I").arg(inc);
        }
        c.arg("-I")
            .arg(&fallback_inc)
            .arg(src_path)
            .arg("-o")
            .arg(bin_path);
        c
    } else {
        let mut c = Command::new("g++");
        c.arg("-O2").arg("-std=c++17");
        if let Some(inc) = extra_include_dir {
            c.arg("-I").arg(inc);
        }
        c.arg("-I")
            .arg(&fallback_inc)
            .arg(src_path)
            .arg("-o")
            .arg(bin_path);
        c
    };

    cmd.stdout(std::process::Stdio::from(out_file))
        .stderr(std::process::Stdio::from(err_file));

    let mut child = cmd.spawn().map_err(|e| CheckerCompileOutput {
        compile_time_ms: start.elapsed().as_millis() as u64,
        compiler_output: format!("Failed invoking compiler: {}", e),
    })?;

    let deadline = std::time::Duration::from_secs(timeout_secs.max(1));
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) => {
                if start.elapsed() >= deadline {
                    timed_out = true;
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };

    let stderr_txt = fs::read_to_string(&err_log).unwrap_or_default();
    let stdout_txt = fs::read_to_string(&out_log).unwrap_or_default();
    let _ = fs::remove_file(&out_log);
    let _ = fs::remove_file(&err_log);
    let combined = match (stderr_txt.trim(), stdout_txt.trim()) {
        ("", "") => String::new(),
        (e, "") => e.to_string(),
        ("", o) => o.to_string(),
        (e, o) => format!("{}\n{}", e, o),
    };
    let elapsed_ms = start.elapsed().as_millis() as u64;

    if timed_out {
        return Err(CheckerCompileOutput {
            compile_time_ms: elapsed_ms,
            compiler_output: format!(
                "Checker compilation timed out after {}s.\n{}",
                timeout_secs, combined
            ),
        });
    }

    if let Some(st) = status
        && st.success()
        && bin_path.exists()
    {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(bin_path, fs::Permissions::from_mode(0o755));
        }
        Ok(CheckerCompileOutput {
            compile_time_ms: elapsed_ms,
            compiler_output: combined,
        })
    } else {
        Err(CheckerCompileOutput {
            compile_time_ms: elapsed_ms,
            compiler_output: if combined.is_empty() {
                "Checker compilation failed with non-zero exit status.".to_string()
            } else {
                combined
            },
        })
    }
}
