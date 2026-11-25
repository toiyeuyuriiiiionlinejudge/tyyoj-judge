use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct CompiledArtifact {
    pub executable: String,
    pub args: Vec<String>,
    pub work_dir: PathBuf,
    pub is_interpreted: bool,
}

pub fn compile_source(
    language: &str,
    source_code: &str,
    work_dir: &Path,
    memory_limit_kb: u64,
) -> Result<CompiledArtifact, String> {
    let lang = language.to_uppercase();
    match lang.as_str() {
        // 1. CPP14 (C++14)
        "CPP14" | "CPP" | "CPP20" | "CPP23" | "C++" => {
            let src_file = work_dir.join("solution.cpp");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            // Configured flags: -std=c++14 -pipe -O2 -s -static -lm -x c++ -Wl,--stack,66060288
            // On Linux ELF, strip -Wl,--stack,66060288 because GNU ld does not accept PE stack option
            let mut cmd = Command::new("g++");
            if lang == "CPP14" || lang == "CPP" || lang == "C++" {
                cmd.arg("-std=c++14");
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

            let output = cmd.output().map_err(|e| format!("g++ execution error: {}", e))?;

            if output.status.success() {
                Ok(CompiledArtifact {
                    executable: out_file.to_string_lossy().to_string(),
                    args: Vec::new(),
                    work_dir: work_dir.to_path_buf(),
                    is_interpreted: false,
                })
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                Err(if stderr.is_empty() { "Compilation failed".into() } else { stderr })
            }
        }

        // 2. C11 (C11)
        "C11" | "C" => {
            let src_file = work_dir.join("solution.c");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            // Configured flags: -std=c11 -pipe -O2 -s -static -lm -x c -Wl,--stack,66060288
            // Strip -Wl,--stack,66060288 on Linux ELF targets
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
                .map_err(|e| format!("gcc execution error: {}", e))?;

            if output.status.success() {
                Ok(CompiledArtifact {
                    executable: out_file.to_string_lossy().to_string(),
                    args: Vec::new(),
                    work_dir: work_dir.to_path_buf(),
                    is_interpreted: false,
                })
            } else {
                let stderr = String::from_utf8_lossy(&output.stderr).to_string();
                Err(if stderr.is_empty() { "Compilation failed".into() } else { stderr })
            }
        }

        // 3. PAS (Free Pascal .pas)
        "PAS" => {
            let src_file = work_dir.join("solution.pas");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            // Exact flags: -O2 -XS -Sg -Cs66060288
            let output = Command::new("fpc")
                .arg("-O2")
                .arg("-XS")
                .arg("-Sg")
                .arg("-Cs66060288")
                .arg(&src_file)
                .arg(format!("-o{}", out_file.to_string_lossy()))
                .output()
                .map_err(|e| format!("fpc execution error: {}", e))?;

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
                Err(format!("{}\n{}", stdout, stderr).trim().to_string())
            }
        }

        // 4. PP (Free Pascal .pp)
        "PP" => {
            let src_file = work_dir.join("solution.pp");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            // Exact flags: -O2 -XS -Sg -Cs66060288
            let output = Command::new("fpc")
                .arg("-O2")
                .arg("-XS")
                .arg("-Sg")
                .arg("-Cs66060288")
                .arg(&src_file)
                .arg(format!("-o{}", out_file.to_string_lossy()))
                .output()
                .map_err(|e| format!("fpc execution error: {}", e))?;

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
                Err(format!("{}\n{}", stdout, stderr).trim().to_string())
            }
        }

        // 5. PY3 (Python 3)
        "PY3" | "PYTHON" | "PYTHON3" | "PYPY3" => {
            let src_file = work_dir.join("solution.py");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            // Syntax pre-check via py_compile
            let check_output = Command::new("python3")
                .arg("-m")
                .arg("py_compile")
                .arg(&src_file)
                .output()
                .map_err(|e| format!("python3 py_compile error: {}", e))?;

            if !check_output.status.success() {
                let stderr = String::from_utf8_lossy(&check_output.stderr).to_string();
                return Err(format!("Python Syntax Error:\n{}", stderr));
            }

            Ok(CompiledArtifact {
                executable: "python3".to_string(),
                args: vec![src_file.to_string_lossy().to_string()],
                work_dir: work_dir.to_path_buf(),
                is_interpreted: true,
            })
        }

        // 6. JAVA (Java 21)
        "JAVA" | "JAVA21" => {
            let src_file = work_dir.join("Solution.java");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            // Compilation with javac
            let compile_output = Command::new("javac")
                .arg("-encoding")
                .arg("UTF-8")
                .arg(&src_file)
                .output()
                .map_err(|e| format!("javac execution error: {}", e))?;

            if !compile_output.status.success() {
                let stderr = String::from_utf8_lossy(&compile_output.stderr).to_string();
                return Err(format!("Java Compilation Error:\n{}", stderr));
            }

            let max_heap_mb = (memory_limit_kb / 1024).max(64);
            Ok(CompiledArtifact {
                executable: "java".to_string(),
                args: vec![
                    format!("-Xmx{}m", max_heap_mb),
                    "-Xss64m".to_string(),
                    "-cp".to_string(),
                    work_dir.to_string_lossy().to_string(),
                    "Solution".to_string(),
                ],
                work_dir: work_dir.to_path_buf(),
                is_interpreted: true,
            })
        }

        _ => {
            let src_file = work_dir.join("solution.sh");
            fs::write(&src_file, format!("#!/bin/sh\n{}", source_code))
                .map_err(|e| e.to_string())?;
            Ok(CompiledArtifact {
                executable: "/bin/sh".to_string(),
                args: vec![src_file.to_string_lossy().to_string()],
                work_dir: work_dir.to_path_buf(),
                is_interpreted: true,
            })
        }
    }
}
