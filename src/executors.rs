use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct CompiledArtifact {
    pub executable_path: PathBuf,
}

pub fn compile_source(
    language: &str,
    source_code: &str,
    work_dir: &Path,
) -> Result<CompiledArtifact, String> {
    match language.to_uppercase().as_str() {
        "CPP" | "CPP20" | "CPP23" | "C++" => {
            let src_file = work_dir.join("solution.cpp");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            let output = Command::new("g++")
                .arg("-O3")
                .arg("-std=c++20")
                .arg(&src_file)
                .arg("-o")
                .arg(&out_file)
                .output()
                .map_err(|e| e.to_string())?;

            if output.status.success() {
                Ok(CompiledArtifact {
                    executable_path: out_file,
                })
            } else {
                Err(String::from_utf8_lossy(&output.stderr).to_string())
            }
        }
        "C" => {
            let src_file = work_dir.join("solution.c");
            let out_file = work_dir.join("solution.bin");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;

            let output = Command::new("gcc")
                .arg("-O3")
                .arg(&src_file)
                .arg("-o")
                .arg(&out_file)
                .output()
                .map_err(|e| e.to_string())?;

            if output.status.success() {
                Ok(CompiledArtifact {
                    executable_path: out_file,
                })
            } else {
                Err(String::from_utf8_lossy(&output.stderr).to_string())
            }
        }
        "PY3" | "PYTHON" | "PYTHON3" => {
            let src_file = work_dir.join("solution.py");
            fs::write(&src_file, source_code).map_err(|e| e.to_string())?;
            // Return python script path
            Ok(CompiledArtifact {
                executable_path: src_file,
            })
        }
        _ => {
            let src_file = work_dir.join("solution.sh");
            fs::write(&src_file, format!("#!/bin/sh\n{}", source_code))
                .map_err(|e| e.to_string())?;
            Ok(CompiledArtifact {
                executable_path: src_file,
            })
        }
    }
}
