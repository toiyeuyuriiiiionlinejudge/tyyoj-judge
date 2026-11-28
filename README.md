# `tyyoj-judge` — Sandboxed Multi-Language Execution Worker

Standalone autonomous Rust execution worker for **Toi Yêu Yuri Online Judge (`TYYOJ`)**. Connects over TCP Bridge (`:9999`) to `tyyoj-backend`, compiles user submissions, executes testcases under Linux resource sandboxing, enforces instant `MLE`/`TLE`, and runs built-in or custom (`testlib.h`) checkers.

---

## 🧩 Source Architecture (`src/`)

| File | Responsibility |
|---|---|
| `src/main.rs` | TCP Bridge handshake loop (`!I` + zlib JSON), problem manifest sync (`init.yml` under `TYYOJ_PROBLEMS_DIR`), heartbeat & telemetry reporting |
| `src/sandbox.rs` | Process execution wrapper, `setrlimit` (`RLIMIT_STACK = 63 MiB`, `RLIMIT_AS`), `wait4` (`ru_maxrss`) + `/proc/<pid>/status` (`VmHWM`/`VmPeak`) sampling, immediate `SIGKILL` on `MLE` |
| `src/executors.rs` | Compiler/runtime toolchains for C++14 (`CPP14`), C11 (`C11`), Free Pascal (`PAS`, `PP`), Python 3 (`PY3`), Java (`JAVA`), and extended language profiles |
| `src/graders.rs` | Standard token/line diffing, floating-point tolerances, `testlib.h` checker invocation, interactive grading, and `OLE` (`output_limit_length`) enforcement |

---

## ⚙️ Configuration Environment Variables

| Variable | Default | Description |
|---|---|---|
| `TYYOJ_BRIDGE_HOST` | `127.0.0.1` | Hostname of `tyyoj-backend` TCP Bridge |
| `TYYOJ_BRIDGE_PORT` | `9999` | Port of TCP Bridge |
| `TYYOJ_JUDGE_NAME` | `local-judge-1` | Unique judge identifier registered in `judge_judge` |
| `TYYOJ_BRIDGE_AUTH_KEY` | *(required / provisioned)* | 64-char secret key matching `/admin?tab=judges` |
| `TYYOJ_PROBLEMS_DIR` | `/var/problems` | Read-only path to problem packages and testdata |

---

## 🐳 Container Hardening & Build

Production containers require `SYS_PTRACE` and `SYS_ADMIN` (for isolated tracing and namespaces) with `:ro` mount on `problems_data`:

```bash
cargo build --release
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --quiet
```

See [Judge Sandbox & MLE Internals](docs/SANDBOX.md).
