# `tyyoj-judge` — Sandboxed Multi-Language Execution Worker

Standalone autonomous Rust execution worker for **Toi Yêu Yuri Online Judge (`TYYOJ`)**. Connects over TCP Bridge (`:9999`) to `tyyoj-backend`, compiles user submissions, executes testcases under Linux resource sandboxing, enforces instant `MLE`/`TLE`/`OLE`, and runs built-in or custom (`testlib.h` / Themis) checkers.

---

## 🧩 Source Architecture (`src/`)

| File | Responsibility |
|---|---|
| `src/main.rs` | TCP Bridge handshake loop (`!I` + zlib JSON), production key validation, problem manifest sync (`init.yml` under `TYYOJ_PROBLEMS_DIR`), batch/short-circuit orchestration |
| `src/sandbox.rs` | Process execution wrapper, `setrlimit` (`RLIMIT_STACK = 63 MiB`, `RLIMIT_FSIZE`, `RLIMIT_AS`, `RLIMIT_DATA`), `setpgid`, `wait4` (`ru_maxrss`) + `/proc/<pid>/status` (`VmHWM`/`VmPeak`) polling, immediate `SIGKILL` on `MLE`/`TLE`/`OLE` |
| `src/executors.rs` | Compiler/runtime toolchains for C++14/20/23 (`CPP14`, `CPP20`, `CPP23`), C11 (`C11`), Free Pascal (`PAS`, `PP`), Python 3 (`PY3`), Java (`JAVA`), and extended language profiles |
| `src/graders.rs` | Token (`standard`) and line (`identical`) diffing, floating-point tolerances (`floats`, `floatsabs`, `floatsrel`), custom C++/Pascal (`bridged`, `themis`, `testlib.h`) checker compilation and execution, and `OLE` (`output_limit_length`) enforcement |

---

## ⚙️ Configuration Environment Variables

| Variable | Default | Description |
|---|---|---|
| `TYYOJ_ENV` | `development` | Runtime environment (`development` \| `test` \| `production`; fallback `TYYOJ_ENVIRONMENT`) |
| `TYYOJ_BRIDGE_HOST` | `127.0.0.1` | Hostname of `tyyoj-backend` TCP Bridge |
| `TYYOJ_BRIDGE_PORT` | `9999` | Port of TCP Bridge |
| `TYYOJ_JUDGE_NAME` | `tyyoj-judge-1` | Unique judge identifier registered in `judge_judge` |
| `TYYOJ_BRIDGE_AUTH_KEY` | `tyyoj-default-key` *(dev/test only)* | Secret key matching backend or `/admin?tab=judges` (fallback `BRIDGE_HMAC_SECRET`; refused if default/empty in `production`) |
| `TYYOJ_PROBLEMS_DIR` | `/var/problems` | Read-only path to problem packages and testdata |

---

## 🐳 Container Hardening & Build

Production containers should run rootless with `--cap-drop=ALL`, `--security-opt=no-new-privileges`, and a `:ro` mount on `problems_data` (sandboxing relies on `setrlimit`/`prlimit`, `setpgid`, `/proc/<pid>/status` polling, and `wait4` without requiring `SYS_PTRACE`):

```bash
cargo build --release
cargo test --all-targets
cargo clippy --all-targets --all-features -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --quiet
```

See [Judge Sandbox & MLE Internals](docs/SANDBOX.md).
