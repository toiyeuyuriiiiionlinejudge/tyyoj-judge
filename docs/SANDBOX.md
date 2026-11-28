# `tyyoj-judge` Sandbox & Memory Limit Enforcement (`MLE`)

## Kernel Telemetry Pipeline (`src/sandbox.rs`)

1. Pre-exec resource bounds in `CommandExt::pre_exec` via POSIX `setrlimit` / `prlimit`-equivalent kernel limits and `setpgid(0, 0)`:
   - `RLIMIT_STACK`: `66060288` bytes (~63 MiB) so deep recursion in algorithmic DP/DFS does not artificially segfault.
   - `RLIMIT_FSIZE`: Bounded to `output_limit_bytes` (minimum 1 MiB for interpreted runtimes) to enforce File I/O `OLE` (`SIGXFSZ`).
   - `RLIMIT_AS` & `RLIMIT_DATA`: Configured for compiled native binaries at `(memory_limit_kb + 16384) * 1024` bytes (16 MiB setup cushion); interpreted/JVM runtimes use a `memory_limit_kb + 65536` KB supervisor threshold.
2. High-frequency (5 ms) polling of `/proc/<pid>/status` tracking `VmHWM` and `VmPeak`, combined with non-blocking `stdout`/`stderr` drain threads and `wait4` (`WNOHANG`, `ru_maxrss`) accounting (without `ptrace` or interactive dual-process pipes).
3. Immediate `SIGKILL` delivery the moment measured RSS/peak exceeds the testcase budget (`MLE`), wall-clock runtime exceeds `time_limit_ms` (`TLE`), or stdout/output-file size exceeds `output_limit_bytes` (`OLE`), reporting peak KB back over TCP Bridge `:9999`.
4. Short-circuit evaluation stops grading subsequent testcases when `short_circuit` is enabled, on `MLE`, or on non-partial legacy failure.
