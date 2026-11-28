# `tyyoj-judge` Sandbox & Memory Limit Enforcement (`MLE`)

## Kernel Telemetry Pipeline (`src/sandbox.rs`)

1. Pre-exec resource bounds via POSIX `setrlimit`:
   - `RLIMIT_STACK`: `66060288` bytes (~63 MiB) so deep recursion in algorithmic DP/DFS does not artificially segfault.
   - `RLIMIT_AS`: Bounded to configured `memory_limit_kb * 1024` (language-aware for JVM/runtime heaps).
2. High-frequency polling of `/proc/<pid>/status` tracking `VmHWM` and `VmPeak`, combined with `wait4` `ru_maxrss` accounting.
3. Immediate `SIGKILL` delivery the moment measured RSS/peak exceeds the testcase budget, assigning verdict **`MLE`** and reporting peak KB back over TCP Bridge `:9999`.
4. Short-circuit evaluation stops grading subsequent testcases on non-partial failure when `short_circuit` is enabled.
