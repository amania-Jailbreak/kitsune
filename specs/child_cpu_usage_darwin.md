# Darwin supervisor child CPU usage

Public ABI: [Darwin wait(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/wait.2.html), [Darwin getrusage(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getrusage.2.html), and public Darwin `sys/wait.h`.

- Supervised `wait4` (#7/#400) accepts exact child PID or any child (-1). `WNOHANG=1`, `WUNTRACED=2`, and `WCONTINUED=0x10` are filters. This scheduler does not implement stopped/continued process states and does not fabricate such events. WNOHANG returns zero for a live eligible child, and an absent eligible child yields ECHILD.
- Status is optional (4 bytes), as is usage (144-byte Darwin LP64 `rusage`). User/system timevals begin at 0 and 16 with signed 64-bit seconds and signed 32-bit microseconds. Both destinations are validated before either is written; an EFAULT does not consume the exited child.
- For the selected child, ARM counter ticks from EL0 return to exception entry are user CPU time, and ticks in the exception handler before scheduling are system CPU time. Parked deadlines, scheduler work, other tasks, and serial input polling fall outside these intervals. Both elapsed values use the architectural frequency and truncate to microseconds.
- Successful reap adds the saved usage exactly once to the parent's RUSAGE_CHILDREN, with or without a wait usage buffer. An unrun child has zero CPU time. RUSAGE_SELF is not supported; the fourteen non-time counters are not accounted and return zero.
- The original standalone `kernel/tests/child_rusage_probe.c` is the positive and error-control fixture. Launch with `KITSUNE_ORDINARY_SUPERVISOR=1`.
