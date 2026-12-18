# Ordinary-process interval timer

ABI source: [Apple getitimer(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/getitimer.2.html) and public Darwin LP64 time structures. The syscall numbers are from Kitsune's Darwin BSD dispatch table.

- `setitimer` #83 takes `int which`, input `itimerval *`, and nullable output for the prior value. `getitimer` #86 takes `int which` and output `itimerval *`.
- LP64 `itimerval` occupies 32 bytes. Its interval starts at byte 0, its remaining time at byte 16. Per timeval, seconds is signed 64-bit at byte 0, microseconds signed 32-bit at byte 8, then four padding bytes. The output padding is zero.
- `ITIMER_REAL=0` measures elapsed time against the monotonic physical counter and queues `SIGALRM=14` on expiration. Zero value disarms, zero interval selects a one-shot, and nonzero interval repeats without shifting the original cadence. Multiple overdue expirations coalesce.
- Only the ordinary single-task profile is supported. The CPU-accounting timers `ITIMER_VIRTUAL=1` and `ITIMER_PROF=2`, system initialization, its descendants and kernel threads do not use this timer. These cases return `ENOTSUP`; unknown selectors and noncanonical or unrepresentable times return `EINVAL`. Invalid required storage returns `EFAULT`. A failing previous-value copy does not replace the armed timer.
- The physical compare interrupt belongs to this timer only during ordinary EL0 execution on a verified GICv2 board. Kernel entry releases it to preserve the Mach wait and scheduler timer. Deadline polling covers serial reads and return to EL0, but does not cut short an EL1 Mach deadline wait. On a board without the verified interrupt controller, only these polling boundaries are available.
- Existing signal dispositions and masks apply. Serial reads interrupted by a deliverable alarm return `EINTR` unless they already transferred bytes. No async thread scheduling, CPU time accounting, or signal restart policy is introduced.

The independent `kernel/tests/itimer_real_probe.c` fixture verified both
QEMU max/IMPDEF and Cortex-A72: start/cancel, replacement and old value,
periodic delivery during computation, terminal-read EINTR and successful
return through the original trampoline. Neither test exercised the
default process-terminating SIGALRM action.
