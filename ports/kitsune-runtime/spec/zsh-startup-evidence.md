# Upstream zsh startup, first kernel/libc split

**Target:** original upstream zsh 5.9.2 arm64 cross binary, SHA-256
`1e2165df456946c8e22afbee05ad5136205e9777464a012d36fa2fafabb53493`.
Its build report and generated configuration show dynamic modules, multibyte
support, PCRE and configured global startup directories disabled, and tinfo
linked into the executable. This is not Apple’s zsh. The import inventory
confirms availability requirements, not which functions execute. The archived
`classic-zsh-final` and `zsh-autonomous-1` QEMU logs stop in the bootstrap
loader; they are **not** runtime evidence for any zsh startup call below.

| Area | Source-derived requirement for this profile | Owning layer |
| --- | --- | --- |
| Process identity and environment | The initial program needs real seed argv/envp and an initialized `environ`. It initializes the shell’s job table even without spawning a process, derives command name from argv, creates a descriptor table and captures pid, ppid and uid. Environment lookups and editing belong in libc; report actual context identities from the kernel. The descriptor limit is queried through the libc policy behind `sysconf`, and can be conservative but must be consistent with valid process FDs. | Kernel: initial stack, process IDs, real FD space; libc: data exports, getenv/putenv, table policy, memory. |
| Account and PWD | This actual config has getpwuid and does not disable account lookup. It requests the current uid’s entry during startup. A genuine not-found result is accepted and falls back to home `/` and empty username; that is not proof of a functioning account database. PWD checks an absolute candidate against `.` using each object’s st_dev/st_ino; absent or mismatched candidates lead to getcwd. Supplying zero-filled stat or wrong identities can incorrectly accept a path. | Kernel/VFS: stable per-object device/inode, cwd/name resolution; libc: real account backend and public passwd layout, getenv/getcwd wrapper. |
| Signals | Both modes initialize dispositions: SIGQUIT old-action query even with no new action, INT/HUP/CHLD setup, and WINCH when compiled. Interactive also clears the mask, resets dispositions, sets PIPE/ALRM and ignores TERM; job control conditionally ignores TTOU/TSTP/TTIN. Registration must report actual old state across a query/modify/query; claiming success with unset old output is wrong. Delivery, masking, interruption and sigreturn are separate checks. | Kernel: signal/disposition/mask/delivery state, permission and restoration; libc: public structs, kernel ABI marshalling, trampoline, signal set helpers. The recorded syscall #46 has distinct new/old raw types; do not pass public C struct directly without proving conversion. |
| stdio and terminal discovery | stdout/stderr buffering is configured before command execution. Both modes check stdin/stdout for tty and may try /dev/tty. When no controlling terminal exists, failing tty discovery is a valid result, not shell startup failure. A real tty's name or an available suitable descriptor allows acquisition; after acquisition the shell sets close-on-exec, and interactive wraps the descriptor with fdopen and reads terminal state. | Kernel: descriptor validity, terminal devnode and ioctl; libc: isatty/ttyname wrappers and FILE implementation. EBADF and ENOTTY are distinct. |
| stat/fstat | `stat(path)` is needed for the PWD check when an absolute candidate exists, and script-path mode has further checks not needed by `-c`. `fstat` is imported but upstream direct callsites are conditional: tty special parameter, compiled-file/descriptor parsing, history/redirect paths, file modules. The tty special parameter short-circuits if no shell tty. Implement true `fstat` rather than deciding startup necessity from the import. | Kernel: descriptor and volume identity, file type and metadata, EBADF/ENOENT; libc wrapper: proper selected stat structure width, no truncated 64-bit identity. |
| Descriptor duplication | The `-c` path opens `/dev/null` as a new shell-input descriptor, moves it to >=10 when needed, and then executes the command string; the original low descriptor is closed after attempting the move. TTY acquisition uses the same move and may use dup plus flag queries. F_DUPFD should select the lowest free descriptor at or beyond its floor; the aliases share file status/offset while descriptor close-on-exec flags can differ. | Kernel: per-process descriptor allocation, open-description sharing, F_DUPFD/F_GETFD/F_SETFD/F_GETFL and actual null device; libc: syscall marshalling. |
| Foreground/job control | No usable tty means MONITOR is disabled and the noninteractive builtin need not spawn. For a real interactive tty, acquire the foreground group using getpgrp, signal masks, tcgetpgrp/tcsetpgrp and setpgid where needed; do not treat disabling MONITOR after an error as success for a job-control acceptance test. Builtins at the prompt can precede child/job support, but external commands and foreground handoffs need real children/kill/wait, group and signal semantics. | Kernel: session/PGID, controlling terminal/foreground group, signal delivery; libc: tc* ioctl wrappers and process syscalls; userland: shell job table. |
| Exit | After the command, ordinary shell exit flows through libc exit, preserving the builtin status and flushing output. Distinct post-fork/other-process branch uses _exit, not normal stream cleanup. History/logout work is conditional and the target has no configured global startup files. Interactive exit may restore its previous tty foreground group. | Libc: output flush, exit versus _exit behavior; kernel: real termination and wait status, terminal ownership. |

Suggested ordered observations (not run here):

1. Trace actual resolved pointer entry and identify first called import, not only
   first unresolved import. With non-terminal FDs, run `zsh -f -c 'print -r -- kitsune-ok'`,
   then separately check `zsh -f -c 'exit 42'`. Require exact marker and real reaped
   status, no missing operation and no EL0 fault.
2. Verify stat/fstat identities and FD sharing with independent controlled
   fixtures. Check no-tty and valid-tty descriptors separately, plus descriptor
   lower bound and close-on-exec query after duplication.
3. Run `zsh -f -i` with a real guest terminal and commands transported via
   the terminal, not only startup flags. Require prompt, accepted input, output,
   correct tty modes and clean exit. Test stop/continue and foreground process
   groups separately before claiming job control.
4. Observe signal old-action, mask restoration and actual delivery with a known
   handler; default termination and accepted registration alone do not prove
   the handler path. Keep the host verifier independent from the implementation.

Inputs: measured local executable and build/import metadata; upstream zsh 5.9.2
initialization, job, utility and signal callsites; existing project ABI contracts
`30_report_and_exit.jsonl`, `50_vfs_contract.jsonl`,
`57_darwin_process_control.jsonl`, `bsd_syscalls_extended.jsonl`, and
`tty_console_darwin.jsonl`. No Apple implementation or source excerpts.
