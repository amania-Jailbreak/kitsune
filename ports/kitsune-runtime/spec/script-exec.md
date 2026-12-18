# Bounded ordinary execve script support

A reviewed ordinary owner or child may exec an existing staged executable
file with a first line of the form #!absolute-interpreter and an optional
single whitespace-delimited argument. Leading space/tab after #! and trailing
space/tab are accepted. A complete newline must appear within 256 bytes.
Malformed, incomplete, non-UTF-8, relative, out-of-header-range and additional
arguments fail ENOEXEC. Explicit nested interpreter scripts return ELOOP;
there is no recursive resolution. The script and the interpreter both pass
the same existing executable file and effective credential checks as Mach-O
exec; script bytes are from immutable staged VFS storage.

The interpreter replaces the caller using the existing atomic preparation,
commit and rollback. The incoming original argv0 is replaced with
interpreter argv0, optional arg, and the script's original path; all remaining
arguments and the existing env vector are preserved. Count and actual aggregate
byte limits are enforced again after expansion. Failed preflight does not
change the executing image or close CLOEXEC descriptors. Exec does not grant
any identity or permissions not already afforded by normal exec. The
existing outer owner/thread gates are unchanged.

Only ordinary execve is wired to script recognition. Kernel fixture entry
by KITSUNE_PAYLOAD_MAIN and the scoped raw posix_spawn contract still require
Mach-O. This is not a full macOS script interpreter parser or unlimited
nesting guarantee.

The C guest probe expects files under /verify: shebang-ok (executable with
#!/bin/bash -pu, verifying script argv0, first/second arguments, existing
SHEBANG_KEEP value and both Bash options); no-newline; relative; two-options;
recursive choosing /verify/shebang-ok as interpreter; not-executable mode0644;
no-exec-interpreter targeting that mode0644 script; absent-interpreter; and
horizontal-overflow (line longer than 256). It checks errors, E2BIG and
unchanged CLOEXEC descriptor before actually replacing itself with the valid
script. Both CPU runs verified those cases and exit 23.

Separate max and Cortex-A72 guests use real unchanged zsh builtin exec with
the unchanged official Homebrew archive's bin/brew script (#!/bin/bash -pu).
Version prints the upstream source-archive fallback (not a Git-tag version),
exit 0, 1115 traced EL0 calls; help prints upstream usage, exit 0, 879.
All four have zero unhandled syscalls and zero EL0 faults. This verifies
direct shebang execution for those read-only commands, not Ruby, networking
or package installation. QEMU uses -nic none, with no faked host tools.
