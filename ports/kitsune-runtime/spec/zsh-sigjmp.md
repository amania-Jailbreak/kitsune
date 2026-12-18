# Original Darwin arm64 signal-jump pair

The public Darwin SDK declarations (compiler-only target aarch64-macos.11.0)
measure sigjmp_buf as 196 bytes at alignment 4, sigset_t as four bytes, and
SIG_SETMASK as 3. The Kitsune signal ABI notes provide BSD selector 48 and
pointer argument order. AAPCS64 defines preserved integer and SIMD registers.
The POSIX interface establishes first-return 0, a zero longjmp argument
becoming 1, and optional restoration of the task's mask.

The byte layout and state tag here are original; public callers need to
allocate only the normal buffer and treat its contents as opaque. A matched
pair must remain in the originating live task and function invocation. This
is arm64 only, not arm64e/pointer-authenticated storage; no ABI promise about
swapping captured contexts with Apple's implementation. A bad tag or denied
signal-mask transaction terminates with status 125 instead of continuing with
the wrong context. There is no promise to detect arbitrary corrupt jumps.

This implementation intentionally does not claim longjmp out of a signal
handler: Kitsune currently tracks an active signal frame until genuine
sigreturn. A transition out of such a frame needs a separate verified kernel
contract. Do not substitute this routine for sigreturn or bypass the token.

Guest coverage: real mask preserve/no-preserve, nested valid jumps, zero and
negative values, FPCR restoration and word-aligned size bounds; deliberate
non-context rejection with an empty snapshot. Test app's local assembly
tail branches permit eager classic Mach-O bindings (no fabricated lazy binder).
