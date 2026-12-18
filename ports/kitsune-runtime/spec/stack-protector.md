# Optional Mach-O stack protector runtime

KITSUNE_RUNTIME_SSP=1 opts this runtime into a real entropy requirement.
The existing validated libSystem initializer runs before the guest main.
After validating the environment, and before installing it, seed the
pointer-sized Darwin stack guard using the genuine BSD getentropy path
over VirtIO RNG. Retry an all-zero sample up to three times, and fail
closed on backend errors or exhaustion. Guard is per image, initialized
once, not logged, and never derived from time, a constant, or a fallback.
The exchange uses the audited Kitsune BSD #500 user ABI. Guard is
ordinary writable libSystem data under this bootstrap; protected stack
frames hold their compiler-emitted copy. There is no general hardening
claim for hostile code already running inside the same address space.

Stack-guard seeding and the trusted bootstrap runtime are built without
instrumenting themselves; compile tested guest code with Clang
-fstack-protector-all. The fail symbol never returns, uses a fixed
diagnostic without reading memory from a suspect frame, and terminates
the process with ordinary exit status 134 (not a claimed SIGABRT/core).
The unselected runtime is unchanged. Both selected and unselected
profiles can still run other original fixture code. Selected profile
rejects startup without real entropy, before reaching guest main.

See Clang Users Manual stack-protector flags, the POSIX getentropy
interface, and Kitsune's existing BSD SVC carry-errno/entropy contract.
