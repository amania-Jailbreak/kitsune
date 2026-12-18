# Transactional exec of the ordinary supervisor owner

A managed ordinary slot-zero process can replace itself using the same
spare TTBR0 transaction as supervised children. Bare kernel probes,
PID1's supervisor owner, and the threaded task profile do not acquire
owner exec support. No pathname receives special treatment.

The existing bounded path/argv/envp parsing finishes before a root switch.
The active owner root is saved even when the owner has never spawned a
child, then an independent kernel-only root is populated in the spare
slot. A failed launch or entry validation drops only that staged root;
old userspace memory, registers, signal and descriptor state never commit.
A successful entry validates the new frame before retiring the old root
and moving memory metadata onto the existing logical slot. No user
controls return to the old image. PID and parent PID, owned children,
cwd, credentials, and non-CLOEXEC descriptor references (including shared
offsets) remain attached to that slot. ELF loading is outside the Mach-O
profile. The replacement receives newly cleared SIMD and TLS, default
dispositions for previously caught signals, and retains ignored signals,
blocked mask, and pending signals. This does not add set-ID binaries,
new credential syscalls, or multithreaded exec.

The isolated snapshot has only the existing root user/group reporting;
non-root credential persistence relies on preserving the slot but is not
measured by this snapshot. Use the real credential integration test in the
combined branch before claiming non-root support.

## Reproduce

Run `kernel/tests/make_ordinary_owner_exec_probe.py NEW_DIRECTORY` with
the current ARM64 Darwin Clang and ld64; use `KITSUNE_PAYLOAD_DIR` with
the staged root, `KITSUNE_PAYLOAD_MAIN=/usr/bin/owner-original` and
`KITSUNE_ORDINARY_SUPERVISOR=1`. In QEMU virt the test checks an ENOENT before
staging and a real late ENOEXEC after allocation. Its original image
checks that TLS, private memory, an installed handler, blocked/pending
signal and a CLOEXEC descriptor survive the refusal; it then forks.
The successful replacement validates caught/ignored dispositions, mask
and pending signal, cwd, same-PID exact argv and env, an inherited file
offset, a closed CLOEXEC descriptor and reap of the original child.
The child exits 41 and the owner exits 23 deliberately. Expect both PASS
markers, zero unhandled syscalls or payload faults, and baseline VFS PASS.

## Credential-enabled assembly regression

On the assembly that includes per-slot real/effective/saved UID/GID and
staged mode checks, pass `--credentials` to the fixture generator. Before
exec the original owner reads the staged guest-only root:root mode-0400
`/private/etc/.accounts.lock` once as UID 0, closes it, sets GID 20 then
UID 501, and verifies real and effective IDs as well as refusal of all
four attempted root UID/GID restorations. The non-root owner receives
EACCES for read-open, write-open and access(R_OK) of the fixture before
exec, after actual staged rollback, and after a successful replacement.
The protected file is immutable fixture data, not a real lock service
or persistent account store. No host identity or privilege is used.

Expected extra lines are "late rollback kept dropped UID/GID and denied
account lock PASS" and "exec kept dropped UID/GID and denied root and
account lock PASS". Existing root-only tests remain the generator
default. The credential-bearing target remains mode 0755 and is subject
to the assembled kernel's ordinary effective-ID exec and VFS checks.
