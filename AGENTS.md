# AGENTS.md — Kitsune

Instructions for anyone — human or agent — working in this repository. Read this
file before the first edit, and re-read the section that matches what you are
about to do. Where this file and a habit disagree, this file wins; where this
file and a measured observation disagree, the observation wins and this file is
wrong and must be corrected.

If you are taking the project over, read `HANDOVER.md` first: it carries the
current state, the evidence for every claim in §11, the open items in priority
order, the plan for the next arrival points, and the environment traps.

---

## 1. What this project is

Kitsune is an independent AArch64 kernel that runs Mach-O userland at EL0. It
loads universal and arm64e images, provides the launch ABI a dynamic linker
expects (stack layout, `apple[]` vectors, fixed user pages), and replaces
instruction groups the running core does not implement with software emulation,
so a binary built for a newer CPU still executes.

It is **not** a port of another kernel and contains **no** code from one. It is
built from `specs/` — an objective specification of encodings, layouts,
constants, ordering rules and return conventions — and every claim about
behaviour is checked on QEMU before it is believed.

### Arrival points

Work is organised around arrival points, each with observable acceptance
criteria. An arrival point is reached only when its criteria are observed on a
running system, not when the code that should satisfy them is written.

| id | arrival point | state |
|---|---|---|
| — | 2A/2B/2C: MMU, EL0, user Mach-O, kernel modules | reached |
| — | 3A/3B: universal containers, dynamic linker launch, 48-bit user space, commpage | reached |
| — | `FEAT_PAuth_LR` degradation, `EC 0` dispatch (`FEAT_CPA`, three system registers) | reached |
| — | SVC routing by `x16`, platform entry, VM calls, report/exit surface | reached |
| **M1** | **threads, fault delivery, one message round trip** | **reached (QEMU)** — see §11 |

Beyond M1 the direction is a runnable Darwin-compatible system assembled from
separately licensed components (dynamic linker, C library, service manager) in
another repository. The kernel's job stays the same: be the thing those
components can run on.

---

## 2. Non-negotiable rules

These are not style preferences. A change that breaks one of them is rejected
regardless of whether it makes a test pass.

1. **Clean room.** No file in this tree may copy, translate, paraphrase or
   embed source code, comments, identifiers, notice text or licence text from
   another operating system. Values, layouts, constants and rules may be taken
   from published documentation and must be recorded in `specs/` with their
   provenance. `xnu-src/` is consulted, never tracked, never shipped.
2. **The specification is the input, not the output.** Behaviour is decided in
   `specs/` first and implemented second. If implementation reveals that the
   specification is wrong, fix the specification, then the code, and say so.
3. **No empty passes.** A check that cannot fail is not a check. Every test row
   must have a named implementation mistake it catches, and that must be
   demonstrated by breaking the implementation on purpose.
4. **Premises are independent.** A test establishes its preconditions by
   observation that does not go through the call under test. A premise that
   does not hold is a `FAIL` naming the premise; it is never a pass, a skip, a
   silence, a hang or a kernel fault.
5. **Unobserved is a word, not a hole.** A value that was not measured is
   recorded as `unobserved`. Do not fill it with a plausible number, and do not
   let a default read as a fact.
6. **`/tmp` is forbidden.** It is a tmpfs on this host; writing builds or images
   there exhausts memory and kills the compiler mid-build. Use
   `/home/amania/kitsune-verify/` or `kernel/target/`. Delete what you create.
7. **Only the verifier runs the kernel.** The implementer builds. The verifier
   boots QEMU. Nobody runs the kernel to "just check" something while another
   agent is verifying.
8. **Report what you observed.** "PASS" without a log line is not a result.
   "Should work" is not a result. "Not verified" is a valid result.

---

## 3. Repository layout

| path | contents |
|---|---|
| `kernel/` | the kernel; `cargo build --release` targets `aarch64-unknown-none` |
| `kernel/src/arch/` | boot, exception vectors, saved-state accessors, EL0 entry, CPU feature detection |
| `kernel/src/mm/` | frames, page tables, VMAs, user copy, commpage, page-zero guard, shared region |
| `kernel/src/macho/` | Mach-O and universal-container parsing, chained fixups |
| `kernel/src/exec/` | image loading, the launch ABI, per-milestone self-test drivers |
| `kernel/src/exception/` | exception classes, `EC 0` dispatch table, PAuth degradation, ESR decoding |
| `kernel/src/syscall/` | BSD, Mach traps, VM, ports, platform entry, report/exit, VFS, tracing |
| `kernel/src/thread/` | thread table, switching, blocking and waking |
| `kernel/src/ipc/` | port rights, message queues, bootstrap service, exception delivery |
| `kernel/src/drivers/` | PL011 UART and the console |
| `kernel/src/kmod/` | loadable module support and the KPI bridge |
| `kernel/build.rs` | reads `specs/`, generates tables and test pages, fails the build on drift |
| `specs/` | the specification; see `specs/AGENTS.md` |
| `scripts/` | repository checks (`license_guard.sh`) |
| `mcp/`, `prompts/` | development pipeline tooling |
| `HANDOVER.md` | state, evidence, open items and plan for whoever takes over |

Nested `AGENTS.md` files add rules for their subtree and override this file
where they conflict:

* `kernel/AGENTS.md` — implementation rules, invariants, build discipline.
* `specs/AGENTS.md` — record format, provenance, id stability.

---

## 4. The three walls

Work is split across three roles so that no single agent both decides what
correct means and confirms that it happened. Configs live in `~/.vibe/agents/`.

| role | config | may read | may write | may run |
|---|---|---|---|---|
| spec author | `wall-a` | everything it needs to determine values | `specs/` only | tools that compute, never the kernel |
| implementer | `wall-b` | `specs/`, `kernel/`, public architecture docs | `kernel/` only | `cargo build --release` only |
| verifier | `wall-c` | everything | nothing in the repository | QEMU, assemblers, scripts, probes |

Handoffs are written, not implied. Each handoff names:

* the arrival point or defect id it serves,
* the specification records that justify it (`kind` and `id`),
* what the receiver must produce,
* how the result will be judged, including the rows that must fail when a
  named mistake is introduced.

**What must never cross a boundary.** The implementer is told requirements, not
provenance: no binary names, no occurrence counts, no disassembly, no paths to
analysis artefacts. The specification is the only channel. If an implementer
needs a fact, the spec author writes it into `specs/` first.

---

## 5. The specification system

`specs/` is JSON Lines: one record per line, each with `kind` and `name`. It is
both documentation and build input — `kernel/build.rs` parses it, generates
tables, and fails the build when the code and the record disagree.

Facts worth knowing before touching it:

* Records are addressed as `<file>.jsonl/<kind>/<name>` and cross-referenced
  that way. References must resolve.
* Ids are stable. Never renumber, never reuse. New records append.
* Every record carries provenance: `Measured`, `Defined`, `Architecture` or
  `Open-source derived`.
* `unobserved` is an explicit list, not an omission.
* Masks, values, field positions and orderings are generated into the kernel,
  so the kernel never carries a transcribed copy of a number that a record
  already fixes.

Full rules: `specs/AGENTS.md`.

---

## 6. Build, run, observe

Build (always from `kernel/`):

```sh
cd kernel && cargo build --release
```

Boot:

```sh
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

`-cpu max` implements `FEAT_PAuth` and `FEAT_BTI`, which the EL0 opt-in acts
on; `-cpu cortex-a72` still runs everything and reports the features as
unsupported. Both configurations are worth running: the second exercises the
degradation paths the first does not.

With a staged userland:

```sh
KITSUNE_PAYLOAD_DIR=/home/amania/kitsune-verify/kitsune-rootfs cargo build --release
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

### Reading a transcript

* One verdict line per group, carrying a label and `PASS` or `FAIL`:
  `[exec] MILESTONE 3B: PASS`, `[exec] EC0: PASS`, `[m1] the thread group: PASS`.
* Detail rows carry ids (`V1-1`, `V3-4b`) so a failure can be named exactly.
* `MISMATCH` means an observation was made and disagreed with the expectation.
  A `FAIL` is a judgement; a `MISMATCH` is the evidence that produced it.
* `FAIL premise '<name>'` means the test could not establish its precondition.
  That is not an implementation defect and must not be reported as one.
* A group whose label is missing counts as a failure of the build. A group that
  no longer runs cannot fail, so silence is never success.
* A run that hangs, resets or faults in the kernel is a failure, never a
  "no result".

### Ceilings

The traced payload run has a bounded number of calls and messages; when a run
stops, the last trace line names the reason. Read it rather than guessing from
the absence of further output.

---

## 7. How to verify

Verification is not "run it and see". The shape that has caught the real
defects here:

1. **Independent probe.** Write the EL0 program yourself, assemble it with a
   toolchain that implements the feature, and compute the expected values from
   the specification rather than from the kernel. A test that reuses the
   implementation's own arithmetic proves nothing.
2. **Sensitivity.** For each check, introduce the mistake it is supposed to
   catch and confirm the named row turns red. If the row stays green, the check
   does not carry the requirement, whatever its name suggests.
3. **Premise independence.** Establish preconditions by observation that does
   not run through the call under test.
4. **Regression gate.** Every existing group must still print `PASS` with the
   same detail rows, in the same boot.
5. **Immutability.** The tree the verifier measured must be byte-identical
   before and after. If it is not, the measurement does not describe a commit.

Report format: verdict per item, the log line that supports it, defects as
requirements (never as patches), the next blocker, and the paths of the logs.

Three traps that have produced false green here, all worth remembering:

* **Stale build scripts.** Copying a tree with preserved mtimes while sharing
  `CARGO_TARGET_DIR` can reuse a build script compiled from the *previous*
  case's modified `build.rs`, and the run then looks clean. Give each injected
  case its own target directory, or clean between cases.
* **The test's own placement.** A test that allocates its working page inside
  the range it is about to inspect destroys its own premise; the failure then
  looks like an implementation bug.
* **A teardown with no verdict row.** Deleting the call that releases a partially
  loaded image left every verdict line green, because nothing printed the frame
  and page-table counts of a launch that failed. The behaviour was right and
  unverified at the same time. If a path is supposed to restore state, it needs
  a row that reads the restored state on that path — including the failure
  paths.

---

## 8. Implementation invariants

These are properties the code has been measured to hold. Breaking one is a
defect even if every test still passes, because the tests may not cover it yet.

**The saved frame.** `vectors.S` saves and restores the whole register set with
no guest register used as scratch. The integer frame ABI remains 288 bytes.
The stack allocation is 864 bytes plus a 32-byte stash, aligned to 16 bytes,
including a separate 528-byte full-width SIMD/FP state. All 128 bits of
V0–V31 and FPCR/FPSR survive exceptions and switching, a new thread starts
with clean SIMD/FP state, and the kernel launcher restores its own saved
state at user exit. The integer frame and SIMD/FP state move together on a
thread switch. The register-preservation vectors catch loss of either state.

**The two fixed pages.** `0x0000000FFFFFC000` (commpage) and
`0x0000000FFFFF4000` (its read-only sibling) are mapped in every 64-bit user
address space. The published offsets hold equal bytes in both, written once at
boot. Both are EL0-readable, never writable or executable. The optional
executable text mapping is absent, so `pfz=0x0`. The
64 KiB window containing them refuses user requests — release, remap,
protection change, fixed allocation — and keeps the pages intact. Refusing only
*allocations* is not enough: a `munmap` of a fixed address removes the page just
as effectively.

**Address 0.** Reserved, never mapped, never handed out by an automatic
placement. A read there is a stage-1 translation fault, not a permission fault,
and the fault record names the address, direction and width. Zero-filling,
lazy commit and turning the fault into a call error are all forbidden: they
destroy the only signal a program has that it dereferenced null.

**SVC routing.** The decision is the low 32 bits of `x16`, read signed — never
the immediate the instruction carries. Order: marker `0x80000000` (platform
entry) → `-3` → `-4` → negative (Mach, index `-n`) → non-negative (BSD). An
index outside `1..127`, or one the table leaves unpopulated, writes nothing to
`x0`, raises `EXC_SYSCALL` with the index and does not resume. BSD takes its
number from the low 16 bits of `x16` when non-zero, otherwise from `x0`.

**Platform entry.** Marker matched on the low 32 bits only, so `0x80000001`
stays on the Mach path. Operation code in the low 32 bits of `x3`: `2` installs
`x0`, `3` reads into `x0`, anything else is a no-op that still returns. Only
the read writes `x0`; no status, no condition flags. The per-thread value is
`TPIDRRO_EL0` itself so the two cannot disagree.

**The `EC 0` table.** `FEAT_CPA` arithmetic and three system-register encodings
are emulated only while the core reports the feature absent. `0b11111` means the
stack pointer in one position and the zero register in another — the two-source
forms take `SP` in `Rd`/`Rn` and `XZR` in `Rm`; in the three-source forms every
source field is `XZR` and a destination of `0b11111` discards the result and
leaves `SP` untouched. `Rt = 29` and `Rt = 30` write the saved frame pointer and
link register through the frame accessor, never by indexing the register array.

**Allocation.** One flag bit decides between a caller-chosen address and a
system-chosen one. A non-zero address argument is a *hint* when the bit is
absent from the flags in the anywhere sense, and an in-use hint never fails the
call. A failing call leaves nothing behind: no partial mapping, no address
written back, a replaced mapping restored. The judgement of a target name
resolves the name and compares meaning, and consumes nothing.

**Threads and faults.** A switch moves the frame and the per-thread value; a
new thread starts with the per-thread value `0`, not the creator's. A switch
happens only at the points the scheduling contract lists. A fault with no
registered handler ends the task with the signal in the status word — it never
parks the machine and never silently kills one thread while the task lives.

---

## 9. Code style

* Rust, `no_std`, edition 2021, `panic = "abort"`. No external crates in the
  kernel. No floating point. No allocation-heavy patterns.
* Every source file opens with a doc comment stating what the module is *for*,
  and ends with `//! Licence: MIT OR Apache-2.0.`
* Comments explain *why*, especially where a rule is surprising: the
  `0b11111` asymmetry, the two fixed pages, the guard at address 0, the reason a
  judgement must be side-effect free. A comment that restates the code is noise.
* `unsafe` blocks carry a `// SAFETY:` line stating the invariant that makes
  them sound. `static mut` is used only where single-core execution with
  interrupts masked is the invariant, and the comment says so.
* Constants that a record in `specs/` fixes are *generated*, not typed. If you
  are about to write a numeric literal that also appears in a record, generate
  it instead and add the assertion that ties them together.
* Names follow the vocabulary of the specification: *placement*, *hint*,
  *guard*, *commpage*, *per-thread value*, *scope*. Inventing a second word for
  the same concept is how two parts of the code drift apart.
* Do not add a dependency, a feature gate or a build option to make a test
  pass. Tests are the thing that must adjust.

---

## 10. Commits

* One commit per coherent step: a specification change, an implementation of
  one requirement, a verification-driven fix. Do not mix an unrelated cleanup
  into a fix.
* Subject line: what changed, in the imperative, no trailing period, no
  scope prefix except the subsystem (`specs:`, `kernel:`, `scripts:`).
* Body: why, and what was observed. If a behaviour changed, say what it was and
  what it is now. If something was not verified, say so here.
* Trailers, always, verbatim:

```text
Generated by Mistral Vibe.
Co-Authored-By: Mistral Vibe <vibe@mistral.ai>
```

* Run `sh scripts/license_guard.sh` before committing. It must pass.
* `main` is the working branch. Pushing is allowed when the tree is verified;
  do not push a tree whose tests have not been run.

---

## 11. Where things stand

Last verified state of the arrival points, with what was actually observed:

* Boot, 2B/2C/3A/3B, `PAUTH_LR`, `SVC_ROUTING`, `PLATFORM_ENTRY`, `EC0`,
  `[proc]`, `[vm-contract]`, `[report]` — all print `PASS` with no `FAIL` or
  `MISMATCH` line and no leak at teardown.
* **M1 is reached.** All four conditions printed `PASS` in one boot, with 26
  verdict lines `PASS`, no `FAIL`, no `MISMATCH`, and no leak at teardown:  * M1-1 — `[threads] two threads and the per-thread value: PASS`: two threads
    switched twice, the created thread's first read of its per-thread value was
    `0x0`, and the first thread read `0xa1` again after the switch back.
  * M1-2 — `[messages] one port name from the bootstrap port and one round
    trip: PASS`: one name obtained, reply identifier `0x4274`, body identical,
    no reply right left unspent, and a second receive answered `0x10004003`.
  * M1-3 — `[faults] exception_delivered_and_retried: PASS`: one fault
    delivered (`code[2]=0xf9400149`), and after the handler's reply the same
    instruction ran again and left `0x5a5a5a5a5a5a5a5a` in the cell.
  * M1-3b — `fault_without_handler_ends_task: PASS` and
    `fault_after_clear_ends_task: PASS`: both ended with the word `0xb`
    (signal 11, empty exit field), and neither stopped the machine.
  * M1-4 — `[m1] groups of this milestone: [threads] PASS, [messages] PASS,
    [faults] PASS, layouts PASS`, with all eleven earlier labels `PASS` in the
    same boot.
* The round-8 defects are closed and each one now has a row that turns red when
  it comes back: the fault vectors write to an address they confirm by a store
  and a read back; the no-handler vector registers nothing; a thread's port name
  survives its death as a dead name (`MACH_PORT_RIGHT_DEAD_NAME`, deallocate
  succeeds once); the two identity descriptors of an exception message resolve
  at the moment of receipt; a created thread reads `0` before anything installs
  a value; and `MILESTONE 3B` is green again with the guard counted as a
  reservation rather than a region carrying a page.
* **Confirmed again after the merge** (`6351ad4`, four commits: the licence
  guard failing closed, guard reservations refused when they cannot be made,
  teardown of a launch that fails, and document updates). The build finishes
  with zero warnings, all 26 verdict lines print `PASS` with no `FAIL` or
  `MISMATCH`, and every teardown group reports `leak: none`. The only change in
  the transcript against the previous run is one diagnostic line: the guard now
  prints the reservation it actually took.
* The new refusal path was exercised rather than assumed: forcing the guard
  reservation to fail stops the image with `exec: load FAILED: GuardReservation`
  before anything is entered, and exactly the four groups that depend on a loaded
  image go red while the rest stay green and the machine reaches its idle loop.
* **O1–O5 were resolved in that round**, which printed 37 lines ending in
  `: PASS` (the current tree prints 46 — see below). The four QEMU base runs
  (max, cortex-a72, dummy, external) had zero `FAIL` or `MISMATCH`, the LFT
  detail rows green, all reaching the idle loop, and all 15 fault-injected cases
  reached the idle loop and failed their named checks. See
  `kernel/target/wall-c-final/REPORT.md`.
  * O1: full-width SIMD/FP preservation fixed the loss of a live vector across
    a consumed instruction; that loss, not a missing mapping, was what produced
    the null read the payload used to stop on. The external payload now runs to
    an abort it reports itself (the root directory open), with zero EL0 faults.
    The call count is not a stable measure — the current tree traces 33 — so
    record the failing call and the reason value, not the count.
    SIMD-1/2 (exception) and SIMD-3/4 (thread context) passed and detected
    vector, control/status and switch-state loss in separate injections.
  * O2: LFT-1 observed rejected launch with resources allocated, no EL0 entry;
    LFT-2 observed `(0,14) -> (6,16) -> (0,14)` frames/tables. Removing the
    teardown call produced `LFT-2: FAIL` with counts `(6,16)`.
  * O3: the G2 destination-tap, V1-9 and V3-4/V3-10 cases now cite the rows
    observed red in the repeat injections. M1-1g is the duplicate historical
    alias of M1-1b. The injection table has 31 distinct cases.
  * O4: both fixed data pages are execute-never; CPX-1/2 and CPX-3 verify
    their fetch permission faults and the absent-text launch value `pfz=0x0`.
    All three rows fail when their corresponding rule is broken.
  * O5: `[syscall] per_thread_scope: PASS` reports the actual M1 observations;
    inheriting the creator's value or omitting switch restoration makes it FAIL.
* **The four QEMU base runs now print 46 verdict lines `PASS`** — the 37 of the
  previous round plus nine for the filesystem contract — with zero `FAIL` and
  zero `MISMATCH`, the LFT detail rows green, and every teardown group clean.
  The VFS block adds 41 detail rows over eight vectors, each row carrying the
  mistake it catches. All reach the idle loop.
* **The filesystem contract is met by one backend.** The staged tree is now a
  tree of real directories: the root opens and reports itself as a directory,
  a relative open resolves against a descriptor, enumeration includes the two
  dot entries and terminates with zero, a directory read answers "is a
  directory" instead of zero bytes, an absent facility answers "absent" rather
  than "not found", every change to the read-only backend is refused with the
  read-only error, and a mapped file matches its reads. The launch stack grew
  from four pages to sixty-four.
* **A call number now has exactly one implementation.** It did not: the refusal
  table registered `write` a second time and replaced the console handler, so
  every write to a standard descriptor failed and six verdict lines went red.
  A binding table refuses the second binding at compile time, a build check
  rejects a number registered from two modules, and the refusal table skips
  numbers another layer answers. Removing the console path again reproduces
  exactly those six failures, which is how the check is known to carry them.
* **The VFS fix is verified as merged** (`4d4c59f`, fast-forwarded to
  `ac102b0`). A file mapping now covers its whole 16 KiB file granule, so the
  granule's tail reads as zero and the pages past it stay unmapped; the row that
  measures it turns red when the old hardware-page rounding or a one-page-short
  copy is restored. Six revised rows were each shown to carry their mistake: the
  base directory instead of the named one, the current directory instead of the
  supplied descriptor, the last visited directory instead of that one, a record
  written a byte short, a non-empty batch ended with `EINVAL`, and an `mmap`
  offset rounded down. The four configurations still print 46 lines ending in
  `: PASS` with 41/41 filesystem rows, zero `FAIL` or `MISMATCH`, and clean
  teardown counters.
* **What is open next is not the filesystem.** The external payload passes the
  root open and stops on a library it cannot load, stating the search paths it
  tried; the identity answers of `getpid`-family calls are still chosen by
  registration order rather than by one implementation, and a refused mapping
  plus the filesystem block's own accounting have no row that would notice. The
  list with priorities is in `HANDOVER.md` §5.

Nothing in this repository has been measured on Apple hardware. Every
observation behind the above comes from QEMU with an IMPDEF pointer
authentication model.

---

## 12. Checklists

### Before you start

* Which arrival point or defect does this serve? If you cannot name it, stop.
* Is the behaviour already specified? If not, the first deliverable is a
  specification change, not code.
* Which existing groups could this break, and what prints their verdict?

### Before you claim a check

* Does the check have a named mistake it catches?
* Did you introduce that mistake and watch the row turn red?
* Are its premises established without going through the thing under test?
* Did you run the regression gate in the same boot?

### Before you commit

* `cargo build --release` from `kernel/`, zero warnings.
* `sh scripts/license_guard.sh` passes.
* No `/tmp` artefact in the diff, no stray file in the tree.
* Commit message says why, and says what was not verified.

### Before you report

* Every `PASS` has a log line you can point at.
* Every defect is written as a requirement, not as a patch.
* The next blocker is named.
* Anything you did not verify is labelled as such.

---

## 13. Vocabulary

| term | meaning here |
|---|---|
| arrival point | a milestone with observable acceptance criteria |
| guard | the reserved, unmapped page(s) at address 0 |
| commpage | the first fixed user page, `0xFFFFFC000` |
| second fixed page | its read-only sibling, `0xFFFFF4000` |
| window | the 64 KiB range containing both, which user requests cannot name |
| hint | the address argument of an anywhere allocation; may be in use |
| per-thread value | the value EL0 reads from `TPIDRRO_EL0`; installed and read through the platform entry |
| scope | thread or task, as the order in which a fault is offered to handlers |
| premise | a precondition a test establishes by independent observation |
| sensitivity | proof that a check fails when the mistake it exists for is made |
| gate | the set of verdict lines that must still read `PASS` |
| unobserved | a value nobody measured; recorded as such, never guessed |
