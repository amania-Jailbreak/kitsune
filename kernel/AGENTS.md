# AGENTS.md — `kernel/`

Rules for the implementation subtree. They refine the root `AGENTS.md`; where
the two conflict, the root file wins.

## What you may do here

* Write and modify everything under `kernel/`.
* Build with `cargo build --release` from this directory.
* Run `kernel/build.rs` implicitly through that build; it is the project's
  static verifier and it must pass.

## What you may not do here

* **Do not boot QEMU.** Not for a smoke test, not "just to see". Execution
  belongs to the verifier; the reason is that concurrent boots invalidate the
  verifier's immutability check and mix two trees' results.
* **Do not write to `/tmp`.** It is a tmpfs; builds and images there exhaust
  memory and kill the compiler. Use `kernel/target/` or
  `/home/amania/kitsune-verify/`, and delete what you create.
* **Do not modify `specs/`.** If the specification is wrong or missing
  something, report it as a specification defect. The implementer never edits
  the input it is judged against.
* **Do not report a run you did not make.** Words like "PASS", "works",
  "advances" are reserved for observed results. "Not verified" is the correct
  entry for anything you only reasoned about.

## Build discipline

```sh
cd kernel && cargo build --release
```

* Zero warnings. `RUSTFLAGS` tricks, `#[allow]` on a real diagnostic, or a
  feature gate that hides a warning are not acceptable.
* `build.rs` generates tables and test pages from `specs/` and asserts the
  invariants that tie them to the code. When it panics, the message names the
  record and the disagreement — read it, do not silence it.
* `build.rs` declares every `specs/*.jsonl` as a rerun dependency. If you add a
  record file, add it there too, or a changed record will not trigger a rebuild
  and a stale table will be linked into the image.
* Generated constants are the only source of truth for numbers a record fixes.
  Do not type a literal that also appears in `specs/`; import the generated one
  and add the `const _: () = assert!(...)` that pins them together.

## Layout of a self-test

Self-tests are not unit tests; they are EL0 programs plus an EL1 driver that
compares observations.

* `build.rs` generates the EL0 page (`*.bin`) from the records: instruction
  words, offsets, observation slots. It verifies the page it generated against
  the records it read.
* The driver (`src/exec/*_run.rs`) maps the page, runs it, reads the
  observation slots and prints one row per assertion, with a stable row id.
* Premises are observed independently (a store and read-back, a query that is
  not the call under test) and reported as `FAIL premise '<name>'` when they do
  not hold. A dependent row is then reported as not carried out, never as a
  pass.
* Every row has a named implementation mistake it catches, and the mistake has
  been introduced on purpose in a copy to confirm the row turns red.
* Existing groups must keep their verdict line and every detail row. A missing
  row is a failure, not a tidier output.

Two traps seen in practice:

* A test that allocates its working page inside the range it inspects destroys
  its own premise.
* A copied tree with preserved mtimes sharing `CARGO_TARGET_DIR` can reuse a
  build script compiled from the previous case, and a broken case then looks
  clean.

## Invariants you must not break

These are measured properties, not aspirations. The root `AGENTS.md` §8 states
them in full; the short form:

* The exception path saves and restores every register with no guest register
  as scratch; a thread switch moves the same frame.
* Both fixed pages exist, are EL0-readable, hold equal bytes at the published
  offsets, are written once at boot, and cannot be removed or downgraded by a
  user request — including a release request.
* Address 0 is reserved, unmapped, never handed out, and its fault is reported
  as a translation fault with address, direction and width. No zero fill, no
  lazy commit, no error return in place of the fault.
* SVC routing is decided by `x16`, signed 32 bits, in the recorded order; the
  immediate never routes.
* The platform entry matches the marker on the low 32 bits only, and only the
  read writes `x0`.
* `EC 0` emulation is active only while the feature is reported absent, and
  `0b11111` follows the per-form rule, including the discarded destination in
  the three-source forms.
* A failed allocation leaves nothing behind; the target-name judgement consumes
  nothing.
* A fault with no handler ends the task with the signal in the status word;
  nothing parks the machine.

## Style

* Module doc comment: what this module is for, and the rule it enforces.
  Last line: `//! Licence: MIT OR Apache-2.0.`
* `// SAFETY:` on every `unsafe` block; the invariant, not the type.
* `static mut` only where single-core, interrupts-masked execution is the
  invariant — say so in the comment.
* No external crates, no floating point, no hidden allocation.
* Use the specification's vocabulary. A second word for the same concept is how
  two halves drift.

## Before you report

1. `cargo build --release`, zero warnings, `build.rs` passed.
2. Every behaviour you claim is tied to a record or marked unobserved.
3. The rows a regression would break are named.
4. What you did not verify is stated, in those words.
