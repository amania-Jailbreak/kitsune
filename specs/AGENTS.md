# AGENTS.md — `specs/`

Rules for the specification subtree. They refine the root `AGENTS.md`; where
the two conflict, the root file wins.

`specs/` is not documentation of the code. It is the input the code is generated
and judged from, and it is machine-read: `kernel/build.rs` parses it, generates
tables and asserts agreement. A record that cannot be checked mechanically is
half a record.

## The shape of a record

* JSON Lines: one object per line, no line spanning two records, one trailing
  newline at end of file.
* Every record has `kind` and `name`. Together they identify it; a reference
  reads `<file>.jsonl/<kind>/<name>`. Cross-references must resolve, and a
  reference to a field is written as the record plus `field <name>`.
* Ids are stable forever. Never renumber, never reuse a name for different
  meaning, never reorder to "tidy". New knowledge appends.
* Layouts state offsets that are contiguous from zero and sum to the stated
  total. Masks, values and field positions must be recomputable from the
  record's own terms — a reader with an assembler and arithmetic must be able
  to rederive them.
* A number that appears in two records must have one home, and the other record
  must point at it. Two copies of a mask drift; a pointer does not.
* When a record changes meaning, add a `revision_note`: what changed, why, what
  was checked, and what it is consistent with. Do not quietly edit.

## Provenance — one of four, on every record

| class | means | requires |
|---|---|---|
| `Measured` | observed on the target artefact or a running system | the method, and where the observation is recorded |
| `Defined` | read from a published interface definition | the source family, and that only values and rules were taken |
| `Architecture` | from architecture documentation | the document family, and how encodings were re-checked |
| `Open-source derived` | a value or rule from a published source under another licence | the component, and that no code, comment, notice or licence text was copied |

Rules that follow from this:

* Never label a derived expectation `Measured`. Derived is derived; say which
  inputs it was derived from.
* Never fill an unknown with a plausible value. List it under `unobserved` and
  state the default an implementation should take, marked as a default.
* Never transcribe code. Values, offsets, orderings and return conventions
  only — no fragments, no comments, no identifiers from another system's
  internals.

## What a behaviour record must pin down

A record that an implementation will be judged against states, at minimum:

1. **The decision surface.** Which inputs decide, which must not, and which
   ones merely look like they decide. (Example: routing is decided by `x16`,
   not by the `svc` immediate.)
2. **The order**, when two inputs interact, as an ordered list with the reason
   the order is forced.
3. **Boundaries.** The value just inside and just outside, and what each does.
4. **Failure.** What a failing call returns, and what it must leave behind.
   "Nothing" is a valid and important answer.
5. **Observability.** How a program can tell that the rule held — from its own
   values, not from a kernel log.
6. **`must_not`.** The mistakes an implementation is likely to make, stated so
   a test can be written for each. This list is where the project's real
   defects have come from.
7. **`unobserved`.** What nobody measured, with the safe default.

## Acceptance vectors

A vector is a script for a test, not a wish. It carries:

* **`premise`** — how the test establishes its preconditions by observation
  that does not go through the call under test, and the `FAIL premise '<name>'`
  wording when it does not hold;
* **`steps`** — the operations in order, with the registers, arguments and
  words the program will use;
* **`expected`** — the values, ids and statuses, each traceable to a record;
* **`detects`** — the named implementation mistakes that make a named row turn
  red. A vector with no `detects` entry is not a vector;
* **`rows`** — the row ids a report will cite. Rows must be individually
  meaningful: one row, one claim.

Prohibitions:

* A row that cannot fail. If the value is the same under every plausible
  mistake, the row measures nothing.
* A row whose premise is the call under test.
* A row that can be satisfied by a hang, a reset or a kernel fault.
* A row that passes because the group no longer runs.

## Consistency

Before adding a record, find the records it touches and state the agreement in
the record or in a `revision_note`:

* the right, message-header and descriptor layouts of `mach_ipc_vm.jsonl` and
  `42_port_messaging.jsonl`;
* the frame and preservation rule of `arm64_mmu_exceptions.jsonl`;
* the routing, platform entry and return conventions of `mach_traps.jsonl`;
* the status word and signal numbers of `30_report_and_exit.jsonl`;
* the two fixed pages and the guard of `dyld_runtime_abi.jsonl` and
  `12_page_zero_and_shared_region.jsonl`;
* the syscall numbers and argument lists of `bsd_syscalls_extended.jsonl`.

If a new record would contradict one of them, the contradiction is the
deliverable: report it, decide which record is right, and record the decision.
Do not leave two records that cannot both be true.

## Validation before you hand off

1. Every line parses on its own, as JSON.
2. `(kind, name)` is unique in each file; a duplicate that exists for a reason
   (a table of stubs distinguished by another field) is left alone and
   mentioned.
3. Every reference resolves.
4. Every layout's parts sum to its total; every mask and value recomputes from
   its own terms.
5. Every status, errno and signal number agrees with the record that owns it.
6. Nothing from another system's source, notices or identifiers appears.
7. `sh ../scripts/license_guard.sh` passes.

## What you may not do

* Touch `kernel/`. The specification side never implements.
* Read another system's source to settle a value and then omit the source
  class. If a value came from a published definition, say so.
* Report a vector as passing. Vectors state what must happen; only the verifier
  observes whether it did.
