# Wall-C verification requirements (D1–D3, F1–F5)

Wall-B delivers **implementation and build**. Everything in this file needs an
execution and is therefore Wall-C's to run and record. Nothing here is an
observation: each line is a requirement with the value it must produce, taken
from the record named next to it.

## 1. Build

```sh
cd kernel
cargo build --release                     # must finish with zero warnings
```

`build.rs` verifies the specification at build time. A *changed* value in
`specs/mach_ipc_vm.jsonl`, `specs/30_report_and_exit.jsonl` or
`specs/bsd_syscalls_extended.jsonl` stops the build with an `assert` naming the
record, instead of changing a behaviour quietly. The checks are:

| check | record |
|---|---|
| `FIXED` is 0, `ANYWHERE` is `0x00000001` and is one bit, `address_selection.mask` is that bit, the tag byte is `0xff000000` | `vm_flag_set/vm_flags` |
| `accepted_sets.USER_ALLOCATE` and `USER_MAP` accept an anywhere request, `USER_MAP` accepts the overwrite attribute | `vm_flag_set/vm_flags` |
| a stray flag bit is status 4 | `vm_flags.rejection` |
| the positions of the allocate and map arguments, and their register widths `[w,w,l,w]` / `[w,w,l,l,w,w]` | `vm_op_arguments/*` |
| the allocate entry carries **no** protection argument and states the read+write current protection, the read+write+execute maximum and copy inheritance it supplies | `vm_op_arguments/mach_vm_allocate` |
| the argument at position 3 of the map entry is an alignment mask | `vm_op_arguments/mach_vm_map` |
| every status the kernel produces by name equals `constant/kern_return_t` | `vm_status_selection/allocation_status` + `constant/kern_return_t` |
| an occupied fixed range is 3, a range outside the space is 1, the reserved window is 3, an exhausted space is 3, an occupied hint is 0, map size 0 is 4, allocate size 0 is 0, a stray flag bit is 4, an unreadable cell is 10, an unwritable cell is 10, a frame shortage is 6, a foreign target name is `0x10000003`, write+execute is 2 | `allocation_status.table` |
| the failure contract keeps four requirements and two allowed cell values | `vm_failure_contract/no_residue` |
| the four required call numbers (write 4, exit 1, wait4 7, abort_with_payload 521) and the two optional ones (kill 37, `__pthread_kill` 328), and that 78 is forbidden | `required_surface` |
| descriptors 0, 1, 2 | `descriptor_contract/standard_descriptors` |
| the write errors are 9, 14, 22, 28, 32 and the length bound is `0x7fffffff` | `syscall_contract/write` |
| **every example** of the exit call (0→0, 1→1, 255→255, 256→0, 258→2, -1→255) comes out of the generated encoding | `syscall_contract/exit` + `exit_status_encoding/wait_status_word` |
| the status word is 32 bits, the signal field is bits 0..6, the core flag is bit 7, the exit code is bits 8..15, and the masks cover exactly those fields | `exit_status_encoding/wait_status_word` |
| the signal numbers the kernel uses (SIGABRT 6, SIGSEGV 11, SIGPIPE 13, …) | `constant/signal_number` |
| the abnormal end carries six arguments and its status word has the signal in the low seven bits with exit code 0 | `abnormal_termination/signal_path` |
| a no-console system accepts and discards the bytes, reports the full count, and 78/ending the process are forbidden | `degradation_rule/no_console` |
| `MAP_FIXED` is `0x10`, the status-to-errno table is 12/13/22, the retry hint is `0x4000` | `syscall_address_rule` (197), `flag_set/mmap_prot_and_flags` |
| the target argument is judged on the *meaning* of the name: `judged_by` still says "not its numeric value", the four `not_inputs` are intact, the all-zero name is still refused, `not_conforming_single_value` still names "one remembered name value", `more_than_one_name.consequence` still rules the comparison out, `side_effect_free.must_not` still forbids "insert a name … in order to compare", and `order.rule` still decides the name "before any other argument" | `vm_target_name_acceptance/task_target_denotation` |
| the two conditions behind status 10, the **five steps** of a request in their stated order, the three `consequences` including the prohibition of a probe write, the three rows of `probe.table` (unreadable cell 10/10, read-only cell 10 with the operation's own status, writable cell 0), the two observations of `inspectability_requirements` and the exclusion of "the value 10 alone" | `vm_failure_inspectability/memory_error_discrimination` |
| the address the premise names is the one `commpage_ro_base` publishes (`0xfffff4000`) | `premise_second_fixed_page` + `commpage_ro_base` |
| `absent` still reads 78 out of the **error value**, `decision_surface` still names the return register, the carry flag and the error value, `forbidden_inputs` still has five entries with the call table first, and every `per_entry_evidence` row still reads absence from the error value; 78 equals `errno_table.values.ENOSYS` | `unimplemented_detection/answered_by_response` + `errno_table` |
| `program_verdict` still has three carriers (`n` with the carry flag clear / unchanged / one of 0..255), five kinds of evidence that do not count (a system-side log first), and `same_on_both_sides` | `degradation_rule/no_console` |
| the ten acceptance criteria R1..R10 exist and R9/R10 still state that the run is judged by the program's own values and that the verdict is taken from the answers | `acceptance_criteria/report_and_exit` |

Three generated modules carry the numbers those records state, so the self-tests
compare against the specification rather than against a literal:
`contract::probe` (`UNREADABLE_ACCEPTABLE` 10, `UNREADABLE_UNACCEPTABLE` 10,
`READ_ONLY_ACCEPTABLE` 10, `READ_ONLY_UNACCEPTABLE` 4, `WRITABLE_ACCEPTABLE` 0,
`STEPS`), `contract::response::NOT_IMPLEMENTED` (78, with a compile-time
assertion that `abi::errno::ENOSYS` is the same number) and
`report_run::{ENTRY_*, CODE_*, MESSAGE_LEN}`, which `build.rs` emits next to the
probe page from the same declarations it builds the page from.

## 2. Boot without a payload

```sh
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

Required: every self-test line ends in `PASS`, and the transcript contains **no**
line with `FAIL` or `MISMATCH`. The three blocks below carry the D1–D3 cases of
earlier rounds and the F1–F5 cases of this one; the lines this round added or
changed are the bold ones, and the `[vm-contract]` and `[report]` blocks each
grew by a section:

* `[vm-contract]` — the target name (§6) and the two conditions behind status 10
  (§7), plus the overwrite guard;
* `[report]` — six per-entry answer lines with R8/R10, and the probe runs of R9.

### `[proc] exit status word`
| case | expected |
|---|---|
| fields | `signal mask 0x7f, core flag 0x80, exit shift 8, exit mask 0xff` |
| `exit(0) / (1) / (255) / (256) / (258) / (-1)` | words `0x0000 / 0x0100 / 0xff00 / 0x0000 / 0x0200 / 0xff00`, exit codes `0/1/255/0/2/255`, signal 0 and "ordinary end true" |
| recorded ordinary end | word `0x0100` |
| recorded abort end | word `0x0006` |
| wait4 collects it once | first `Ok((1, 6))`, second `Err(10)` |
| summary | `[proc] exit status word: PASS` |

### `[vm-contract] placement and failure contract`
Runs after the 3B milestone. It maps its own cells, so it no longer depends on
the second published page: the read-only cell is a page this check maps with
`VM_PROT_READ` and asserts the premise of (a leaf access of `Read`, a read that
succeeds, a write that is refused) before it uses it.

| case | expected |
|---|---|
| the caller holds two names for its own task | two non-zero names, different from each other, `24 name slot(s) free` after the release of the earlier runs' names |
| anywhere, hint 0 | status 0, base non-zero (this kernel returns `0x180000000` first) |
| **anywhere, occupied hint** | status 0 (not 3), a base different from the hint, and the hinted range still mapped |
| anytime, occupied inner hint | status 0 at a base that is neither the hint nor its page |
| fixed on an occupied range | status 3, the cell keeps the hinted base, frames and regions unchanged |
| fixed outside the space | base 0 → 1 and `USER_END-4K` + 8K → 1, nothing placed |
| fixed inside the reserved window | status 3, address space untouched |
| **map: alignment mask vs protection** | status 0, base `& 0x3fff == 0`, leaf `ap=3 uxn=true` (read-only — with `x3` read as the protection the leaf is `ap=1 uxn=false`) |
| map: execute implies read | status 0, leaf `ap=3 uxn=false` |
| size 0 on both entries | map → 4 and the cell untouched; allocate → 0 and the cell set to 0 |
| flag bit outside the accepted set | allocate 4 and map 4, nothing placed, cell 0 |
| **every name that denotes the calling task is accepted** | both names answer status 0, each at a non-zero base that is mapped |
| the other entries accept the second name as well | `protect` → 0 and `deallocate` → 0 at the second base, which is then unmapped |
| **only a name that does not denote the calling task is refused** | a name this name space does not hold, the all-zero name, a reply-port right and a name whose port was released all answer `0x10000003`; the cell keeps its sentinel value and nothing is placed |
| **a decision on a name consumes no slot and spends no right** | `installs` moves by exactly the one allocation the check makes, `free_slots` by exactly one, `free_objects` not at all — the four refusals moved nothing |
| the caller's own name works right after a refusal | status 0 at a non-zero mapped base |
| n/a line about a name that reaches another task | printed with the reason (this kernel has one task) |
| **premise: the read-only cell is mapped, readable and not writable** | `leaf access Some(Read)`, the read succeeded, the write was refused |
| a free base for the fixed runs | freed again: not translated, not recorded |
| **the writable twin places the range** | observation 1: status 0, the cell holds the named base, the range is translated |
| **the write-back failure removes the range and leaves the cell** | observation 2: status 10, the range gone (`translate` and `vma::find` both empty), the cell unchanged, frames **and** regions unchanged, and the same request then answers 0 at the same base |
| **unreadable cell: both requests answer 10** | the acceptable request and the one with a stray flag bit both answer 10, nothing placed |
| **read-only cell: 10 for the acceptable request, the operation's own status for the other** | allocate → 10 and 4; `map` with size 0 → 4; `map` → 10; the cell keeps its value in both rows; nothing placed |
| anywhere with no room | 3, cell 0, nothing placed |
| shortage of frames | 6 (not 3) |
| fixed + overwrite replaces the range | status 0 at the named base |
| a refused overwrite leaves the earlier mapping | 4, the range still mapped |
| **an unwritable cell does not lose the mapping a replacement covers** | 10, the earlier mapping still mapped with protection `3`, frames and regions unchanged |
| every case released what it placed | frames and regions back to the baseline, tables ≤ baseline |
| every name the check installed was released | four `true` |
| summary | `[vm-contract] placement and failure contract: PASS` |

### `[report] report and exit`
| case | expected |
|---|---|
| R1 | `write(2, buf, 48)` → 48, carry clear |
| write of length 0 | → 0, carry clear |
| R2 | fd 5 → errno 9 and fd 0 (read-only) → errno 9, carry set |
| R3 | length `0x80000000` → errno 22, carry set |
| unreadable buffer | errno 14, carry set |
| no console: accepted and discarded | → 48, no error, carry clear |
| R4 | `exit(256)` → word `0x0000`, `exit(-1)` → `0xff00` |
| wait4 | pid 1, word `0x0100`, second call errno 10 (ECHILD) |
| R5 | signal 6, exit code 0, word `0x0006`, reason recorded with namespace 1 and code `0xdead` |
| kill | abort signal ends with signal 6; signal 99 → errno 22, carry set |
| R8/R10 six answer lines | `write call 4 -> value 48, carry false`; `exit call 1 -> …`; `wait4 call 7 -> value 1, carry false, error value 0` with the word in the cell; `kill call 37 -> value 0, carry false`; `__pthread_kill call 328 -> value 0, carry false`; `abort_with_payload call 521 -> value 0` — each line ends in `answered` and `effect true` |
| R8 | no answer line says `ABSENT (78)` |
| R10 | the six entries answer as themselves (the success value and the effect of each) |
| an entry that answered 9 ran | `true` (the closed descriptor's answer is the entry's own failure) |
| R6 | the embedded EL0 program runs with the console switched off: exit status 0, the status word's exit code 0, no signal |
| no-console run | frames return to (at most) the level before the run after the teardown |
| **R9 with and without a console** | both runs of the probe answer code `0x2a` (42) with an ordinary status word whose exit code is `0x2a` and `faults 0` — the program derived the same verdict from the same answer |
| **the program's code follows the answer of its own report call** | the closed descriptor gives code `0x49`, the null buffer `0x4e` |
| the probe runs left no frame behind | frames return to (at most) the level before the four runs |
| summary | `[report] report and exit: PASS` |

Note on R1: the report text appears on the console before the R1 line
(`kitsune: a report that must not end the program`), and the probe's own message
(`kitsune: an EL0 report whose count is its verdict`) appears in the R9 block
when the console is present, because those writes really transfer the bytes.
Neither message is evidence for anything: R8/R10 read answers and R9 reads the
exit code.

## 3. Boot with the payload bundle

```sh
KITSUNE_PAYLOAD_DIR=target/dummy_payload cargo build --release
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

Required in the `[payload]` section: the same three blocks PASS, no `FAIL` or
`MISMATCH` anywhere, the teardown line reports `0/1024 frames` and `14/128
tables`, and the traced linker shows

```
[trace #20] mach -15 (_kernelrpc_mach_vm_map_trap) args=(0x0, <cell>, 0x1000, 0x3fff, 0x1, 0x3) -> 0x0
[trace #21] mach -12 (_kernelrpc_mach_vm_deallocate_trap) args=(0x0, <base>, 0x1000, 0x3fff, 0x1, 0x3) -> 0x0
```

`x3 = 0x3fff` is the alignment mask and `x5 = 3` the protection; the program
itself checks that the base the kernel returned is 16 KiB aligned and exits 1 if
it is not.

**Changed expectation — the target name `0x0`.** The trace above was recorded
before `vm_target_name_acceptance/task_target_denotation` was implemented. A
target of `0x0` is the all-zero name, which the record lists under
`refused_names` ("carries no right") and which `a_caller_with_no_name` says a
system "must not accept", so the map now answers the invalid-destination value:

```
[trace #20] mach -15 (_kernelrpc_mach_vm_map_trap) args=(0x0, <cell>, 0x1000, 0x3fff, 0x1, 0x3) -> 0x10000003
```

Two outcomes are possible and both must be recorded, with the observed value:

* if the linker holds a name for its own task and passes *that* (a non-zero
  value from `task_self_trap`), the trace is unchanged from the old expectation
  except that the first argument is that name, and the run goes on to
  `trace #21` as before — this is the outcome the record wants, and it is what
  the platform-entry fix of the previous round may already have produced;
* if the linker really passes `0x0`, its map is refused with `0x10000003`, which
  is the record's rule and not a defect of this kernel. Wall-C must then report
  where the payload stopped and the expectation above must be updated to the
  observed value; the argument and the answer are the two values to record. The
  same holds for `trace #21` (`mach -12`, the release): the target rule covers
  "the deallocate and protect operations of the same family". A refusal there
  while the linker earlier received a name from trap 28 means the name the
  linker kept is not the one it passes, which is a fact about the caller worth
  recording; it does not mean the rule is wrong.

The run then ends at its deliberate fault (unchanged):

```
[trace] EL0 fault DABORT_EL0 at dyld+0x13d8 (FAR_EL1=0x0000000fffff4000, …)
> payload: /usr/lib/dyld stopped with status 139: 22 call(s) traced, 1 without a handler, 1 EL0 fault(s)
```

That stop point is the write probe into the read-only second commpage page that
the 3B program performs on purpose; Wall-C should confirm that no *earlier* stop
appears (a stop before `trace #20` would mean the mapping trap or the write path
regressed).

## 4. Regression cases (one requirement broken at a time)

Each case is applied to a **copy** of the tree, built, booted, and must turn the
named line to `FAIL` (Wall-C owns the copy; Wall-B does not run these).

| case | edit | line that must read `FAIL` |
|---|---|---|
| D1: the address value decides | `mm`-independent: in `syscall/mach_vm.rs`, `placement_for`, replace `if vmf::anywhere(flags) {` with `if address_cell == 0 {` | `anywhere, occupied hint` (status 3 instead of 0) and `anywhere, occupied inner hint` |
| D2: alignment read as protection | in `syscall/dyld_init.rs`, `h_mach_vm_map`, swap the reads of `ALIGNMENT` and `PROTECTION` | `map: alignment mask vs protection` (base not 16 KiB aligned, leaf `ap=1 uxn=false`) |
| D2: residue in the address cell | in `h_mach_vm_allocate`, write `0xdead_0000` into the cell before returning a non-zero status | `fixed on an occupied range` (`cell kept 0xdead0000`) |
| D2: range kept after a failed write-back | in `h_mach_vm_allocate`, drop the `vm::unmap` on the write-back failure | `cell that cannot be written` (frames/regions grow) |
| D3: write answered as unimplemented | first statement of `h_write`: `return SyscallResult::err(78);` | `R1 write(stderr, n)` (`-> 78`) — and with it every later write case |
| D3: exit code not truncated | `proc::record_exit`: `let word = rval as u32;` | `R4 exit(256) -> 0 and exit(-1) -> 255` (words `0x0100` and `0xffffffff`) |
| D3: no console answers an error | in `h_write`, the `!uart::console_present()` branch returns `err(EBADF)` | `no console: accepted and discarded` (`-> 9`), `R6`, and **R9** (the probe's code becomes `0x40`) |

### 4a. The cases this round added

Each one breaks exactly one of the five defects and must turn the named line red.

| case | edit | line that must read `FAIL` |
|---|---|---|
| **F1** the name is compared with one remembered value | `syscall/dyld_init.rs`, `target_denotes_caller`: `ports::denotes_caller(name)` → `name == ports::self_port(ports::Kind::TaskSelf)` (the pre-fix body) | `every name that denotes the calling task is accepted` (the second name is refused with `0x10000003`) and `the other entries accept the second name as well` |
| **F1** the all-zero name is accepted | `target_denotes_caller`: `if name == 0 { return true; }` before the resolution | `only a name that does not denote the calling task is refused` (the all-zero row answers 0 or 10 instead of `0x10000003`) and `n/a` line unchanged |
| **F1** a name that reaches any task is accepted | `ports::denote`: `Some(_) => Denotation::CallingTask` | `only a name that does not denote the calling task is refused` (the reply-port right is accepted, and a range is placed) |
| **F2** the decision has a side effect | `target_denotes_caller`: add `let _ = ports::self_port(ports::Kind::TaskSelf);` before the resolution | `a decision on a name consumes no slot and spends no right` (`installs` moves by more than the one allocation, `free_slots` falls by more than one) |
| **F3** the roll-back is dropped | `syscall/mach_vm.rs`, `mach_vm_allocate`: remove the `let _ = vm::unmap(base, size);` on the write-back failure | `the write-back failure removes the range and leaves the cell` (frames and regions grow, the range is still translated, and the same request then answers 3) |
| **F3** the write-back is decided before the request is judged | `syscall/dyld_init.rs`, `h_mach_vm_allocate`: right after `Cell::open`, `if !cell.writable() { return status::MEMORY_ERROR as u64; }` | `read-only cell: 10 for the acceptable request, the operation's own status for the other` (the unacceptable row answers 10 instead of 4) |
| **F3** the cell's permission is ignored on the write-back | `mm/uaccess.rs`, `store_u64`: drop the `range_has(addr, 8, Access::ReadWrite)` test (keep the window check) | `premise: the read-only cell is mapped, readable and not writable` (the write is no longer refused) and `the write-back failure removes the range and leaves the cell` (the write-back succeeds, so the request answers 0) |
| **F3** the read-only cell is mapped writable | `syscall/vm_contract.rs`, the `ro_cell` page: `protection::READ` → `protection::READ | protection::WRITE` | `premise: the read-only cell is mapped, readable and not writable` (leaf access `ReadWrite`) |
| **F3** the replaced mapping is lost | `mm/vm.rs`, `map_region_guarded`: remove the `if !cell.writable()` block from step 3 | `an unwritable cell does not lose the mapping a replacement covers` (the earlier mapping is gone) |
| **F4** the program's code is a constant | `build.rs`, `report_probe_page`, first block: `movz_x(X19, REPORT_PROBE_CODE_ACCEPTED as u16)` for every branch (drop the carry/count tests) | `the program's code follows the answer of its own report call` (the closed descriptor and the null buffer both answer `0x2a`) |
| **F4** the console-less write answers an error | `syscall/bsd.rs`, `h_write`: the `!uart::console_present()` branch returns `err(EBADF)` | `R9 the same program reaches the same verdict with and without a console` (the no-console code becomes `0x40`) |
| **F4** the code the program passed is lost on the way to the parent | `syscall/proc.rs`, `record_exit`: the word becomes `0` instead of `status_word::ordinary(code)` | `R9 the same program reaches the same verdict with and without a console` — the printed `code` still reads `0x2a` while the `status word` no longer carries it, which is exactly the pair the line compares |
| **F4** the probe's page is not the program the check believes | `build.rs`, `report_probe_page`: `mov_x(X0, X19)` → `movz_x(X0, 0)` (the program ends with 0 whatever it received) | `R9` (code `0x00` instead of `0x2a`) and `the program's code follows the answer of its own report call` (both rows `0x00`) |
| **F5** an entry is answered as unimplemented | `syscall/bsd.rs`, first statement of `h_wait4`: `return SyscallResult::err(78);` | `R8 no required entry is answered 78` and `R10 every required entry answers as itself` (that answer line reads `ABSENT (78)`) |
| **F5** an entry answers without its effect | `syscall/bsd.rs`, `h_wait4` success path: return `ok(child)` without writing the status cell | `R10 every required entry answers as itself` (`effect false`) while `R8` stays green — the two verdicts are separate on purpose |

A case that changes nothing observable is a defect in the check, not a pass:
if one of these edits leaves the transcript green, the corresponding self-test
must be strengthened. (An edit to a check itself is of course not detected by
that check; the rows above are edits to the implementation.)

## 5. Values Wall-C reads back from the transcript

* exit status words: `0x0000`, `0x0100`, `0xff00`, `0x0200`, `0x0006`
* placement: first anywhere base `0x180000000` (no hint), the 3B allocation at
  `0x180000000`, the linker's map at a 16 KiB aligned base
* reserved window: `0xfffff0000 .. 0x100000000`, published pages `0xfffffc000`
  and `0xfffff4000`
* leak counters: `0/1024` frames and `14/128` tables after every teardown
* name space of the `[vm-contract]` block: two names for the calling task, `24
  name slot(s) free` after the release of the earlier runs' names, `installs`
  moving by exactly one across the refusals and the check's own allocation
* the probe's codes: `0x2a` (42) for the accepted report with and without a
  console, `0x49` (73) for the closed descriptor, `0x4e` (78 as a *code*, not as
  an error value) for the null buffer — each in the status word as well
* the vm-contract cells: the read-only cell's leaf access `Some(Read)`, the
  free fixed base taken and released, and the base reused by the second request
  after the failed write-back
