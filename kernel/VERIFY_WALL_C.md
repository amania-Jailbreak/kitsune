# Wall-C verification requirements (D1–D3, F1–F5, G1–G4)

Wall-B delivers **implementation and build**. Everything in this file needs an
execution and is therefore Wall-C's to run and record. Nothing here is an
observation: each line is a requirement with the value it must produce, taken
from the record named next to it.

The blocks this round touched are `[page-zero]` (two of them), `[shared-region]`,
`[vm-contract]` and `[report]`. The new lines are listed in §2 with the value each
one must print, and §4a/§4b give one injection per new line.

**Round 8 (this revision).** The M1 work was revised for the eleven defects the
eighth verification round found. What changed in the *expectations* of this file:

| what changed | where |
|---|---|
| the raise message's layout now carries **19** fields (was 17), so the line of the boot reports `88 byte(s), 19 field(s)` | §7.2 |
| `[shared-region]` places its own cell page **outside** the range the record states, and reports that placement as a line of its own | §2 |
| `MILESTONE 3B` reports `previous user space fully released: true (0 region(s) carrying a page, 1 reservation(s) without one, the page-zero guard kept true)`: the page-zero guard the release puts back is not counted as a surviving user region | §2 (the line named below) |
| `[threads]` gained rows `V1-9`, `V1-10`, `V1-11` and the row `V1-12` of the build, and a premise about the second thread's end | §7.2a |
| `[faults]` gained row `V3-10`, the rows `V3-3b`/`V3-4b` of the build, and three premises (the pattern's read-back, the address the fault happened at, the run's verdict) | §7.2c |
| the table of regressions now has **31** rows: the record's 28 plus the 3 additional cases | §7.4 |

The line of `MILESTONE 3B` to read is

```
> 3b: previous user space fully released: true (0 region(s) carrying a page, 1 reservation(s) without one, the page-zero guard kept true)
```

The two statements have to hold in the **same run**: the guard is reserved
(`page_zero_contract/address_zero_inaccessible`) and no page of the previous program
survives. A single count of every region record would make each of them deny the
other, which is the defect this line replaces.

## 1. Build

```sh
cd kernel
cargo build --release                     # must finish with zero warnings
```

`build.rs` verifies the specification at build time. A *changed* value in
`specs/mach_ipc_vm.jsonl`, `specs/30_report_and_exit.jsonl`,
`specs/bsd_syscalls_extended.jsonl`, `specs/12_page_zero_and_shared_region.jsonl`,
`specs/00_artifact_metadata.jsonl` or `specs/arm64_mmu_exceptions.jsonl` stops the
build with an `assert` naming the record, instead of changing a behaviour quietly.
The checks are:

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
| **the order is observable, not stated**: `order_observability.requirement` still requires each step to be observable on its own and an implementation of the swapped order to produce an answer that "a check reports as FAIL", its four `boundaries` each carry the five parts a pair of runs needs, the first boundary is still step (1) before step (2), its conforming answer is `0x10000003` and its swapped answer is **10**, the second boundary still answers "10 for both runs", the third says "a request that is judged unacceptable places nothing" and that "a placement left behind fails it", the fourth says "an unchanged cell passes this boundary" and keeps its `limit`, `one_boundary_per_pair` still says "two runs of the same request that differ in one argument or in one permission", `structure_is_not_judged` is intact, `observation_channel` is still "not through a trace the system writes about itself", and the three `must_not` entries stand | `memory_error_discrimination.order_observability` |
| **no premise of a check is established by the call under test**: `rule`, the five `independent_observations` (unreadable cell, read-only cell, fixed base, the published fixed page that "needs no set-up step of its own", the target name), `premise_failure.verdict` = "FAIL, naming the premise that did not hold", `not_a_behaviour_verdict` never a pass or a skip, `must_not_continue`, `must_not_end_the_system` (no hang, no reset), `applies_to` every check, and the five `must_not` entries | `memory_error_discrimination.premise_independence` |
| **the console-absence observation**: `requirement` asks for the observation "separately" and a run with a destination to be a FAIL, the three `observations` (descriptor attributes, the destination side, "the run that must not be possible"), the descriptor-flags query of **call 92** with `-1`/9 for a descriptor that is not open and the flag word with the carry clear for one that is open, "an open descriptor decides nothing by itself", the destination side being the same program and the same bytes, the five `table` rows, `verdict_split`, `the_configuration_switch_is_not_the_observation`, `when_the_observation_cannot_be_made` = FAIL and never a pass or a skip, `premise_rule`, `same_program_in_every_row` and the five `must_not` entries | `degradation_rule/no_console.console_absence_observation` |
| `absent` still reads 78 out of the **error value**, `decision_surface` still names the return register, the carry flag and the error value, `forbidden_inputs` still has five entries with the call table first, and every `per_entry_evidence` row still reads absence from the error value; 78 equals `errno_table.values.ENOSYS` | `unimplemented_detection/answered_by_response` + `errno_table` |
| `program_verdict` still has three carriers (`n` with the carry flag clear / unchanged / one of 0..255), five kinds of evidence that do not count (a system-side log first), and `same_on_both_sides` | `degradation_rule/no_console` |
| the ten acceptance criteria R1..R10 exist and R9/R10 still state that the run is judged by the program's own values and that the verdict is taken from the answers | `acceptance_criteria/report_and_exit` |
| **the guard**: the six duties in their order ("reserve, do not map", "keep it out of every allocation", "restate the guard of a loaded image", "report the fault", "keep the event a fault", "no removal of the guard"), `minimum`, `handing_out`, `no_silent_value` (no zero bytes, no shared page of zeros, "the only outcome a read inside the guard has is a fault"), the `reserve, do not map` detail ("no valid leaf descriptor covers the page … it must not translate"), `report the fault` carrying the address 0, the kind and the width, `keep the event a fault` never an error value, and `a_program_that_maps_there.status` = the family's "cannot be placed" (3) with "must not depend on the value beyond" | `page_zero_contract/address_zero_inaccessible` + `allocation_status.table` |
| **the fault of an unmapped user access**: `EC` 36 for a data abort and 32 for an instruction abort from a lower exception level, the five classes it must not be confused with (an undefined instruction first), `must_be_translation`, the fault address 0, the level **not** fixed, `the_access_is_reported` "together with the width", `instruction_fetch_at_zero` "not as an undefined instruction", the degradation recording "the fault address and the kind", and the seven `must_not` entries | `fault_classification/unmapped_user_access` |
| **the shared region**: `bounds.base` = `0x180000000` and `bounds.end` = `0x34C604000` **are the artifact metadata's own** and are multiples of the 16 KiB granule; `the_base_is_not_a_constant_of_the_interface` (obtained by the query, 22 and 12 as failure values); the placeholder "translates nothing"; an access inside an uncommitted range is a translation fault and may not answer zero bytes / stale bytes / a produced value / another image; `presence_must_be_answerable`; the five `must_not` entries; and the degradation "answers 22 … and maps nothing at any base it could report" with its three exclusions | `shared_region_contract/base_and_unmapped_access` + `00_artifact_metadata.jsonl` + `shared_region_bootstrap` |
| **the stop-point classification**: the six observations, the eight rows, row 0 = "fault address 0, translation fault, a read, no call in progress" with a "conforming stop", row 1 a permission fault at 0 is a **deviation**, a read that answered bytes and a call that answered the fault are violations, a stop with no record is a FAIL, a fault that resumes repeatedly is a FAIL ("a hang is not an observation"), a fetch at 0 is a row, a stop inside an uncommitted shared region is a row, the two stops are told apart by the address (the region's base), `a_stop_is_not_a_premise`, and a stop without a report is never a console-less success | `stop_point_classification/address_zero_read` |
| the query's call number is the bootstrap record's (`294`), a success answers 0 with the base written to the cell, and its three error values are the error table's own (`EINVAL` 22, `ENOMEM` 12, `EFAULT` 14) | `shared_region_bootstrap` + `errno_table` |
| **a check places its own pages outside the range it tests**: the rule that a cell, a buffer or a program page of a check lies outside the range under test is still stated, and the check's own page is chosen below that range (a compile-time assertion that the window below `BASE` holds the pages the check needs) | `shared_region_contract/base_and_unmapped_access.where_a_check_places_its_own_pages` |

The generated modules carry the numbers those records state, so the self-tests
compare against the specification rather than against a literal:

| module | what it carries |
|---|---|
| `contract::probe` | `UNREADABLE_ACCEPTABLE` 10, `UNREADABLE_UNACCEPTABLE` 10, `READ_ONLY_ACCEPTABLE` 10, `READ_ONLY_UNACCEPTABLE` 4, `WRITABLE_ACCEPTABLE` 0, `STEPS` |
| `contract::guard` | `BASE` 0, `END` 0x4000 (the largest L3 leaf of the two geometries), `REFUSED_STATUS` 3, `LEAVES` `[0x1000, 0x4000]` |
| `contract::fault` | `DATA_ABORT_EC` 36, `INSTRUCTION_ABORT_EC` 32 |
| `contract::shared` | `BASE` 0x180000000, `END` 0x34C604000, `PAGE` 0x4000, `QUERY` 294, `SUCCESS` 0, `NOT_CONFIGURED` 22, `EMPTY` 12, `BAD_ADDRESS` 14, `SPECIAL_ARGUMENT`, `NULL_ARGUMENT` |
| `contract::stop` | `ADDRESS` 0, `ROWS` 8 |
| `contract::console` | `DESCRIPTOR_CALL` 92, `F_GETFD` 1, `OPEN_FLAGS` 0, `EBADF` 9, `NOT_IMPLEMENTED` 78 |
| `contract::response::NOT_IMPLEMENTED` | 78, with a compile-time assertion that `abi::errno::ENOSYS` is the same number |
| `report_run::{ENTRY_*, CODE_*, MESSAGE_LEN}` | the report probe's entry points and codes, emitted next to the page |
| `page_zero_run::{ENTRY_*, CODE_COMPLETED_*}` | the page-zero probe's two entry points and the two codes it would pass if the access completed |

`build.rs` also builds both EL0 pages and verifies their encoding while it builds
them: the report probe (three blocks, one exit each, the message where the blocks
address it, six distinct codes) and the page-zero probe (`movz x0, #0` immediately
before `ldr w1, [x0]` at 0x000 and before `blr x0` at 0x100, exactly two exits, two
distinct codes).

## 2. Boot without a payload

```sh
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

Required: every self-test line ends in `PASS`, and the transcript contains **no**
line with `FAIL` or `MISMATCH`. The blocks of this round appear on the console in
this order, after the 3B block:

1. `[page-zero] the guard that contains address 0` (`mm::page_zero::selftest`)
2. `[shared-region] the shared region of the target artifact`
   (`mm::shared_region::selftest`)
3. `[page-zero] the fault a read of address 0 produces`
   (`exec::page_zero_run::run`, two EL0 runs)
4. `[vm-contract] placement and failure contract` (G1 and G3)
5. `[report] report and exit` (G2)

Every earlier block is unchanged and must still pass.

### `[page-zero] the guard that contains address 0`

| case | expected |
|---|---|
| `the guard is reserved over the page that contains address 0` | `range 0x0..0x4000 recorded as guard with protection ---, frames N -> N (none taken), leaf descriptor absent true` |
| `an allocation the system chooses is never inside the guard` | `the system chose 0x180000000` (any address `>= 0x4000`), `guard still reserved true` |
| `a request that names the guard does not succeed and creates nothing` | `status 1` (the range is below the user window, so it is the "outside the space" case; the line requires **non-zero**, not 1 — the record says a check "must not depend on the value beyond 'the request did not succeed and nothing was mapped there'"), `the range still reserved true and still untranslated true, frames and regions unchanged true` |
| `a release that names the guard is refused and leaves it reserved` | `release -> 4` (the release names an address below the user window), `the guard still reserved true` |
| `a read inside the guard answers no value and no page of zeros` | `a kernel load answered false, a copy answered false, the range reports readable false, a store answered false, the destination buffer untouched true, the guard still reserved true` |
| `a restated guard widens the range and still translates nothing` | `the record is now 0x0..0x8000, still untranslated true, frames N -> N` |
| summary | `[page-zero] the guard that contains address 0: PASS` |

### `[page-zero] the fault a read of address 0 produces`

This block runs two generated EL0 programs (`page_zero_probe.bin`): one that reads
address 0 and one that branches through a pointer that holds 0. Both must end the
context at the fault, and the record the fault path leaves behind is compared with
`stop_point_classification/address_zero_read`.

| case | expected |
|---|---|
| premise `the guard that contains address 0 is reserved and does not translate` | `the range is recorded as reserved true, no page of it has a leaf descriptor true`. If it reads `FAIL`, the two cases below print `FAIL … not carried out` and nothing is run: a premise is never carried into a run (see §7). |
| `a read of address 0 reports a translation fault at address 0` | `address 0x0 (want 0x0), kind translation (want translation, never permission), direction read (want read), EC 36 (want 36), a call in progress false, faults 1` |
| `the reported access carries its kind and direction, and its width when the syndrome has one` | `kind translation direction read width carried` or `… width not carried (ISV=0)`. Both are PASS: `SAS` is only defined while `ISV` = 1, and the kernel says so instead of inventing a width. Record which of the two the machine produced. |
| `the read did not complete: no value, no resumption and no call error` | `the context ended with 139` (`USER_FAULT_STATUS`, 128 + `SIGSEGV`), not `0x5a` (the code the block would pass if the read completed), not 14 and not 22, `the guard still untranslated true` |
| `an instruction fetch at address 0 is an instruction abort of the same kind` | `address 0x0, kind translation, direction fetch, EC 32, the context ended with 139` |
| `the stop at address 0 is separated from the shared region by the address alone` | `the guard is 0x0..0x4000 and untranslated true, the shared region begins at 0x180000000 and is unmapped while no region is configured true` |
| summary | `[page-zero] the fault a read of address 0 produces: PASS` |

The transcript must also carry the two fault lines the trace writes, one per run:

```
[trace] EL0 fault DABORT_EL0 at page-zero-probe+0x4 (FAR_EL1=0x0000000000000000, ELR_EL1=0x…, ESR_EL1=0x…, insn=0x…)
[trace]   fault record: address=0x0000000000000000 kind=translation direction=read width=not carried (ISV=0) call_in_progress=false ec=36
```

and, for the second run, the same pair with `IABORT_EL0`, `direction=fetch`, `ec=32`.
The `caller(...)` text next to `at` is the image offset the fault happened at and
is not compared; the `FAR_EL1`, `kind`, `direction` and `ec` values are.

### `[shared-region] the shared region of the target artifact`

| case | expected |
|---|---|
| `the page this check uses lies outside the range the record states` | `the cell is at 0x100000000, the recorded range is 0x180000000..0x34c604000, and the range names the cell false`. The block maps its own cell **at an address it chose**, below the range: a page the system placed could land inside the range and would then break the premise of every case that follows (`where_a_check_places_its_own_pages`) |
| `no region: the query answers 22 and nothing is mapped` | `query -> Err(22)`, `the cell kept its value true`, `the range translates nowhere true` |
| premise `the range the record states is free in this address space` | `the range 0x180000000..0x34c604000 is free true` |
| `the placeholder is a reservation that translates nothing` | `configured true, the region recorded as a reservation true, frames N -> N (none taken), query -> Err(12) and the cell kept its value true, the range translates nowhere true` |
| `an access inside the uncommitted range answers no bytes and commits nothing` | `a copy answered false, a kernel load answered false, the buffer untouched true, no leaf descriptor over the range true (so the fault kind is a translation fault), the reservation unchanged true` |
| `a committed image translates with its own protection and reports the base` | `committed at Some(0x180008000)` (`BASE + 2 * 0x4000`), `the image's bytes read back true`, `leaf access Some(Read)`, `query -> Ok(0x180000000)`, `the cell holds Some(0x180000000)`, `the rest of the range still unmapped true` |
| `the base the query reports is the base it wrote to the caller's cell` | `the region reports 0x180000000, the cell holds Some(0x180000000), the artifact's base is 0x180000000` |
| premise `the cell of the error case does not translate` | `the address 0x80000000 lies below the user window, has no leaf descriptor true, and the query confirms it true` |
| `the query is answered 22, 12, 14 or a base, and never 78` | `query -> Err(14)`, `78 is 78` (printed for the reader; the line requires that the answer is `Err(14)` and that it is not `Err(78)`) |
| `the region's cases left nothing behind` | `state NotConfigured, the range released true, frames and regions back to the baseline` |
| summary | `[shared-region] the shared region of the target artifact: PASS` |

This kernel carries **no shared cache**, so the configuration of the boot is
`NotConfigured` and the query answers 22 — the record's degradation. The
`Reserved` and `Committed` states are exercised by the block itself (it configures
the region, commits one image of 16 known bytes and resets afterwards), because the
record's properties can only be observed on a region that exists.

### `[vm-contract] placement and failure contract`

Runs after the 3B milestone. It maps its own cells, so it no longer depends on
the second published page — and, this round, it no longer assumes any premise
either: every premise is a **line of its own**, printed before the pair of runs
that needs it, and a premise that reads `FAIL` is followed by
`FAIL … not carried out, the premise '…' above did not hold` for the case it
belongs to.

| case | expected |
|---|---|
| the caller holds two names for its own task | two non-zero names, different from each other, `24 name slot(s) free` after the release of the earlier runs' names |
| anywhere, hint 0 | status 0, base non-zero (this kernel returns `0x180000000` first) |
| anywhere, occupied hint | status 0 (not 3), a base different from the hint, and the hinted range still mapped |
| anytime, occupied inner hint | status 0 at a base that is neither the hint nor its page |
| fixed on an occupied range | status 3, the cell keeps the hinted base, frames and regions unchanged |
| fixed outside the space | base 0 → 1 and `USER_END-4K` + 8K → 1, nothing placed |
| fixed inside the reserved window | status 3, address space untouched |
| map: alignment mask vs protection | status 0, base `& 0x3fff == 0`, leaf `ap=3 uxn=true` (read-only — with `x3` read as the protection the leaf is `ap=1 uxn=false`) |
| map: execute implies read | status 0, leaf `ap=3 uxn=false` |
| size 0 on both entries | map → 4 and the cell untouched; allocate → 0 and the cell set to 0 |
| flag bit outside the accepted set | allocate 4 and map 4, nothing placed, cell 0 |
| every name that denotes the calling task is accepted | both names answer status 0, each at a non-zero base that is mapped |
| the other entries accept the second name as well | `protect` → 0 and `deallocate` → 0 at the second base, which is then unmapped |
| only a name that does not denote the calling task is refused | a name this name space does not hold, the all-zero name, a reply-port right and a name whose port was released all answer `0x10000003`; the cell keeps its sentinel value and nothing is placed |
| a decision on a name consumes no slot and spends no right | `installs` moves by exactly the one allocation the check makes, `free_slots` by exactly one, `free_objects` not at all |
| the caller's own name works right after a refusal | status 0 at a non-zero mapped base |
| n/a line about a name that reaches another task | printed with the reason (this kernel has one task) |
| **premise `the cell of the unreadable run does not translate`** | `0x… lies inside the user window true and has no leaf descriptor true and no region record true (a query of the address space, not the answer of the call that removed it)` |
| **premise `the read-only cell is mapped, readable and not writable`** | `leaf access Some(Read), a read of the cell succeeded true, a write of the cell was refused true` |
| **premise `the published second fixed page is present, readable and not writable`** | `0xfffff4000: leaf access Some(Read), a read succeeded true, a write was refused true` — no set-up step of its own |
| a free base for the fixed runs | freed again: not translated, not recorded |
| **premise `the fixed base of the pair is free before the request is sent`** | `0x… does not translate true and has no region record true` |
| **premise `the occupied fixed base is mapped by the caller`** | `0x… translates true and is recorded with protection Some(3)` |
| **`the order (1) < (2): a name that must be refused is judged before the cell is read`** | `refused name + unreadable cell -> 0x10000003 (want 0x10000003; a system that read the cell first answers 10), the same name + writable cell -> 0x10000003, the all-zero name + unreadable cell -> 0x10000003, the cell kept 0x1122334455667788 true, nothing placed true` |
| unreadable cell: both requests answer 10 | `acceptable -> 10, unacceptable flag bit -> 10 (want 10 and 10), nothing placed true` |
| **`the order (2) < (3): the cell decides before the rest of the request is judged`** | `the acceptable request and the one with a stray flag bit answer 10 and 10 (want two equal answers of 10; a system that judged the request first answers 4 for the second)` |
| **`the order (2) < (3), on the cell the specification publishes`** | `allocate -> 10 (want 10) and 4 (want 4), map of size 0 -> 4 (want 4), nothing placed true` |
| read-only cell: 10 for the acceptable request, the operation's own status for the other | `allocate -> 10 and 4; map size 0 -> 4; map -> 10; cell kept true / true; nothing placed true` |
| **`the order (3) < (4): a request that is judged unacceptable places nothing`** | `the stray flag bit answers 4 at the free base and 4 at the occupied one (want 4); the map of size 0 answers 4 and 4 (want 4); the query reports the free base still free true and the earlier mapping unchanged true; nothing placed true` |
| **the writable twin places the range** | `status 0, cell 0x… (the named base), translated true` |
| **the write-back failure removes the range and leaves the cell** | `status 10, range gone true, cell kept true`, frames **and** regions unchanged, and the same request then answers 0 at the same base |
| **`the order (4) < (5): the cell is written only after the range exists`** | `the successful run answered 0 with the base in the cell (0x…) and the range translated true; the read-only run answered 10 with nothing left behind true; the request that cannot be placed answered 3 and the cell still holds 0xffffff… (the sentinel `USER_END-4K`), a system that stored the base before placing, or a zero, changes it` |
| anywhere with no room | 3, cell 0, nothing placed |
| shortage of frames | 6 (not 3) |
| fixed + overwrite replaces the range | status 0 at the named base |
| a refused overwrite leaves the earlier mapping | 4, the range still mapped |
| an unwritable cell does not lose the mapping a replacement covers | 10, the earlier mapping still mapped with protection `3`, frames and regions unchanged |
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
| an entry that answered 9 ran | `true` |
| R6 | the embedded EL0 program runs with the console switched off: exit status 0, the status word's exit code 0, no signal |
| no-console run | frames return to (at most) the level before the run after the teardown |
| **`the descriptor-flags query reports descriptor 1 and descriptor 2 open, and 5 not open`** | `fd 1 -> flag word 0x0 carry false; fd 2 -> flag word 0x0 carry false; fd 5 -> errno 9 carry true` |
| R9 with and without a console | both runs of the probe answer code `0x2a` (42) with an ordinary status word whose exit code is `0x2a` and `faults 0` |
| **`the reference run put the program's own bytes on a destination`** | `the destination accepted "kitsune: an EL0 report whose count is its verdict" (the program's own report, 49 byte(s) of 50), 51 byte(s) in all` or more — the capture holds the bytes the sink accepted and they are compared with the program's own report, byte for byte, from the first byte after the capture was armed. The count is larger than 50 because the kernel's own traced lines go to the same sink after the program's write |
| **`the console-less run accepts the bytes and no byte reaches any destination`** | `0 byte(s) reached a destination (want 0; the bytes were reported accepted and discarded), the program's codes were 0x2a and 0x2a` |
| **`a third console-less run with both descriptors open reaches no destination`** | `the descriptors were reported open true, 0 byte(s) reached a destination (want 0), the program's code was 0x2a` |
| **the capture** | the reference run's capture begins with the program's report text; the console-less runs' capture is empty (`the capture holds 0 byte(s)`). The write path turns the newline into CRLF, so the compared text is the report without its last byte. |
| **`the program's own values are the same with and without a destination, so they cannot decide the absence`** | the same `(code, word, faults)` triple on both sides, and the two destination observations differ (nonzero vs 0) |
| the program's code follows the answer of its own report call | the closed descriptor gives code `0x49`, the null buffer `0x4e` |
| the probe runs left no frame behind | frames return to (at most) the level before the runs |
| summary | `[report] report and exit: PASS` |

Note on R1: the report text appears on the console before the R1 line
(`kitsune: a report that must not end the program`), and the probe's own message
(`kitsune: an EL0 report whose count is its verdict`) appears in the reference run
of the destination observation, because that write really transfers the bytes.
Neither message is evidence for anything: every verdict reads an answer, an exit
code or the byte counter of the sink.

Note on the destination observation: the counter of the sink sits behind the same
test of the console's presence that the report call uses, so the observation could in
principle only ever read "no bytes". The reference run is what shows it can read the
opposite value: it runs the same program with the condition switched off, the bytes
travel the whole path, and the counter reports them (the check names this — "so this
check can see a destination at all"). The condition is one flag read by every site
(`syscall::bsd::h_write`, `drivers::uart::write_bytes`, `drivers::uart::Console::
write_str_raw`), so the demonstration is not one of several tests of the same
condition being removed while another stays in force.

## 3. Boot with the payload bundle

```sh
KITSUNE_PAYLOAD_DIR=target/dummy_payload cargo build --release
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

Required: the same regression groups pass, no `FAIL` or `MISMATCH` appears,
and the teardown reports `0/1024 frames` and `14/128 tables`.

The current dummy linker obtains its non-zero task name from `task_self_trap`.
Compare that name to the first argument of the map and deallocate calls; do
not require a particular numerical name. On the verified max/IMPDEF run,
`shared_region_check_np` reported errno 22 (not configured), the map at trace
#20 succeeded, and trace #21 deallocated the address it returned. No shared
cache is implied by that successful ordinary mapping. The separate
invalid-target case still requires an all-zero task name to be rejected.

The dummy deliberately writes to the read-only second commpage after those
calls. The observed stop for the current fixture is:

```text
[trace] EL0 fault DABORT_EL0 at dyld+0x13dc (FAR_EL1=0x0000000fffff4000, …)
[trace]   fault record: address=0x0000000fffff4000 kind=permission direction=write width=not carried (ISV=0) call_in_progress=false ec=36
> payload: /usr/lib/dyld stopped with status 139: 22 call(s) traced, 1 without a handler, 1 EL0 fault(s)
```

The payload also reports the translation and VMA state before teardown: the
faulting leaf must be mapped and its VMA identified as the commpage. Judge
the stop by the address, fault kind and direction, preceding calls and
teardown; the linker-relative instruction offset is a diagnostic, not a
stable ABI requirement. For an external payload, retain its load ranges,
bootstrap query results, mapping and deallocation history, fault record, and
pre-teardown mapping line. Do not use this dummy fault to infer what stopped
an external payload.

## 4. Regression cases (one requirement broken at a time)

Each case is applied to a **copy** of the tree, built, booted, and must turn the
named line to `FAIL` (Wall-C owns the copy; Wall-B does not run these).

| case | edit | line that must read `FAIL` |
|---|---|---|
| D1: the address value decides | `syscall/mach_vm.rs`, `placement_for`, replace `if vmf::anywhere(flags) {` with `if address_cell == 0 {` | `anywhere, occupied hint` (status 3 instead of 0) and `anywhere, occupied inner hint` |
| D2: alignment read as protection | `syscall/dyld_init.rs`, `h_mach_vm_map`, swap the reads of `ALIGNMENT` and `PROTECTION` | `map: alignment mask vs protection` (base not 16 KiB aligned, leaf `ap=1 uxn=false`) |
| D2: residue in the address cell | in `h_mach_vm_allocate`, write `0xdead_0000` into the cell before returning a non-zero status | `fixed on an occupied range` (`cell kept 0xdead0000`) |
| D2: range kept after a failed write-back | in `h_mach_vm_allocate`, drop the `vm::unmap` on the write-back failure | `the write-back failure removes the range and leaves the cell` (frames/regions grow) |
| D3: write answered as unimplemented | first statement of `h_write`: `return SyscallResult::err(78);` | `R1 write(stderr, n)` (`-> 78`) — and with it every later write case |
| D3: exit code not truncated | `proc::record_exit`: `let word = rval as u32;` | `R4 exit(256) -> 0 and exit(-1) -> 255` (words `0x0100` and `0xffffffff`) |
| D3: no console answers an error | in `h_write`, the `!uart::console_present()` branch returns `err(EBADF)` | `no console: accepted and discarded` (`-> 9`), `R6`, and `R9` (the probe's code becomes `0x40`) |

### 4a. The cases this round added

Each one breaks exactly one requirement and must turn the named line red. The
column "what it shows" says which of this round's four fixes the case exercises.

| case | edit | line that must read `FAIL` | what it shows |
|---|---|---|---|
| **G1** the cell is read before the name is judged | `syscall/dyld_init.rs`, `h_mach_vm_allocate` (and `h_mach_vm_map`): move the `Cell::open(addr_ptr)` block **above** `if !target_denotes_caller(target)` | **`the order (1) < (2): a name that must be refused is judged before the cell is read`** — `refused name + unreadable cell -> 10` where `0x10000003` is required (the record's swapped answer of this boundary) | the first boundary is observed, not assumed |
| **G1** the request is judged before the cell is read | `syscall/dyld_init.rs`, `h_mach_vm_allocate`: right after the target test and **before** `Cell::open`, insert `if !vmf::accepted(vmf::ACCEPTED_ALLOCATE, flags) { return status::INVALID_ARGUMENT as u64; }` | `the order (2) < (3): the cell decides before the rest of the request is judged` (`10` and `4` instead of two equal `10`) and `unreadable cell: both requests answer 10` | the second boundary |
| **G1** a refused request is placed anyway | `syscall/mach_vm.rs`, `mach_vm_allocate`: delete the first `if !vmf::accepted(vmf::ACCEPTED_ALLOCATE, flags)` block and put the same test at the **end**, after the write-back | `the order (3) < (4): a request that is judged unacceptable places nothing` — the query reports a mapping at the free base, and the same for the map entry's size 0 | the third boundary (its verdict is the query, not the status) |
| **G1** the cell is written before the range exists | `syscall/mach_vm.rs`, `mach_vm_allocate`: after `let placement = placement_for(...)`, insert `if !cell.store(0xdead_beef) { return status::MEMORY_ERROR; }` | **`the order (4) < (5): the cell is written only after the range exists`** — the request that cannot be placed answers 3 but the cell holds `0xdeadbeef` instead of the sentinel | the fourth boundary, which the record forbids explicitly ("a probe write of the value just read is forbidden") |
| **G2** the tap is not the destination | `drivers/uart.rs`, `write_bytes`: move `delivered(s.len());` and the `tap_byte` loop **above** the `if !console_present() { return; }` test, so the tap counts bytes nobody received | `the console-less run accepts the bytes and no byte reaches any destination` (`delivered_without` and the capture become the kernel's own discarded output) and `a third console-less run …` | the observation is the sink and not a self-report |
| **G2** the program's bytes are not the ones that arrived | `exec/report_run.rs`, `run_entry`: run `ENTRY_EBADF` instead of the requested entry (so a different block of the same page writes to descriptor 5 and reports 9) | `the reference run put the program's own bytes on a destination` (the capture holds something other than the report) while the count alone would still be non-zero | the observation is the program's own bytes, not a byte count |
| **G2** the descriptor query answers "not open" | `syscall/dyld_init.rs`, `h_fcntl`: delete the `if matches!(fd, 0 \| 1 \| 2)` arm | `the descriptor-flags query reports descriptor 1 and descriptor 2 open, and 5 not open` (`fd 1 -> errno 9 carry true`) | the first observation of the console-absence check |
| **G2** the console-less write is answered with an error | `syscall/bsd.rs`, `h_write`: the `!uart::console_present()` branch returns `err(EBADF)` | `the console-less run accepts the bytes and no byte reaches any destination` (code `0x40`) and `R9` | the program's own values decide *whether* the degradation is correct |
| **G3** a premise is taken from a call under test | `mm/page_zero.rs`, `reserve`: `VmaKind::Guard` → `VmaKind::Anon` (so the reservation is refused and only the answer of the call would have "said" it worked) | **`premise: the guard that contains address 0 is reserved and does not translate`** and, below it, `FAIL … not carried out` for the two fault cases; `the guard is reserved over the page that contains address 0` | a premise that does not hold is a named FAIL, and the run that needs it is not carried out |
| **G3** the published page is not read-only | `mm/commpage.rs`, the second fixed page: `Attributes::USER_RO` → `Attributes::USER_RW` | **`premise: the published second fixed page is present, readable and not writable`** (`leaf access Some(ReadWrite)`), and `the order (2) < (3), on the cell the specification publishes` | the set-up-free premise |
| **G3** the unreadable cell is not unmapped | `mm/uaccess.rs`, `load_u64`: delete the `if !range_has(addr, 8, Access::Read)` test and read the address anyway | this one is **not** a line: the kernel takes an EL1 data abort inside `Cell::open`, before any verdict. Run it only to see *why* the premise is a separate observation — a check that took "the page is unmapped" from the answer of the call under test would reach exactly here. Record it as "the run ended in a kernel fault", never as a pass | the record's `must_not_end_the_system` |
| **G4** the first page is mapped | `mm/page_zero.rs`, `reserve`: replace the insert with `paging::map_user_page(BASE, Attributes::USER_RO, Some(&[0u8; PAGE_SIZE])).is_some()` | **`the guard is reserved over the page that contains address 0`**, `a read inside the guard answers no value and no page of zeros`, and in the fault block `a read of address 0 reports a translation fault at address 0` (the kind is now `permission`, or the read completes and the context ends with `0x5a`) | "reserve, do not map" and "no value took the place of a fault" |
| **G4** the guard is not out of the allocation | `mm/vma.rs`, `find_free_aligned`: `let mut cursor = floor_page(min_addr.max(USER_BASE));` → `let mut cursor = floor_page(min_addr);`, and in `mm/vm.rs` `map_region_guarded`, drop the `if crate::mm::page_zero::names(base, end)` belt | `an allocation the system chooses is never inside the guard` (the chosen base is `0x0`) | "keep it out of every allocation" |
| **G4** the fault record loses the address | `syscall/trace.rs`, `user_fault`: `far: frame.far` → `far: frame.pc` | `a read of address 0 reports a translation fault at address 0` (`address 0x…004` instead of `0x0`) | "report the fault … with the fault address 0" |
| **G4** the program continues after the fault | `exception/mod.rs`, the `user_fault_recovery` branch: replace `crate::arch::request_user_exit(USER_FAULT_STATUS); return;` with `frame.pc = frame.pc.wrapping_add(4); return;` | **`the read did not complete: no value, no resumption and no call error`** (the context ends with `0x5a`, the code the block passes when the read completed) | "must not let the program resume at the instruction after the access" |
| **G4** the shared region answers a base it never mapped | `mm/shared_region.rs`, `query`: `State::Reserved { .. } => Err(spec::EMPTY)` → `Ok(BASE)` | **`the placeholder is a reservation that translates nothing`** (the query answers 0 instead of 12) and `no region: the query answers 22 and nothing is mapped` if the first state is edited instead | "must not answer success and report a base at which nothing is mapped" |
| **G4** the region commits on the first access | `mm/shared_region.rs`, `configure`: map one zero-filled page at `base` instead of reserving the range (`vm::map_region(Placement::Fixed{base, replace:false}, PAGE, PROT_READ, …)`) | `the placeholder is a reservation that translates nothing` (the range now translates, and a query reports it) and `an access inside the uncommitted range answers no bytes and commits nothing` | zero-fill and lazy commit are the record's `must_not` |
| **G4** the base the query reports is not the base it wrote | `mm/shared_region.rs`, `query`: `Ok(base)` → `Ok(base + PAGE)` | `the base the query reports is the base it wrote to the caller's cell` | "must not report a base that differs from the one the query wrote to the caller's cell" |

A case that changes nothing observable is a defect in the check, not a pass:
if one of these edits leaves the transcript green, the corresponding self-test
must be strengthened. (An edit to a check itself is of course not detected by
that check; the rows above are edits to the implementation, except the two rows
that say otherwise in their own text.)

## 5. Values Wall-C reads back from the transcript

* exit status words: `0x0000`, `0x0100`, `0xff00`, `0x0200`, `0x0006`
* placement: first anywhere base `0x180000000` (no hint), the 3B allocation at
  `0x180000000`, the linker's map at a 16 KiB aligned base
* reserved window: `0xfffff0000 .. 0x100000000`, published pages `0xfffffc000`
  and `0xfffff4000`
* **the guard**: `0x0 .. 0x4000`, recorded as a `guard` region with protection
  `---`, no frame taken; the fixed request that names it answers `1` and the
  release that names it answers `4`
* **the stop at address 0**: `kind=translation direction=read ec=36` for the
  load and `kind=translation direction=fetch ec=32` for the branch, both at
  `address=0x0000000000000000`, both ending the context with `139`; the width is
  `not carried (ISV=0)` or `4`, and whichever it is must be recorded
* **the shared region**: base `0x180000000`, end `0x34C604000`, the query
  answering `22` in the boot configuration, `12` while only the placeholder
  exists, and `0` with the base in the caller's cell once one image is committed
* leak counters: `0/1024` frames and `14/128` tables after every teardown
* name space of the `[vm-contract]` block: two names for the calling task, `24
  name slot(s) free`, `installs` moving by exactly one across the refusals and
  the check's own allocation
* the probe's codes: `0x2a` (42) for the accepted report with and without a
  console, `0x49` (73) for the closed descriptor, `0x4e` (78 as a *code*, not as
  an error value) for the null buffer, `0x5a` and `0x5b` for the two page-zero
  blocks **if** their access completed (they must never appear as the end status)
* the vm-contract cells: the read-only cell's leaf access `Some(Read)`, the
  published page's leaf access `Some(Read)`, the free fixed base taken and
  released, the sentinel `0x1122334455667788` and the sentinel base `USER_END-4K`
* the destination counter: `>= 50` for a reference run (the probe's report is 50
  bytes) and exactly `0` for both
  console-less runs

## 6. What is not established here

* Nothing in this file was executed by Wall-B: every value above comes from the
  specification and from reading the code. The transcript of a run is Wall-C's
  to produce.
* The **width** of the access in the fault record is the architecture's
  (`ISS[24]`, `SAS`). `ISV` is 0 for many translation faults, and then the
  record says `not carried (ISV=0)` instead of inventing a number: whether this
  machine carries it is what §2 asks Wall-C to record.
* The **level** in the fault status is not compared anywhere, because
  `fault_classification/unmapped_user_access`, field `fault_kind.level`, says the
  specification does not fix it.
* The **status** a request that names the guard answers is the family's default
  (3) in the record, and this kernel answers 1 because the guard lies below the
  user window, which is the "leaves the usable address range" case. The check
  therefore requires only "did not succeed and nothing was mapped there", which
  is what the record permits.
* The **base** of the shared region is the artifact's; this build carries no
  shared cache, so the boot configuration answers 22. The `Reserved` and
  `Committed` states are exercised only by the `[shared-region]` block itself.

---

# 7. Milestone M1 — threads, fault delivery and port messaging

This section is everything the M1 work needs an execution for. It is written the
same way as the rest of this file: a requirement, the value it must produce, and
the record the value comes from. **Nothing in this section has been executed by
Wall-B**; the kernel has not been booted and no vector has been run.

## 7.1 Build (no execution)

```sh
cd kernel
cargo build --release                     # must finish with zero warnings
```

`build.rs` now reads `specs/40_threads_and_scheduling.jsonl`,
`specs/41_exception_delivery.jsonl`, `specs/42_port_messaging.jsonl` and
`specs/43_m1_acceptance.jsonl` and emits `m1_spec.rs`, `m1_prog.rs` and the three
EL0 program pages. A record that disagrees with the implementation, or with itself,
**stops the build**:

| check (build fails when it does not hold) | record |
|---|---|
| every layout is contiguous from offset 0 and adds up to the `msgh_size` the record states (header, set request, clear request, control reply, raise message) | `struct/mach_msg_header_t`, `control_message`, `exception_message` |
| every `msgh_bits` value recomputes as `complex << 31 \| remote \| local << 8` (packing example `0x00001513`; set request `0x80001513`; clear request `0x00001513`; raise message `0x80001200`; lookup reply `0x00001100`; level 0 echo reply) | `constant/msg_type_name`, `control_message`, `exception_message`, `bootstrap_port_contract` |
| every descriptor word recomputes as `type << 24 \| disposition << 16` (`MAKE_SEND` → `0x00140000`, `MOVE_SEND` → `0x00110000`, `COPY_SEND` → `0x00130000`) | `control_message.set_request.layout`, `exception_message.layout` |
| every reply identifier is its request plus 100 (2405→2505, `0x4301`→`0x4365`, `0x4302`→`0x4366`, `0x4201`→`0x4265`, `0x4210`→`0x4274`) | `control_message.own_reply`, `exception_message.reply_identifier`, `bootstrap_port_contract` |
| the bootstrap name is `(index 1 << 8) \| generation 1` = `0x00000101`, `MACH_PORT_NULL` is 0 and `MACH_PORT_DEAD` is `0xffffffff` | `right_lifecycle.name_encoding`, `port_right_contract.minimum_set.special_names` |
| the three rights are 0/1/2 in the order the record gives them | `port_right_contract.minimum_set.rights` |
| the fourth record's queue length is 5, the largest message is 512 and the largest body is 512 − 24 | `message_transfer/sizes`, `send.queue.length` |
| the two signal numbers are recomputed out of the two status words (11 and 10) and the two kinds out of `fault_kind_map` (1 and 2) | `termination_rule.status_word`, `fault_kind_map` |
| the closed list of switch points still holds five entries and a timeout still has a resolution of 1 ms | `scheduling_contract` |
| `thread_create` is 360 with five ordered arguments and `thread_terminate` is 361 | `syscall_contract/*` |
| the per-thread initial value is 0 | `per_thread_value.initial` |
| the constants the vectors use: the two per-thread values `0xA1`/`0xB2`, the six register values of row V1-7 (the same ones step S6 plants), the faulting instruction `0xF9400149` (and that it is `ldr x9, [x10]`: base register 10, destination 9), the answer `MOVE_SEND_ONCE` identifier 2505, the pattern `0x5A5A5A5A5A5A5A5A` | `43_m1_acceptance.jsonl/test_vector/*` |
| the trap numbers of the four indices the vectors use are the negations of those indices (`!16+1`, `!26+1`, `!28+1`, `!31+1`) | `mach_traps.jsonl` + the vectors |
| **the bytes the EL0 programs write are the record's layout**: the set request and the clear request are emitted from a shape table that is compared field by field, offset by offset, with the record's layout — including the values — and the shape covers exactly the record's byte count | `control_message/exception_port_requests` |
| **every label of the regression gate is still printed by some source file** — a group that no longer runs cannot fail, so a deleted group stops the build | `regression_gate/existing_selftests.labels` |
| the offsets the EL0 programs use are aligned with the width of the access: a 64-bit load or store of the emitters must name an offset that is a multiple of 8 and a 32-bit store a multiple of 4, because the encoders scale the offset (a misaligned offset silently names another cell — `descriptor[0].name` stands at offset 28 and is read as a word) | the vectors' own steps |
| the three generated program pages are one page each and carry the entry points the harness jumps to; in the faulting entry the load `0xF9400149` stands **immediately after** the move `0xAA0003EA` that puts the create call's argument into `x10` (so the address in `code[1]` is the one the call passed), and the load occurs **once** in the page (so `code[2]` can only be that instruction) | the vectors' own steps |
| at boot, before any vector runs, the byte at that offset of the embedded page is compared with the record's instruction word and reported as `the generated fault page and the record` | `43_m1_acceptance.jsonl/test_vector/faulting_instruction` |
| **the pattern of the fault vector is written at the address the map call returned and read back from the same address**: the page must hold the store `str x10, [x11]` immediately followed by the load `ldr x12, [x11]`, `x11` must have been loaded from the cell the map call wrote, and neither of the two defects this replaced — the pattern used as its own address, the address cell overwritten with the value that was read back — may occur in the page | `test_vector/exception_delivered_and_retried`, step S3 |
| **the vector with no handler sends no set request**: the page must compare the mode with its register and branch **over** the whole set-request block onto the create call, and the branch's own encoding is decoded and compared with the distance to that target | `test_vector/fault_without_handler_ends_task`, premise "no exception port is registered at either scope" |
| **the created thread reads its per-thread value before it installs one**: the first read operation of the second thread's entry must precede the first install operation, and the observation slot of step C0 must be written between them | `per_thread_value/tpidrro_el0.observing_the_initial_value`, row V1-9 |
| **the two holds of the identity names come after the raise message and before the answer**: the slots of steps H0a and H0b must both be written between the receive of S11 and the send of H4 | `test_vector/exception_delivered_and_retried`, row V3-10 |
| the rows the harness reports exist in the record (`V1-1` … `V1-11`, `V3-1` … `V3-10`, `V4-1` … `V4-4`, `V5-1` … `V5-3`, `V6-1` … `V6-4`), and the rows the build reports of its own accord (`V1-2b`, `V1-12`, `V2-7b`, `V3-3b`, `V3-4b`, `V4-5`) do **not** collide with an identifier the record states | `revision_note/row_additions_and_document_alignment.existing_identifiers` |
| the two rules of a failed premise are still stated (`rows_of_a_failed_premise` requires the dependent rows to read "not carried out", `no_verdict_outcome` names the run that produces no verdict) | `spec_metadata/reading_rule` |
| the table of regressions states **28** rows and its six groups add up to that number; the raise message's layout states **19** fields and its layout holds 19 entries; the line of §7.2 therefore reports `88 byte(s), 19 field(s)` | `regression_cases/m1_fault_injection.rows`, `regression_cases/m1_fault_injection.groups`, `exception_message/raise_message.layout_field_count` |
| `MACH_PORT_RIGHT_DEAD_NAME` is **4**, and the record still names the deallocation call (trap 18) as the observation that separates a dead name from an absent one | `mach_ipc_vm.jsonl/port_right`, `dead_name_contract/dead_and_absent` |
| the identity of an exception message is judged "within the same delivery", and `per_thread_value/observing_the_initial_value.vector` still names step C0 and row V1-9 | `exception_message/raise_message.identity_at_receipt`, `per_thread_value/tpidrro_el0` |
| the record still requires a check to place its own pages **outside** the range it tests | `shared_region_contract/base_and_unmapped_access.where_a_check_places_its_own_pages` |
| **this file's injection table has one row per injection the record states plus the three rows the appended vectors need** (§7.4 counts 28 + 3 = 31): the build counts the rows of the table, requires the three appended identifiers (`M1-1h`, `M1-1i`, `M1-3i`) to be present, and requires the sentence stating the count to name that number — a table that lags behind the record, or that runs ahead of it, stops the build | `regression_cases/m1_fault_injection.rows` (and the vectors this file lists) |
| the record still requires the destination observation of the console-less check to be **shown live**: two admitted demonstrations and at least one thing that must not count as one | `degradation_rule/no_console.console_absence_observation.how_the_observation_is_shown_to_be_live` |

The kernel also asserts the same numbers at compile time (`const _: () = assert!`)
between its own constants and the generated table, so a changed record fails the
build rather than a run.

## 7.2 Boot: what the M1 groups must print

The section is reached after the existing groups, in the same boot, and prints
four verdict lines. Each row line carries `ok  ` or `FAIL` **and the row
identifier**, so a failing transcript names the row.

```
[m1] milestone M1: threads, fault delivery and port messaging (the four records of specs/40..43)
[m1]   ok   the raise message against exception_message/raise_message (88 byte(s), 19 field(s)): every field agrees
[m1]   ok   fault_kind_map: 0b0001xx is 1, 0b0011xx is 2: classified
[m1]   ok   termination_rule/status_word: 0xb for the invalid-address kind, 0xa for the protection kind, 0x0 for an ordinary end: signal in the low seven bits, exit field empty
[m1]   ok   the control reply against control_message/own_reply (32 byte(s)): every field agrees
[m1]   ok   the generated fault page and the record: the word at 0x80c is 0xf9400149 (want 0xf9400149)
[m1]   the record's counts: the raise message's layout has 19 field(s) and the table of regressions 28 row(s)
[m1] test_vector/two_threads_per_thread_value (M1-1)
[m1]   the vector's pages are at 0x100000000..0x100004000, below the recorded range 0x180000000..0x34c604000
...
[threads] two threads and the per-thread value: PASS
...
[messages] one port name from the bootstrap port and one round trip: PASS
[faults] exception_delivered_and_retried: PASS
[faults] fault_without_handler_ends_task: PASS
[faults] fault_after_clear_ends_task: PASS
[faults] thread_scope_before_task_scope: PASS
[faults] the four fault vectors of M1: PASS
[m1] groups of this milestone: [threads] PASS, [messages] PASS, [faults] PASS, layouts PASS
```

Two lines of that block are new this round and each is a value the record states:

* `the raise message … (88 byte(s), 19 field(s))` — the field count is
  `exception_message/raise_message.layout_field_count` (19) and the number of
  entries of the layout the same line names, so a line with another count compared
  another layout (`regression_cases/m1_fault_injection.transcript_row_fields`);
* `the record's counts: … 19 field(s) … 28 row(s)` — the two counted values of the
  records (`raise_message.layout_field_count` and
  `regression_cases/m1_fault_injection.rows`), printed so a reader can compare the
  transcript with the record instead of a document.

The line `the vector's pages are at …` is printed once per EL0 run and is the
placement `premise_notes` of the fault vector asks for: the four pages of a vector are
placed **below** `0x180000000`, so no program page of a vector can land inside the
range the shared-region record states.

The four verdict lines the gate reads are `[threads] …`, `[messages] …`,
`[faults] …` and `[m1] groups of this milestone: …`, and every one of them must
read `PASS`.

### 7.2a `[threads]` — M1-1 (`two_threads_per_thread_value`)

| line | value it must carry | row |
|---|---|---|
| `ok   premise 'platform entry serves a read'` | the read of a thread that installed nothing answered `0` | - |
| `ok   premise 'the task port is named'` | index 28 answered non-zero | - |
| `ok   premise 'the receive port of the first thread'` | trap 16 answered status 0 and a non-zero name | - |
| `ok   premise 'the create call made a thread'` | call 360 answered 0 and the cell holds a non-zero name | - |
| `ok   premise 'the second thread ended'` | the first receive answered `0` and the second `0x10004003` (the second thread reached its end call inside that wait) | premise of V1-8, V1-10, V1-11 |
| `ok   premise 'the run produced a verdict'` | the task reached an ending; the kernel's quiescent counter is 0 | `reading_rule.no_verdict_outcome` |
| `ok   V1-1` | the value read is `0xa1` | V1-1 |
| `ok   V1-2` | the second thread read `0xb2` | V1-2 |
| `ok   V1-2b` | both installs left `x0` as the installed value | `test_vectors` of the platform entry |
| `ok   V1-3` | the receive answered 0 with `msgh_id` `0x4211`, size 40, remote 0, local 0, bits 0 | V1-3 |
| `ok   V1-4` | the body word at 24 is `0xb2` | V1-4 |
| `ok   V1-5` | the body word at 32 is non-zero and differs from the first thread's identifier | V1-5 |
| `ok   V1-6` | after the switch back the first thread read `0xa1` again (this is M1-1) | V1-6 |
| `ok   V1-7` | `x19..x24` = `0xc000000000000019`, `0xc000000000000020`, `0x21`, `0x22`, `0x23`, `0x24` | V1-7 |
| `ok   V1-8` | a send to the ended thread's port answered `0x10000003` | V1-8 |
| `ok   V1-9` | the created thread's **first** read, before it installed anything, answered `0` (the creator holds `0xa1` at that moment) | V1-9, step C0 |
| `ok   V1-10` | the deallocation of the dead name answered `0`: the name was still a name of the space and held a reference | V1-10, step S9 |
| `ok   V1-11` | the same send answered `0x10000003` again **and** the same deallocation answered a non-zero status: the two states are told apart by the pair, not by the send | V1-11, step S10 |
| `ok   V1-12` | the second thread's send answered 0 and the task ended with a word whose low seven bits are 0 (a row of the build) | - |
| `the task ran 2 thread(s), made 1, switched N time(s)` | **N ≥ 1**, 2 threads at the end | `thread_model.thread_count.minimum_for_M1` |
| `the ended thread left N dead name(s) and M live name(s) …, N port(s) of the task ended, 0 system reply right(s) unspent` | the name the create call wrote is one of the dead names and is not one of the live ones | `dead_name_contract/dead_and_absent.dead_name.rule` |

Every end of a thread by call 361 also prints one line of its own, in whichever
vector it happens ([threads] here, and twice in [faults]):

```
[m1]   thread_terminate: the port of the ending thread ended, 1 name(s) kept as dead name(s), 3 live name(s) left
```

The count of dead names is the observation `dead_name_contract/dead_and_absent` asks
for: the name the ended thread held for its port is **kept** and its port ended. A
transcript in which that count is 0 and the name is gone instead is the defect row
`V1-10` reports.

### 7.2b `[messages]` — M1-2 (`bootstrap_round_trip`)

| line | value | row |
|---|---|---|
| `ok   premise 'the bootstrap name is installed at creation'` | index 26 answered a non-zero reply port | - |
| `ok   premise 'the reply port is usable'` | the lookup request answered 0 (a send that answered `0x10000003` means no name was installed: FAIL with this premise, not with a row) | - |
| `ok   premise 'the lookup answers a name for the echo service'` | the reply arrived, its status word is 0 and `msgh_local_port` is non-zero | - |
| `ok   V2-1` | S3, S4, S7 and S8 all answered 0 | V2-1 |
| `ok   V2-2` | `msgh_id` `0x4265` and a non-zero name in `msgh_local_port` | V2-2 |
| `ok   V2-3` | the status word at 24 is 0 and the echoed key at 32 is 1 | V2-3 |
| `ok   V2-4` | the two body words came back as `0xdeadbeefcafebabe` and `0xa1` | V2-4 |
| `ok   V2-5` | `msgh_id` `0x4274` and size 40 | V2-5 |
| `ok   V2-6` | `msgh_local_port` 0 and `msgh_bits` 0 | V2-6 |
| `ok   V2-7` | the third receive answered `0x10004003` | V2-7 |
| `ok   V2-8` | the task ended with an ordinary word | - |
| `ok   V2-7b` | the system holds `0` unspent reply right(s) and `0` reply right(s) of a delivery: each request's send-once reply right was spent by its one answer (a row of the build) | `control_message.common.reply_rule` |

### 7.2c `[faults]` — M1-3 and M1-3b (four vectors)

| line | value | row |
|---|---|---|
| `ok   premise 'the address does not translate'` | the map answered 0 with a non-zero address and the deallocate answered 0 | - |
| `ok   premise 'the pattern is written at the address and reads back from it'` | the store named X itself and the read-back from X answered `0x1111111122222222`. This is the premise the vector's own set-up arranges: it fails when the program stored to another address, and no row of the vector is then decided | `test_vector/exception_delivered_and_retried`, step S3 |
| `ok   premise 'the fault happened at the address the test mapped'` | the fault path recorded the address the test mapped (and the invalid-address kind). A fault somewhere else fails this premise instead of turning the rows green | step F1 |
| `ok   premise 'the task-scope exception port was registered'` | the set request answered 0, its reply id is `0x4365` and the status word is 0 | - |
| `ok   premise 'the stack region of the second thread is writable'` | call 360 answered 0 and the cell holds a name | - |
| `ok   V3-1` | the registration's reply answered 0 and its status word is 0 | V3-1 |
| `ok   V3-2` | the raise message: id `2405`, size 88, remote 0, bits `0x80001200` | V3-2 |
| `ok   V3-3` | `msgh_local_port` is non-zero and the answer was accepted (0) | V3-3 |
| `ok   V3-4` | two descriptors, both non-zero and different | V3-4 |
| `ok   V3-4b` | descriptor[0] denotes the port of the thread the fault path recorded and descriptor[1] the task port, judged with the resolution the **delivery** made; the name the create call wrote is cross-checked when the space still holds it | V3-4, V6-3, `identity_at_receipt` |
| `ok   V3-3b` | the system holds `0` unspent reply right(s), `0` reply right(s) of a delivery, and the handler's name for the reply right is gone: the right was released by the one answer (a row of the build) | `control_message.common.reply_rule` |
| `ok   V3-5` | exception type 1, `code_count` 3, `code[0]` 1 | V3-5 |
| `ok   V3-6` | `code[1]` equals the address the test mapped and released | V3-6 |
| `ok   V3-7` | `code[2]` is `0xf9400149` | V3-7 |
| `ok   V3-8` | the faulting thread's cell holds `0x5a5a5a5a5a5a5a5a` | V3-8 |
| `ok   V3-9` | a second receive answered `0x10004003` | V3-9 |
| `ok   V3-10` | both sends of steps H0a and H0b answered `0`: each of the two names the message installed denotes a live port of the receiving task's space, observed between the receive and the answer | V3-10 |
| `1 fault(s) delivered` | exactly one delivery | `exactly_once` |
| `ok   premise 'no exception port is registered'` | three observations: the program ran in the mode the build declares as registering nothing, it recorded `0` set request(s), and both scope masks are 0. If any of the three fails the rows of this vector are **not carried out** | V4 premise |
| `ok   V4-1` | the task ended and its status word is not an ordinary end | V4-1 |
| `ok   V4-2` | `(status & 0x7f)` = 11 | V4-2 |
| `ok   V4-3` | `(status >> 8) & 0xff` = 0 | V4-3 |
| `ok   V4-4` | the cell still holds `0xffffffffffffffff` | V4-4 |
| `ok   V4-5` | the waiting thread never returned from its receive | V4-1 |
| `ok   premise 'the registration was installed and removed'` | set status 0, clear status 0, clear reply id `0x4366`, **and the task-scope mask is 0 afterwards** | - |
| `ok   V5-1` | the task ended with signal 11 and exit 0 | V5-1 |
| `ok   V5-2` | no message reached the removed port: the receive never returned | V5-2 |
| `ok   V5-3` | the cell still holds the sentinel | V5-3 |
| `ok   V6-1` | the thread scope received the raise message with `code[1]` = the address | V6-1 |
| `ok   V6-2` | the task scope answered `0x10004003` | V6-2 |
| `ok   V6-3` | descriptor[0] names the faulting thread, descriptor[1] the task | V6-3 |
| `ok   V6-4` | the faulting thread's cell holds `0x5a5a5a5a5a5a5a5a` | V6-4 |

**Bit 7 of the status word is not part of any row**: `0x0b` and `0x8b` both satisfy
`V4-1..V4-3`, and so do `0x0a` and `0x8a` for the protection kind. A transcript
that shows `0x8b` is conforming; one that shows a word whose low seven bits are 0
is not.

## 7.3 How a broken premise must be reported

`43_m1_acceptance.jsonl/verification/how_a_premise_failure_is_reported`: a premise
that does not hold is a `FAIL` that **names the premise**, never a hang and never a
row failure. The premise lines and the exact text to expect:

| FAIL line to expect | what produced it |
|---|---|
| `FAIL premise 'platform entry serves a read'` | the platform entry did not serve a read of a thread with no value |
| `FAIL premise 'the task port is named'` | index 28 answered 0 |
| `FAIL premise 'the stack region of the second thread is writable'` | call 360 was refused, so no vector could run its second thread |
| `FAIL premise 'the second thread ended'` | the first receive answered no message, or the second receive answered a message instead of its timeout: the sends and the deallocations of steps S8 to S10 would then decide another state, so V1-8, V1-10 and V1-11 are not carried out |
| `FAIL premise 'the address does not translate'` | the map or the deallocate did not answer 0, or the map returned the address 0 |
| `FAIL premise 'the pattern is written at the address and reads back from it'` | the store named an address other than X, or the read-back from X answered another value. The vector then decides **no** row, and each row line reads `--  V3-…: not carried out (the premise 'the pattern is written at the address and reads back from it' did not hold)` |
| `FAIL premise 'the fault happened at the address the test mapped'` | the fault path classified a fault at an address other than X (or of another kind): the run faulted somewhere else, so nothing about X was observed |
| `FAIL premise 'the task-scope exception port was registered'` | the set request was refused, so the vector must not proceed to the fault |
| `FAIL premise 'no exception port is registered'` | a registration was left in force for vector 4 |
| `FAIL premise 'the registration was installed and removed'` | the set or the clear request was refused |
| `FAIL premise 'the exception port is alive'` | the receive port of vector 5 was deallocated |
| `FAIL premise 'the thread port of the second thread is usable as a destination'` | the cell of the create call holds 0, so no thread scope could be registered |
| `FAIL premise 'both scopes are registered'` | one of the two registrations was refused |
| `FAIL premise 'the bootstrap name is installed at creation'` | trap 26 answered 0 |
| `FAIL premise 'the reply port is usable'` | the lookup request was refused (`0x10000003` shows that no bootstrap name was installed) |
| `FAIL premise 'the lookup answers a name for the echo service'` | the lookup answered a status other than 0, or a status 0 with no name |

A premise that fails **stops the rows that depend on it**: every later row line of
that vector reads

```
[m1]   --  V3-6: not carried out (the premise 'the address does not translate' did not hold)
```

and never `ok  `
(`spec_metadata/reading_rule.rows_of_a_failed_premise`: "a row that reads as a pass
without having been carried out … reports nothing about the system"). The group line
of a vector whose premise failed reads `FAIL`, because a group line that reads `PASS`
beside a named premise is a contradiction.

A run that produces **no** verdict at all is the other case
(`reading_rule.no_verdict_outcome`). The kernel reports it and hands the run back
instead of parking the processor, and the harness prints

```
[m1]   FAIL the run produced no verdict (43_m1_acceptance.jsonl/reading_rule/no_verdict_outcome): N thread(s) were blocked on a condition no thread of the task could produce and no call named a timeout, and the kernel ended the run instead of parking the machine
[m1]   --  V4-1: not carried out (the premise 'the run produced a verdict' did not hold)
```

with the quiescent lines the kernel printed before it (`[m1] task quiescent: …`).
A transcript in which an M1 vector ends that way is a **verdict of FAIL named after
the rule**, not a hang and not a silent stop.

## 7.4 Regression cases: one requirement broken, one row that must fail

Each injection is a local change to the kernel, a rebuild and a boot. The row named
is the one that must report `FAIL`; if that row still reads `ok  `, the check is not
carrying the requirement it claims.

**The counts.** `43_m1_acceptance.jsonl/regression_cases/m1_fault_injection` states
**28** rows in six groups (6 + 6 + 8 + 5 + 2 + 1), and the first 28 rows below are
those rows. The record's count extension lists three additional cases. M1-1g is
the historical alias of M1-1b. **this table has 31 rows: the record's 28 and the 3
additional cases**. The build checks the count against the record.

| # | what to break | row that must FAIL | what the row decides |
|---|---|---|---|
| M1-1a | keep **one** per-thread value for the task (write `TPIDRRO_EL0` at install without saving it per thread, and do not restore it on a switch) | `V1-6` and `V1-9` | the value is per thread and restored on a switch |
| M1-1b | let a created thread inherit the creator's value (do not write 0 into the new thread) | `V1-9` | a created thread starts at 0 |
| M1-1c | save/restore a **shorter** frame (e.g. skip `x19..x24`) or load the wrong slot | `V1-7` | the whole 288-byte frame is the saved set |
| M1-1d | leave the sender's destination name in the delivered header (skip the `msgh_remote_port = 0` rewrite) | `V1-3` | the three rewrites of a delivered message |
| M1-1e | keep a live name for a thread that ended | `V1-8` | the dead-name rule |
| M1-1f | select a thread by creation order instead of "became runnable first" and never wake the blocked thread | `V1-3` (a timeout instead of a message) | the wake of a receiver by an accepted send |
| M1-2a | transfer no send right in the lookup reply | `V2-2` | M1-2 itself: a name is obtained |
| M1-2b | answer with the request's identifier instead of request + 100 | `V2-5` (and `V2-2`) | the reply convention |
| M1-2c | keep a copy of the spent send-once right (deliver the answer twice) | `V2-7` | exactly one answer per send-once right |
| M1-2d | invent a transferred right in the echo reply | `V2-6` | "no right travels back" |
| M1-2e | truncate the echo body to 8 bytes or shift it by one word | `V2-4` | the body is copied byte for byte |
| M1-2f | answer the lookup with a status 0 and no name | `V2-2` | `lookup_reply.rule` |
| M1-3a | report the fault but resume at the instruction **after** it | `V3-8` | the instruction is re-executed, not skipped |
| M1-3b | fill the destination register yourself and resume | `V3-8` | "must not resume with a destination register the system filled in" |
| M1-3c | deliver without a reply right | `V3-3` | the handler can answer at all |
| M1-3d | report `code[1]` as the instruction address or a page base | `V3-6` | the address is the faulting access's |
| M1-3e | report the instruction word of another thread or 0 | `V3-7` | `code[2]` |
| M1-3f | classify a translation fault as a protection fault | `V3-5` | `fault_kind_map` |
| M1-3g | deliver one fault twice | `V3-9` | `exactly_once` |
| M1-3h | omit the two identity descriptors | `V3-4` (and `V3-4b`) | the record names the thread and the task |
| M1-3b-1 | end only the faulting thread and leave the task alive | `V4-1` | the whole task ends |
| M1-3b-2 | end the task with an ordinary word (low seven bits 0) | `V4-2` | the signal of the fault kind |
| M1-3b-3 | put a status value into the exit-code field | `V4-3` | the empty exit field |
| M1-3b-4 | let the program continue with a value in the destination register | `V4-4` | no instruction of the task runs after the fault |
| M1-3b-5 | answer the clear request without removing the registration | `V5-2` (a message arrives) and `V5-1` | `termination_rule/after_a_clear` |
| M1-3-6 | consult only the task scope | `V6-1` (the thread scope stays empty) | `registration.precedence` |
| M1-3-7 | deliver one fault to both scopes | `V6-2` | one delivery per scope |
| M1-4 | add an option bit check that refuses an unknown bit, or refuse a call for a priority value | the existing groups plus `V1-3` | `msg_option.unknown_bits`, `scheduling_contract.priorities` |
| M1-1h | drop the name of the ended thread's port from the task's space (`ipc::thread_end`: deallocate every name of the object instead of marking it dead) | `V1-10` (the dead-name deallocation answers non-zero),  | the name of a dead port survives the end of its thread |
| M1-1i | answer the deallocation of a **dead** name with a non-zero status (in `ports::deallocate`, refuse an entry whose `dead` flag is set) | `V1-10` | a dead name and a name that holds nothing are told apart by the deallocation call |
| M1-3i | install the two identity names only when a later call asks for them, or deliver a descriptor that names a port which has already died (in `msg::deliver_out`, leave `m.desc[i]` uninstalled and write 0 into the descriptor) | `V3-4` and `V3-10` | the identity names are live names of the receiving task's space at receipt |

### 7.4a What each arrival condition detects

| condition | the checks that decide it | the regressions they catch |
|---|---|---|
| **M1-1** (two threads make progress, the per-thread value differs) | `V1-1` … `V1-12` plus the `the task ran 2 thread(s) … switched N` line | a task-wide value instead of a per-thread one; a switch that does not restore the value; a switch with a wrong frame size or slot; a scheduler that never wakes the blocked thread; a created thread that inherits the creator's value; a name of a dead port that is dropped from the space |
| **M1-2** (a name from the bootstrap port, and the round trip) | `V2-1` … `V2-7` | no bootstrap name at creation; a reply that carries no right; a reply identifier that is not request + 100; a body that is truncated or shifted; a second answer to a spent send-once right |
| **M1-3** (a fault reaches the port, the instruction is re-executed) | `V3-1` … `V3-10`, `V6-1` … `V6-4`, plus the boot line `the generated fault page and the record` | a fault that is never delivered; a message with the wrong type, size or codes; a resume after the faulting instruction; a filled destination register; two deliveries; a delivery to both scopes; identity names that are not live names of the receiving task's space |
| **M1-3b** (an unhandled fault ends the task with the signal) | `V4-1` … `V4-5`, `V5-1` … `V5-3` | a task left alive with the faulting thread blocked; an ordinary end word; a signal in the wrong field; a program that continues |
| **M1-4** (the existing groups are unchanged) | §2 and §3 of this file, read again in the same boot: the eleven gate labels must each still print their verdict line | a dropped group, a group that no longer runs, a changed detail row |

## 7.5 The regression gate

`43_m1_acceptance.jsonl/regression_gate/existing_selftests` names eleven labels.
Each must still print its verdict line with `PASS` in the same boot, and the boot
must not lose a detail row of a group that printed one before:

```
MILESTONE 2B   MILESTONE 2C   MILESTONE 3A   MILESTONE 3B
PAUTH_LR       SVC_ROUTING    PLATFORM_ENTRY EC0
[proc]         [vm-contract]  [report]
```

plus, from this round, `[page-zero]`, `[shared-region]` and the three M1 groups
`[threads]`, `[messages]`, `[faults]`. A missing line is a **failure of the gate**,
not an absent observation: a group that no longer runs cannot fail. The build
already refuses a tree in which a label is printed by no source file.

## 7.6 What is not established here

* **Nothing in this section has been run.** The kernel was not booted, no vector
  was executed and no QEMU is involved on the Wall-B side. Every value above comes
  from the four records and from reading the code.
* The **frame save/restore** is stated as "the switch writes the incoming thread's
  frame into the frame slot the vector code restores". Whether the vector code
  really returns to a different context on this machine is exactly what `V1-3`,
  `V1-6` and `V1-7` decide, and only a run can say.
* The **timeouts** are measured on `CNTPCT_EL0` with `CNTFRQ_EL0 / 1000` ticks per
  millisecond and are evaluated at a switch point, because M1 has no timer
  interrupt. A boot in which `CNTFRQ_EL0` reads 0 would make a millisecond one tick
  (the fallback), and the transcripts' timeouts would be far shorter than the
  vectors' numbers; §7.2a does not depend on the timeouts (its receive is woken by
  a message), and the vectors that do (`V4`, `V5`, `V6-2`) only require "nothing
  arrived", which holds for any resolution.
* A **deadlock** (every live thread blocked with no timeout) is defined behaviour for
  the *thread* in `thread_state/blocking`, but not an acceptable end of a *run*: the
  kernel prints `[m1] task quiescent: …` and then ends the run with
  `thread::QUIESCENT_WORD` instead of parking the processor, and the harness prints
  the `FAIL` line of `reading_rule.no_verdict_outcome` and reports every row of the
  vector as not carried out (§7.3). A transcript that shows the quiescent lines
  inside an M1 vector is a **finding**: the vectors are written so that it never
  happens, and the group it belongs to reads `FAIL` when it does.
* The **identity of the two descriptors** of a raise message is judged with the
  resolution the delivery made (`ipc::note_identity`, recorded by
  `ipc::msg::deliver_out` while the two names were being installed) and with the two
  holds of steps H0a and H0b, which the program sends inside the same delivery. No
  row resolves a descriptor name after the run: the end of a task ends every name of
  its space (`right_lifecycle/insert_move_destroy`, `destroy`), which is what the
  record's `identity_rows` rule forbids as evidence.
* The **handler that faults** (`delivery_semantics/handler_that_faults`) has no
  special case here: it produces a second fault of its own and the same rules apply.
  No vector exercises it, so its behaviour is unobserved, which is what the record
  says of the reference system too.
* `mach_port_mod_refs` (trap 19) implements the delta and refuses a right the name
  does not hold, but no vector exercises it; its status values are checked only
  against `port_right_contract.minimum_set.calls` by reading.
* **Preemption and priorities are not implemented**, as `scheduling_contract`
  requires for M1. A system that added them must not weaken any rule of §7.2.

## Failed launch and commpage data regressions

| Injection | Row that must fail |
|---|---|
| Force the guard reservation to fail in `exec::map_segments_at` | `exec: load FAILED: GuardReservation`, `MILESTONE 2C`, `MILESTONE 3A`, `MILESTONE 3B`, `[report]` and the named LFT premise (the first image cannot load) |
| Omit `teardown()` in `payload_run::failed_launch` | `LFT-2` and `[payload] failed image launch teardown: FAIL` |
| Map the first data page with `Attributes::USER_RX` | `CPX-1` |
| Map the second data page with `Attributes::USER_RX` | `CPX-2` |
| Supply the first data-page address in the Milestone 3B `pfz=` launch string | `CPX-3` |

## SIMD and floating-point state

The exception probe reports `SIMD-1`, `SIMD-2` and
`[simd] exception preservation`. The M1 two-thread vector reports `SIMD-3`,
`SIMD-4` and `[simd] thread context`. Both groups require the independent
pre-exception snapshots and the relevant integer call/communication result.

| Injection | Row that must fail |
|---|---|
| In `vectors.S`, after saving the guest SIMD registers overwrite V0, and omit restoration of Q0 or restore only D0 | SIMD-1 and SIMD-2 |
| In `vectors.S`, change FPCR or FPSR after saving it and omit its restoration | SIMD-1 and SIMD-2 |
| In `thread::switch`, omit the SIMD context replacement when selecting the child, so it receives the outgoing parent's saved context | SIMD-3 |
| In `thread::switch`, omit copying the selected SIMD context into the exception frame | SIMD-4 |

## Ordinary process identity

`30_report_and_exit.jsonl/test_vector/ordinary_identity_consistency` adds
PID-1 through PID-6 without replacing any M1 or report verdict. The M1 rows
exercise actual EL0 calls through both selector forms and two threads. The
report rows read back initialized output cells and an actual exited task.

| Injection | Row that must fail |
|---|---|
| Return the reserved system-initialization PID from the common `bsd::h_getpid` handler | PID-1 and PID-2 |
| Make the query return a distinct value on the child thread | PID-2 |
| Leave the positive self-target check in `bsd::raise_on_self` on PID 1 | PID-3 |
| Use PID 1 for the explicit target comparison in `dyld_init::csops_common` | PID-4 |
| Skip the PID check on a readable audit token, or compare it with PID 1 | PID-5 |
| Record the ordinary task end under PID 1, or consume the pending record before refusing the wrong positive PID | PID-6 |

## 8. The filesystem layer (`50_vfs_contract.jsonl`)

Wall-B built this block and did **not** run it. Every value below is what the
implementation derives from a record; none of it is an observation.

The block runs after the payload run and before the exception self-test, and it
drives the real BSD dispatcher from EL1 with the calls and the arguments the eight
`test_vector` records state. Its buffers are the check's own two pages; its
premises are the build's list of what it placed and a sentinel written to a cell
it mapped itself — never the answer of the call under test.

This section describes the block as it is built today. Three vector records were
revised after the block's rows were written — `test_vector/root_and_relative_open`
(`revision_note/relative_open_without_a_directory_change`),
`test_vector/enumeration_sets` (`revision_note/enumeration_byte_account`) and
`test_vector/mapped_file_matches_read` (`revision_note/mapping_page_tail`) — and
the rows and premises below are the earlier text: **they are not yet the revised
vectors' rows**. The write path of §8.7 and the registration checks are written
against the revision (`backend_contract/staging_tree.one_binding_per_call`,
`refusal_order/decision_order` field `scope.standard_descriptors`). Closing the
gap is the vector work of a later round and not part of this one.

### 8.1 The lines the block prints

The `N placed node(s)` count of the third line is the number of **paths** the
backend presents, and the build derives it (`cargo:vfs_placed_nodes` in the build
transcript, asserted against the tree it wrote):

* `7` — the paths the kernel places itself: `/dev/null`, `/etc/motd`, `/hello`,
  `/link`, `/usr/bin/true`, `/usr/lib/dyld`, `/usr/share/pattern.bin`. This is the
  number a build without `KITSUNE_PAYLOAD_DIR` prints.
* `8` — the same seven plus `/usr/bin/hello`, when the build stages its own dummy
  payload (`target/dummy_payload`, three files: `usr/bin/hello`, `usr/bin/true`,
  `usr/lib/dyld`). Three files do not make three new paths: `/usr/bin/true` and
  `/usr/lib/dyld` are paths the kernel places too, so the payload's bytes are what
  those two names serve and each name is presented once. `7 + 1 = 8`.

The same rule fixes the `> 3a: embedded file …` lines of group 3a: one line per
placed node, so 7 without a payload tree and 8 with this build's dummy payload.
A transcript that counts 8 there and 7 in §8.5's list is not a disagreement
between two rounds; it is a build with the dummy payload against a section that
lists the seven the kernel places.

```text
---------------------------------------------
[vfs] the filesystem layer (50_vfs_contract.jsonl)
[vfs]   7 placed node(s), 41 row(s) of 8 vector(s), 21 refusal(s) of the read-only table
[vfs]   <premise lines, then 41 row lines, per vector>
[vfs] root and relative open: PASS
[vfs] enumeration: PASS
[vfs] type report: PASS
[vfs] name resolution errors: PASS
[vfs] directory read and descriptor life: PASS
[vfs] capability absence: PASS
[vfs] read-only tree and case policy: PASS
[vfs] mapped file: PASS
[vfs] the filesystem layer: PASS
```

A row line is `[vfs]   <ID> ok   <what it observed>` or
`[vfs]   <ID> FAIL <what it observed>`. The verdict topic of each vector is the
record's own `verdict` string, generated into the kernel, so a renamed topic is a
build-time difference and not a silently different line.

### 8.2 The 41 rows, and what each must read

`FAIL premise '<name>'` replaces the row lines that depend on it; the dependent
rows are then **not printed at all** and the vector's verdict is `FAIL`. That is
the required behaviour (`reading.premise`), not a missing line.

| row | the line must read | one edit that must turn it `FAIL` |
|---|---|---|
| VF1-1 | `the root opens by name: value N carry false`, `N >= 0` | `vfs/ops.rs`, `open_path`: answer `ENOENT` when `path == b"/"` |
| VF1-2 | `mode` masked `0x4000` | `vfs/ops.rs`, `publish`: `st_mode: spec::S_IFREG \| permissions(..)` |
| VF1-3 | `value` greater than 0 | `vfs/ops.rs`, `h_getdirentries`: answer `ok(0)` for the first call |
| VF1-4 | the inode of D obtained by openat + fstat equals the inode from enumeration | return the base directory itself instead of the named directory |
| VF1-5 | openat(D, F) succeeds for a listed file absent at root; openat with an absolute path succeeds | use the current directory instead of the supplied descriptor in h_openat |
| VF1-6 | relative open(D) succeeds, relative open(F) answers ENOENT; no chdir occurred | resolve the path-form open from the most recently visited directory instead of cwd |
| VF2-1 | `'.' Some((1, 4)) '..' Some((1, 4)) '.vfs' Some((1, 4))` | `vfs/tree.rs`, `entry_at`: return `None` for ordinals 0 and 1 |
| VF2-2 | `the set of 8 name(s) equals the 5 the build placed plus …` | `vfs/tree.rs`, `entry_at`: skip the dedupe of a repeated component |
| VF2-3 | ordinary and small-buffer passes reach EOF without error; both write only whole, initialized records; the small pass takes multiple calls and returns the whole set | write one byte less than the record length, or return EINVAL instead of ending a nonempty batch |
| VF2-4 | `lseek(0) -> 0` and equal record counts | `vfs/mod.rs`, `seek`: ignore a directory descriptor's `0`/`SEEK_SET` |
| VF2-5 | the reserved name opens and enumerates 4 records | `vfs/tree.rs`, `lookup`: return `Missing` for `VFS_ROOT_NAME` |
| VF2-6 | the capability directory holds 2 names | `vfs/tree.rs`, `lookup` (`Res::Root`): answer `Missing` for `CAPABILITIES_NAME` |
| VF3-1 | `0x41ed 0x81a4 0xa1ff` | `vfs/tree.rs`, `Kind::file_type`: return `S_IFREG` for `Link` |
| VF3-2 | `file 19 (placed 19) link target 9 (placed 9)` | `vfs/ops.rs`, `publish`: report the *target's* length for a file |
| VF3-3 | `0x81a4 length 19 inode 0x…` with a non-zero inode | `vfs/ops.rs`, `publish`: build the `Stat64` from a fresh descriptor number instead of the object |
| VF3-4 | `file 8 dir 4 link 10` | `vfs/ops.rs`, `h_getdirentries`: write `0` as the type byte |
| VF3-5 | masked value one of the table's and the unmasked one larger | `vfs/ops.rs`, `publish`: `st_mode: obj.kind.file_type()` without permissions |
| VF4-1 | `-> 2 carry true` | `vfs/mod.rs`, `resolve_at`: treat an empty path as `.` |
| VF4-2 | `-> 20 carry true` | `vfs/mod.rs`, `resolve_at`: drop the trailing-slash rule |
| VF4-3 | `-> 20 carry true` | `vfs/mod.rs`, `walk`: continue past a component that is not a directory |
| VF4-4 | `63 without truncation` | `vfs/mod.rs`, `walk`: `component = &component[..spec::NAME_MAX]` |
| VF4-5 | two equal, non-zero inodes | `vfs/mod.rs`, `walk`: treat the bytes between two separators as a component |
| VF4-6 | two equal, non-zero inodes | `vfs/mod.rs`, `walk`: return `ENOENT` for `..` at the root |
| VF5-1 | `is refused with 21 … bytes intact true` | `vfs/mod.rs`, `read`: answer `Ok(0)` for a directory |
| VF5-2 | `getdirentries -> N (N byte(s))` with `N > 0` | `vfs/mod.rs`, `read`: `advance(fd)` before answering `EISDIR` |
| VF5-3 | `first entry "." on both` | `vfs/mod.rs`, `open_obj`: initialise `index` from the last descriptor of the same directory |
| VF5-4 | `close succeeds once (0) … answers 9 twice (-1) … (-1 and -1)` | `vfs/mod.rs`, `close`: leave the slot `open` |
| VF6-1 | `the list of facilities is a fact and it is empty: 2 name(s)` | `vfs/tree.rs`, `lookup` (`Res::Caps`): answer `Facility` for `"."` |
| VF6-2 | `an absent facility answers 45 for its name: [45, 45, 45, 45, 45]` | `vfs/tree.rs`, `lookup` (`Res::Caps`): return `Missing` for a known name |
| VF6-3 | `-> 2 carry true` | `vfs/tree.rs`, `lookup` (`Res::Caps`): answer `Facility` for every name |
| VF6-4 | `16 byte(s) "0000000000000000"` | `vfs/tree.rs`, `data` (`Res::Field`): report the mount index instead of the word |
| VF7-1 | `answers 30 and returns no descriptor` | `vfs/ops.rs`, `refuses_change`: answer `ENOTSUP` (45) |
| VF7-2 | `mkdir -1 unlink -1 rename -1 answer 30 and the tree is unchanged (true)` | `vfs/ops.rs`, `h_unlink`: perform the removal and answer 30 |
| VF7-3 | `answers 30 (-1) and the listing still holds 0 name(s)` | `vfs/ops.rs`, `h_setxattr`: answer `ok(0)` |
| VF7-4 | `a flush of an unchanged object answers 0: 0` | `vfs/ops.rs`, `h_fsync`: answer `EROFS` |
| VF7-5 | `answers 2 (-1), and the file states "1"` | `vfs/tree.rs`, `lookup`: compare names case-insensitively |
| VF8-1 | `value 0x…` a multiple of `0x4000`, `carry false` | `vfs/ops.rs`, `map_place`: pass `align = 0` to `vm::map_region` |
| VF8-2 | the head agrees with read; the byte at EOF−1 equals the build input and the last byte of the file granule is readable and zero | unback pages after rounding EOF to a hardware granule rather than the file granule |
| VF8-3 | `the mapping survives close (0) and still reads the same bytes` | `vfs/ops.rs`, `h_close`: `vm::unmap` the frames the descriptor backed |
| VF8-4 | `answers 13` | `vfs/ops.rs`, `map_file`: drop the `PROT_WRITE`/`MAP_SHARED` check |
| VF8-5 | a fresh valid descriptor with offset 1 answers EINVAL | round the offset down and map the wrong bytes |

### 8.3 The premises, and the exact wording of a failed one

A premise line is `[vfs]   ok   premise '<name>': <what it observed>`; a failed one
is `[vfs]   FAIL premise '<name>': …` followed by
`[vfs]   FAIL premise '<name>' did not hold: the rows that need it are reported as not carried out`.
The names, and how to break each on purpose:

| premise | break it by |
|---|---|
| `the placed tree holds a directory entry and a regular file` | `build.rs`, drop `/hello` from the placed tree |
| `the observation cells are writable` | map the data page read-only in `selftest::page` |
| `the placed tree holds at least three entries` | place one file below the root |
| `the placed names are known to the harness` | make `h_open` refuse `/` |
| `the placed tree holds a directory, a file and a link` | drop `/link` from the placed tree |
| `the root enumerates` | answer `ok(0)` from `h_getdirentries` |
| `the placed tree holds a file and a directory at the root` | place only directories below the root |
| `a directory opens` | make `open_path` refuse a directory with `EISDIR` |
| `the mounted backend has no capability` | set bit 0 of the mount's capability word in `build.rs` |
| `a lettered name exists whose case-swapped form is absent` | place `/DEV` as well as `/dev` |
| `a placed file of one page or more exists` | shrink `PATTERN_LEN` below `0x4000` in `build.rs` |
| `the address cells are writable` | map the data page read-only |

### 8.4 The initial stack, and the transcripts that predate this revision

`stack::DEFAULT_STACK_PAGES` is 64 (256 KiB) instead of 4 (16 KiB):
`macho_loader.jsonl/struct/entry_point_command.stacksize_rule` leaves the size to
the kernel, and a dynamic linker's startup read below the 16 KiB bottom and
stopped on a translation fault. The lines that carry the stack are therefore
expected to change, and **none of the two values below was observed by Wall-B**:

| line | before | expected from this revision |
|---|---|---|
| `> 3a: stack [..] N page(s), arg_bytes=368` | `[0x16fdfc000..0x16fe00000) 4 page(s)` | `[0x16fdc0000..0x16fe00000) 64 page(s)` |
| `> 3b: stack [..] N page(s) top=…` | `[0x16fdfc000..0x16fe00000) 4 page(s)` | `[0x16fdc0000..0x16fe00000) 64 page(s)` |
| `> 3a: apple[5] = "main_stack=0x16fdffff0,0x3ff0,0x16fdfc000,0x4000"` | as shown | `main_stack=0x16fdffff0,0x3ff0,0x16fdc0000,0x40000` |
| `> pauth_lr: … stack [0x16fdfc000..0x16fe00000) sp=…` | as shown | `stack [0x16fdc0000..0x16fe00000)` |

The three `[vfs] open(…)` trace lines a loader's transcript carries are unchanged
in shape; the open of a name that is not in the tree still answers `ENOENT` and is
traced.

### 8.5 What is required of the run

1. `cargo build --release` finishes with **zero** warnings and `build.rs` passes.
2. The boot transcript holds the ten `[vfs]` lines of §8.1, all `PASS`.
3. Every row line of §8.2 is present with `ok`; a missing row is a failure.
4. No `[vfs]   FAIL` line and no `FAIL premise` line other than one produced by
   §8.3 on purpose.
5. The stack lines of §8.4 read the expected values.
6. Every earlier group's verdict and detail rows are unchanged, except the stack
   lines above and the `3a: embedded file …` lines, which now list the whole
   placed tree, one line per node and in path order, because the one table of what
   the system serves is the tree's: `/dev/null`, `/etc/motd`, `/hello`, `/link`,
   `/usr/bin/true`, `/usr/lib/dyld`, `/usr/share/pattern.bin` — seven lines — and,
   when the run's build staged its dummy payload, one more for
   `/usr/bin/hello`, eight lines in all. `/usr/bin/true` and `/usr/lib/dyld` are
   one line each even though both the kernel and the payload supply them (§8.1).
7. No `[vfs] refusing to bind call …` line (§8.7). That line is printed only when
   the filesystem layer meets a call number another module has already bound; it
   is the runtime half of the check, and its presence means the console route has
   been taken over again.

### 8.6 What this section does not establish

No part of this block has been run. In particular, unobserved here:

* the descriptor numbers the layer hands out (any value `>= 0` is conforming);
* the order of the entries of any directory (no row depends on it);
* the fault an access to a page past the object's length produces — the record
  requires the bus signal 10 and no row of this block measures it, because a fault
  needs a handler and an observation of its own;
* the bytes between the object's last byte and the end of its final page read as
  zero: the kernel's granule is 4 KiB and the record's alignment is 16 KiB, so no
  leaf descriptor can end the object inside that page. Left as a stated limit, not
  as a pass;
* whether the case-swapped name would resolve on a mount that declares
  `case_sensitive 0` (no such mount exists in this table).

### 8.7 The write path, and the check one call number has one implementation

`backend_contract/staging_tree.one_binding_per_call` states the rule: "a call
number has exactly one implementation in a system, and that implementation decides
between the kinds of object a descriptor number may be bound to", and forbids
"two entries of one structure keyed by the call number". `write` (4) is answered
by exactly one handler, `syscall::bsd::h_write`, and that handler decides between
the destinations:

| descriptor | route | answer |
|---|---|---|
| 0 (`write_entry::FD_STDIN`) | the console, `syscall::bsd::console_write` | 9 (`EBADF`: the standard input is open for reading only) |
| 1, 2 (`FD_STDOUT`, `FD_STDERR`) | the console, `syscall::bsd::console_write` | the count accepted, or 22/14/… |
| 3 and above, not open | the descriptor table of the filesystem layer, `vfs::ops::write_file` | 9 |
| 3 and above, open on the read-only tree | the same | 30 (`EROFS`) |

The three standard descriptors reach none of the six steps of
`refusal_order/decision_order` — the record says so and says why: "30 (EROFS) is
not an answer they may have. A system that applies step 5 to them answers a
console write with a refusal from a store that was never asked." `write_file` is
the store's route and decides the arguments (22, 14), then the descriptor (9),
then the mount (30); its descriptor step is reached in practice, for every number
that is neither open nor one of the three, so it is a branch and not a dead
guard.

**What went wrong once.** `vfs::ops::install()` bound call 4 as well — the
refusal table lists it (`backend_contract/staging_tree.changes.table`, answer 30)
and the walk bound every row of that table. The filesystem layer is installed
last, so its handler replaced `h_write`, and the console branch of `h_write` could
not be reached at all. Descriptors 1 and 2 are not in the filesystem layer's
table, so the replacement answered them at its descriptor step — 9, `EBADF` — and
no byte a program wrote reached the console; every later report of every group
then failed at the call that reports it. (The round-12 report describes those
writes as answering `EROFS`. Read against this code the answer is 9: `write_file`
refuses `!is_open(fd)` before it reaches the mount. Wall-C's transcript settles
which value the run produced, and the row to compare is the payload program's own
report, not this table.)

**What now refuses it, before the image exists.**

| check | where | what it refuses |
|---|---|---|
| one number twice in a table | `syscall/bsd.rs`, `vfs/ops.rs`: `const _: () = assert!(repetitions(CALLS) == 0, …)` | two rows of one table with one call number |
| the filesystem layer and `syscall::bsd` bind no common number | `vfs/ops.rs`: `const _: () = assert!(overlaps(CALLS, crate::syscall::bsd::CALLS) == 0, …)` | `write` (4) or `read` (3) bound by both modules — the defect above, as a compile error |
| a row of the refusal table that another module answers | `vfs/ops.rs`, the `REFUSAL_NUMBERS` walk assertion | letting the generated table bind 4 through `h_creates`; the message names `ANSWERED_ELSEWHERE` |
| a call declared answered elsewhere is one, and is bound once by the table it names | `vfs/ops.rs`, the `ANSWERED_ELSEWHERE` assertion | a stale entry: a number no longer in the table, or no longer bound outside |
| one call number, one implementation, whole tree | `build.rs`, `verify_call_ownership` (`cargo:call_ownership=…` in the build transcript) | any call number bound by two modules, with the files and the number in the message; `write` and `read` must be bound by `src/syscall/bsd.rs` alone |
| the second bindings that exist today | `build.rs`, `KNOWN_SECOND_BINDINGS` | a **new** duplicate (11 numbers are recorded with the module that answers each: `getpid`, `getuid`, `geteuid`, `getegid`, `getgid`, `issetugid`, `thread_selfid`, and Mach slots 19, 31, 32, 47). An entry that is no longer a duplicate also fails: the list cannot rot |
| the late layer cannot replace an earlier answer | `vfs/ops.rs`, `bind`: `syscall::has_bsd(number)` | a binding that would replace a handler, reported as `[vfs] refusing to bind call N: …` and **not** performed — the console keeps answering |

Wall-B ran none of these on a machine. What was observed is only the build, by
introducing each mistake on purpose and reading the message that stopped it:

| mistake introduced | the check that stopped the build | the message |
|---|---|---|
| `Binding { number: 4, handler: h_fsync }` added to `vfs::ops::CALLS` | `build.rs`, the `write`/`read` assertion | `write (4) is bound by ["src/syscall/bsd.rs", "src/vfs/ops.rs"]: the console route needs exactly one implementation …` |
| `Binding { number: 6, … }` written twice in `vfs::ops::CALLS` | `build.rs`, the duplicate rule | `call 6 of the bsd table is bound by ["src/vfs/ops.rs", "src/vfs/ops.rs"], which is two implementations of one call number …` |
| `ANSWERED_ELSEWHERE` emptied | the `REFUSAL_NUMBERS` walk assertion (compile time) | `vfs::ops: a row of the refusal table is a call syscall::bsd binds; name it in ANSWERED_ELSEWHERE instead of letting the walk bind it` |
| `("bsd", 9999, …)` added to `KNOWN_SECOND_BINDINGS` | `build.rs`, the stale-entry rule | `KNOWN_SECOND_BINDINGS records call 9999 of the bsd table (…) and no two modules bind it: the entry is stale` |
| `Binding { number: 3, handler: h_fsync }` added to `vfs::ops::CALLS`, with the `build.rs` call commented out | the `overlaps` assertion (compile time) | `vfs::ops and syscall::bsd bind the same call number: the console route and the filesystem route are two branches of one handler, not two handlers` |

The last experiment needed the `build.rs` call commented out because that check
runs first and stops the build before the compiler sees the table; with both in
place the earlier message is the one a reader sees, and either one refuses the
mistake. The `[vfs] refusing to bind call …` line is a runtime behaviour and has
not been observed at all: no step of this revision reached it.

## QEMU virt interrupt and timer bring-up

Scope: one CPU, GICv2, no Secure-world or EL2 virtualization, EL1 physical timer.
Pin the machine profile for verification; the test is not an EL0 sleep test.

    qemu-system-aarch64 -machine virt,gic-version=2,secure=off,virtualization=off \
      -smp 1 -cpu max,pauth-impdef=on -nographic -monitor none -nic none \
      -kernel target/aarch64-unknown-none/release/kitsune-kernel

Repeat with -cpu cortex-a72. Require the three named IRQ lines, aggregate
PASS, all prior groups, and idle. An IRQ that never arrives must fail a
bounded probe and not hang the boot. Idle-run timeouts do not count as
guest failures.

| Row | Required observation | Isolated negative control |
|---|---|---|
| IRQ-1 | timer expiry becomes pending while the IRQ bit is masked; delivery count has not moved | do not enable the timer |
| IRQ-2 | one EL1 SPx IRQ, INTID 30, timer ENABLE and ISTATUS, no early fire, execution resumes | do not enable the GIC PPI |
| IRQ-3 | no repeat during the quiet interval, then a second arm gives a new delivery | omit the EOIR for an acknowledged IRQ |

The fixed MMIO mappings can raise the kernel's permanent page-table
baseline. Teardown passes when the before/after counts match, rather than
assuming the old baseline. This slice still has no timer-driven scheduling
or user-facing sleep ABI, no SMP interrupt routing, and no real hardware
measurement.

## Integrated Mach wait and modern virtio-blk

Build the release kernel, then create and attach a fresh read-only QEMU image:

    python3 tests/make_virtio_fixture.py target/virtio.raw
    qemu-system-aarch64 -machine virt,gic-version=2,secure=off,virtualization=off \
      -smp 1 -cpu max,pauth-impdef=on -nographic -monitor none -nic none \
      -global virtio-mmio.force-legacy=false \
      -drive if=none,id=fixture,file=target/virtio.raw,format=raw,readonly=on \
      -device virtio-blk-device,drive=fixture \
      -kernel target/aarch64-unknown-none/release/kitsune-kernel

Repeat with Cortex-A72. The same boot must report all three IRQ, all three
WAIT, all three BLK, and all forty-one VFS detail rows, then reach idle. Match
the old subsystem verdicts as well as the new assertions. The new board
mapping adds a permanent table: compare each teardown against that boot's
initial baseline, not a hard-coded older table count.

| Row | Required observation |
|---|---|
| WAIT-1 | timebase ratio converts physical ticks; null output refuses and deadline zero succeeds |
| WAIT-2 | one hardware IRQ, absolute clock at or past the requested deadline, and original Mach carry preserved |
| WAIT-3 | a peer runs after the wait begins and before its deadline; one real IRQ makes the sleeping caller eligible |
| BLK-1 | modern queue and a nonzero capacity |
| BLK-2 | two valid completions; all 512 bytes match in both distinct sectors |
| BLK-3 | LBA equal to capacity is rejected without consuming another submission or touching the caller's buffer |

Omit the drive on one run: only BLK is not run. Use
'make_virtio_fixture.py --wrong-byte' for a separate image: queue setup and
bounds checks still pass, but BLK-2 and its aggregate fail, and the boot
still reaches idle. If the SDK-free external hello bundle is available,
repeat the good drive case with that bundle staged at build time; the same
boot must print the external hello and exit it with status 0, zero unhandled
calls and zero EL0 faults.

Virtio completion is polled in this slice; the Mach sleep path is
interrupt-driven and uses the cooperative scheduler. POSIX sleep, signal
interruption, on-disk filesystems and SMP aren't tested here.

### Disk-backed VFS staging volume (KBLKFS1)

This is a flat, private test format, not HFS+, APFS, or macOS rootfs. The
kernel claims one virtio disk and reads sector zero. A valid KBLKFS1 image
appears as `/Volumes/KitDisk` and `/.vfs/mounts/1`; the already-established
embedded root stays active. Data are fetched from the block device on demand.
Disk mmap is refused with ENOTSUP; execution from disk is not implemented.

Generate the test-owned raw image with
`python3 kernel/tests/make_disk_vfs_fixture.py kernel/target/disk-good.raw`.
Boot with modern MMIO (`-global virtio-mmio.force-legacy=false`), read-only
`-drive if=none,id=blk0,file=kernel/target/disk-good.raw,format=raw,readonly=on`
and `-device virtio-blk-device,drive=blk0`. Observe the KBLKFS1 mount marker,
DISK-1/2/3 PASS, and kernel idle. Also run three controls:

- no drive: existing VFS still passes; there is no disk mount;
- `--bad-offset`: reject malformed metadata, no mount, reach idle;
- `--wrong-byte`: mount succeeds, DISK-2 FAIL (byte comparator), reach idle.

Older raw BLK-1/2/3 fixture images continue to use their existing block probe.

## Staged namespace and disk-backed file integration

Independent QEMU 10.0.13 runs on both `max,pauth-impdef=on` and
`cortex-a72` (single Cortex CPU, `virt` with GICv2) confirmed:

- Default VFS: 41/41. Hardware timer IRQ and Mach wait: three rows each.
- `KBLKFS1 mount: PASS /Volumes/KitDisk files=1`; DISK-1/2/3 and aggregate
  PASS. The disk-backed file was opened, read across a sector boundary, and
  checked for descriptor/offset and mutation behavior. This is a synthetic
  read-only image, not APFS, HFS+, a root mount, or writable storage.
- With a staged `/Volumes/Other`, the disk mount and staged namespace
  coexist in the manifest. The same boot's original synthetic Mach-O tested
  argv, relative and absolute links, empty directory enumeration, dangling
  links, loops, and no host file traversal. Eight predicates passed and the
  guest exited 0 (48 traced calls, zero missing calls or EL0 faults). Both
  kernels reached idle. The test does not boot the actual zsh.
- Negative and standalone checks: changing only the /etc link failed its
  predicate with guest status 91; a malformed disk header was rejected;
  changing a data sector independently failed DISK-2; no disk left default
  VFS working. The host-only sentinel bytes were absent from the ELF.

The synthetic root fixture and build inputs are described in
[macOS-compatible root namespace](../docs/macos-rootfs.md).
