//! The port-name namespace of the single task, and the traps that hand out a
//! name.
//!
//! Two records of `specs/mach_traps.jsonl` decide everything here:
//!
//! * `mach_trap_return/trap_return_convention` — a trap whose table entry has
//!   `returns_port = 1` reports *success* as a non-zero name in `x0` and
//!   *failure* as `0`, with no status value anywhere and no condition flag. Its
//!   `failure_conditions` list the five situations in which that failure must be
//!   produced.
//! * `mach_trap_descriptor/trap_table_entry_semantics.returns_port_failure` —
//!   the flag is a property of the *index*: `26`, `27`, `28`, `29` and `50` are
//!   the port-returning ones, and every other trap reports a failure with a
//!   non-zero `kern_return_t`. The list is generated from the record
//!   (`syscall::spec::PORT_RETURNING_INDICES`), so it is not transcribed here.
//!
//! `mach_ipc_vm.jsonl/port_namespace` fixes the name encoding an install
//! produces — `(index << 8) | generation`, the generation in the low eight bits
//! — and says that the index space is finite, "so an install of one more name
//! can fail". The numeric sizes are this kernel's own choice: the record marks
//! the name-table size, the right supply and the special reply port limit as
//! `unobserved`.
//!
//! Which of the five failure conditions can hold here is stated next to the code
//! that produces them:
//!
//! | condition | in this kernel |
//! |---|---|
//! | `namespace_full` | implemented: the name table has `MAX_NAMES` slots |
//! | `no_right` | implemented: the supply of port objects has `MAX_PORT_OBJECTS` slots |
//! | `special_reply_port_limit` | implemented: `MAX_SPECIAL_REPLY_PORTS` per thread |
//! | `caller_gone` | cannot hold: the only caller is the running thread of the only task, and no state machine exists in which it is not live |
//! | `denied_before_the_trap` | cannot hold: this kernel has no policy engine, so no refusal exists before a trap runs |
//!
//! A trap that is *not* port-returning keeps the opposite convention: its
//! failure is a non-zero `kern_return_t`. `mach_port_allocate` is one of those,
//! so it answers `NO_SPACE` when it cannot install a name instead of answering
//! `0`.
//!
//! Two kinds of call *judge* a name instead of handing one out — the target
//! argument of the VM family and the thread name of `__pthread_kill` — and
//! `vm_target_name_acceptance/task_target_denotation` fixes how: the argument is
//! resolved in the caller's name space and the request is accepted when what it
//! resolves to is the caller, never when it equals one value the system
//! remembers. [`denote`] and [`denotes_kind`] are that resolution and they read
//! the table without changing it: installing a name in order to compare the
//! argument with it would consume a slot and spend the value the caller's next
//! allocation would have returned (`side_effect_free`).
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::constants::mach_port_name;

/// Number of name slots in the caller's namespace (`port_namespace`: a finite
/// index space; the size is this kernel's).
pub const MAX_NAMES: usize = 24;
/// Number of port objects this kernel can hand out. Three of them are the
/// thread, task and host self ports, which exist from boot.
pub const MAX_PORT_OBJECTS: u32 = 12;
/// Special reply ports one thread may hold at the same time.
pub const MAX_SPECIAL_REPLY_PORTS: u32 = 4;
/// The port objects that exist before any trap runs: the thread, task and host
/// self ports.
pub const BOOT_OBJECTS: u32 = 3;

/// One of the three rights of `42_port_messaging.jsonl`,
/// `port_right_contract/minimum_set`.
///
/// The values are the record's: `MACH_PORT_RIGHT_SEND` is 0,
/// `MACH_PORT_RIGHT_RECEIVE` is 1 and `MACH_PORT_RIGHT_SEND_ONCE` is 2. M1 needs
/// these three and no others, and a name holds exactly one of them in this
/// kernel: the set a name holds is a set of references to one right, which is
/// what `right_lifecycle/destroy` means by "the reference count of every right
/// the name holds falls by one".
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Right {
    /// `MACH_PORT_RIGHT_RECEIVE` (1): one live receive right per port, and the
    /// presence of the port.
    Receive,
    /// `MACH_PORT_RIGHT_SEND` (0): many references.
    Send,
    /// `MACH_PORT_RIGHT_SEND_ONCE` (2): one send, and the right is spent by it.
    SendOnce,
    /// `MACH_PORT_RIGHT_DEAD_NAME` (4): what a name holds once the port it named
    /// ended. It is not a right that a call can use — `dead_name_contract/
    /// dead_and_absent` fixes that a send and a receive through it fail — it is the
    /// reference the name keeps so that the deallocation call can drop it and answer
    /// `0` for it, which is the one observation that tells a dead name apart from a
    /// name that holds nothing.
    Dead,
}

impl Right {
    /// The `mach_port_right_t` value of the record.
    pub const fn value(self) -> u32 {
        match self {
            Right::Send => 0,
            Right::Receive => 1,
            Right::SendOnce => 2,
            Right::Dead => crate::ipc::spec::RIGHT_DEAD_NAME,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Right::Receive => "receive",
            Right::Send => "send",
            Right::SendOnce => "send-once",
            Right::Dead => "dead name",
        }
    }

    /// True when the right permits sending a message to the port.
    pub fn can_send(self) -> bool {
        matches!(self, Right::Send | Right::SendOnce | Right::Receive)
    }
}

/// What one installed name refers to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `thread_self_trap` (index 27): the thread's self port.
    ThreadSelf,
    /// `task_self_trap` (index 28): the task's self port.
    TaskSelf,
    /// `host_self_trap` (index 29): the host self port.
    HostSelf,
    /// `mach_reply_port` (index 26): the thread's reply port, installed once.
    ReplyPort,
    /// `thread_get_special_reply_port` (index 50): one port per call.
    SpecialReplyPort,
    /// `_kernelrpc_mach_port_allocate_trap` (index 16): a port of the caller's.
    Allocated,
    /// The bootstrap name `0x00000101` a task holds from creation
    /// (`42_port_messaging.jsonl`, `bootstrap_port_contract/task_start`).
    Bootstrap,
}

impl Kind {
    /// True for the three self ports, whose objects exist before any trap runs.
    fn object_exists(self) -> bool {
        matches!(self, Kind::ThreadSelf | Kind::TaskSelf | Kind::HostSelf)
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::ThreadSelf => "thread_self",
            Kind::TaskSelf => "task_self",
            Kind::HostSelf => "host_self",
            Kind::ReplyPort => "mach_reply_port",
            Kind::SpecialReplyPort => "special_reply_port",
            Kind::Allocated => "mach_port_allocate",
            Kind::Bootstrap => "bootstrap",
        }
    }
}

/// One name slot.
///
/// A name holds one right of one port object (`right_lifecycle/name_encoding`:
/// the name is `(index << 8) | generation` and it *selects a slot*; the right is
/// what the slot carries). `refs` is the number of references of that right the
/// name holds, which is what `MOVE_SEND` decrements and what `deallocate` drops
/// one of.
#[derive(Clone, Copy)]
struct Entry {
    name: u32,
    kind: Kind,
    /// The port object the name refers to, in [`crate::ipc`]'s table.
    obj: u16,
    right: Right,
    refs: u16,
    /// True when this name's install took one slot of the port-object supply, so that
    /// the release of the name gives it back exactly once. A name installed for a
    /// right that *arrived* in a message (`install_object`) took none.
    counts_object: bool,
    /// The name is a **dead name**: the port it referred to ended, the slot is
    /// still occupied and still resolves to the object, and no right of it is
    /// usable any more.
    ///
    /// `right_lifecycle/destroy`: "the last reference of the receive right ends
    /// the port: … every holder of a send right or of a send-once right for it
    /// holds a dead name", and `dead_port.send` /`dead_port.receive` fix what
    /// such a name answers. `40_threads_and_scheduling.jsonl/syscall_contract/
    /// thread_terminate.what_another_thread_observes[0]` is the case this field
    /// exists for: "the name the ended thread held for its own port becomes a
    /// dead name: a send to it fails with MACH_SEND_INVALID_DEST". The name is
    /// kept instead of removed, because a name is what another thread, a
    /// descriptor of a delivered message or a later deallocate names, and a
    /// removed name could not tell a dead destination from a name the caller
    /// never held.
    dead: bool,
}

/// The namespace and the two small supplies the failure conditions bound.
struct State {
    names: [Option<Entry>; MAX_NAMES],
    /// Port objects in use, including the three that exist from boot.
    objects: u32,
    /// Special reply ports the thread holds.
    special: u32,
    /// The thread's reply port name, installed by the first index-26 call.
    reply: Option<u32>,
    /// Generation of the next install; the low eight bits of a name.
    generation: u8,
    /// Installs performed so far, for the transcript.
    installed: u32,
    /// Refusals, by class name, for the transcript.
    refused_full: u32,
    refused_no_right: u32,
    refused_special: u32,
}

const EMPTY: Option<Entry> = None;

static mut STATE: State = State {
    names: [EMPTY; MAX_NAMES],
    objects: BOOT_OBJECTS,
    special: 0,
    reply: None,
    generation: 0,
    installed: 0,
    refused_full: 0,
    refused_no_right: 0,
    refused_special: 0,
};

fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

/// Why an install could not produce a name.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Shortage {
    /// `no_right`: the supply of port objects is exhausted.
    NoObject,
    /// `special_reply_port_limit`: the thread holds as many special reply ports
    /// as the system allows.
    SpecialLimit,
    /// `namespace_full`: no free entry in the caller's namespace.
    NamespaceFull,
}

impl Shortage {
    pub fn name(self) -> &'static str {
        match self {
            Shortage::NoObject => "no_right",
            Shortage::SpecialLimit => "special_reply_port_limit",
            Shortage::NamespaceFull => "namespace_full",
        }
    }
}

/// Install one name for a new right, or report why it cannot be done.
///
/// The order of the three checks is this kernel's: the specification records it
/// as `unobserved`.
fn install(kind: Kind, needs_object: bool, needs_special: bool) -> Result<u32, Shortage> {
    // The object a name of this kind refers to. A reply port and an allocated
    // port are new objects of their own; the three self ports and the bootstrap
    // name refer to objects the task already has.
    let (obj, right) = match kind {
        Kind::ThreadSelf => (
            crate::ipc::current_thread_port().unwrap_or(crate::ipc::NONE_OBJECT),
            Right::Send,
        ),
        Kind::TaskSelf => (crate::ipc::TASK_PORT, Right::Send),
        Kind::HostSelf => (crate::ipc::HOST_PORT, Right::Send),
        Kind::Bootstrap => (crate::ipc::BOOTSTRAP_PORT, Right::Send),
        Kind::ReplyPort | Kind::SpecialReplyPort => {
            (crate::ipc::reply_port_object(), Right::Receive)
        }
        Kind::Allocated => (crate::ipc::new_plain_port(), Right::Receive),
    };
    if obj == crate::ipc::NONE_OBJECT && !matches!(kind, Kind::ThreadSelf) {
        // No object could be created: the same shortage as an exhausted supply.
        state().refused_no_right += 1;
        return Err(Shortage::NoObject);
    }
    install_named(kind, obj, right, needs_object, needs_special, None)
}

/// Install a name for `obj` holding `right`, or report the shortage.
///
/// `fixed` installs the name the specification fixes (the bootstrap name) instead
/// of one the generation counter produces.
fn install_named(
    kind: Kind,
    obj: u16,
    right: Right,
    needs_object: bool,
    needs_special: bool,
    fixed: Option<u32>,
) -> Result<u32, Shortage> {
    let s = state();
    if needs_special && s.special >= MAX_SPECIAL_REPLY_PORTS {
        s.refused_special += 1;
        return Err(Shortage::SpecialLimit);
    }
    if needs_object && s.objects >= MAX_PORT_OBJECTS {
        s.refused_no_right += 1;
        return Err(Shortage::NoObject);
    }
    let slot = match s.names.iter().position(|e| e.is_none()) {
        Some(i) => i,
        None => {
            s.refused_full += 1;
            return Err(Shortage::NamespaceFull);
        }
    };
    // The generation is the low eight bits of the name and advances with every
    // install, so a name is never reissued with the same index and generation
    // and is never 0. A fixed name (the bootstrap one) keeps its own value, and
    // the generated values skip any value already in the table so that a
    // generation wrap cannot hand out a name that is still live
    // (`right_lifecycle/name_encoding.generation`).
    let name = match fixed {
        Some(n) => n,
        None => {
            let mut candidate;
            loop {
                s.generation = s.generation.wrapping_add(1);
                if s.generation == 0 {
                    s.generation = 1;
                }
                candidate = mach_port_name((slot + 1) as u32, s.generation);
                if !s.names.iter().flatten().any(|e| e.name == candidate) {
                    break;
                }
            }
            candidate
        }
    };
    s.names[slot] = Some(Entry {
        name,
        kind,
        obj,
        right,
        refs: 1,
        counts_object: needs_object,
        dead: false,
    });
    if needs_object {
        s.objects += 1;
    }
    if needs_special {
        s.special += 1;
    }
    s.installed += 1;
    Ok(name)
}

/// Install the name `name` for `obj` with `right` (the bootstrap name of
/// `bootstrap_port_contract/task_start`, which the specification fixes).
pub fn install_fixed(name: u32, kind: Kind, obj: u16, right: Right) -> Result<u32, Shortage> {
    install_named(kind, obj, right, false, false, Some(name))
}

/// Install a name for a right a message transferred to the receiver
/// (`message_transfer/delivered_message`: "the receiver's name for the right the
/// sender transferred in that field").
///
/// The object already exists, so no port object is consumed; only a name slot is.
pub fn install_object(kind: Kind, obj: u16, right: Right) -> Result<u32, Shortage> {
    install_named(kind, obj, right, false, false, None)
}

/// Release one name. Returns the kind it had, or `None` for a name this kernel
/// never installed.
///
/// A released name frees its slot, the object behind it and — for a special
/// reply port — the thread's slot in that supply, which is what makes the
/// `namespace_full` and `special_reply_port_limit` conditions observable more
/// than once.
pub fn deallocate(name: u32) -> Option<Kind> {
    if name == 0 {
        return None;
    }
    let s = state();
    let slot = s
        .names
        .iter()
        .position(|e| matches!(e, Some(entry) if entry.name == name))?;
    let entry = s.names[slot].take()?;
    if entry.counts_object {
        s.objects = s.objects.saturating_sub(1);
    }
    // The last reference of the receive right ends the port
    // (`right_lifecycle/destroy`: "the last reference of the receive right ends the
    // port"). Two names are not released a second time: a dead name, whose port died
    // before (`dead_name_contract/dead_and_absent` — the call drops the reference the
    // name kept and answers 0), and a name that never held the receive right of that
    // object.
    if !entry.dead && !entry.kind.object_exists() {
        crate::ipc::release_right(entry.obj, entry.right);
    }
    if entry.kind == Kind::SpecialReplyPort {
        s.special = s.special.saturating_sub(1);
    }
    if entry.kind == Kind::ReplyPort {
        s.reply = None;
    }
    Some(entry.kind)
}

/// One reference of `name`'s right is spent (`right_lifecycle/move`).
///
/// A name whose last reference goes is removed from the table, which is the state
/// in which `message_return` requires `MACH_SEND_INVALID_DEST` and
/// `MACH_RCV_INVALID_NAME`. A name that was already a dead name is spent by
/// nothing: its reference count is 0 and the object it named is gone, so a second
/// spend is a no-op that reports the name dead. Returns `true` when the name is
/// dead afterwards.
pub fn spend_reference(name: u32) -> bool {
    let s = state();
    let slot = match s
        .names
        .iter()
        .position(|e| matches!(e, Some(entry) if entry.name == name))
    {
        Some(i) => i,
        None => return true,
    };
    let entry = match s.names[slot].as_mut() {
        Some(e) => e,
        None => return true,
    };
    if entry.dead {
        return true;
    }
    if entry.refs > 1 {
        entry.refs -= 1;
        return false;
    }
    let entry = *entry;
    s.names[slot] = None;
    if entry.counts_object {
        s.objects = s.objects.saturating_sub(1);
    }
    if !entry.dead && !entry.kind.object_exists() {
        crate::ipc::release_right(entry.obj, entry.right);
    }
    if entry.kind == Kind::SpecialReplyPort {
        s.special = s.special.saturating_sub(1);
    }
    if entry.kind == Kind::ReplyPort {
        s.reply = None;
    }
    true
}

/// Turn every name of this space that refers to `obj` into a dead name, and leave
/// its slot occupied (`right_lifecycle/destroy`, `dead_port`).
///
/// The one caller is the end of a thread, whose port the system owns: the receive
/// right of that port ends with the thread, so every name for it — the name the
/// creator received and any name a delivered descriptor installed — is a name for
/// a dead port. Removing those names would hide the object's identity from the
/// very observations that have to name it (`thread_terminate.what_another_thread_
/// observes[0]`), and would also take away names other threads hold, which that
/// rule does not allow: only the ended thread's own right ends.
///
/// Returns how many names were marked.
pub fn mark_dead(obj: u16) -> usize {
    let s = state();
    let mut marked = 0usize;
    for slot in 0..MAX_NAMES {
        if let Some(entry) = s.names[slot].as_mut() {
            if entry.obj == obj && !entry.dead {
                entry.dead = true;
                // "what it holds is the dead-name right …, which is one reference of
                // the name": the name keeps that one reference so that a deallocation
                // call can drop it and answer 0, and the name is gone afterwards.
                entry.right = Right::Dead;
                entry.refs = 1;
                marked += 1;
            }
        }
    }
    marked
}

/// Add one reference of the right the name holds (`mach_port_mod_refs` with a
/// positive delta). Returns `false` for a name that is not in the table or that is
/// dead: a dead name has no right to add a reference to.
pub fn add_reference(name: u32) -> bool {
    match state()
        .names
        .iter_mut()
        .flatten()
        .find(|e| e.name == name && !e.dead)
    {
        Some(e) => {
            e.refs = e.refs.saturating_add(1);
            true
        }
        None => false,
    }
}

/// The names of this space that refer to the object `obj`, read without touching
/// the table.
///
/// The names are reported whether or not they are dead, so that the identity of an
/// object can be answered after the object ended
/// (`40_threads_and_scheduling.jsonl/syscall_contract/thread_terminate`).
pub fn names_of(obj: u16) -> [Option<u32>; MAX_NAMES] {
    let mut out = [None; MAX_NAMES];
    for (slot, entry) in state().names.iter().enumerate() {
        if let Some(e) = entry {
            if e.obj == obj {
                out[slot] = Some(e.name);
            }
        }
    }
    out
}

/// What a name denotes, together with the right and the object behind it.
#[derive(Clone, Copy)]
pub struct Resolved {
    pub kind: Kind,
    pub obj: u16,
    pub right: Right,
    pub refs: u16,
    /// The name is a dead name: the port it named ended
    /// (`right_lifecycle/destroy`). Such a name still resolves — it is the
    /// observation that names an object after it ended — but no right of it is
    /// usable: [`Right::can_send`] answers nothing and a receive on it is
    /// refused.
    pub dead: bool,
}

impl Resolved {
    /// True when the name carries a usable right of `right`.
    pub fn holds(self, right: Right) -> bool {
        !self.dead && self.refs > 0 && self.right == right
    }

    /// True when the name permits a send (a send, a send-once or a receive
    /// right, `message_transfer/send.acceptance`).
    pub fn sends(self) -> bool {
        !self.dead && self.refs > 0 && self.right.can_send()
    }
}

/// Resolve a name in the caller's space, without touching it.
///
/// The resolution answers for a dead name too, with [`Resolved::dead`] set: that is
/// how the name a delivered message installed can still be checked against the
/// object it denoted after that object ended
/// (`40_threads_and_scheduling.jsonl/syscall_contract/thread_terminate.what_an
/// other_thread_observes`). Every *decision* that needs a usable right asks
/// [`Resolved::sends`] or [`Resolved::holds`], so a dead name decides nothing.
pub fn resolved(name: u32) -> Option<Resolved> {
    if name == 0 {
        return None;
    }
    state()
        .names
        .iter()
        .flatten()
        .find(|entry| entry.name == name)
        .map(|entry| Resolved {
            kind: entry.kind,
            obj: entry.obj,
            right: entry.right,
            refs: entry.refs,
            dead: entry.dead,
        })
}

/// `mach_reply_port` (index 26): the thread's reply port.
///
/// The name is installed once and then returned again by every call, so two
/// calls with the same trap number answer the same value — which is what
/// `svc_dispatch_order.immediate_invariance` requires of the value in `x0`.
/// `0` means the name could not be installed.
pub fn reply_port() -> u32 {
    let s = state();
    if let Some(name) = s.reply {
        return name;
    }
    match install(Kind::ReplyPort, true, false) {
        Ok(name) => {
            state().reply = Some(name);
            name
        }
        Err(_) => 0,
    }
}

/// A self port: the thread's, the task's or the host's.
///
/// The object exists from boot, so each call only installs a name for it — and a
/// namespace with no free entry is exactly the state in which the call must
/// report `0`.
pub fn self_port(kind: Kind) -> u32 {
    debug_assert!(kind.object_exists());
    install(kind, false, false).unwrap_or(0)
}

/// `thread_get_special_reply_port` (index 50): one new port per call, bounded by
/// `MAX_SPECIAL_REPLY_PORTS`.
pub fn special_reply_port() -> u32 {
    install(Kind::SpecialReplyPort, true, true).unwrap_or(0)
}

/// A port of the caller's own (`_kernelrpc_mach_port_allocate_trap`, index 16).
///
/// This trap is *not* port-returning: it writes the name into the caller's
/// buffer and reports a `kern_return_t` in `x0`, so a shortage is a status and
/// not `0`.
pub fn allocate() -> Result<u32, Shortage> {
    install(Kind::Allocated, true, false)
}

/// Release every name.
///
/// This is what the task's teardown does when its address space goes away; the
/// run-side of the `svc` checks uses it to leave the namespace as it found it, so
/// one forced failure cannot poison a later run.
pub fn release_all() -> usize {
    let s = state();
    let mut released = 0usize;
    for slot in 0..MAX_NAMES {
        if let Some(entry) = s.names[slot] {
            deallocate(entry.name);
            released += 1;
        }
    }
    released
}

/// Number of free name slots.
pub fn free_names() -> usize {
    state().names.iter().filter(|e| e.is_none()).count()
}

/// Number of port objects still available.
pub fn free_objects() -> u32 {
    MAX_PORT_OBJECTS.saturating_sub(state().objects)
}

/// Names of this space that are dead names (`right_lifecycle/destroy`): they still
/// occupy their slot and still report the object they were installed for.
pub fn dead_names() -> usize {
    state().names.iter().flatten().filter(|e| e.dead).count()
}

/// Names of this space that carry a usable right.
pub fn live_names() -> usize {
    state().names.iter().flatten().filter(|e| !e.dead).count()
}

/// Special reply ports the thread holds.
pub fn special_held() -> u32 {
    state().special
}

/// Installs performed since boot.
///
/// This is the second half of the observation `side_effect_free.how_to_observe`
/// asks for: a decision on a name must leave the caller's next allocation where
/// it would have been, so the counter and [`free_names`] have to be the same
/// before and after a request, whether that request was accepted or refused.
pub fn installs() -> u32 {
    state().installed
}

/// What a name in the caller's name space denotes.
///
/// `vm_target_name_acceptance/task_target_denotation` decides the target
/// argument of the VM family on the *meaning* of the name and never on its
/// numeric value, so the decision needs a resolution that reads the name space
/// and nothing else. The three cases below are the ones `must_accept` and
/// `refused_names` describe; they are kept apart because the transcript names
/// them, while the answer the family gives is one value for all three refusals
/// (`may_refuse`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Denotation {
    /// The name carries, in this name space, a right that permits control of a
    /// task and the task that right reaches is the calling task. Every such
    /// name must be accepted, and a caller may hold more than one of them
    /// (`more_than_one_name`).
    CallingTask,
    /// The name resolves, but to something that is not the calling task: the
    /// running thread's own port, the host's, a reply port, or a port the
    /// caller allocated.
    NotTheCallingTask,
    /// The name carries no right at all: the all-zero name, or a name this
    /// name space does not hold.
    NoSuchName,
}

/// Resolve `name` in the caller's name space **without touching it**.
///
/// `side_effect_free.rule`: deciding a name has no effect on the caller's name
/// space. This function therefore only reads the table — no slot is consumed,
/// no name is inserted, no right and no user reference is spent, the generation
/// of the next install does not advance and the value the caller's next
/// allocation returns is the one it would have returned anyway. In particular it
/// never installs a name in order to compare the argument with it, which is the
/// first entry of `must_not`.
///
/// The right the family requires is the one that permits control of a task
/// (`denotation.accepts_here`). This kernel models exactly one such right for its
/// own task — the name `task_self_trap` (index 28) installs, [`Kind::TaskSelf`].
/// The other kinds reach the thread, the host, a reply port or a port of the
/// caller's own, and a name whose port died is a dead name (`Entry::dead`), which
/// [`resolve`] reports as no name at all: a dead name carries no right, so it denotes
/// nothing the family could accept, exactly like a name the caller does not hold.
pub fn denote(name: u32) -> Denotation {
    match resolve(name) {
        None => Denotation::NoSuchName,
        Some(Kind::TaskSelf) => Denotation::CallingTask,
        Some(_) => Denotation::NotTheCallingTask,
    }
}

/// True when `name` denotes the calling task.
pub fn denotes_caller(name: u32) -> bool {
    denote(name) == Denotation::CallingTask
}

/// True when `name` holds a name of `kind` in this name space, read without
/// touching it.
///
/// A call that judges a *thread* name (`__pthread_kill`, 328) needs the same
/// property: the decision must not install a name of its own in order to have
/// something to compare the argument with.
pub fn denotes_kind(name: u32, kind: Kind) -> bool {
    resolve(name) == Some(kind)
}

/// The kind behind `name`, read without touching the name space.
fn resolve(name: u32) -> Option<Kind> {
    if name == 0 {
        // The all-zero name carries no right (`refused_names`), so it is
        // resolved before the table is consulted.
        return None;
    }
    state()
        .names
        .iter()
        .flatten()
        .find(|entry| entry.name == name && !entry.dead)
        .map(|entry| entry.kind)
}

/// Exercise the failure side of the five port-returning traps.
///
/// Each row of `failure_conditions` that can hold in this kernel is produced and
/// observed here; the two that cannot hold are printed with the reason instead of
/// being left silent. The observation is the one `test_observable` names: the
/// value in `x0` is `0` and nothing else, so a caller cannot mistake it for a
/// name and cannot read a status out of it.
///
/// Returns `true` when every observable condition was produced as the record
/// requires.
pub fn selftest() -> bool {
    crate::println!("---------------------------------------------");
    crate::println!("[ports] port-returning traps: what a failure looks like");
    let mut ok = true;

    // The namespace starts empty on a fresh boot; make that explicit so the
    // counts below are the same whatever ran before.
    release_all();
    describe();

    // ---- success: a non-zero name, and a stable one for index 26 ----
    let reply_a = reply_port();
    let reply_b = reply_port();
    let thread = self_port(Kind::ThreadSelf);
    let task = self_port(Kind::TaskSelf);
    let host = self_port(Kind::HostSelf);
    let success_ok = reply_a != 0 && reply_a == reply_b && thread != 0 && task != 0 && host != 0;
    crate::println!(
        "[ports]   {} success returns a non-zero name: reply_port {:#010x} (twice {:#010x}), thread_self {:#010x}, task_self {:#010x}, host_self {:#010x}",
        if success_ok { "ok  " } else { "FAIL" },
        reply_a,
        reply_b,
        thread,
        task,
        host
    );
    ok &= success_ok;

    // ---- special_reply_port_limit ----
    let mut specials = [0u32; MAX_SPECIAL_REPLY_PORTS as usize];
    let mut special_ok = true;
    for slot in specials.iter_mut() {
        *slot = special_reply_port();
        special_ok &= *slot != 0;
    }
    let over = special_reply_port();
    let special_ok = special_ok
        && over == 0
        && free_names() > 0
        && special_held() == MAX_SPECIAL_REPLY_PORTS;
    crate::println!(
        "[ports]   {} special_reply_port_limit: {} name(s) handed out, the next one answered {:#x} with {} name slot(s) still free: {}",
        if special_ok { "ok  " } else { "FAIL" },
        MAX_SPECIAL_REPLY_PORTS,
        over,
        free_names(),
        if special_ok { "0, as required" } else { "MISMATCH" }
    );
    ok &= special_ok;
    for name in specials {
        deallocate(name);
    }
    let released_ok = special_held() == 0;
    ok &= released_ok;

    // ---- no_right: the supply of port objects is exhausted ----
    let objects_before = free_objects();
    let mut allocated = [0u32; 16];
    let mut n = 0usize;
    while n < allocated.len() {
        match allocate() {
            Ok(name) => {
                allocated[n] = name;
                n += 1;
            }
            Err(_) => break,
        }
    }
    let last = allocate();
    let no_right = matches!(last, Err(Shortage::NoObject));
    let starved = special_reply_port();
    let no_right_ok = no_right && starved == 0 && free_names() > 0 && free_objects() == 0;
    crate::println!(
        "[ports]   {} no_right: {} port(s) allocated, the next allocation answered {:?} and a port-returning trap answered {:#x} with {} name slot(s) free: {}",
        if no_right_ok { "ok  " } else { "FAIL" },
        n,
        last.map(|_| "a name"),
        starved,
        free_names(),
        if no_right_ok { "0, as required" } else { "MISMATCH" }
    );
    ok &= no_right_ok;
    for name in &allocated[..n] {
        deallocate(*name);
    }
    let restored = free_objects() == objects_before;
    crate::println!(
        "[ports]   {} every released name returned its port object ({} free again): {}",
        if restored { "ok  " } else { "FAIL" },
        free_objects(),
        if restored { "no leak" } else { "LEAKED" }
    );
    ok &= restored;

    // ---- namespace_full: no free entry, so every port trap answers 0 ----
    release_all();
    let free_before = free_names();
    let mut filled = [0u32; MAX_NAMES];
    let mut k = 0usize;
    while k < filled.len() {
        let name = self_port(Kind::ThreadSelf);
        if name == 0 {
            break;
        }
        filled[k] = name;
        k += 1;
    }
    let mut full_ok = k == free_before && free_names() == 0;
    let mut observed = [0u32; 5];
    observed[0] = reply_port();
    observed[1] = self_port(Kind::ThreadSelf);
    observed[2] = self_port(Kind::TaskSelf);
    observed[3] = self_port(Kind::HostSelf);
    observed[4] = special_reply_port();
    for (i, v) in observed.iter().enumerate() {
        full_ok &= *v == 0;
        let _ = i;
    }
    crate::println!(
        "[ports]   {} namespace_full: {} name(s) filled the table, then index 26/27/28/29/50 answered {:#x} {:#x} {:#x} {:#x} {:#x}: {}",
        if full_ok { "ok  " } else { "FAIL" },
        k,
        observed[0],
        observed[1],
        observed[2],
        observed[3],
        observed[4],
        if full_ok {
            "all 0, as required"
        } else {
            "MISMATCH"
        }
    );
    ok &= full_ok;
    for name in &filled[..k] {
        deallocate(*name);
    }
    ok &= free_names() == MAX_NAMES;

    // ---- the two conditions that cannot hold here ----
    crate::println!(
        "[ports]   n/a  caller_gone: cannot hold. The only caller is the running thread of the only task; this kernel has no thread or task state in which a name could be installed for a dead holder, so the condition is unreachable rather than unimplemented"
    );
    crate::println!(
        "[ports]   n/a  denied_before_the_trap: cannot hold. This kernel has no policy engine and no task-level denial, so no refusal exists between the trap entry and the install"
    );

    // ---- the convention is not the status convention ----
    let status_trap = crate::syscall::dispatch_mach(16, &[0, 0, 0, 0, 0, 0, 0, 0]);
    let status_ok = matches!(status_trap, Some(v) if v != 0);
    crate::println!(
        "[ports]   {} a trap that is not port-returning (index 16) reports a status {:#x}, not 0: {}",
        if status_ok { "ok  " } else { "FAIL" },
        status_trap.unwrap_or(u64::MAX),
        if status_ok { "status convention" } else { "MISMATCH" }
    );
    ok &= status_ok;
    release_all();
    describe();

    crate::println!(
        "[ports] port-returning trap failures: {}",
        if ok { "PASS" } else { "FAIL" }
    );
    ok
}

/// Print one line about the namespace state.
pub fn describe() {
    let s = state();
    crate::println!(
        "> ports: {} of {} name slot(s) free, {} of {} port object(s) free, {} special reply port(s) held; {} install(s), {} refusal(s) (namespace {} / objects {} / special {})",
        s.names.iter().filter(|e| e.is_none()).count(),
        MAX_NAMES,
        MAX_PORT_OBJECTS.saturating_sub(s.objects),
        MAX_PORT_OBJECTS,
        s.special,
        s.installed,
        s.refused_full + s.refused_no_right + s.refused_special,
        s.refused_full,
        s.refused_no_right,
        s.refused_special
    );
    for entry in s.names.iter().flatten() {
        crate::println!(
            "> ports:   name {:#010x} = index {}, generation {}, {}{}",
            entry.name,
            entry.name >> 8,
            entry.name & 0xff,
            entry.kind.name(),
            if entry.dead { " (dead name)" } else { "" }
        );
    }
}
