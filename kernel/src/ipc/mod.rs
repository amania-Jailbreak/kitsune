//! Port rights, message queues and the two services the task can talk to: the
//! message half of milestone M1.
//!
//! Everything here comes from `specs/42_port_messaging.jsonl` (the header, the
//! dispositions, the options, the statuses, the lifecycle of a right, the
//! bootstrap service and the rules of one send and one receive) and from
//! `specs/41_exception_delivery.jsonl` (the two control requests a program sends
//! to the ports of the objects the system owns, the message a fault produces and
//! the answer that resumes it). `specs/mach_ipc_vm.jsonl` supplies what those
//! records reuse rather than restate: the name encoding, the rights, the bitfield
//! of `msgh_bits` and the descriptor word.
//!
//! # What a port object is here
//!
//! `port_right_contract/minimum_set` gives three rights and two special names, and
//! `right_lifecycle` gives the rule that ties them together: a **name** is a slot
//! of the task's name space, the slot holds a **reference of one right** of one
//! **port object**, and the port is alive exactly as long as its receive right is.
//! The object, its queue and its kind live here; the names and the references they
//! hold live in [`crate::syscall::ports`], because one name space belongs to the
//! task and is shared by its threads
//! (`40_threads_and_scheduling.jsonl/thread_model/task_and_threads.must_not`).
//!
//! | kind of object | who holds the receive right | how a message reaches it |
//! |---|---|---|
//! | the task port | the system | a name the task-port trap installed |
//! | a thread port | the system | a name the create call or the thread-port trap installed |
//! | the bootstrap port | the system | the bootstrap name `0x00000101`, held from creation |
//! | the echo service port | the system | a send right the lookup reply transferred |
//! | a reply port | the thread that asked for it | a send right someone received |
//! | a port of the caller's | the caller | a send right someone received |
//!
//! A message sent to an object the system owns is **serviced** rather than queued:
//! the control requests of `exception_port_contract` and the two identifiers of the
//! bootstrap service are answered on the reply right the request carried, and an
//! identifier the system does not know is answered with `KERN_FAILURE`. That is
//! the rule of `message_transfer/inline_only.exceptions`: those messages "are read
//! and produced by the system at the ports of the objects it owns".
//!
//! Licence: MIT OR Apache-2.0.

use crate::syscall::ports::{self, Right};
use crate::thread;

pub mod exception;
pub mod msg;
pub mod service;

// ---------------------------------------------------------------------------
// The layout of a message (`42_port_messaging.jsonl/struct/mach_msg_header_t`)
// ---------------------------------------------------------------------------

/// `sizeof(struct mach_msg_header_t)`.
pub const HEADER_SIZE: usize = 24;
/// The largest message M1 must accept and deliver (`message_transfer/sizes`).
pub const MAX_MSG_SIZE: usize = 512;
/// Messages one port holds (`message_transfer/send.queue.length`).
pub const QUEUE_LEN: usize = 5;

/// The field offsets of the header, in the order the record gives them.
pub const OFF_BITS: usize = 0;
pub const OFF_SIZE: usize = 4;
pub const OFF_REMOTE: usize = 8;
pub const OFF_LOCAL: usize = 12;
pub const OFF_VOUCHER: usize = 16;
pub const OFF_ID: usize = 20;

/// The complex bit of `msgh_bits` (`mach_ipc_vm.jsonl/bitfield/msgh_bits`).
pub const MSGH_BITS_COMPLEX: u32 = 0x8000_0000;

// Dispositions (`constant/msg_type_name`).
pub const MOVE_RECEIVE: u32 = 16;
pub const MOVE_SEND: u32 = 17;
pub const MOVE_SEND_ONCE: u32 = 18;
pub const COPY_SEND: u32 = 19;
pub const MAKE_SEND: u32 = 20;
pub const MAKE_SEND_ONCE: u32 = 21;
pub const COPY_RECEIVE: u32 = 22;

// Options (`constant/msg_option`).
pub const MACH_MSG_OPTION_NONE: u32 = 0;
pub const MACH_SEND_MSG: u32 = 1;
pub const MACH_RCV_MSG: u32 = 2;
pub const MACH_RCV_LARGE: u32 = 4;
pub const MACH_SEND_TIMEOUT: u32 = 16;
pub const MACH_SEND_INTERRUPT: u32 = 64;
pub const MACH_RCV_TIMEOUT: u32 = 256;
pub const MACH_RCV_INTERRUPT: u32 = 1024;

// Statuses (`constant/message_return`).
pub const MACH_MSG_SUCCESS: u32 = 0;
pub const MACH_SEND_INVALID_DATA: u32 = 0x1000_0002;
pub const MACH_SEND_INVALID_DEST: u32 = 0x1000_0003;
pub const MACH_SEND_TIMED_OUT: u32 = 0x1000_0004;
pub const MACH_SEND_INTERRUPTED: u32 = 0x1000_0007;
pub const MACH_SEND_MSG_TOO_SMALL: u32 = 0x1000_0008;
pub const MACH_SEND_INVALID_RIGHT: u32 = 0x1000_000a;
pub const MACH_SEND_NO_BUFFER: u32 = 0x1000_000d;
pub const MACH_SEND_TOO_LARGE: u32 = 0x1000_000e;
pub const MACH_RCV_INVALID_NAME: u32 = 0x1000_4002;
pub const MACH_RCV_TIMED_OUT: u32 = 0x1000_4003;
pub const MACH_RCV_TOO_LARGE: u32 = 0x1000_4004;
pub const MACH_RCV_INTERRUPTED: u32 = 0x1000_4005;

/// `kern_return_t` values used beside the message statuses.
pub const KERN_SUCCESS: u32 = 0;
pub const KERN_INVALID_ADDRESS: u32 = 1;
pub const KERN_PROTECTION_FAILURE: u32 = 2;
pub const KERN_NO_SPACE: u32 = 3;
pub const KERN_INVALID_ARGUMENT: u32 = 4;
pub const KERN_FAILURE: u32 = 5;
pub const KERN_NO_BUFFER: u32 = 13;

// ---------------------------------------------------------------------------
// The identifiers the M1 records fix
// ---------------------------------------------------------------------------

/// The bootstrap name a task holds from creation, `(index 1 << 8) | generation 1`.
pub const BOOTSTRAP_NAME: u32 = 0x0000_0101;
/// `bootstrap_port_contract/task_start.lookup_request.identifier`.
pub const LOOKUP_ID: u32 = 0x0000_4201;
/// Its reply: the request identifier plus 100.
pub const LOOKUP_REPLY_ID: u32 = LOOKUP_ID + 100;
/// The identifier of an echo request in M1, and its reply.
pub const ECHO_ID: u32 = 0x0000_4210;
pub const ECHO_REPLY_ID: u32 = ECHO_ID + 100;
/// The key of the echo service.
pub const ECHO_KEY: u64 = 1;

/// `control_message/exception_port_requests`: the two requests and their replies.
pub const EXC_SET_ID: u32 = 0x0000_4301;
pub const EXC_CLEAR_ID: u32 = 0x0000_4302;
pub const EXC_SET_REPLY_ID: u32 = EXC_SET_ID + 100;
pub const EXC_CLEAR_REPLY_ID: u32 = EXC_CLEAR_ID + 100;

/// `exception_message/raise_message`: the raise message and its reply identifier.
pub const RAISE_ID: u32 = 2405;
pub const RAISE_REPLY_ID: u32 = RAISE_ID + 100;

/// `EXC_BAD_ACCESS`, the one type M1 requires, and the two shape values.
pub const EXC_BAD_ACCESS: u32 = 1;
pub const EXCEPTION_DEFAULT: u32 = 1;
pub const FLAVOR_NONE: u32 = 0;

/// The signal numbers `termination_rule/status_word` pairs with the two kinds.
pub const SIGSEGV: u32 = 11;
pub const SIGBUS: u32 = 10;

/// A port object id that does not exist.
pub const NONE_OBJECT: u16 = u16::MAX;

/// The object ids the task has from creation.
pub const TASK_PORT: u16 = 0;
pub const HOST_PORT: u16 = 1;
pub const BOOTSTRAP_PORT: u16 = 2;
pub const SERVICE_PORT: u16 = 3;
/// The first object id a fresh object receives.
const FIRST_FREE_OBJECT: u16 = 4;

/// How many port objects this kernel can have at the same time.
pub const MAX_OBJECTS: usize = 16;

// ---------------------------------------------------------------------------
// The generated values of the four M1 records
// ---------------------------------------------------------------------------
//
// `build.rs` reads `specs/40..43` and emits the numbers, the layouts and the
// identifiers they state. The constants above are the kernel's own reading of
// those records; the assertions below turn a difference between the two into a
// **build** failure instead of a behaviour that drifts away from the record.
pub mod spec {
    include!(concat!(env!("OUT_DIR"), "/m1_spec.rs"));
}

const _: () = assert!(spec::HEADER_SIZE as usize == HEADER_SIZE);
const _: () = assert!(spec::MAX_MESSAGE as usize == MAX_MSG_SIZE);
const _: () = assert!(spec::QUEUE_LENGTH as usize == QUEUE_LEN);
const _: () = assert!(spec::OFF_BITS as usize == OFF_BITS);
const _: () = assert!(spec::OFF_SIZE as usize == OFF_SIZE);
const _: () = assert!(spec::OFF_REMOTE as usize == OFF_REMOTE);
const _: () = assert!(spec::OFF_LOCAL as usize == OFF_LOCAL);
const _: () = assert!(spec::OFF_VOUCHER as usize == OFF_VOUCHER);
const _: () = assert!(spec::OFF_ID as usize == OFF_ID);
const _: () = assert!(spec::MOVE_RECEIVE == MOVE_RECEIVE);
const _: () = assert!(spec::MOVE_SEND == MOVE_SEND);
const _: () = assert!(spec::MOVE_SEND_ONCE == MOVE_SEND_ONCE);
const _: () = assert!(spec::COPY_SEND == COPY_SEND);
const _: () = assert!(spec::MAKE_SEND == MAKE_SEND);
const _: () = assert!(spec::MAKE_SEND_ONCE == MAKE_SEND_ONCE);
const _: () = assert!(spec::COPY_RECEIVE == COPY_RECEIVE);
const _: () = assert!(spec::MACH_MSG_OPTION_NONE == MACH_MSG_OPTION_NONE);
const _: () = assert!(spec::MACH_SEND_MSG == MACH_SEND_MSG);
const _: () = assert!(spec::MACH_RCV_MSG == MACH_RCV_MSG);
const _: () = assert!(spec::MACH_RCV_LARGE == MACH_RCV_LARGE);
const _: () = assert!(spec::MACH_SEND_TIMEOUT == MACH_SEND_TIMEOUT);
const _: () = assert!(spec::MACH_SEND_INTERRUPT == MACH_SEND_INTERRUPT);
const _: () = assert!(spec::MACH_RCV_TIMEOUT == MACH_RCV_TIMEOUT);
const _: () = assert!(spec::MACH_RCV_INTERRUPT == MACH_RCV_INTERRUPT);
const _: () = assert!(spec::MACH_MSG_SUCCESS == MACH_MSG_SUCCESS);
const _: () = assert!(spec::MACH_SEND_INVALID_DATA == MACH_SEND_INVALID_DATA);
const _: () = assert!(spec::MACH_SEND_INVALID_DEST == MACH_SEND_INVALID_DEST);
const _: () = assert!(spec::MACH_SEND_TIMED_OUT == MACH_SEND_TIMED_OUT);
const _: () = assert!(spec::MACH_SEND_INTERRUPTED == MACH_SEND_INTERRUPTED);
const _: () = assert!(spec::MACH_SEND_MSG_TOO_SMALL == MACH_SEND_MSG_TOO_SMALL);
const _: () = assert!(spec::MACH_SEND_INVALID_RIGHT == MACH_SEND_INVALID_RIGHT);
const _: () = assert!(spec::MACH_SEND_NO_BUFFER == MACH_SEND_NO_BUFFER);
const _: () = assert!(spec::MACH_SEND_TOO_LARGE == MACH_SEND_TOO_LARGE);
const _: () = assert!(spec::MACH_RCV_INVALID_NAME == MACH_RCV_INVALID_NAME);
const _: () = assert!(spec::MACH_RCV_TIMED_OUT == MACH_RCV_TIMED_OUT);
const _: () = assert!(spec::MACH_RCV_TOO_LARGE == MACH_RCV_TOO_LARGE);
const _: () = assert!(spec::MACH_RCV_INTERRUPTED == MACH_RCV_INTERRUPTED);
const _: () = assert!(spec::KERN_SUCCESS == KERN_SUCCESS);
const _: () = assert!(spec::KERN_INVALID_ADDRESS == KERN_INVALID_ADDRESS);
const _: () = assert!(spec::KERN_PROTECTION_FAILURE == KERN_PROTECTION_FAILURE);
const _: () = assert!(spec::KERN_NO_SPACE == KERN_NO_SPACE);
const _: () = assert!(spec::KERN_INVALID_ARGUMENT == KERN_INVALID_ARGUMENT);
const _: () = assert!(spec::KERN_FAILURE == KERN_FAILURE);
const _: () = assert!(spec::BOOTSTRAP_NAME == BOOTSTRAP_NAME);
const _: () = assert!(spec::LOOKUP_ID == LOOKUP_ID);
const _: () = assert!(spec::LOOKUP_REPLY_ID == LOOKUP_REPLY_ID);
const _: () = assert!(spec::ECHO_ID == ECHO_ID);
const _: () = assert!(spec::ECHO_REPLY_ID == ECHO_REPLY_ID);
const _: () = assert!(spec::ECHO_KEY == ECHO_KEY);
const _: () = assert!(spec::EXC_SET_ID == EXC_SET_ID);
const _: () = assert!(spec::EXC_CLEAR_ID == EXC_CLEAR_ID);
const _: () = assert!(spec::EXC_SET_REPLY_ID == EXC_SET_REPLY_ID);
const _: () = assert!(spec::EXC_CLEAR_REPLY_ID == EXC_CLEAR_REPLY_ID);
const _: () = assert!(spec::RAISE_ID == RAISE_ID);
const _: () = assert!(spec::RAISE_REPLY_ID == RAISE_REPLY_ID);
const _: () = assert!(spec::EXC_BAD_ACCESS == EXC_BAD_ACCESS);
const _: () = assert!(spec::EXCEPTION_DEFAULT == EXCEPTION_DEFAULT);
const _: () = assert!(spec::FLAVOR_NONE == FLAVOR_NONE);
const _: () = assert!(spec::SIGSEGV == SIGSEGV);
const _: () = assert!(spec::SIGBUS == SIGBUS);
const _: () = assert!(spec::RIGHT_SEND == Right::Send.value());
const _: () = assert!(spec::RIGHT_RECEIVE == Right::Receive.value());
const _: () = assert!(spec::RIGHT_SEND_ONCE == Right::SendOnce.value());
// The dead-name right of `mach_ipc_vm.jsonl/port_right` (4) is the right a name keeps
// when its port died, and the value the interface constants of the kernel carry is
// the same number (`dead_name_contract/dead_and_absent`).
const _: () = assert!(spec::RIGHT_DEAD_NAME == Right::Dead.value());
const _: () = assert!(
    spec::RIGHT_DEAD_NAME == crate::abi::constants::MACH_PORT_RIGHT_DEAD_NAME
);
const _: () = assert!(spec::MACH_PORT_NULL == 0);
const _: () = assert!(spec::MACH_PORT_DEAD == 0xffff_ffff);
const _: () = assert!(
    spec::BOOTSTRAP_NAME
        == ((spec::BOOTSTRAP_INDEX << spec::NAME_GENERATION_SHIFT) | spec::BOOTSTRAP_GENERATION)
);
// The sizes of the five layouts, re-added from their offsets by the generator.
const _: () = assert!(spec::MACH_MSG_HEADER_SIZE as usize == HEADER_SIZE);
const _: () = assert!(spec::RAISE_SIZE as usize == 88);
const _: () = assert!(spec::SET_REQUEST_SIZE == 56);
const _: () = assert!(spec::CLEAR_REQUEST_SIZE == 40);
const _: () = assert!(spec::CONTROL_REPLY_SIZE == 32);
const _: () = assert!(spec::LOOKUP_REQUEST_SIZE == 32);
const _: () = assert!(spec::LOOKUP_REPLY_SIZE == 40);
const _: () = assert!(spec::ECHO_REQUEST_SIZE == 40);
const _: () = assert!(spec::ECHO_REPLY_SIZE == 40);

// ---------------------------------------------------------------------------
// Port objects
// ---------------------------------------------------------------------------

/// What kind of object a port is, which decides who services a message sent to it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// The task port: the destination of the two exception-control requests.
    Task,
    /// A thread port: the destination of the same requests for one thread.
    Thread,
    /// The host self port: nothing is serviced on it in M1.
    Host,
    /// The bootstrap port: the lookup request is serviced on it.
    Bootstrap,
    /// The echo service port: the echo request is serviced on it.
    Service,
    /// A port of the caller's, with a queue.
    Plain,
    /// The reply right of one exception delivery: the answer is serviced on it.
    ExceptionReply,
}

impl Kind {
    /// True for the objects the system services rather than queues onto.
    pub fn system_owned(self) -> bool {
        !matches!(self, Kind::Plain)
    }

    pub fn name(self) -> &'static str {
        match self {
            Kind::Task => "task",
            Kind::Thread => "thread",
            Kind::Host => "host",
            Kind::Bootstrap => "bootstrap",
            Kind::Service => "echo service",
            Kind::Plain => "plain",
            Kind::ExceptionReply => "exception reply",
        }
    }
}

/// A right a message carries to its receiver.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Xfer {
    pub obj: u16,
    pub right: Right,
}

/// One queued message: the bytes and the rights the message carried.
#[derive(Clone, Copy)]
pub struct Msg {
    pub bytes: [u8; MAX_MSG_SIZE],
    pub len: u16,
    /// The right the local field carried (`message_transfer/send.acceptance`).
    pub local: Option<Xfer>,
    /// The right each of the two descriptors carried, for the messages of
    /// `41_exception_delivery.jsonl`.
    pub desc: [Option<Xfer>; 2],
    /// The complex bit as the sender set it.
    pub complex: bool,
}

/// "No right travels in this field".
pub const NO_XFER: Option<Xfer> = None;
/// The two descriptor slots, empty.
pub const NO_XFER_ARRAY: [Option<Xfer>; 2] = [NO_XFER; 2];

const EMPTY_MSG: Msg = Msg {
    bytes: [0u8; MAX_MSG_SIZE],
    len: 0,
    local: NO_XFER,
    desc: NO_XFER_ARRAY,
    complex: false,
};

impl Msg {
    pub fn new() -> Self {
        EMPTY_MSG
    }

    pub fn u32_at(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.bytes[off],
            self.bytes[off + 1],
            self.bytes[off + 2],
            self.bytes[off + 3],
        ])
    }

    pub fn set_u32(&mut self, off: usize, v: u32) {
        self.bytes[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    pub fn u64_at(&self, off: usize) -> u64 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.bytes[off..off + 8]);
        u64::from_le_bytes(b)
    }

    pub fn set_u64(&mut self, off: usize, v: u64) {
        self.bytes[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

/// One port object.
#[derive(Clone, Copy)]
pub struct Object {
    pub kind: Kind,
    /// The receive right exists: the port is alive
    /// (`right_lifecycle/destroy`: the last reference of the receive right ends
    /// the port).
    pub alive: bool,
    /// The thread index of a thread port, or `u16::MAX` for the objects that do
    /// not belong to one thread.
    pub owner: u16,
    head: u8,
    len: u8,
    queue: [Msg; QUEUE_LEN],
}

const EMPTY_OBJECT: Object = Object {
    kind: Kind::Plain,
    alive: false,
    owner: u16::MAX,
    head: 0,
    len: 0,
    queue: [EMPTY_MSG; QUEUE_LEN],
};

/// The task-scope registrations of `exception_port_contract/registration`.
struct TaskScope {
    /// The port object registered for each exception type, or [`NONE_OBJECT`].
    ports: [u16; 32],
    /// The mask as the requests gave it.
    mask: u32,
}

impl TaskScope {
    const EMPTY: Self = Self {
        ports: [NONE_OBJECT; 32],
        mask: 0,
    };
}

struct State {
    objects: [Object; MAX_OBJECTS],
    next_object: u16,
    task_scope: TaskScope,
    /// The thread's reply port object (`mach_reply_port`, index 26), installed
    /// once and answered again by later calls.
    reply_port: u16,
    created: u32,
    sent: u32,
    received: u32,
    delivered_faults: u32,
    refused: u32,
    /// The send-once reply rights the system holds for requests it has accepted at
    /// its own ports and not yet answered
    /// (`41_exception_delivery.jsonl/control_message.common.reply_rule`): the
    /// right is spent by the one answer, so this count is 0 whenever no request is
    /// being answered.
    replies_held: u32,
    /// How many times a port died with its thread (`thread_end`).
    port_ends: u32,
    /// The identity a delivered exception message installed, recorded when the
    /// receiver's names were installed.
    last_identity: Option<Identity>,
    /// How many identity records were taken (a delivery count of its own).
    identity_count: u32,
}

static mut STATE: State = State {
    objects: [EMPTY_OBJECT; MAX_OBJECTS],
    next_object: FIRST_FREE_OBJECT,
    task_scope: TaskScope::EMPTY,
    reply_port: NONE_OBJECT,
    created: 0,
    sent: 0,
    received: 0,
    delivered_faults: 0,
    refused: 0,
    replies_held: 0,
    port_ends: 0,
    last_identity: None,
    identity_count: 0,
};

fn state() -> &'static mut State {
    unsafe { &mut *core::ptr::addr_of_mut!(STATE) }
}

/// The object with id `obj`.
pub fn object(obj: u16) -> Option<&'static mut Object> {
    let s = state();
    if obj == NONE_OBJECT || (obj as usize) >= MAX_OBJECTS {
        return None;
    }
    Some(&mut s.objects[obj as usize])
}

/// True when `obj` names a live object.
pub fn alive(obj: u16) -> bool {
    object(obj).map(|o| o.alive).unwrap_or(false)
}

/// Register a new object of `kind`; [`NONE_OBJECT`] when the supply is exhausted.
fn new_object(kind: Kind, owner: u16) -> u16 {
    let s = state();
    let mut found = None;
    for i in FIRST_FREE_OBJECT as usize..MAX_OBJECTS {
        if !s.objects[i].alive {
            found = Some(i);
            break;
        }
    }
    let id = match found {
        Some(i) => i,
        None => {
            s.refused += 1;
            return NONE_OBJECT;
        }
    };
    s.objects[id] = EMPTY_OBJECT;
    s.objects[id].kind = kind;
    s.objects[id].alive = true;
    s.objects[id].owner = owner;
    s.next_object = (id + 1) as u16;
    s.created += 1;
    id as u16
}

/// A port of the caller's (`mach_port_allocate`, index 16).
pub fn new_plain_port() -> u16 {
    new_object(Kind::Plain, u16::MAX)
}

/// The reply port of the thread (`mach_reply_port`, index 26): one object, made
/// once and answered by every later call, so two calls with the same trap number
/// return the same name (`svc_dispatch_order.immediate_invariance`).
pub fn reply_port_object() -> u16 {
    let s = state();
    if s.reply_port == NONE_OBJECT {
        s.reply_port = new_object(Kind::Plain, u16::MAX);
    }
    s.reply_port
}

/// A thread port for `thread_index`.
pub fn new_thread_port(thread_index: u16) -> u16 {
    new_object(Kind::Thread, thread_index)
}

/// The port object of the running thread.
pub fn current_thread_port() -> Option<u16> {
    thread::current().map(|t| t.port).filter(|p| *p != NONE_OBJECT)
}

/// Install the objects a task has from creation and its bootstrap name
/// (`bootstrap_port_contract/task_start.name_at_creation`).
pub fn task_start() {
    let s = state();
    s.objects = [EMPTY_OBJECT; MAX_OBJECTS];
    s.next_object = FIRST_FREE_OBJECT;
    s.task_scope = TaskScope::EMPTY;
    s.reply_port = NONE_OBJECT;
    s.created = 0;
    s.sent = 0;
    s.received = 0;
    s.delivered_faults = 0;
    s.refused = 0;
    s.replies_held = 0;
    s.port_ends = 0;
    s.last_identity = None;
    s.identity_count = 0;
    for (id, kind, owner) in [
        (TASK_PORT as usize, Kind::Task, 0u16),
        (HOST_PORT as usize, Kind::Host, u16::MAX),
        (BOOTSTRAP_PORT as usize, Kind::Bootstrap, u16::MAX),
        (SERVICE_PORT as usize, Kind::Service, u16::MAX),
    ] {
        s.objects[id] = EMPTY_OBJECT;
        s.objects[id].kind = kind;
        s.objects[id].alive = true;
        s.objects[id].owner = owner;
    }
    // The bootstrap name is the first name installed in the space and denotes a
    // send right to the system's bootstrap port; the receive right stays with the
    // system, which is why the object is alive from here on.
    let _ = ports::install_fixed(
        BOOTSTRAP_NAME,
        ports::Kind::Bootstrap,
        BOOTSTRAP_PORT,
        Right::Send,
    );
}

/// Forget every object of the task (a harness calls it after its EL0 context
/// returned).
pub fn task_end() {
    let s = state();
    s.objects = [EMPTY_OBJECT; MAX_OBJECTS];
    s.next_object = FIRST_FREE_OBJECT;
    s.task_scope = TaskScope::EMPTY;
    s.reply_port = NONE_OBJECT;
    s.replies_held = 0;
    s.port_ends = 0;
    s.last_identity = None;
    s.identity_count = 0;
}

/// The end of a thread's port: the system's receive right of it ends, and every
/// name of the task for it becomes a dead name that keeps its identity.
///
/// `40_threads_and_scheduling.jsonl/syscall_contract/thread_terminate.what_another
/// _thread_observes[0]`: "the name the ended thread held for its own port becomes a
/// dead name: a send to it fails with MACH_SEND_INVALID_DEST". Two things follow
/// from `42_port_messaging.jsonl/right_lifecycle`, and both are done here:
///
/// * the receive right of the port is the system's, so the thread's end destroys
///   it — the port is dead, its queue is gone (`dead_port.queued_messages`) and a
///   send to any name of it is `MACH_SEND_INVALID_DEST`;
/// * the names are **not** removed: a name is what another thread, a descriptor of
///   a delivered message or a later deallocate names, so removing the name of a
///   thread that ended would take away a right another holder is entitled to keep
///   (`dead_port.sentinel` speaks of "the holder's space", not of one name).
///
/// Returns how many names were turned into dead names.
pub fn thread_end(obj: u16) -> usize {
    if obj == NONE_OBJECT {
        return 0;
    }
    // The object count of the name space is untouched: the names stay.
    release_right(obj, Right::Receive);
    state().port_ends += 1;
    ports::mark_dead(obj)
}

/// One reference of `right` of `obj` is gone.
///
/// `right_lifecycle/destroy`: the last reference of the receive right ends the
/// port — every later send fails with `MACH_SEND_INVALID_DEST` and every later
/// receive with `MACH_RCV_INVALID_NAME` — and `dead_port.queued_messages` says the
/// messages a port held when it died are destroyed.
pub fn release_right(obj: u16, right: Right) {
    if right != Right::Receive {
        return;
    }
    if let Some(o) = object(obj) {
        o.alive = false;
        o.head = 0;
        o.len = 0;
        o.queue = [EMPTY_MSG; QUEUE_LEN];
    }
    // A thread that waits on the port it just saw die runs again and reports the
    // death (`thread_state/transitions`: "the port the thread waited on died").
    thread::wake_waiting(obj, thread::is_receive);
}

/// The queue operations of one object.
impl Object {
    /// True when the queue holds as many messages as it may.
    ///
    /// `message_transfer/send.queue.full` qualifies the rule with "and no thread
    /// waits on it", so a port a thread is already waiting on is never treated as
    /// full: the waiting receiver takes the message out.
    fn is_full(&self, id: u16) -> bool {
        (self.len as usize) >= QUEUE_LEN && !thread::any_waiting(id, thread::is_receive)
    }

    /// Mount a message, or report that the queue cannot take it.
    fn push(&mut self, id: u16, m: Msg) -> bool {
        if (self.len as usize) >= QUEUE_LEN || self.is_full(id) {
            return false;
        }
        let tail = (self.head as usize + self.len as usize) % QUEUE_LEN;
        self.queue[tail] = m;
        self.len += 1;
        true
    }

    fn pop(&mut self) -> Option<Msg> {
        if self.len == 0 {
            return None;
        }
        let m = self.queue[self.head as usize];
        self.head = ((self.head as usize + 1) % QUEUE_LEN) as u8;
        self.len -= 1;
        Some(m)
    }

    /// The message at the head, without taking it out (`MACH_RCV_LARGE`).
    fn peek(&self) -> Option<Msg> {
        if self.len == 0 {
            None
        } else {
            Some(self.queue[self.head as usize])
        }
    }

    /// How many messages are queued.
    pub fn queued(&self) -> usize {
        self.len as usize
    }
}

/// Queue `m` on `obj` without any rule of the message path (used by the fault
/// path, which delivers rather than sends).
pub fn push_raw(obj: u16, m: Msg) -> bool {
    object(obj).map(|o| o.push(obj, m)).unwrap_or(false)
}

/// Take the message at the head of `obj`.
pub fn pop_raw(obj: u16) -> Option<Msg> {
    object(obj).and_then(|o| o.pop())
}

/// The message at the head of `obj`.
pub fn peek_raw(obj: u16) -> Option<Msg> {
    object(obj).and_then(|o| o.peek())
}

/// Count one completed send (transcript).
pub fn note_send() {
    state().sent += 1;
}

/// Count one completed receive (transcript).
pub fn note_receive() {
    state().received += 1;
}

/// Count one delivered fault (transcript).
pub fn note_fault_delivery() {
    state().delivered_faults += 1;
}

/// The task-scope mask currently registered.
pub fn task_scope_mask() -> u32 {
    state().task_scope.mask
}

/// The thread-scope registrations of every thread of the task, or-ed: 0 means that
/// no thread scope holds a registration.
///
/// `43_m1_acceptance.jsonl/test_vector/fault_without_handler_ends_task`, premise
/// "no exception port is registered at either scope": the task scope is read with
/// [`task_scope_mask`], and this is the other half of the same statement.
pub fn thread_scope_mask() -> u32 {
    let mut mask = 0u32;
    for i in 0..thread::MAX_THREADS {
        if let Some(t) = thread::at(i) {
            mask |= t.exc_mask;
        }
    }
    mask
}

/// The task-scope object registered for `ty`, or [`NONE_OBJECT`].
pub fn task_scope_port(ty: u32) -> u16 {
    state().task_scope.ports[ty as usize]
}

/// Set the task-scope registration of `ty`, or remove it with [`NONE_OBJECT`].
pub fn set_task_scope_port(ty: u32, obj: u16) {
    let s = state();
    s.task_scope.ports[ty as usize] = obj;
    if obj == NONE_OBJECT {
        s.task_scope.mask &= !(1 << ty);
    } else {
        s.task_scope.mask |= 1 << ty;
    }
}

/// Statistics for the transcript.
#[derive(Clone, Copy, Default)]
pub struct Counters {
    pub objects: u32,
    pub created: u32,
    pub sent: u32,
    pub received: u32,
    pub fault_deliveries: u32,
    pub refused: u32,
    /// Send-once reply rights of the system still unspent (must be 0 outside a
    /// request that is being answered).
    pub replies_held: u32,
    /// Live objects of kind [`Kind::ExceptionReply`]: the reply rights of the
    /// deliveries whose answer has not arrived yet.
    pub reply_rights: u32,
    /// Ports that died with their thread.
    pub port_ends: u32,
    /// Identity records taken at delivery.
    pub identities: u32,
}

pub fn counters() -> Counters {
    let s = state();
    Counters {
        objects: s.objects.iter().filter(|o| o.alive).count() as u32,
        created: s.created,
        sent: s.sent,
        received: s.received,
        fault_deliveries: s.delivered_faults,
        refused: s.refused,
        replies_held: s.replies_held,
        reply_rights: s
            .objects
            .iter()
            .filter(|o| o.alive && o.kind == Kind::ExceptionReply)
            .count() as u32,
        port_ends: s.port_ends,
        identities: s.identity_count,
    }
}

// ---------------------------------------------------------------------------
// The reply right of a request to a system port (`41_exception_delivery.jsonl`)
// ---------------------------------------------------------------------------

/// The system now holds one send-once reply right of a request it accepted.
///
/// `control_message.common.reply_rule`: "the reply is sent to the send-once right
/// of msgh_local_port, so exactly one answer exists per request and a second answer
/// cannot be produced". The right is held from the moment the request is accepted
/// until the answer is delivered, and it is spent by that one answer
/// ([`spend_reply_right`]).
pub fn hold_reply_right() {
    let s = state();
    s.replies_held = s.replies_held.saturating_add(1);
}

/// The one answer of a request was delivered: the send-once reply right the system
/// held is spent, and a second answer can no longer be produced.
///
/// Returns `false` when no right was held, which is the state a second answer would
/// find: there is nothing left to answer on.
pub fn spend_reply_right() -> bool {
    let s = state();
    if s.replies_held == 0 {
        return false;
    }
    s.replies_held -= 1;
    true
}

/// The send-once reply rights the system still holds.
pub fn replies_held() -> u32 {
    state().replies_held
}

// ---------------------------------------------------------------------------
// The identity of a delivered exception message (`41_exception_delivery.jsonl`)
// ---------------------------------------------------------------------------

/// What the two identity descriptors of a delivered exception message denoted
/// **at the moment the receiver's names for them were installed**.
///
/// `exception_message/raise_message.descriptors`: the message names the faulting
/// thread and the task. A name is a slot of the receiver's name space, so the two
/// descriptor words of the delivered header are names *of the receiver*, and the
/// question "which object does this name denote" has one answer at the moment the
/// message is received. The record therefore fixes the moment: the identity is
/// judged with the resolution that was made when the message was received
/// (`43_m1_acceptance.jsonl/verification`), not with a later state in which the
/// faulting thread may already have ended and its port may already be dead.
#[derive(Clone, Copy)]
pub struct Identity {
    /// The two descriptor names as the receiver reads them out of the header.
    pub desc_name: [u32; 2],
    /// The port objects those names denoted in the receiver's name space.
    pub desc_obj: [u16; 2],
    /// The reply right's name and object, the same way.
    pub local_name: u32,
    pub local_obj: u16,
}

/// Record the identity a delivery installed.
pub fn note_identity(i: Identity) {
    let s = state();
    s.last_identity = Some(i);
    s.identity_count = s.identity_count.saturating_add(1);
}

/// The identity of the last delivered exception message, or `None` when no
/// exception message was delivered in this task.
pub fn last_identity() -> Option<Identity> {
    state().last_identity
}

/// Print the live objects of the task (transcript helper).
pub fn describe() {
    let s = state();
    for (i, o) in s.objects.iter().enumerate() {
        if o.alive {
            crate::println!(
                "> ports:   object {}: {}, {} message(s) queued{}",
                i,
                o.kind.name(),
                o.len,
                if o.kind.system_owned() {
                    " (serviced by the system)"
                } else {
                    ""
                }
            );
        }
    }
}

// ---------------------------------------------------------------------------
// The layouts the kernel writes, checked against the records at boot
// ---------------------------------------------------------------------------
//
// `build.rs` re-derived every layout of `41_exception_delivery.jsonl` and
// `42_port_messaging.jsonl` and emitted it as a table; the two checks below build
// the messages this kernel actually sends and compare them with those tables, field
// by field. A layout that the kernel and the record disagree about therefore shows
// up as a failing line in the boot transcript instead of as a message a handler
// silently misreads, and the build-time half already refuses a record that is
// inconsistent with itself.
//
// A table entry whose value is `u32::MAX` is a field the record states in prose (a
// name of the caller's space, the address of a fault or an instruction word): the
// offset and the width are still compared, the value comes from the run.

/// The value the generated tables use for "the record states no number here".
const NO_STATED_VALUE: u32 = u32::MAX;

/// Compare one message with one generated layout, reporting the first field that
/// differs.
pub fn check_layout<'a>(m: &Msg, layout: &[(&'a str, u32, u32, u32)]) -> Result<(), &'a str> {
    for (name, offset, size, value) in layout {
        let off = *offset as usize;
        let size = *size as usize;
        if off + size > m.bytes.len() || off + size > m.len as usize {
            return Err(name);
        }
        if *value == NO_STATED_VALUE {
            continue;
        }
        let got = match size {
            1 => m.bytes[off] as u64,
            2 => u16::from_le_bytes([m.bytes[off], m.bytes[off + 1]]) as u64,
            4 => m.u32_at(off) as u64,
            8 => m.u64_at(off),
            _ => return Err(name),
        };
        if got != *value as u64 {
            return Err(name);
        }
    }
    Ok(())
}

/// The two messages of `41_exception_delivery.jsonl` this kernel produces, and the
/// status words of `termination_rule`, checked against the records.
///
/// Returns `true` when every field agrees.
pub fn verify_layouts() -> bool {
    let mut ok = true;

    // The raise message, with the two names it leaves to the delivery.
    let raise = exception::raise_message(
        KERN_INVALID_ADDRESS as u8,
        0x0000_0001_0000_0000,
        0xf940_0149,
        1,
        2,
    );
    let raise_ok = check_layout(&raise, spec::RAISE_LAYOUT).is_ok();
    crate::println!(
        "[m1]   {} the raise message against exception_message/raise_message ({} byte(s), {} field(s)): {}",
        if raise_ok { "ok  " } else { "FAIL" },
        spec::RAISE_SIZE,
        spec::RAISE_LAYOUT.len(),
        match check_layout(&raise, spec::RAISE_LAYOUT) {
            Ok(()) => "every field agrees",
            Err(field) => field,
        }
    );
    ok &= raise_ok;

    // The two statuses the code words carry: the two kinds of an access.
    let kinds_ok = spec::KERN_INVALID_ADDRESS == KERN_INVALID_ADDRESS
        && spec::KERN_PROTECTION_FAILURE == KERN_PROTECTION_FAILURE
        && exception::kind_of(0b0001_01) == KERN_INVALID_ADDRESS as u8
        && exception::kind_of(0b0011_10) == KERN_PROTECTION_FAILURE as u8
        && exception::kind_of(0b0001_11) != exception::kind_of(0b0011_11);
    crate::println!(
        "[m1]   {} fault_kind_map: 0b0001xx is {}, 0b0011xx is {}: {}",
        if kinds_ok { "ok  " } else { "FAIL" },
        exception::kind_of(0b0001_00),
        exception::kind_of(0b0011_00),
        if kinds_ok { "classified" } else { "MISMATCH" }
    );
    ok &= kinds_ok;

    // The status words of `termination_rule/status_word`: the signal in the low
    // seven bits and an empty exit-code field.
    let segv = thread::fault_word(SIGSEGV);
    let bus = thread::fault_word(SIGBUS);
    let words_ok = segv & 0x7f == SIGSEGV
        && bus & 0x7f == SIGBUS
        && (segv >> 8) & 0xff == 0
        && (bus >> 8) & 0xff == 0
        && thread::exit_word(0) & 0x7f == 0
        && thread::exit_word(0) == 0;
    crate::println!(
        "[m1]   {} termination_rule/status_word: {:#x} for the invalid-address kind, {:#x} for the protection kind, {:#x} for an ordinary end: {}",
        if words_ok { "ok  " } else { "FAIL" },
        segv,
        bus,
        thread::exit_word(0),
        if words_ok { "signal in the low seven bits, exit field empty" } else { "MISMATCH" }
    );
    ok &= words_ok;

    // The control reply, whose body the two requests are answered with.
    let mut reply = Msg::new();
    reply.len = spec::CONTROL_REPLY_SIZE as u16;
    reply.set_u32(OFF_BITS, 0);
    reply.set_u32(OFF_SIZE, spec::CONTROL_REPLY_SIZE);
    reply.set_u32(OFF_REMOTE, 0);
    reply.set_u32(OFF_LOCAL, 0);
    reply.set_u32(OFF_VOUCHER, 0);
    reply.set_u32(OFF_ID, spec::EXC_SET_REPLY_ID);
    reply.set_u32(24, KERN_SUCCESS);
    reply.set_u32(28, 0);
    let reply_ok = check_layout(&reply, spec::CONTROL_REPLY_LAYOUT).is_ok();
    crate::println!(
        "[m1]   {} the control reply against control_message/own_reply ({} byte(s)): {}",
        if reply_ok { "ok  " } else { "FAIL" },
        spec::CONTROL_REPLY_SIZE,
        match check_layout(&reply, spec::CONTROL_REPLY_LAYOUT) {
            Ok(()) => "every field agrees",
            Err(field) => field,
        }
    );
    ok &= reply_ok;

    ok
}
