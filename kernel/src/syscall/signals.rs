// SPDX-License-Identifier: MIT OR Apache-2.0
//! State of the bounded ordinary-process signal implementation.
//!
//! This part owns disposition, blocking and signal selection. It deliberately
//! does not decide ABI layout, frame construction or process lifetime.

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Disposition {
    Default,
    Ignore,
    Handler { entry: u64, mask: u32 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum MaskOp {
    Block,
    Unblock,
    Replace,
}

pub(super) struct Signals {
    dispositions: [Disposition; 32],
    pending: u32,
    blocked: u32,
    unmaskable: u32,
}

impl Signals {
    pub(super) const fn new(unmaskable: u32) -> Self {
        Self {
            dispositions: [Disposition::Default; 32],
            pending: 0,
            blocked: 0,
            unmaskable,
        }
    }

    const fn bit(signal: u32) -> Option<u32> {
        if signal == 0 || signal >= 32 {
            None
        } else {
            Some(1u32 << (signal - 1))
        }
    }

    pub(super) fn disposition(&self, signal: u32) -> Option<Disposition> {
        Self::bit(signal).map(|_| self.dispositions[signal as usize])
    }

    pub(super) fn set(&mut self, signal: u32, value: Disposition) -> bool {
        let Some(bit) = Self::bit(signal) else { return false };
        if self.unmaskable & bit != 0 {
            return false;
        }
        self.dispositions[signal as usize] = value;
        if value == Disposition::Ignore {
            self.pending &= !bit;
        }
        true
    }

    pub(super) fn queue(&mut self, signal: u32) -> bool {
        let Some(bit) = Self::bit(signal) else { return false };
        if self.dispositions[signal as usize] != Disposition::Ignore {
            self.pending |= bit;
        }
        true
    }

    pub(super) fn mask(&self) -> u32 {
        self.blocked
    }

    pub(super) fn change_mask(&mut self, op: MaskOp, mask: u32) -> u32 {
        let old = self.blocked;
        let mask = mask & 0x7fff_ffff & !self.unmaskable;
        self.blocked = match op {
            MaskOp::Block => old | mask,
            MaskOp::Unblock => old & !mask,
            MaskOp::Replace => mask,
        };
        old
    }

    /// Separate selection and removal: failed frame preparation must not drop
    /// the selected event or alter its mask.
    pub(super) fn ready(&self) -> Option<u32> {
        let ready = self.pending & !self.blocked;
        (ready != 0).then(|| ready.trailing_zeros() + 1)
    }

    pub(super) fn consume(&mut self, signal: u32) {
        if let Some(bit) = Self::bit(signal) {
            self.pending &= !bit;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queued_signals_coalesce_and_stay_pending_while_blocked() {
        let mut s = Signals::new(0);
        assert!(s.set(30, Disposition::Handler { entry: 4, mask: 0 }));
        assert_eq!(s.disposition(30), Some(Disposition::Handler { entry: 4, mask: 0 }));
        let bit = 1 << 29;
        assert_eq!(s.change_mask(MaskOp::Block, bit), 0);
        assert!(s.queue(30));
        assert!(s.queue(30));
        assert_eq!(s.ready(), None);
        assert_eq!(s.change_mask(MaskOp::Unblock, bit), bit);
        assert_eq!(s.ready(), Some(30));
        assert_eq!(s.ready(), Some(30));
        s.consume(30);
        assert_eq!(s.ready(), None);
    }

    #[test]
    fn ignored_events_are_dropped_and_unmaskable_dispositions_are_immutable() {
        let unmaskable = (1 << 8) | (1 << 16);
        let mut s = Signals::new(unmaskable);
        assert!(!s.set(9, Disposition::Ignore));
        assert!(!s.set(17, Disposition::Handler { entry: 4, mask: 0 }));
        assert_eq!(s.change_mask(MaskOp::Replace, u32::MAX), 0);
        assert_eq!(s.mask(), 0x7fff_ffff & !unmaskable);
        assert!(s.queue(30));
        assert!(s.set(30, Disposition::Ignore));
        assert!(s.queue(30));
        s.change_mask(MaskOp::Replace, 0);
        assert_eq!(s.ready(), None);
        assert!(s.queue(9));
        assert_eq!(s.ready(), Some(9));
        assert!(!s.queue(0));
        assert!(!s.queue(32));
    }
}

use super::{Binding, SyscallResult, proc};
use crate::abi::errno;
use crate::arch::saved_state::{ArmSavedState64, SimdState};
use crate::mm::{paging, uaccess::{self, Access}, vm};

const UNMASKABLE: u32 = (1 << 8) | (1 << 16);
const RESET: u32 = 4;
const FRAME_LEN: usize = 976;
#[derive(Clone, Copy)]
struct Action { trampoline: u64, flags: u32 }
const EMPTY: Action = Action { trampoline: 0, flags: 0 };
struct Saved {
    frame: ArmSavedState64, simd: SimdState, addr: u64, token: u64,
    mask: u32, style: u64, returning: bool, bytes: [u8; FRAME_LEN],
}
struct Runtime {
    enabled: bool, state: Signals, actions: [Action;32], saved: Option<Saved>, sequence: u64,
    suspend_restore: Option<u32>,
}
impl Runtime {
    const fn new(enabled: bool) -> Self {
        Self { enabled, state: Signals::new(UNMASKABLE), actions: [EMPTY;32], saved: None, sequence: 0, suspend_restore: None }
    }
}
static mut RUNTIME: Runtime = Runtime::new(false);
static mut CHILD_RUNTIME: [Runtime; super::child::CHILDREN] =
    [const { Runtime::new(false) }; super::child::CHILDREN];

fn owner_runtime() -> &'static mut Runtime {
    unsafe { &mut *core::ptr::addr_of_mut!(RUNTIME) }
}
fn child_runtime(at: usize) -> &'static mut Runtime {
    unsafe { &mut *core::ptr::addr_of_mut!(CHILD_RUNTIME).cast::<Runtime>().add(at) }
}
fn runtime() -> &'static mut Runtime {
    match super::child::ordinary_signal_slot() {
        Some(at) => child_runtime(at),
        None => owner_runtime(),
    }
}
pub(super) fn in_handler() -> bool { runtime().saved.is_some() }
pub(super) fn fork_child(at: usize) {
    let (enabled, dispositions, blocked, actions) = {
        let parent = runtime();
        (parent.enabled, parent.state.dispositions, parent.state.blocked, parent.actions)
    };
    let child = child_runtime(at);
    *child = Runtime::new(enabled);
    child.state.dispositions = dispositions;
    child.state.blocked = blocked;
    child.actions = actions;
}
pub(super) fn exec_process() {
    let rt = runtime();
    if !rt.enabled { return; }
    for sig in 1..32 {
        if matches!(rt.state.dispositions[sig], Disposition::Handler { .. }) {
            rt.state.dispositions[sig] = Disposition::Default;
            rt.actions[sig] = EMPTY;
        }
    }
    rt.saved = None;
    rt.suspend_restore = None;
}
pub(crate) fn begin_ordinary() {
    *runtime() = Runtime::new(true);
    super::itimer::reset();
    super::tty::begin_ordinary(proc::current_pid());
}
pub(crate) fn end_ordinary() {
    super::itimer::reset();
    super::tty::end_ordinary();
    *runtime() = Runtime::new(false);
}
pub(super) fn active() -> bool {
    runtime().enabled && !proc::is_system_initialization() && !crate::thread::active()
        && super::child::running_pid().is_none()
}
fn allowed() -> Result<(), i32> {
    if signal_active() { Ok(()) } else { Err(errno::EOPNOTSUPP) }
}
fn signal_active() -> bool {
    active() || (super::child::ordinary_signal_slot().is_some() && runtime().enabled && !crate::thread::active())
}
fn result(r: Result<(), i32>) -> SyscallResult {
    match r { Ok(()) => SyscallResult::ok(0), Err(e) => SyscallResult::err(e) }
}
fn read<const N:usize>(p:u64) -> Result<[u8;N],i32> {
    if !uaccess::range_has(p,N as u64,Access::Read) { return Err(errno::EFAULT) }
    let mut b=[0;N];
    unsafe { uaccess::copy_from_user(p,&mut b) }.ok_or(errno::EFAULT)?;
    Ok(b)
}
fn write(p:u64,b:&[u8]) -> Result<(),i32> {
    if !uaccess::range_has(p,b.len() as u64,Access::ReadWrite) { return Err(errno::EFAULT) }
    unsafe { vm::write_user(p,b) }.ok_or(errno::EFAULT)?;
    Ok(())
}
fn put32(b:&mut[u8],o:usize,v:u32) { b[o..o+4].copy_from_slice(&v.to_le_bytes()); }
fn put64(b:&mut[u8],o:usize,v:u64) { b[o..o+8].copy_from_slice(&v.to_le_bytes()); }
fn get32(b:&[u8],o:usize)->u32 { u32::from_le_bytes(b[o..o+4].try_into().unwrap()) }
fn get64(b:&[u8],o:usize)->u64 { u64::from_le_bytes(b[o..o+8].try_into().unwrap()) }
fn executable(p:u64)->bool {
    p%4==0 && matches!(paging::user_page_bits(p & !(crate::mm::desc::PAGE_SIZE as u64-1)),Some((_,1|3,false)))
}
fn no_job_control(s:u32)->bool { matches!(s,17..=19|21|22) }
fn default_ignore(s:u32)->bool { matches!(s,16|20|23|28|29) }
/// Called by the owning scheduler after publishing a completed child. This is
/// the recorded logical parent's runtime, independent of the active slot.
pub(super) fn child_exited(parent: Option<usize>) {
    let rt = parent.map_or_else(owner_runtime, child_runtime);
    if !rt.enabled || proc::is_system_initialization() { return; }
    if matches!(rt.state.disposition(20), Some(Disposition::Handler { .. })) {
        rt.state.queue(20);
    }
}
pub(super) fn child_notice_ready(parent: Option<usize>) -> bool {
    let rt = parent.map_or_else(owner_runtime, child_runtime);
    rt.enabled && !proc::is_system_initialization() && rt.saved.is_none()
        && rt.state.pending & !rt.state.mask() & (1 << 19) != 0
}
pub(super) fn suspend_ready() -> bool { owner_runtime().state.ready().is_some() }
pub(super) fn cancel_suspend() {
    let rt = owner_runtime();
    if let Some(old) = rt.suspend_restore.take() {
        rt.state.change_mask(MaskOp::Replace, old);
    }
}
fn suspend(a: &[u64; 8]) -> SyscallResult {
    if !active() || !super::child::supervising() || runtime().saved.is_some() {
        return SyscallResult::err(errno::ENOTSUP);
    }
    let rt = runtime();
    rt.suspend_restore = Some(rt.state.change_mask(MaskOp::Replace, a[0] as u32));
    if suspend_ready() { return SyscallResult::err(errno::EINTR); }
    if super::child::park_for_signal() { return SyscallResult::ok(0); }
    cancel_suspend();
    SyscallResult::err(errno::ENOTSUP)
}
pub(super) fn raise(pid:i32,s:i32)->SyscallResult {
    if pid!=proc::current_pid() { return SyscallResult::err(errno::ESRCH) }
    if s==0 { return SyscallResult::ok(0) }
    if s<0 || s>=32 { return SyscallResult::err(errno::EINVAL) }
    if no_job_control(s as u32) { return SyscallResult::err(errno::EOPNOTSUPP) }
    let rt=runtime();
    if rt.state.disposition(s as u32)!=Some(Disposition::Default) || !default_ignore(s as u32) {
        rt.state.queue(s as u32);
    }
    SyscallResult::ok(0)
}
/// Queue a terminal interrupt for the verified ordinary foreground task.
pub(super) fn terminal_interrupt() -> bool {
    queue_interrupting(2)
}
pub(super) fn terminal_interrupt_owner() {
    let rt = owner_runtime();
    if rt.enabled { rt.state.queue(2); }
}
pub(super) fn terminal_interrupt_child(at: usize) -> (bool, bool) {
    signal_ordinary_peer(at, 2)
}
pub(super) fn signal_ordinary_peer(at: usize, signal: u32) -> (bool, bool) {
    let rt = child_runtime(at);
    let Some(bit) = Signals::bit(signal) else { return (false, false); };
    let disposition = rt.state.disposition(signal);
    if !rt.enabled || disposition == Some(Disposition::Ignore) { return (false, false); }
    let ready = rt.state.mask() & bit == 0 && rt.saved.is_none();
    rt.state.queue(signal);
    (ready, ready && disposition == Some(Disposition::Default))
}
pub(super) fn terminal_ttou_suppressed() -> bool {
    let rt = runtime();
    rt.state.mask() & (1 << 21) != 0 || rt.state.disposition(22) == Some(Disposition::Ignore)
}
pub(super) fn alarm_expired() -> bool {
    queue_interrupting(14)
}
fn queue_interrupting(signal: u32) -> bool {
    if !active() { return false; }
    let rt = runtime();
    rt.state.queue(signal);
    rt.saved.is_none() && rt.state.pending & !rt.state.mask() & (1 << (signal - 1)) != 0
}
fn action(a:&[u64;8])->SyscallResult {
    result((||{
        allowed()?;
        let s=a[0] as u32;
        let rt=runtime();
        let old=rt.state.disposition(s).ok_or(errno::EINVAL)?;
        let update=if a[1]==0 { None } else {
            let p=read::<24>(a[1])?;
            let f=get32(&p,20);
            // This slice supports only traditional non-nested delivery.
            if f & !RESET != 0 { return Err(errno::EOPNOTSUPP) }
            if UNMASKABLE & Signals::bit(s).unwrap()!=0 { return Err(errno::EINVAL) }
            let h=get64(&p,0); let t=get64(&p,8);
            // Record genuine DFL/IGN dispositions for terminal job control,
            // without advertising stop/continue transitions or handlers.
            if no_job_control(s) && h > 1 { return Err(errno::EOPNOTSUPP); }
            let d=match h {
                0=>Disposition::Default, 1=>Disposition::Ignore,
                _ if executable(h)&&executable(t)=>Disposition::Handler {entry:h,mask:get32(&p,16)},
                _=>return Err(errno::EFAULT),
            };
            Some((d,Action {trampoline:t,flags:f}))
        };
        if a[2]!=0 {
            let mut b=[0;16];
            let (h,m)=match old {Disposition::Default=>(0,0),Disposition::Ignore=>(1,0),Disposition::Handler{entry,mask}=>(entry,mask)};
            put64(&mut b,0,h); put32(&mut b,8,m); put32(&mut b,12,rt.actions[s as usize].flags);
            write(a[2],&b)?;
        }
        if let Some((d,c))=update { rt.state.set(s,d);rt.actions[s as usize]=c; }
        Ok(())
    })())
}
fn mask(a:&[u64;8])->SyscallResult {
    result((||{
        allowed()?;
        let update=if a[1]==0 {None} else {
            let op=match a[0] as u32 {1=>MaskOp::Block,2=>MaskOp::Unblock,3=>MaskOp::Replace,_=>return Err(errno::EINVAL)};
            Some((op,u32::from_le_bytes(read::<4>(a[1])?)))
        };
        let rt=runtime();
        if a[2]!=0 { write(a[2],&rt.state.mask().to_le_bytes())?; }
        if let Some((op,m))=update {rt.state.change_mask(op,m);}
        Ok(())
    })())
}
fn pending(a:&[u64;8])->SyscallResult {
    result(allowed().and_then(|()|write(a[0],&runtime().state.pending.to_le_bytes())))
}
fn sigreturn(a:&[u64;8])->SyscallResult {
    result((||{
        allowed()?;
        let saved=runtime().saved.as_mut().ok_or(errno::EINVAL)?;
        if a[0]!=saved.addr+104 || a[1]!=saved.style || a[2]!=saved.token {
            return Err(errno::EINVAL)
        }
        // Restore only the original kernel snapshot. Context editing is not
        // supported; rejecting it prevents a forged privileged return frame.
        let b=read::<FRAME_LEN>(saved.addr)?;
        if b[104..]!=saved.bytes[104..] { return Err(errno::EOPNOTSUPP) }
        saved.returning=true; Ok(())
    })())
}
pub(super) const CALLS: &[Binding]=&[
    Binding{number:46,handler:action},Binding{number:48,handler:mask},
    Binding{number:52,handler:pending},Binding{number:184,handler:sigreturn},
    Binding{number:111,handler:suspend},
];
fn terminate(s:u32) {
    let word=proc::record_signal(s as i32);
    unsafe { crate::arch::request_user_exit(word as i32); }
}
pub(crate) fn on_return(f:&mut ArmSavedState64,v:&mut SimdState) {
    if !signal_active() {return}
    let rt=runtime();
    if rt.saved.as_ref().is_some_and(|s|s.returning) {
        let s=rt.saved.take().unwrap();
        *f=s.frame; *v=s.simd;
        rt.state.change_mask(MaskOp::Replace,s.mask);
    }
    // Until nested frames are supported, keep caught events queued. An
    // unmaskable kill still terminates a task inside a handler.
    if rt.saved.is_some() {
        if rt.state.pending & (1<<8)!=0 { terminate(9); }
        return
    }
    let Some(s)=rt.state.ready() else{return};
    match rt.state.disposition(s).unwrap() {
        Disposition::Ignore => {rt.state.consume(s);}
        Disposition::Default => {
            rt.state.consume(s);
            if !default_ignore(s) {terminate(s);}
        }
        Disposition::Handler{entry,mask} => {
            let a=rt.actions[s as usize];
            let Some(addr)=f.sp.checked_sub((FRAME_LEN+128) as u64).map(|p|p&!15) else {terminate(11);return};
            if !executable(entry)||!executable(a.trampoline) {terminate(11);return}
            let mut b=[0;FRAME_LEN];
            let stack_mask=rt.state.mask();
            let resume_mask=rt.suspend_restore.take().unwrap_or(stack_mask);
            // siginfo (104), ucontext (56), machine context (816).
            put32(&mut b,0,s); put32(&mut b,12,proc::current_pid() as u32);
            put32(&mut b,16,proc::uid() as u32);
            put32(&mut b,108,resume_mask); put64(&mut b,144,816); put64(&mut b,152,addr+160);
            for i in 0..29 {put64(&mut b,176+8*i,f.x[i]);}
            for (i,w) in [f.fp,f.lr,f.sp,f.pc].into_iter().enumerate(){put64(&mut b,408+8*i,w);}
            put32(&mut b,440,f.cpsr);
            for i in 0..32 {put64(&mut b,448+16*i,v.vectors[i][0]); put64(&mut b,456+16*i,v.vectors[i][1]);}
            put32(&mut b,960,v.fpsr as u32);put32(&mut b,964,v.fpcr as u32);
            if write(addr,&b).is_err(){terminate(11);return}
            rt.sequence=rt.sequence.wrapping_add(1);
            let token=rt.sequence ^ crate::arch::cpu::cntpct_el0().rotate_left(17) ^ addr;
            let style=1;
            rt.saved=Some(Saved{frame:*f,simd:*v,addr,token,mask:resume_mask,style,returning:false,bytes:b});
            rt.state.consume(s);
            if a.flags&RESET!=0 {rt.state.set(s,Disposition::Default);rt.actions[s as usize]=EMPTY;}
            rt.state.change_mask(MaskOp::Block,mask | (1 << (s-1)));
            f.sp=addr; f.pc=a.trampoline; f.lr=0;
            f.x[..6].copy_from_slice(&[entry,style,s as u64,addr,addr+104,token]);
        }
    }
}
