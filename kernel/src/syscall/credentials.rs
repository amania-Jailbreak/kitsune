//! Scoped, per-process Unix credentials. Licence: MIT OR Apache-2.0.
use super::SyscallResult;
use crate::abi::errno;
use crate::exec::space;

#[derive(Clone, Copy)]
pub struct Ids { pub real:u32, pub effective:u32, saved:u32 }
impl Ids { const ROOT: Self=Self{real:0,effective:0,saved:0}; }
#[derive(Clone, Copy)]
pub struct Credentials { pub user:Ids, pub group:Ids }
impl Credentials { const ROOT: Self=Self{user:Ids::ROOT,group:Ids::ROOT}; }

static mut CREDENTIALS: [Credentials;space::COUNT]=[Credentials::ROOT;space::COUNT];
// Single boot CPU, no credential access from the IRQ path.
fn state() -> &'static mut [Credentials;space::COUNT] {
    unsafe { &mut *core::ptr::addr_of_mut!(CREDENTIALS) }
}
pub fn current() -> Credentials { state()[space::current()] }
/// Check BSD signal identity against logical target credentials. The scoped
/// profile does not support the separate same-session SIGCONT exception.
pub(super) fn may_signal(target_slot: usize) -> bool {
    let all = state();
    let sender = all[space::current()].user;
    let subject = all[target_slot].user;
    sender.effective == 0 || [sender.real, sender.effective]
        .iter().any(|&id| id == subject.real || id == subject.saved)
}
pub(crate) fn reset_root() { state()[0]=Credentials::ROOT; }
pub(crate) fn inherit(child:usize) {
    let old=current();
    state()[child]=old;
}

fn change(id:u32,user:bool,effective_only:bool)->SyscallResult {
    let task=&mut state()[space::current()];
    let privileged=task.user.effective==0;
    let ids=if user {&mut task.user}else{&mut task.group};
    if !privileged && id!=ids.real && id!=ids.saved {
        return SyscallResult::err(errno::EPERM);
    }
    if privileged && !effective_only {
        *ids=Ids{real:id,effective:id,saved:id};
    } else {
        ids.effective=id;
    }
    SyscallResult::ok(0)
}
pub(super) fn setuid(a:&[u64;8])->SyscallResult {change(a[0] as u32,true,false)}
pub(super) fn seteuid(a:&[u64;8])->SyscallResult {change(a[0] as u32,true,true)}
pub(super) fn setgid(a:&[u64;8])->SyscallResult {change(a[0] as u32,false,false)}
pub(super) fn setegid(a:&[u64;8])->SyscallResult {change(a[0] as u32,false,true)}
