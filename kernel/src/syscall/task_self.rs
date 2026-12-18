//! Supervised child self names with a separate owner-tagged registry.
//! SPDX-License-Identifier: MIT OR Apache-2.0
use crate::{abi::errno, exec::space};
#[derive(Clone,Copy)]
struct Object { pid: i32, incarnation: u32 }
#[derive(Clone,Copy)]
pub(super) struct Namespace { object: Object, send: u32, referent: u32 }
const COUNT: usize = space::LAST_CHILD - space::FIRST_CHILD + 1;
struct Registry { spaces: [Option<Namespace>; COUNT], serial: u32 }
impl Registry {
    const fn new() -> Self { Self { spaces: [None; COUNT], serial: 1 } }
    fn reserve(&mut self,pid:i32)->Result<Namespace,i32> {
        if self.serial >= 0x4000_0000 {return Err(errno::EAGAIN)}
        let serial=self.serial;
        self.serial+=1;
        Ok(Namespace{object:Object{pid,incarnation:serial},send:0x4000_0000|serial,referent:serial})
    }
    fn authorizes(&self, at:usize,pid:i32,requested:u32)->bool {
        self.spaces.get(at).and_then(Option::as_ref).is_some_and(|ns|
            ns.object.pid==pid && ns.send==requested && ns.referent==ns.object.incarnation)
    }
}
static mut REGISTRY: Registry = Registry::new();
// One boot CPU serializes all dispatch and lifecycle hooks.
fn registry()->&'static mut Registry { unsafe{&mut *core::ptr::addr_of_mut!(REGISTRY)} }
pub(super) fn reserve(pid:i32)->Result<Namespace,i32>{registry().reserve(pid)}
pub(super) fn publish(at:usize,ns:Namespace){assert!(registry().spaces[at].is_none());registry().spaces[at]=Some(ns);}
pub(super) fn retire(at:usize){registry().spaces[at]=None;}
pub(super) fn clear(){registry().spaces.fill(None);}
pub(super) fn trap(pid:i32)->u64{
    let Some(at)=space::current().checked_sub(space::FIRST_CHILD) else{return 0};
    let reg=registry();
    let Some(Some(ns))=reg.spaces.get(at) else{return 0};
    if reg.authorizes(at,pid,ns.send){u64::from(ns.send)}else{0}
}
pub(crate) fn selftest() {
    let mut r=Registry::new();
    let a=r.reserve(2).unwrap();let b=r.reserve(3).unwrap();
    r.spaces[0]=Some(a);r.spaces[1]=Some(b);
    assert!(r.authorizes(0,2,a.send)&&r.authorizes(1,3,b.send));
    assert!(!r.authorizes(1,3,a.send)&&!r.authorizes(0,3,a.send));
    r.spaces[0]=None;
    assert!(!r.authorizes(0,2,a.send));
    let c=r.reserve(2).unwrap();r.spaces[0]=Some(c);
    assert!(r.authorizes(0,2,c.send)&&!r.authorizes(0,2,a.send));
    crate::println!("[task-self] isolated rights/owner/stale name: PASS");
}
