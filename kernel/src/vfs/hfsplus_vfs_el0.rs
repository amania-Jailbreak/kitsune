//! Run the original HFS descriptor test in actual EL0, not a kernel dispatcher mock.
use crate::{mm::{desc::PAGE_SIZE,vm::{self,PROT_ALL,PROT_EXEC,PROT_READ,PROT_WRITE},vma::VmaKind},syscall::proc};
core::arch::global_asm!(include_str!("hfsplus_vfs_el0.S"));
extern "C" {
    static kitsune_hfs_el0_begin:u8;
    static kitsune_hfs_el0_end:u8;
}

unsafe fn execute(allow_write:bool)->Option<i32>{
    crate::exec::release_address_space();
    proc::reset();
    super::set_cwd(super::tree::root());
    let begin=core::ptr::addr_of!(kitsune_hfs_el0_begin);
    let end=core::ptr::addr_of!(kitsune_hfs_el0_end);
    let n=(end as usize).checked_sub(begin as usize)?;
    if n==0||n>PAGE_SIZE{return None}
    let program=core::slice::from_raw_parts(begin,n);
    let page=PAGE_SIZE as u64;
    let code=vm::map_anon(0,page,PROT_ALL,false,VmaKind::Anon,"hfs-el0-code").ok()?;
    let stack=vm::map_anon(0,page,PROT_READ|PROT_WRITE,false,VmaKind::Anon,"hfs-el0-stack").ok()?;
    if vm::write_user(code,program)!=Some(n){return None}
    vm::protect(code,page,PROT_READ|PROT_EXEC).ok()?;
    crate::arch::cpu::clean_dcache_range(code,page);
    crate::arch::cpu::invalidate_icache_all();
    crate::exception::set_user_fault_recovery(true);
    crate::arch::clear_exit_request();
    crate::arch::run_user(code,stack+page,u64::from(allow_write),0,0,0);
    crate::exception::set_user_fault_recovery(false);
    Some(core::ptr::read_volatile(core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32) as i32)
}

pub unsafe fn run(allow_write:bool){
    let status=execute(allow_write);
    crate::exec::release_address_space();
    super::set_cwd(super::tree::root());
    crate::println!("[hfs-vfs-el0] {}: {} exit={:?}",if allow_write {"WRITE-CLOSE"}else{"EROFS"},
        if status==Some(0){"PASS"}else{"FAIL"},status);
}
