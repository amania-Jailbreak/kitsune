//! External payload run: boot the program a build staged from
//! `KITSUNE_PAYLOAD_DIR`.
//!
//! Nothing here runs unless `build.rs` staged a tree, so a plain boot is
//! unchanged. The program's bytes are read back through the payload VFS
//! (`vfs::lookup`) rather than from the images the kernel generates, so
//! the kernel finds `main` and its `LC_LOAD_DYLINKER` exactly the way a user-space
//! loader would.
//!
//! The run reports, in order:
//!
//! 1. the payload manifest;
//! 2. the slice selected for the main executable and for the linker;
//! 3. every `LC_SEGMENT_64` of both images (`segname`, `vmaddr`, `vmsize`,
//!    protection and the runtime address after the slide);
//! 4. every BSD syscall / Mach trap in order, with the caller's
//!    `image+offset` and the reply (`[trace #N] ...`);
//! 5. a full register dump if an EL0 fault ends the program.
//!
//! Two ceilings bound the run (`trace::DEFAULT_STEP_LIMIT`,
//! `trace::DEFAULT_MISSING_LIMIT`): the dispatcher ends the user context with
//! `trace::LIMIT_STATUS` instead of letting an unknown binary spin. Teardown
//! then returns every frame and page table to the pool.
//!
//! An image with `LC_LOAD_DYLINKER` is mapped the way the Milestone 3A path maps
//! it (linker at `DYLD_BASE`, `dyld_runtime_abi.jsonl` stack, linker entry). An
//! image without one is not a dynamic process: it goes through the Milestone 2C
//! loader, which applies its chained fixups, installs the syscall stub page and
//! builds a plain stack.
//!
//! Licence: MIT OR Apache-2.0.

use crate::abi::errno;
use crate::abi::constants::{MH_DYLINKER, MH_EXECUTE, VM_PROT_EXECUTE, VM_PROT_READ, VM_PROT_WRITE};
use crate::exec::dyld::DYLD_BASE;
use crate::exec::payload::{self, PayloadFile};
use crate::exec::stack::{self, StackRequest, StrBuf};
use crate::exec::{self, MappedImage, MAIN_BASE};
use crate::macho::fat;
use crate::macho::MachOImage;
use crate::mm::commpage;
use crate::mm::desc::PAGE_SIZE;
use crate::mm::paging;
use crate::syscall::trace;
use crate::vfs;

/// Path preferred as the program to boot when the bundle carries it.
const PREFERRED_MAIN: &str = "/usr/bin/true";
const INIT_MAIN: &str = "/sbin/launchd";

/// Render `write!(buf, ...)` and return the written prefix.
macro_rules! render {
    ($buf:expr, $($arg:tt)*) => {{
        use core::fmt::Write;
        let n = {
            let mut w = StrBuf::new(&mut $buf);
            let _ = write!(w, $($arg)*);
            w.len()
        };
        crate::exec::stack::written(&$buf[..n])
    }};
}

/// Where to eret, and with which process arguments.
pub(super) struct Launch {
    pub(super) entry: u64,
    pub(super) sp: u64,
    pub(super) argc: u64,
    pub(super) argv: u64,
    pub(super) envp: u64,
    pub(super) apple: u64,
}

pub(super) fn load_errno(error: exec::LoadError) -> i32 {
    match error {
        exec::LoadError::OutOfMemory => errno::ENOMEM,
        _ => errno::ENOEXEC,
    }
}

/// True when the bytes are a Mach-O this kernel can start as a main executable.
fn is_executable(bytes: &[u8]) -> bool {
    match fat::select_arm64_image(bytes) {
        Ok(selected) => MachOImage::parse(selected.bytes)
            .map(|m| m.header.filetype == MH_EXECUTE)
            .unwrap_or(false),
        Err(_) => false,
    }
}

/// `/usr/bin/true` when the bundle has it, else the first staged executable.
fn choose_main(system_initialization: bool) -> Option<&'static PayloadFile> {
    if system_initialization {
        return payload::entry(INIT_MAIN).filter(|file| is_executable(file.data));
    }
    if let Some(path) = payload::PAYLOAD_MAIN {
        return payload::entry(path).filter(|file| is_executable(file.data));
    }
    if let Some(file) = payload::entry(PREFERRED_MAIN) {
        return Some(file);
    }
    payload::files().iter().find(|f| is_executable(f.data))
}

/// argv[0] is the chosen path; supplied words are never interpreted by a shell.
fn payload_argv<'a>(
    main_path: &'static str,
    args: &'a mut [&'static str; stack::MAX_VEC],
) -> &'a [&'static str] {
    const _: () = assert!(payload::PAYLOAD_ARGV.len() < stack::MAX_VEC);
    let len = 1 + payload::PAYLOAD_ARGV.len();
    args[0] = main_path;
    args[1..len].copy_from_slice(payload::PAYLOAD_ARGV);
    &args[..len]
}

/// Report the container layout and the slice that was selected, then parse it.
fn describe_slice(path: &str, bytes: &'static [u8]) -> Option<MachOImage<'static>> {
    match fat::FatImage::parse(bytes) {
        Some(container) => {
            crate::println!(
                "[payload] {}: universal container, {} slice(s)",
                path,
                container.count()
            );
            container.describe(path);
        }
        None => crate::println!("[payload] {}: thin Mach-O, nothing to select", path),
    }
    let selected = match fat::select_arm64_image(bytes) {
        Ok(s) => s,
        Err(e) => {
            crate::println!("[payload] {}: no runnable arm64 slice ({:?})", path, e);
            return None;
        }
    };
    if let Some(slice) = selected.slice {
        crate::println!(
            "[payload] {}: selected slice [{}] {} cputype={:#x} cpusubtype={:#x} offset={:#x} size={:#x} arm64e={}",
            path,
            slice.index,
            slice.arch_name(),
            slice.cputype,
            slice.cpusubtype,
            slice.offset,
            slice.size,
            slice.is_arm64e()
        );
    }
    let macho = match MachOImage::parse(selected.bytes) {
        Ok(m) => m,
        Err(e) => {
            crate::println!("[payload] {}: mach header rejected ({:?})", path, e);
            return None;
        }
    };
    crate::println!(
        "[payload] {}: filetype={} ncmds={} sizeofcmds={} flags={:#x} link-time entry={:#x}",
        path,
        macho.header.filetype,
        macho.header.ncmds,
        macho.header.sizeofcmds,
        macho.header.flags,
        macho.entry_vmaddr_any().unwrap_or(0)
    );
    Some(macho)
}

/// Print `segname vmaddr vmsize file prot -> runtime` for one image.
fn list_segments(path: &str, macho: &MachOImage, slide: u64) {
    crate::println!(
        "[payload] {} LC_SEGMENT_64 map (runtime = vmaddr + slide {:#x}):",
        path,
        slide
    );
    for (seg, _) in macho.iter_segments() {
        let start = seg.vmaddr.wrapping_add(slide);
        let guard = seg.filesize == 0 && seg.initprot == 0;
        crate::println!(
            "[payload]   {:<16} vmaddr {:#012x} vmsize {:#010x} file {:#06x}+{:#07x} {}{}{} {}-> {:#x}",
            seg.name(),
            seg.vmaddr,
            seg.vmsize,
            seg.fileoff,
            seg.filesize,
            if seg.initprot & VM_PROT_READ != 0 { 'r' } else { '-' },
            if seg.initprot & VM_PROT_WRITE != 0 { 'w' } else { '-' },
            if seg.initprot & VM_PROT_EXECUTE != 0 { 'x' } else { '-' },
            if guard { "guard " } else { "" },
            start
        );
    }
}

/// Map the main executable and, when the image asks for one, its linker.
///
/// Caller supplies the program's complete argv and envp.
pub(super) unsafe fn launch_dynamic(
    main_path: &str,
    main_macho: &MachOImage,
    main_bytes: &'static [u8],
    linker_path: &str,
    linker_bytes: &'static [u8],
    linker_macho: &MachOImage,
    argv: &[&str],
    envp: &[&str],
) -> Result<Launch, i32> {
    let main: MappedImage = match exec::map_image_only(main_bytes, MAIN_BASE) {
        Ok(m) => m,
        Err(e) => {
            crate::println!("> payload: {} load failed: {:?}", main_path, e);
            return Err(load_errno(e));
        }
    };
    list_segments(main_path, main_macho, main.slide);

    crate::println!();
    let linker: MappedImage = match exec::map_image_only(linker_bytes, DYLD_BASE) {
        Ok(m) => m,
        Err(e) => {
            crate::println!("> payload: {} load failed: {:?}", linker_path, e);
            return Err(load_errno(e));
        }
    };
    list_segments(linker_path, linker_macho, linker.slide);

    // ---- commpage + initial stack (`apple[]` per dyld_runtime_abi.jsonl) ----
    let comm = match commpage::install() {
        Some(base) => base,
        None => {
            crate::println!("> payload: commpage mapping failed");
            return Err(errno::ENOMEM);
        }
    };
    crate::println!(
        "> payload: commpage {:#x} ({} byte(s)), no executable text installed",
        comm,
        commpage::SIZE
    );

    let seed = crate::arch::cpu::cntpct_el0();
    let (stack_base, stack_top) = stack::geometry(0);
    let pages = (stack_top - stack_base) / PAGE_SIZE as u64;
    let mut b_guard = [0u8; 96];
    let mut b_entropy = [0u8; 96];
    let mut b_munge = [0u8; 96];
    let mut b_mainstack = [0u8; 128];
    let mut b_thport = [0u8; 96];
    let mut b_security = [0u8; 96];
    let mut b_pauth = [0u8; 32];
    let pfz = commpage::PFZ;
    let guard = seed & !0xff00u64;
    let guard_s = render!(b_guard, "stack_guard=0x{:x}", guard);
    let entropy_s = render!(
        b_entropy,
        "malloc_entropy=0x{:x},0x{:x}",
        seed.rotate_left(17),
        0xa5a5_5a5a_c3c3_3c3c ^ seed
    );
    let munge_s = render!(b_munge, "ptr_munge=0x{:x}", seed.rotate_right(7));
    let mainstack_s = render!(
        b_mainstack,
        "main_stack=0x{:x},0x{:x},0x{:x},0x{:x}",
        stack_top - stack::RESERVED_TOP_BYTES,
        stack_top - stack::RESERVED_TOP_BYTES - stack_base,
        stack_base,
        pages * PAGE_SIZE as u64
    );
    let thport_s = render!(
        b_thport,
        "th_port=0x{:x}",
        crate::abi::constants::mach_port_name(0x20, 1)
    );
    let security_s = render!(b_security, "security_config=0x{:x}", 0u32);
    let pauth_s = render!(
        b_pauth, "kitsune_pauth=0x{:x}", crate::arch::cpu::address_pauth_mask()
    );
    let apple = [
        pfz,
        guard_s,
        entropy_s,
        munge_s,
        mainstack_s,
        thport_s,
        security_s,
        pauth_s,
    ];
    let layout = match stack::build(&StackRequest {
        argv,
        envp,
        apple: &apple,
        exec_path: main_path,
        main_mach_header: Some(main.image_base),
        stack_pages: 0,
    }) {
        Ok(l) => l,
        Err(e) => {
            crate::println!("> payload: stack build failed: {:?}", e);
            return Err(match e {
                stack::StackError::OutOfMemory => errno::ENOMEM,
                stack::StackError::Overflow => errno::E2BIG,
            });
        }
    };
    crate::println!(
        "> payload: stack [0x{:x}..0x{:x}) {} page(s), sp={:#x} argc={} argv={:#x} envp={:#x} apple={:#x}",
        layout.base,
        layout.top,
        layout.pages,
        layout.sp,
        layout.argc,
        layout.argv,
        layout.envp,
        layout.apple
    );
    crate::println!(
        "> payload: eret entry {:#x} (main base {:#x}, linker base {:#x})",
        linker.entry,
        main.image_base,
        linker.image_base
    );
    Ok(Launch {
        entry: linker.entry,
        sp: layout.sp,
        argc: layout.argc,
        argv: layout.argv,
        envp: layout.envp,
        apple: layout.apple,
    })
}

/// Map, relocate and stage a static image through the Milestone 2C loader.
pub(super) unsafe fn launch_static(
    main_path: &str,
    main_macho: &MachOImage,
    main_bytes: &'static [u8],
    argv: &[&str],
    envp: &[&str],
) -> Result<Launch, i32> {
    let image = match exec::load_at(main_bytes, argv, envp, Some(MAIN_BASE)) {
        Ok(i) => i,
        Err(e) => {
            crate::println!("> payload: {} load failed: {:?}", main_path, e);
            return Err(load_errno(e));
        }
    };
    list_segments(main_path, main_macho, image.slide);
    if commpage::install().is_none() {
        crate::println!("> payload: commpage mapping failed");
        return Err(errno::ENOMEM);
    }
    crate::println!(
        "> payload: eret entry {:#x} (image base {:#x}, slide {:#x}), stubs and fixups applied",
        image.entry,
        image.image_base,
        image.slide
    );
    Ok(Launch {
        entry: image.entry,
        sp: image.user_sp,
        argc: image.argc,
        argv: image.argv,
        envp: image.envp,
        apple: 0,
    })
}

/// Run one bounded, traced EL0 context, report it, and tear the space down.
unsafe fn execute(label: &str, launch: &Launch, system_initialization: bool) -> i32 {
    use crate::syscall::proc;

    crate::syscall::credentials::reset_root();
    crate::syscall::compat_identity::clear(0);
    let quiet = cfg!(feature = "quiet-payload") && !system_initialization;
    if system_initialization {
        proc::begin_system_initialization();
        crate::syscall::child::begin_session(proc::current_pid(), false);
        crate::println!(
            "[init] entering /sbin/launchd as pid={} ppid={} uid={} gid={}",
            proc::current_pid(), proc::parent_pid(), proc::uid(), proc::gid(),
        );
        crate::println!("[init] residence is not subject to payload trace ceilings");
        trace::begin_system_initialization();
    } else {
        if quiet {
            crate::println!("> payload: interactive console (guest output only)");
        } else {
            crate::println!(
                "> payload: trace ceiling {} call(s), {} consecutive unimplemented call(s)",
                trace::DEFAULT_STEP_LIMIT,
                trace::DEFAULT_MISSING_LIMIT
            );
        }
        if payload::ORDINARY_SUPERVISOR {
            crate::syscall::child::begin_session(proc::current_pid(), true);
        }
        crate::syscall::signals::begin_ordinary();
        crate::syscall::login::begin();
        trace::begin_payload(if quiet { 0 } else { trace::DEFAULT_STEP_LIMIT }, trace::DEFAULT_MISSING_LIMIT);
    }
    crate::println!("---------------------------------------------");
    crate::drivers::uart::flush();

    crate::exception::set_user_fault_recovery(true);
    crate::arch::clear_exit_request();
    if quiet { crate::drivers::uart::set_kernel_logs(false); }
    crate::arch::run_user(
        launch.entry,
        launch.sp,
        launch.argc,
        launch.argv,
        launch.envp,
        launch.apple,
    );
    if quiet { crate::drivers::uart::set_kernel_logs(true); }
    crate::exception::set_user_fault_recovery(false);
    trace::end();
    if !system_initialization {
        if payload::ORDINARY_SUPERVISOR {
            crate::syscall::child::clear_session();
        }
        crate::syscall::login::end();
        crate::syscall::signals::end_ordinary();
    }

    let status = core::ptr::read_volatile(
        core::ptr::addr_of!(crate::arch::vectors::user_exit_code) as *const u32,
    ) as i32;
    let calls = trace::counters();
    trace::summary();
    crate::println!(
        "> payload: {} stopped with status {}: {} call(s) traced, {} without a handler, {} EL0 fault(s)",
        label,
        status,
        u64::from(calls.bsd_calls) + u64::from(calls.mach_calls) + u64::from(calls.platform_calls),
        u64::from(calls.bsd_missing) + u64::from(calls.mach_missing),
        calls.faults
    );

    // The faulting page can only be inspected while this address space exists.
    let fault = trace::last_fault();
    if let (Some(addr), Some(kind)) = (fault.address(), fault.kind()) {
        if (kind.is_translation() || kind.is_permission()) && addr < paging::USER_END {
            let leaf = match paging::user_page_bits(addr) {
                Some(_) => "mapped",
                None => "unmapped",
            };
            if let Some(region) = crate::mm::vma::find(addr) {
                crate::println!(
                    "> payload: fault mapping at {:#x}: leaf={}, vma={} [{:#x}..{:#x}) prot={:#x}",
                    addr, leaf, region.kind.name(), region.start, region.end, region.prot
                );
            } else {
                crate::println!(
                    "> payload: fault mapping at {:#x}: leaf={}, vma=none",
                    addr, leaf
                );
            }
        }
    }

    if system_initialization {
        let end = proc::last_end();
        if end.pid == proc::current_pid() {
            crate::println!("[init] /sbin/launchd returned to kernel: pid={} status={:#06x} signal={}",
                end.pid, end.word, end.signal());
        } else {
            crate::println!("[init] /sbin/launchd returned to kernel without a process exit record: status={}", status);
        }
        if crate::thread::active() {
            crate::thread::end_task();
        }
        crate::syscall::child::clear_session();
        proc::end_system_initialization();
    }
    crate::syscall::credentials::reset_root();
    crate::syscall::compat_identity::clear(0);
    teardown();
    status
}

/// Report and release payload mappings after execution or a failed launch.
///
/// # Safety
/// The MMU must be active; no user context may be running.
unsafe fn teardown() {
    let (frames, tables) = exec::release_address_space();
    crate::println!(
        "> payload: teardown released {} frame(s), {} page table(s) -> {}/{} frames, {}/{} tables",
        frames,
        tables,
        paging::frames_in_use(),
        paging::frames_total(),
        paging::tables_in_use(),
        paging::tables_total()
    );
    crate::drivers::uart::flush();
}

/// Finish a rejected launch that may already have installed mappings.
unsafe fn failed_launch() -> i32 {
    // SAFETY: a rejected launch has no active user context.
    teardown();
    1
}

/// Exercise the actual failed-launch teardown before the external-payload gate.
unsafe fn failed_launch_selftest() {
    // SAFETY: the previous milestone has returned to EL1.
    exec::release_address_space();
    let baseline = (paging::frames_in_use(), paging::tables_in_use());
    let entries = crate::arch::user_entries();
    // Map a valid image and reject a subsequent image in the same address space.
    let first = exec::map_image_only(exec::TEST_PROG, MAIN_BASE);
    let second = if first.is_ok() {
        exec::map_image_only(exec::TEST_PROG, 0)
    } else {
        Err(exec::LoadError::BadAddr)
    };
    let allocated = (paging::frames_in_use(), paging::tables_in_use());
    let premise = first.is_ok() && allocated.0 > baseline.0 && allocated.1 > baseline.1;
    let rejected = second.err() == Some(exec::LoadError::BadAddr)
        && crate::arch::user_entries() == entries;
    if !premise {
        crate::println!("[payload] FAIL premise partial launch allocated resources");
    }
    crate::println!("[payload] LFT-1: {} (before {:?}, after mapping {:?}, rejected {}, EL0 entries {} -> {})",
        if premise && rejected { "PASS" } else { "FAIL" }, baseline, allocated,
        rejected, entries, crate::arch::user_entries());
    failed_launch();
    let after = (paging::frames_in_use(), paging::tables_in_use());
    let restored = premise && after == baseline;
    crate::println!("[payload] LFT-2: {} (before {:?}, after teardown {:?})",
        if restored { "PASS" } else { "FAIL" }, baseline, after);
    crate::println!("[payload] failed image launch teardown: {}",
        if premise && rejected && restored { "PASS" } else { "FAIL" });
}

/// Run the staged payload program at EL0 and report its exit status.
///
/// # Safety
/// Must run at EL1 after MMU init and after the earlier milestones released
/// their user mappings.
pub unsafe fn run() -> i32 {
    crate::println!("---------------------------------------------");
    crate::println!("[payload] external payload VFS (KITSUNE_PAYLOAD_DIR)");
    failed_launch_selftest();
    if payload::BOOT_INIT {
        crate::println!("[init] /sbin/launchd deferred until after boot self-tests");
        return 0;
    }
    run_selected(false)
}

/// Give the configured system initialization image the last EL0 boot slot.
/// Never fall back to an ordinary executable.
pub unsafe fn run_system_initialization() {
    if payload::BOOT_INIT {
        let status = run_selected(true);
        crate::println!("[init] stopped (status {}); no restart or child supervisor", status);
    }
}

unsafe fn run_selected(system_initialization: bool) -> i32 {
    if payload::is_empty() {
        crate::println!("> payload: no tree staged by this build -> nothing to run");
        return 0;
    }
    crate::println!("> payload: {} file(s) staged", payload::count());
    for file in payload::files() {
        crate::println!("> payload: {:<28} {} byte(s)", file.path, file.data.len());
    }

    // ---- 1. which program, and where its bytes come from ----
    let main_file = match choose_main(system_initialization) {
        Some(f) => f,
        None => {
            if system_initialization {
                crate::println!("[init] /sbin/launchd is not a supported staged MH_EXECUTE");
                return 1;
            }
            if let Some(path) = payload::PAYLOAD_MAIN {
                crate::println!("> payload: explicit program {} is not a supported MH_EXECUTE", path);
                return 1;
            }
            crate::println!("> payload: no MH_EXECUTE in the bundle -> nothing to run");
            return 0;
        }
    };
    let main_bytes = match vfs::lookup(main_file.path) {
        Some(b) => b,
        None => {
            crate::println!("> payload: {} is not readable through the VFS", main_file.path);
            return 1;
        }
    };
    crate::println!(
        "> payload: program {} ({} byte(s)) read through the VFS",
        main_file.path,
        main_bytes.len()
    );
    let main_macho = match describe_slice(main_file.path, main_bytes) {
        Some(m) => m,
        None => return 1,
    };

    // ---- 2. the linker the image asks for, also from the payload VFS ----
    let mut linker_bytes: Option<&'static [u8]> = None;
    let mut linker_path = "";
    if let Some(requested) = main_macho.dylinker() {
        match vfs::lookup(requested) {
            Some(bytes) => {
                crate::println!(
                    "> payload: LC_LOAD_DYLINKER {} -> VFS hit ({} byte(s))",
                    requested,
                    bytes.len()
                );
                linker_bytes = Some(bytes);
                linker_path = requested;
            }
            None => {
                crate::println!(
                    "> payload: LC_LOAD_DYLINKER {} is not in the payload VFS -> cannot start",
                    requested
                );
                return 1;
            }
        }
    } else {
        crate::println!("> payload: no LC_LOAD_DYLINKER (static image)");
    }
    let linker_macho = match linker_bytes {
        Some(bytes) => match describe_slice(linker_path, bytes) {
            Some(m) => {
                if m.header.filetype != MH_DYLINKER {
                    crate::println!(
                        "> payload: {} is filetype {} (not MH_DYLINKER {}) -> its entry is used as-is",
                        linker_path,
                        m.header.filetype,
                        MH_DYLINKER
                    );
                }
                Some(m)
            }
            None => return 1,
        },
        None => None,
    };

    // ---- 3. one fresh address space for the payload process ----
    let (freed_frames, freed_tables) = exec::release_address_space();
    crate::println!(
        "> payload: released the previous address space: {} frame(s), {} page table(s)",
        freed_frames,
        freed_tables
    );
    crate::println!();

    let mut args = [""; stack::MAX_VEC];
    let argv = payload_argv(main_file.path, &mut args);
    let envp = payload::PAYLOAD_ENVP;
    let launch = match (linker_bytes, linker_macho) {
        (Some(bytes), Some(macho)) => launch_dynamic(
            main_file.path,
            &main_macho,
            main_bytes,
            linker_path,
            bytes,
            &macho,
            argv,
            envp,
        ),
        _ => launch_static(main_file.path, &main_macho, main_bytes, argv, envp),
    };
    let launch = match launch {
        Ok(l) => l,
        Err(_) => return failed_launch(),
    };

    let label = if linker_bytes.is_some() {
        linker_path
    } else {
        main_file.path
    };
    execute(label, &launch, system_initialization)
}
