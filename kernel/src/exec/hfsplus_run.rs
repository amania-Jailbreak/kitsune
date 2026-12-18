//! Selected EL0 launch from the opt-in immutable HFS+ root.
//! Licence: MIT OR Apache-2.0.

use crate::abi::{constants::*, errno, structs::SegmentCommand64};
use crate::exec::{payload, payload_run};
use crate::macho::{self, MachOImage};
use crate::mm::desc::PAGE_SIZE;
use crate::vfs::{self, hfsplus_snapshot::{FileBytes, LIMIT}, Kind, Loc};

const INIT_PATH: &str = "/sbin/launchd";
const LINKER_PATH: &str = "/usr/lib/dyld";
const SYSTEM_PATH: &str = "/usr/lib/libSystem.B.dylib";
const LC_LOAD_DYLIB: u32 = 0xc;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const STATIC_METADATA: &[u32] = &[0x2, 0xb, 0x1b, 0x26, 0x29, 0x32];

struct OpenFile(i32);
impl Drop for OpenFile {
    fn drop(&mut self) { let _ = vfs::close(self.0); }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ImageKind { Static, Dynamic, Linker }

fn command_name(cmd: &[u8], min: usize) -> Option<&str> {
    let at = u32::from_le_bytes(cmd.get(8..12)?.try_into().ok()?) as usize;
    if at < min { return None; }
    let rest = cmd.get(at..)?;
    core::str::from_utf8(&rest[..rest.iter().position(|&b| b == 0)?]).ok()
}

// Explicit static and controlled classic dynamic subsets; reject unknown load
// commands, foreign dependencies, thread entry or writable-executable segments. The loader
// separately validates the LC_MAIN target and segment file/VM ranges.
fn validate_image(bytes: &[u8], profile: ImageKind) -> Result<MachOImage<'_>, i32> {
    let image = MachOImage::parse(bytes).map_err(|_| errno::ENOEXEC)?;
    let expected_type = if profile == ImageKind::Linker { MH_DYLINKER } else { MH_EXECUTE };
    if image.header.filetype != expected_type || image.header.cpusubtype & 0x00ff_ffff != 0
        || image.ncmds() > macho::MAX_LOAD_COMMANDS
    {
        return Err(errno::ENOEXEC);
    }
    let mut size = 0u32;
    let mut count = 0u32;
    let mut entry = false;
    let mut linker = false;
    let mut system = false;
    for cmd in image.commands() {
        if cmd.cmdsize % 8 != 0 { return Err(errno::ENOEXEC); }
        size = size.checked_add(cmd.cmdsize).ok_or(errno::ENOEXEC)?;
        count += 1;
        match cmd.cmd {
            LC_MAIN if !entry && cmd.cmdsize == 24 => entry = true,
            LC_SEGMENT_64 => {
                let seg = macho::read_struct::<SegmentCommand64>(cmd.data, 0).ok_or(errno::ENOEXEC)?;
                let wx = VM_PROT_EXECUTE | VM_PROT_WRITE;
                let known = wx | VM_PROT_READ;
                if seg.initprot & !known != 0 || seg.initprot & wx == wx
                    || seg.filesize > seg.vmsize
                    || !seg.fileoff.checked_add(seg.filesize).is_some_and(|n| n <= bytes.len() as u64)
                    || seg.vmaddr.checked_add(seg.vmsize).is_none()
                {
                    return Err(errno::ENOEXEC);
                }
            }
            LC_LOAD_DYLINKER if profile == ImageKind::Dynamic && !linker
                && command_name(cmd.data, 12) == Some(LINKER_PATH) => linker = true,
            LC_ID_DYLINKER if profile == ImageKind::Linker && !linker
                && command_name(cmd.data, 12) == Some(LINKER_PATH) => linker = true,
            LC_LOAD_DYLIB if profile == ImageKind::Dynamic && !system
                && command_name(cmd.data, 24) == Some(SYSTEM_PATH) => system = true,
            // Only the userspace linker applies classic relocations; neither
            // a static image nor dyld itself may depend on any.
            LC_DYLD_INFO_ONLY if cmd.data.len() == 48
                && (profile == ImageKind::Dynamic ||
                    [12, 20, 28, 36].iter().all(|&off| cmd.data[off..off + 4] == [0; 4])) => {}
            tag if STATIC_METADATA.contains(&tag) => {}
            _ => return Err(errno::ENOEXEC),
        }
    }
    if count != image.ncmds() || size != image.header.sizeofcmds || !entry
        || linker != (profile != ImageKind::Static) || system != (profile == ImageKind::Dynamic)
    {
        return Err(errno::ENOEXEC);
    }
    let entry = image.entry_point().ok_or(errno::ENOEXEC)?;
    let text = image.find_segment("__TEXT").ok_or(errno::ENOEXEC)?;
    if text.fileoff != 0 || text.initprot & VM_PROT_EXECUTE == 0
        || entry.entryoff % 4 != 0
        || !entry.entryoff.checked_add(4).is_some_and(|n| n <= text.filesize)
        || entry.stacksize > (super::stack::DEFAULT_STACK_PAGES * PAGE_SIZE) as u64
    {
        return Err(errno::ENOEXEC);
    }
    Ok(image)
}

fn hfs_file(path: &str, execute: bool) -> Result<(vfs::Obj, u32), i32> {
    if !vfs::hfsplus_root::mounted() { return Err(errno::ENODEV); }
    let obj = vfs::resolve(path.as_bytes(), true)?;
    let Loc::Hfs(cnid) = obj.loc else { return Err(errno::ENODEV) };
    let mode = vfs::hfsplus_root::permissions(cnid);
    if obj.kind != Kind::File || (if execute { mode & 0o111 } else { mode & 0o444 }) == 0 {
        return Err(errno::EACCES);
    }
    Ok((obj, cnid))
}

fn source(path: &str) -> Result<(FileBytes, u32), i32> {
    let (obj, cnid) = hfs_file(path, true)?;
    let fd = OpenFile(vfs::open_obj(obj)?);
    let len = usize::try_from(vfs::size(fd.0)?).map_err(|_| errno::EFBIG)?;
    if len == 0 { return Err(errno::ENOEXEC); }
    Ok((FileBytes::read(fd.0, 0, len)?, cnid))
}

unsafe fn launch_pair(path: &str, bytes: &[u8], image: &MachOImage<'_>)
    -> Result<(payload_run::Launch, usize), (&'static str, i32)>
{
    let (dyld, dyld_cnid) = source(LINKER_PATH).map_err(|e| (LINKER_PATH, e))?;
    let linker = validate_image(dyld.as_slice(), ImageKind::Linker).map_err(|e| (LINKER_PATH, e))?;
    let (system, system_cnid) = hfs_file(SYSTEM_PATH, false).map_err(|e| (SYSTEM_PATH, e))?;
    let fd = OpenFile(vfs::open_obj(system).map_err(|e| (SYSTEM_PATH, e))?);
    let size = vfs::size(fd.0).map_err(|e| (SYSTEM_PATH, e))?;
    if size == 0 || size > LIMIT as u64 { return Err((SYSTEM_PATH, errno::ENOEXEC)); }
    drop(fd);
    crate::println!("[hfs-exec] HFS dynamic linker={} CNID={}, library={} CNID={}",
        LINKER_PATH, dyld_cnid, SYSTEM_PATH, system_cnid);
    let launch = payload_run::launch_dynamic(path, image, bytes, LINKER_PATH,
        dyld.as_slice(), &linker, &[path], &[]).map_err(|e| (LINKER_PATH, e))?;
    Ok((launch, dyld.page_count()))
}

/// Read and validate a supervised HFS init child in the *caller's* context.
/// No user address or borrowed VFS bytes cross the later root switch.
pub(super) fn child_image(path: &str) -> Result<FileBytes, i32> {
    if !payload::HFSPLUS_INIT || !crate::syscall::proc::is_system_initialization() {
        return Err(errno::ENOTSUP);
    }
    let (owned, cnid) = source(path)?;
    validate_image(owned.as_slice(), ImageKind::Static)?;
    crate::println!("[hfs-exec] child path={} CNID={} bytes={} stage=absent",
        path, cnid, owned.as_slice().len());
    Ok(owned)
}

/// Uses its own boot slot after the block device has mounted the HFS root.
pub(crate) unsafe fn run() {
    let system_initialization = payload::HFSPLUS_INIT;
    let path = if system_initialization { INIT_PATH }
        else if let Some(path) = payload::HFSPLUS_MAIN { path }
        else { return; };
    if !payload::is_empty() || payload::entry(path).is_some() {
        crate::println!("[hfs-exec] refused {}: staged payload present", path);
        return;
    }
    let (owned, cnid) = match source(path) {
        Ok(v) => v,
        Err(e) => { crate::println!("[hfs-exec] refused {} errno={} before EL0", path, e); return; }
    };
    let launch = {
        let bytes = owned.as_slice();
        let profile = if payload::HFSPLUS_DYNAMIC { ImageKind::Dynamic } else { ImageKind::Static };
        match validate_image(bytes, profile) {
            Ok(image) => {
                crate::println!("[hfs-exec] path={} CNID={} bytes={} stage=absent", path, cnid, bytes.len());
                if profile == ImageKind::Dynamic {
                    launch_pair(path, bytes, &image).map_err(|(component, e)| {
                        crate::println!("[hfs-exec] dynamic component {} rejected errno={}", component, e);
                        e
                    })
                } else {
                    payload_run::launch_static(path, &image, bytes, &[path], &[]).map(|launch| (launch, 0))
                }
            }
            Err(e) => Err(e),
        }
    };
    let released = owned.page_count();
    drop(owned);
    match launch {
        Ok((launch, linker_pages)) => {
            crate::println!("[hfs-exec] {} source frames released before EL0", released + linker_pages);
            let status = payload_run::execute(path, &launch, system_initialization);
            crate::println!("[hfs-exec] {} returned status={}", path, status);
        }
        Err(e) => {
            crate::println!("[hfs-exec] refused {} errno={} before EL0", path, e);
            payload_run::failed_launch();
        }
    }
}
