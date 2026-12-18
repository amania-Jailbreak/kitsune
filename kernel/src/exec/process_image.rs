//! Loading for supervised children from staged files or the explicit HFS init
//! domain. Paths are resolved through the VFS before mapping.
//! Inputs: the Kitsune child lifecycle and dynamic runtime ABI records.
//! Licence: MIT OR Apache-2.0.

use crate::abi::{
    constants::{LC_LOAD_DYLINKER, MH_DYLINKER, MH_EXECUTE},
    errno,
};
use crate::arch::ArmSavedState64;
use crate::macho::{fat, MachOImage};
use crate::mm::paging;
use crate::vfs;

use super::{images, payload_run, stack};

const STAGED_LOADER: &str = "/usr/lib/dyld";

struct Image {
    bytes: &'static [u8],
    parsed: MachOImage<'static>,
    offset: u64,
}

enum Source {
    Staged { main: Image, linker: Option<Image> },
    #[cfg(feature = "experimental-hfsplus-root")]
    HfsStatic(vfs::hfsplus_snapshot::FileBytes),
}

/// Validated path and backing. HFS files own snapshot frames until prepare
/// finishes; staged files borrow kernel-lifetime bytes.
pub struct Executable<'a> {
    path: &'a str,
    source: Source,
}

fn staged_image(path: &str, filetype: u32) -> Result<Image, i32> {
    let obj = vfs::resolve(path.as_bytes(), true)?;
    if obj.kind != vfs::Kind::File {
        return Err(errno::EACCES);
    }
    let bytes = vfs::tree::data(obj.loc).ok_or(errno::ENOTSUP)?;
    let selected = fat::select_arm64_image(bytes).map_err(|_| errno::ENOEXEC)?;
    let parsed = MachOImage::parse(selected.bytes).map_err(|_| errno::ENOEXEC)?;
    if parsed.header.filetype != filetype
        || parsed.commands().count() != parsed.header.ncmds as usize
    {
        return Err(errno::ENOEXEC);
    }
    Ok(Image {
        bytes,
        parsed,
        offset: selected.slice.map_or(0, |slice| slice.offset),
    })
}

fn linker_path(macho: &MachOImage<'_>) -> Result<Option<&'static str>, i32> {
    let mut commands = macho.commands().filter(|c| c.cmd == LC_LOAD_DYLINKER);
    let Some(cmd) = commands.next() else { return Ok(None) };
    if commands.next().is_some() {
        return Err(errno::ENOEXEC);
    }
    // A load command's name is an lc_str following the 12-byte
    // dylinker_command header. Reject absent terminators rather than
    // interpreting malformed load commands as a request for static execution.
    let name_offset = u32::from_le_bytes(
        cmd.data.get(8..12).ok_or(errno::ENOEXEC)?.try_into().unwrap()
    ) as usize;
    if name_offset < 12 {
        return Err(errno::ENOEXEC);
    }
    let tail = cmd.data.get(name_offset..).ok_or(errno::ENOEXEC)?;
    let end = tail.iter().position(|&b| b == 0).ok_or(errno::ENOEXEC)?;
    if &tail[..end] != STAGED_LOADER.as_bytes() {
        return Err(errno::ENOTSUP);
    }
    Ok(Some(STAGED_LOADER))
}

/// Preflight a supervised child's executable without changing mappings.
pub fn resolve(path: &str) -> Result<Executable<'_>, i32> {
    if path.is_empty() {
        return Err(errno::ENOENT);
    }
    if !path.starts_with('/') {
        return Err(errno::ENOTSUP);
    }
    #[cfg(feature = "experimental-hfsplus-root")]
    if super::payload::HFSPLUS_INIT {
        return Ok(Executable { path, source: Source::HfsStatic(super::hfsplus_run::child_image(path)?) });
    }
    let main = staged_image(path, MH_EXECUTE)?;
    let linker = linker_path(&main.parsed)?
        .map(|path| staged_image(path, MH_DYLINKER))
        .transpose()?;
    // A dynamic main image delegates chained pointers to its staged user
    // loader; the kernel does not interpret or sign them in this path.
    if (linker.is_none() && main.parsed.chained_fixups().is_some())
        || linker.as_ref().is_some_and(|dyld| {
            dyld.parsed.chained_fixups().is_some()
                || dyld.parsed.commands().any(|c| c.cmd == LC_LOAD_DYLINKER)
        })
    {
        return Err(errno::ENOTSUP);
    }
    Ok(Executable { path, source: Source::Staged { main, linker } })
}

fn executable_pc(pc: u64) -> bool {
    pc & 3 == 0
        && paging::user_range_ok(pc, 4)
        && paging::user_page_bits(pc).is_some_and(|(_, ap, uxn)| !uxn && matches!(ap, 1 | 3))
}

/// Map a checked image in the active *prospective* slot, not the live parent
/// or old child. No entry is attempted and no caller-owned state is published.
/// On failure the caller must dispose of the prospective address space.
///
/// # Safety
/// The caller owns the fresh address space and runs in EL1 with IRQ masked.
/// Use only kernel-owned (copied) argv/envp strings across root switches.
pub unsafe fn prepare(
    image: &Executable<'_>, argv: &[&str], envp: &[&str],
) -> Result<ArmSavedState64, i32> {
    if argv.is_empty() {
        return Err(errno::EINVAL);
    }
    if argv.len() > stack::MAX_VEC || envp.len() > stack::MAX_VEC {
        return Err(errno::E2BIG);
    }
    let (launch, offset) = match &image.source {
        Source::Staged { main, linker: Some(dyld) } => (
            payload_run::launch_dynamic(
                image.path, &main.parsed, main.bytes,
                STAGED_LOADER, dyld.bytes, &dyld.parsed, argv, envp,
            )?,
            main.offset,
        ),
        Source::Staged { main, linker: None } => {
            let selected = fat::select_arm64_image(main.bytes).map_err(|_| errno::ENOEXEC)?;
            (payload_run::launch_static(image.path, &main.parsed, selected.bytes, argv, envp)?, main.offset)
        }
        #[cfg(feature = "experimental-hfsplus-root")]
        Source::HfsStatic(owned) => {
            let bytes = owned.as_slice();
            let parsed = MachOImage::parse(bytes).map_err(|_| errno::ENOEXEC)?;
            (payload_run::launch_static(image.path, &parsed, bytes, argv, envp)?, 0)
        }
    };
    if !executable_pc(launch.entry)
        || !launch.sp.is_multiple_of(16)
        || !paging::user_range_ok(launch.sp, 16)
    {
        return Err(errno::ENOEXEC);
    }
    // A dynamic load maps the linker last; the selected-slice syscall still
    // refers to the main executable, not to the linker's container.
    images::set_slice_offset(offset);
    let mut frame = ArmSavedState64::zeroed();
    frame.pc = launch.entry;
    frame.sp = launch.sp;
    frame.x[..4].copy_from_slice(&[launch.argc, launch.argv, launch.envp, launch.apple]);
    Ok(frame)
}

/// Transactional exec for the running supervised child. The currently active
/// image is left in place on every error, including post-allocation failure.
///
/// # Safety
/// Only a single-threaded running child, in EL1 with IRQs masked. The caller
/// must replace the saved return frame and clear SIMD/TLS on success.
pub unsafe fn replace_child(
    image: &Executable<'_>, argv: &[&str], envp: &[&str],
) -> Result<ArmSavedState64, i32> {
    if !super::space::is_child_slot(super::space::current()) || crate::thread::active() {
        return Err(errno::ENOTSUP);
    }
    if !super::space::begin_child_exec() {
        return Err(errno::ENOMEM);
    }
    match prepare(image, argv, envp) {
        Ok(frame) => {
            assert!(super::space::commit_child_exec(), "exec lost prepared space");
            Ok(frame)
        }
        Err(error) => {
            assert!(super::space::abort_child_exec(), "exec lost old child space");
            Err(error)
        }
    }
}
