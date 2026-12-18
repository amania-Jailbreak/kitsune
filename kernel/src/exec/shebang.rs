//! Original one-level interpreter line parser for staged executable scripts.
//! SPDX-License-Identifier: MIT OR Apache-2.0

use crate::abi::errno;

const HEADER_MAX: usize = 256;

pub(super) struct Shebang {
    pub(super) interpreter: &'static str,
    pub(super) option: Option<&'static str>,
}

pub(super) fn script(bytes: &[u8]) -> bool { bytes.starts_with(b"#!") }

/// Recognize only a complete newline-terminated line with one absolute
/// interpreter and at most one whitespace-delimited optional argument.
pub(super) fn parse(bytes: &'static [u8]) -> Result<Shebang, i32> {
    let end = bytes[..bytes.len().min(HEADER_MAX)]
        .iter().position(|b| *b == b'\n').ok_or(errno::ENOEXEC)?;
    let header = bytes.get(2..end).ok_or(errno::ENOEXEC)?;
    if !script(bytes) || header.iter().any(|b| (*b < 0x20 && *b != b'\t') || *b == 0x7f) {
        return Err(errno::ENOEXEC);
    }
    let mut words = header.split(|b| matches!(*b, b' ' | b'\t')).filter(|word| !word.is_empty());
    let interpreter = core::str::from_utf8(words.next().ok_or(errno::ENOEXEC)?)
        .map_err(|_| errno::ENOEXEC)?;
    if !interpreter.starts_with('/') || interpreter.len() == 1 {
        return Err(errno::ENOEXEC);
    }
    let option = words.next().map(core::str::from_utf8).transpose()
        .map_err(|_| errno::ENOEXEC)?;
    if words.next().is_some() {
        return Err(errno::ENOEXEC);
    }
    Ok(Shebang { interpreter, option })
}
