//! Files injected from an external tree at build time (`KITSUNE_PAYLOAD_DIR`).
//!
//! When `build.rs` runs with that variable set it copies every file of the tree
//! under `$OUT_DIR/payload_bundle/` and emits `payload_bundle.rs`, a table of
//! `(virtual path, bytes)` pairs. This module *is* that table: the kernel learns
//! about an external rootfs through the generated file alone, so no external
//! path, hash or offset appears anywhere in the sources.
//!
//! Without the variable the table is empty and none of the bytes are linked
//! into the image, which is why a plain `cargo build --release` is unchanged in
//! both size and behaviour.
//!
//! [`lookup`] answers with the same `&'static [u8]` shape the built-in embedded
//! table uses, so `vfs` can serve the payload's files from the one tree the
//! build places (`backend_contract/staging_tree`).
//!
//! Licence: MIT OR Apache-2.0.

include!(concat!(env!("OUT_DIR"), "/payload_bundle.rs"));

/// True when the build staged no external files.
pub fn is_empty() -> bool {
    PAYLOAD_FILES.is_empty()
}

/// Number of staged files.
pub fn count() -> usize {
    PAYLOAD_FILES.len()
}

/// The staged table, sorted by virtual path.
pub fn files() -> &'static [PayloadFile] {
    PAYLOAD_FILES
}

/// The table entry for a virtual path.
pub fn entry(path: &str) -> Option<&'static PayloadFile> {
    PAYLOAD_FILES.iter().find(|f| f.path == path)
}

/// Bytes behind a virtual path, or `None` when the payload does not carry it.
pub fn lookup(path: &str) -> Option<&'static [u8]> {
    entry(path).map(|f| f.data)
}
