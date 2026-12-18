# Static Debian arm64-16k compatibility inspection

The opt-in checker is a pure byte parser for the selected Debian 6.12.117+deb13-arm64-16k profile. It does not allocate memory mappings, resolve executable addresses, relocate, invoke entry points, expose a user syscall, or change the existing trusted demo loader. A report without blockers is **not** execution approval.

It bounds ELF sections and relocation targets, checks the pinned vermagic and 1,280-byte module section at 64-byte alignment, verifies init/cleanup are executable function symbols with expected metadata relocations (312 and 1192), validates version records and requires an expected module_layout version. It counts unknown import names, absent negotiated CRCs and CRC mismatches. Alternatives, jump labels, tracing/dynamic debug and parameter sections carry explicit blocker flags. Inputs must also be authenticated independently; the parser does not verify signatures or hashes.

Build four original inert fixtures from `kernel/tests/linux_preflight_fixture.S` with clang `--target=aarch64-linux-gnu -c`, adding respectively no defines, `-DBAD_MAGIC`, `-DBAD_LAYOUT` and `-DUNSUPPORTED`. Compile `kernel/tests/check_linux_preflight.rs` with host Rust and pass those four paths in order. A fifth optional path is the independently authenticated 16 KiB 8139too object, read as bytes only. It is not included or authorized by the checker.

The actual pinned module is blocked by 73 unknown import names, all 78 unsupported negotiated versions (including module_layout), and required alternatives/jump/tracing/parameter metadata. Matching four existing names is not an implementation, and the 1,079 nominal relocation records checked are not a guarantee of loaded address reachability or metadata processing.
