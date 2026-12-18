<img src="assets/kitsune-logo.png" alt="Kitsune logo" width="128">

# Kitsune

Kitsune is a clean-room AArch64 kernel written in Rust that runs Mach-O binaries
and aims for Darwin userland compatibility.

> [!IMPORTANT]
> Kitsune is an experimental project.

It loads universal and arm64e images, provides the dynamic-linker launch ABI,
and emulates selected instructions not supported by the host CPU. See
[the kernel documentation](kernel/README.md) for implementation status and QEMU
instructions.

## License

**License for future releases: TBD.** See [NOTICE](NOTICE) for project provenance
and trademark information.

Clean-room boundary
-------------------

`specs/` holds the objective specification the kernel is built from: encodings,
layouts, constants, ordering rules and return conventions, each marked with its
provenance (`Measured`, `Defined`, `Architecture`, `Open-source derived`).
It contains no code, comment, notice or licence text from any other system.

Components that carry their own licence — a dynamic linker, a C library, a
service manager — are built in a separate repository and are not part of this
tree. An image that combines them must carry their notices separately.

`scripts/license_guard.sh` fails the tree if third-party notice or licence
boilerplate appears in a tracked file, or if a vendor reference tree becomes
tracked. Run it from the repository root:

    sh scripts/license_guard.sh

Layout
------

| path | contents |
|---|---|
| `kernel/` | the kernel (`cargo build --release` for `aarch64-unknown-none`) |
| `specs/` | the specification the kernel is generated and checked against |
| `scripts/` | repository checks |
| `mcp/`, `prompts/` | tooling for the development pipeline |

`kernel/README.md` describes what is implemented, how to build it and how to run
it under QEMU.
