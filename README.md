Kitsune
=======

An independent, clean-room AArch64 kernel that runs Mach-O userland at EL0:
it loads universal and arm64e images, supplies the two fixed user pages and the
dynamic-linker launch ABI, and replaces instruction groups the running core
does not implement (pointer authentication link-register forms, pointer
arithmetic, three system-register encodings) with software emulation.

Licence
-------

MIT or Apache-2.0, at your option. Full texts: `LICENSE-MIT`, `LICENSE-APACHE`.
`NOTICE` states the clean-room position and the trademark position.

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
