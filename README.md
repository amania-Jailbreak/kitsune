<p align="center">
  <img src="assets/kitsune-logo.png" alt="Kitsune logo" width="160">
</p>

<h1 align="center">Kitsune</h1>

<p align="center">
  An experimental Rust kernel for running Darwin userland on AArch64.
</p>

<p align="center">
  <a href="#project-status">Project status</a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="kernel/README.md">Kernel docs</a> ·
  <a href="#clean-room-boundary">Clean-room design</a>
</p>

> [!IMPORTANT]
> Kitsune is an experimental project. It runs selected Mach-O binaries, but it
> does not yet provide a complete macOS environment.

## Project status

Kitsune is an independent, clean-room kernel written in Rust. It aims to run
Darwin userland programs by implementing the interfaces they expect from the
kernel.

- **Mach-O execution:** Loads AArch64 executables in user mode (EL0), including
  images packaged as universal binaries and arm64e images.
- **Darwin interfaces:** Implements parts of the BSD syscall and Mach trap
  interfaces, fixed user-space pages, and the dynamic-linker launch ABI.
- **CPU compatibility:** Emulates selected instructions that the host CPU does
  not support.

See the [kernel documentation](kernel/README.md) for implemented milestones,
test results, and known limits.

## Quick start

Install Rust with the `aarch64-unknown-none` target and QEMU with
`qemu-system-aarch64`. From the repository root:

```sh
rustup target add aarch64-unknown-none
cd kernel
cargo build --release
qemu-system-aarch64 -machine virt -cpu max,pauth-impdef=on -nographic \
  -kernel target/aarch64-unknown-none/release/kitsune-kernel
```

The default build runs embedded tests and reports the results on the serial
console. See the [QEMU notes](kernel/README.md#run) for details.

## Clean-room boundary

`specs/` holds the objective specification the kernel is built from: encodings,
layouts, constants, ordering rules and return conventions, each marked with its
provenance (`Measured`, `Defined`, `Architecture`, `Open-source derived`).
It contains no code, comment, notice or licence text from any other system.

Components that carry their own licence — a dynamic linker, a C library, a
service manager — are built in a separate repository and are not part of this
tree. An image that combines them must carry their notices separately.

See [`scripts/license_guard.sh`](scripts/license_guard.sh) for the repository's
license-notice and reference-tree checks.

## Repository layout

| Path | Contents |
| --- | --- |
| [`kernel/`](kernel/) | Kernel source, build configuration, and implementation notes |
| [`specs/`](specs/) | Interface specifications and provenance |
| [`scripts/`](scripts/) | Repository checks |
| [`mcp/`](mcp/), [`prompts/`](prompts/) | Development tooling |

## License

**License for future releases: TBD.** See [NOTICE](NOTICE) for project provenance
and trademark information.
