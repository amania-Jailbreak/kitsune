# Direct classic binding with multiple leaf libraries

The executable's LC_LOAD_DYLIB commands define 1-based ordinals in command
order. This applies to eager and lazy classic binds and both encoded positive
ordinal forms. Zero, special and out-of-range ordinals remain unsupported.
Each path must open through VFS; the mapped leaf must have one absolute,
NUL-terminated LC_ID_DYLIB string identical to the requested path. Do not
search a different library when the specified ordinal lacks a symbol.

The limit remains four leaf dependencies (at most 1 MiB disk image and 1 MiB
mapped span each); transitive, weak, upward, reexport and arbitrary addend
support is not added. Keep the existing all-validate-before-main-fixup
transaction and RX checks for deferred function targets. A deferred resolver
must retain the immutable metadata for the original ordinal. The project
bootstrap-owned unresolved binder trampoline is not an imported function and
keeps its existing behavior.

Reference: LLVM's [Mach-O definitions](https://llvm.org/doxygen/BinaryFormat_2MachO_8h_source.html)
(load commands and bind opcodes) and Apple's public Mach-O dyld-format ABI.
