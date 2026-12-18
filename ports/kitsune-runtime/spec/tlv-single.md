# Bounded ordinary AArch64 Mach-O TLV, initial context only

Use LLVM Mach-O section types 0x11 (initialized), 0x12 (zero-fill),
and 0x13 (descriptor array). An original compiler/linker fixture
confirms three 64-bit descriptor fields, resolver/key/offset, and
an offset relative to the lowest TLS template section. Copy the
file-backed initializer and preserve gaps/alignment; zero bss and
all gaps in anonymous private RW/NX storage. The first resolver
field is the only supported eager __tlv_bootstrap destination.
Reject multiple template regions per type, section types 0x14/0x15,
chained TLS, leaf TLS, TLS constructors, and unmanaged layouts.
Count <=64 descriptors and <=16 KiB storage. Bounds and fixup
membership are checked before application starts.

The bootstrap owns descriptor metadata but not any fabricated user
identity. Read-only project sysctl kern.kitsune.tlv_context.v1
answers the actual calling PID only when no separately schedulable
kernel user threads exist. The resolver checks this before returning
each address. A fork-inherited image or a managed-thread context
fails closed. Exec stages fresh private mappings; no general TLS,
pthread keys/destructors, or fork-layout inheritance is claimed.

AArch64 Darwin TLV call convention preserves all registers except
x0/LR/NZCV: https://llvm.org/doxygen/AArch64InstructionSelector_8cpp_source.html .
The thunk uses an original save/restore wrapper.
