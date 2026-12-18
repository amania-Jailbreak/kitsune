# Large external payload memory envelope (QEMU virt)

The default Kitsune board and linker retain exactly the original 16 MiB
EL1-only kernel identity map, 4 MiB ordinary frame pool (10 MiB in the
ordinary supervisor), and module/heap windows above the map. External
payload media is not adopted as Kitsune source.

An explicit KITSUNE_LARGE_PAYLOAD_RAM=1 build opts into a 64 MiB window and
32 MiB static frame pool to place a large embedded user binary alongside
loaded userspace pages, without claiming that the binary can execute.
The opt-in board requires QEMU virt RAM at 0x40000000 of at least 64 MiB
(use -m 128M). The linker rejects a kernel whose end exceeds the selected
map. The module and heap windows start immediately above the identity range
and remain 16 MiB each, within the architectural module branch range.
Default build policies, user permissions and W^X are unchanged.

Verification: exact original binary must remain unchanged. Compare the
normal linker rejection for an oversized embedded payload to opt-in boot
on both CPU profiles; confirm UART, MMU, loader decision and idle. Separate
default build confirms small-payload mappings and existing self-tests.

Board provenance: [QEMU Arm virt board](https://www.qemu.org/docs/master/system/arm/virt.html)
and existing Kitsune QEMU boot/link contracts.
