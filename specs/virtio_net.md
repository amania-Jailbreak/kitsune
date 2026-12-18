# QEMU virt networking milestone

Source of protocol facts: [OASIS VirtIO 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)
§2.7 (split queues), §4.2 (MMIO), and §5.1 (network); [RFC 826 (ARP)](https://www.rfc-editor.org/rfc/rfc826),
[RFC 791 (IPv4)](https://www.rfc-editor.org/rfc/rfc791), and [RFC 768 (UDP)](https://www.rfc-editor.org/rfc/rfc768).
Only the protocol facts, not external source code, are used. Like the original block driver, this
uses existing coherent identity-mapped QEMU RAM and the kernel-only virtio MMIO window.

One modern virtio-net endpoint, interface version 2, one queue pair, 1 DMA buffer per queue.
Negotiate VERSION_1 + MAC, read STATUS if offered (otherwise report unknown); no offloads,
multiqueue, optional filters, VLAN, ring interrupts, indirect descriptors or IOMMU. RX order:
observe used index, barrier, validate descriptor index/length, copy, then republish. TX timeout
marks the device failed; never resubmit its storage in this boot. The boot diagnostic requests
reset on completion; if reset is not acknowledged, storage remains quarantined. No guest-facing
network API is provided by this driver.

## Reproduce

Run the following from the kernel directory with the normal Rust cross-toolchain and QEMU
AArch64:

```sh
KITSUNE_NET_PROBE=1 cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
python3 tests/check_virtio_net.py --qemu "$(command -v qemu-system-aarch64)" --elf "$ELF" --log target/net-max.log
python3 tests/check_virtio_net.py --qemu "$(command -v qemu-system-aarch64)" --elf "$ELF" --log target/net-a72.log --cpu cortex-a72
python3 tests/check_virtio_net.py --qemu "$(command -v qemu-system-aarch64)" --elf "$ELF" --log target/net-bad.log --bad-checksum
```

The opt-in probe is deliberately not a persistent stack: a Python peer listens on a kernel-assigned
loopback port, with no external network, and speaks framed Ethernet. The board uses the
RFC 5737 documentation addresses 192.0.2.2 (guest) and 192.0.2.1 (peer). The peer checks both ARP
and the IPv4 and UDP checksums; the guest accepts only the expected reply, on the expected
addresses and ports. The negative test responds with an invalid UDP checksum and requires the
guest to time out without a success marker. No internet/local network setup is needed.

## Next Darwin-facing management contract (design only)

1. Add a single persistent interface (name `en0`, stable interface index, actual MAC, carrier
   distinct from administrative up/down, MTU; serialized registration and queue ownership).
   Provide read-only getifaddrs-compatible data and link/status query, with no implicit
   claim of carrier when not negotiated.
2. Add a small isolated AF_INET datagram socket table integrated with the existing descriptor
   lifecycle, then an ioctl dispatcher on the socket rather than a fake path or stdout. Add
   an original `ifconfig` client around the verified ABI; import command numbers and
   structure layouts from the clean-room ABI fixture before wiring them. Mutation requires actual
   effective UID 0 at the syscall boundary—not a default-success credential shim. Validate
   names, MTU and netmask, copy request first and commit atomically. Unprivileged reads should
   work; unprivileged flag/address mutations must return EPERM and preserve the previous state.
3. Use configured link/address state for real ARP/UDP socket behavior, not just readback. Fuse
   address changes and admin-down with neighbor expiration/flush and delivery/routing behavior.
   Integration should show ordinary non-root readback, denied mutation without side effects,
   root reconfiguration, and UDP echo from an ephemeral local peer on the new address.
   No TCP, DNS, DHCP, off-link routing or stock Apple tools are established at this milestone.
