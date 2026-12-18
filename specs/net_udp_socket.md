# Opt-in en0 IPv4 datagram sockets

Build with `KITSUNE_NET_ADMIN=1` and modern VirtIO Ethernet (see `virtio_net.md`
and `net_en0_admin.md`). Socket calls use the numbers in
`bsd_syscalls_extended.jsonl`; the public behavioral references are the Apple
manual pages [socket(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/socket.2.html),
[bind(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/bind.2.html),
[sendto(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/sendto.2.html),
[recvfrom(2)](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man2/recvfrom.2.html).
Wire data follow RFC 826, RFC 791 and RFC 768, not source from another OS.

* `socket(2,2,0|17)`, `bind`, `getsockname`, `sendto`, `recvfrom`, and
  last-OFD `close`. Address is a 16-byte Darwin-shaped sockaddr_in (length,
  family 2, 2-byte port and 4 IPv4 bytes in network order, 8 padding bytes).
  Limit eight sockets, one pending whole datagram per bound port, unique port
  ownership, bound IPv4 either wildcard or current en0 IPv4. Automatic bind
  chooses an available ephemeral port; privileged ports are refused for every
  caller in this revision. No wider privileges are granted for network users.
* Maximum UDP data length 1472. Send requires explicit destination and flags 0.
  Derive connected route from administered IPv4/prefix; local-address changes
  clear pending datagrams. Off-link unicast requires the optional explicit
  default route in `net_ipv4_default_route.md`. Self, broadcast, multicast
  and link-down sends are unsupported. Resolve matching next-hop ARP before
  sending; no route cache/server/DHCP. Actual IPv4/UDP headers and checksums are emitted.
* Receive validates Ethernet destination, IPv4 header and size, UDP length and
  nonzero checksum when supplied (zero permitted by RFC 768 for IPv4), and
  local address/port. No options, fragment reassembly or delivery to a different
  socket. Preserve first pending datagram per socket and drop additional arrivals
  while mailbox is full. Short buffers return the copied prefix and discard the
  remaining bytes. A bad userspace buffer must not dequeue a mailbox entry.
* `MSG_DONTWAIT` performs bounded immediate polling and returns EAGAIN without a
  datagram. Flags 0 poll briefly (the same hardware-bounded wait as the driver)
  and then return EAGAIN; there is no scheduler-level blocking, event readiness,
  ICMP, connect/read/write/socket options, TCP, DNS, Internet routing or IPv6.
  Packet processing is polled from send/receive, not yet an independent service.
* UDP endpoint ownership follows the global shared file-description reference
  count. The regular final-description-close hook returns its port; process
  teardown closes only that process's descriptors. The test forks with a bound
  UDP socket, verifies the child sees the bound port, exits the child without a
  manual close, and verifies its parent's descriptor and exclusive port ownership
  survive until the parent closes. Socket permissions still explicitly deny low
  ports for all callers. Once the full per-process credential patch lands, the
  verified effective UID seam is `credentials::current().user.effective` (or
  the exported `proc::euid()` accessor), not real UID. Retain the explicit
  boot-admin role gate for interface mutation.

## Exact local test

```sh
cd kernel
mkdir -p target
python3 tests/make_udp_socket_fixture.py target/net-udp
KITSUNE_NET_ADMIN=1 KITSUNE_BOOT_INIT=1 KITSUNE_PAYLOAD_DIR="$PWD/target/net-udp/rootfs" \
  cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
python3 tests/check_virtio_net.py --udp-socket --qemu "$(command -v qemu-system-aarch64)" \
  --elf "$ELF" --log target/net-udp-max.log
python3 tests/check_virtio_net.py --udp-socket --cpu cortex-a72 \
  --qemu "$(command -v qemu-system-aarch64)" --elf "$ELF" --log target/net-udp-a72.log
```

The selected PID 1 configures en0 and starts an ordinary child. The child
opens real UDP descriptors and does round-trip I/O with an ephemeral TCP framing
listener on 127.0.0.1; inside the VM/peer Ethernet traffic is entirely ARP
and UDP. No service is exposed beyond the isolated loopback. The peer validates
outgoing packet content/checksums and sends a corrupt UDP checksum and wrong
destination before two valid datagrams; child confirms socket demultiplexing,
peer sockaddr, short receive, EAGAIN, true dup/last-close lifetime, and multiple
non-network error controls. Both CPUs must exit 0 and reach idle.
