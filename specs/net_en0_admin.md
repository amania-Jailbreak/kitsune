# Kitsune en0 administration (opt-in)

The original control binary `ifconfig-kitsune` uses the existing Darwin-shaped
`sysctlbyname(name, namelen, old, oldlenp, new, newlen)` trap (274), with the
Kitsune-private names below. These are not the stock Darwin ifreq/ioctl ABI. The
VM must be built with `KITSUNE_NET_ADMIN=1`; the opt-in makes the discovered NIC
persistent instead of running the separate NET-1 boot fixture. Management is
single CPU and polled. `en0` is the first supported modern VirtIO NIC.

* `kitsune.net.en0` read: 20-byte version-1 record, in order: version,
  administrative up (0/1), current hardware carrier (0 unavailable, 1 down, 2 up),
  configured prefix bits (zero means no configured address), 4 IPv4 address bytes,
  6 hardware MAC bytes, 16-bit LE MTU, 4 connected network address bytes. A null
  output buffer is a size query. Undersized/bad buffers don't write a partial
  record.
* `kitsune.net.en0` write: exactly 8 bytes: version 1, up 0/1, prefix 1–30,
  reserved zero, 4 IPv4 bytes. Reject loopback, unspecified, multicast,
  (subnet-specific) network and broadcast source addresses. Validate and copy
  the whole record before updating; no combined read/write calls.
* `kitsune.net.en0.arp` write: 4-byte unicast destination. The current interface
  must be up; the connected route derived from its IPv4/prefix must cover the peer.
  Uses the configured source address and actual device MAC in an Ethernet ARP
  request and only reports success after a valid matching reply. No forwarding
  table, global default route, cache, or guest UDP socket in this milestone.

Reading state is allowed to ordinary processes and attached children. Writes
and active ARP are limited to the opt-in boot-selected real PID 1, not all
callers whose UID is currently reported as 0 by this base. The kernel checks PID,
init role, and the existing UID value at the boundary. This is a boot-admin role,
not a claim of full user/group credentials. A PID 1 child rejection control
proves the scope; it does not yet prove a nonzero UID. Migrate the UID check to
effective per-process credentials when available; preserve a policy that
ordinary unauthenticated/fixed-UID payloads cannot mutate by default.

## Hermetic VM fixture

From the kernel directory, with project C/Mach-O toolchain on PATH:

```sh
mkdir -p target
python3 tests/make_net_admin_fixture.py target/net-admin
KITSUNE_NET_ADMIN=1 KITSUNE_BOOT_INIT=1 KITSUNE_PAYLOAD_DIR="$PWD/target/net-admin/rootfs" \
  cargo build --release --locked --offline
python3 tests/check_virtio_net.py --admin --qemu "$(command -v qemu-system-aarch64)" \
  --elf target/aarch64-unknown-none/release/kitsune-kernel --log target/net-admin.log
```

The PID1 fixture configures 192.0.2.2/24 and 192.0.2.3/24 independently, querying
each and resolving 192.0.2.1 after each. The isolated Python peer verifies
distinct IPv4 sources on the actual two frames and correctly addressed replies.
Down-interface ARP and off-link ARP must be refused, invalid/no-access input must
fail, and a real child may query but not mutate or probe. The original binary
supports `ifconfig-kitsune [en0]`, `ifconfig-kitsune en0 inet ADDRESS/PREFIX up|down`,
and `ifconfig-kitsune en0 arp ADDRESS`. No stock Darwin CLI support, DHCP, TCP,
DNS, or Internet access has been established.
