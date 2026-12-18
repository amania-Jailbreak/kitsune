# Kitsune DHCPv4: explicit single-interface acquisition profile

Protocol facts: [RFC 2131](https://datatracker.ietf.org/doc/html/rfc2131) and
[RFC 2132](https://datatracker.ietf.org/doc/html/rfc2132). This code is original.
The DHCP path is compiled only with `KITSUNE_DHCPV4=1`, requires the existing
`KITSUNE_NET_ADMIN=1`, a direct modern VirtIO Ethernet device and an explicitly
trusted VirtIO RNG backend. It never runs on boot automatically. The boot PID1
administrative role must explicitly request acquisition. An ordinary caller
may query but not send. Generic UDP broadcast and low-port UDP binding remain
unimplemented for applications.

Write exactly four server IPv4 bytes in network order to
`kitsune.net.en0.dhcp` via the existing Darwin-shaped `sysctlbyname`. The
caller nominates a particular unicast server on the offered local subnet.
An authorized request generates a new 32-bit xid from the actual RNG and
runs one bounded DISCOVER/OFFER and one bounded REQUEST/ACK exchange.
Client uses Ethernet broadcast, 0.0.0.0:68 → 255.255.255.255:67, the real
device MAC, xid and an Ethernet-format client identifier. REQUEST carries
the selected address and server identifier. Reply checks cover direction,
IPv4/UDP shape and checksums, xid, device chaddr, server IPv4 and server
identifier; ACK/NAK must also come from the selected OFFER's Ethernet
source. If a client identifier is echoed, it must match. Detect duplicate,
overloaded or malformed critical options. Validate nonzero bounded
lease lifetime (one second through seven days), a contiguous /1–/30 mask,
and this profile's optional single directly reachable router.

Do not install anything on DISCOVER/OFFER or REQUEST. A positive ACK must
agree with the offer's address, mask and router; its actual lease duration
is used. Address, connected route and default router are committed together.
A missing entropy device returns ENODEV without packets; a NAK returns
EADDRNOTAVAIL; invalid or absent matching replies time out with ETIMEDOUT.
These failures preserve any prior static address and gateway. DHCP replies
are not cryptographically authenticated; verify only in a trusted VM peer.

Read that node for a fixed 16-byte lease status: byte 0 active, bytes 1–3
reserved zero, bytes 4–7 server IPv4, bytes 8–11 remaining seconds as
little-endian u32, bytes 12–15 assigned IPv4. All zeros means no lease.
This is a query of actual state, also reflected through the ordinary interface
and route views. Monotonic time starts before the REQUEST is sent. Expired
leases are cleared on the next management/IP operation; a packet cannot
use an expired lease because live sends and receives also recheck it.
Explicitly changing interface address/mask or administrative state clears
lease state and any route. This is not full DHCP production behavior:
no broadcast discovery of arbitrary servers without a nominated ID,
relay/option-overload, retries, renew/rebind/release, persistence, automatic
DNS configuration, ARP conflict detection/DECLINE, or real LAN tests.

## Closed-peer verification

From kernel directory with the usual Rust + Mach-O toolchain:

```sh
mkdir -p target
python3 tests/make_dhcp_fixture.py target/dhcp-proof
KITSUNE_NET_ADMIN=1 KITSUNE_DHCPV4=1 KITSUNE_BOOT_INIT=1 \
  KITSUNE_PAYLOAD_DIR="$PWD/target/dhcp-proof/rootfs" cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
for cpu in max,pauth-impdef=on cortex-a72; do
  for mode in lease bad-ack nak no-rng; do
    python3 tests/check_dhcp_qemu.py --qemu "$(command -v qemu-system-aarch64)" \
      --elf "$ELF" --cpu "$cpu" --mode "$mode" --log "target/dhcp-$cpu-$mode.log"
  done
done
```

The original Python peer always binds an ephemeral localhost socket, checks
the actual Ethernet frames and options, and sends only to the QEMU fixture.
No DHCP daemon, physical interface, user router or real service is involved.
It first injects benign wrong-xid, wrong chaddr, wrong server identifier,
wrong source IPv4, and duplicate-TLV offers. It then checks a correct
DISCOVER/OFFER/REQUEST/ACK exchange; wrong address/server MAC ACKs are ignored.
The positive branch validates the new ARP sender address and real UDP from
the leased source through the advertised gateway, then demonstrates lease
expiration and send refusal. The negative branches require no lease
replacement and no fallback network traffic.
