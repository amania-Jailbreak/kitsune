# Kitsune en0 IPv4 default route (single host route domain)

Source of routing behavior: [RFC 1122 §3.3.1](https://datatracker.ietf.org/doc/html/rfc1122#section-3.3.1)
and [RFC 826](https://www.rfc-editor.org/rfc/rfc826). IPv4 address, contiguous
netmask, and administrative up/down are configured through the existing
standard ifreq subset. This route stage does not add PF_ROUTE, a stock
`route(8)` command, IP forwarding, or a general routing table.

There is one optional `0.0.0.0/0` gateway attached to `en0`. The named
sysctl `kitsune.net.en0.default_gateway` reads/writes a four-byte IPv4
address in network order. Query follows the same read/size protocol as the
interface snapshot; four zero bytes mean no route. Set uses a standalone
four-byte write; four zero bytes remove the route. The boot-admin role is
required for mutation as for the existing control interface, while ordinary
guest callers may query. The gateway must be an on-link, non-self, unicast
host (not a subnet network address or broadcast), on a configured
administratively-up interface. A rejected write does not replace the old
route. Address, netmask or admin-state changes clear the route and pending
UDP mailboxes. Dropping carrier prevents send without changing configured
state; an idempotent write does not clear valid state.

Direct connected unicast takes precedence over the default. For off-link
unicast, resolve only the IPv4 next hop by ARP and use its Ethernet MAC,
without rewriting the remote IPv4 destination or UDP checksum pseudoheader.
Do not send off-link with no route (ENETUNREACH), down link (ENETDOWN), or
unresolved next hop (EHOSTUNREACH after bounded ARP); no stale neighbor
fallback or permanent ARP cache. This is an end host, not a forwarding router.
No DHCP/discovery, multipath, ICMP redirects, route advertisement, DNS-off-link
integration, TCP or real uplink has been exercised.

## Reproduce with the isolated QEMU peer

From the kernel directory, use the usual cross-toolchain:

```sh
mkdir -p target
python3 tests/make_default_route_fixture.py target/default-route
KITSUNE_NET_ADMIN=1 KITSUNE_BOOT_INIT=1 KITSUNE_PAYLOAD_DIR="$PWD/target/default-route/rootfs" \
  cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
for cpu in max,pauth-impdef=on cortex-a72; do
  python3 tests/check_default_route.py --qemu "$(command -v qemu-system-aarch64)" \
    --elf "$ELF" --cpu "$cpu" --log "target/default-route-$cpu.log"
done
```

The loopback-only Ethernet peer validates ARP targets and all real IPv4/UDP
headers/checksums. Two distinct validated gateway MACs carry packets for
the same documentation IPv4 destination; a connected destination between
those exchanges takes its own MAC. The fixture produces peer replies with
the original end-host IPv4 and verifies their arrival via recvfrom.
An unanswered ARP to a third configured gateway must not emit a UDP frame.
Additional assertions verify ENETUNREACH without a route, rejection of an
invalid gateway, route clearance on down/delete, and ordinary-child mutation
denial. The peer represents the controlled gateway/end-host link; nothing
is placed on a real routed network and no external service is contacted.
