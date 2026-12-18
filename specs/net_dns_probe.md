# Kitsune DNS A-query command (bounded local resolver profile)

This original standalone guest command takes an explicit numeric IPv4
resolver and DNS name: `kitsune-dns SERVER_IPV4 NAME`. It uses the new
AF_INET UDP syscalls and the trusted VirtIO RNG-backed getentropy. This test uses only an
on-link peer; DNS through the optional default route is not covered. Omitting
RNG makes the command fail before socket creation or any network transmission. No automatic/public
resolver, interface discovery or DNS server is configured.

The command sends one textbook IN/A question over UDP/53. It draws an
independent random transaction ID and high-range source port from the device;
if the port is in use, retry binding with fresh entropy. Responses have to
match peer IPv4/port, transaction ID, opcode and the single echoed question.
Packet/name/record lengths and backward compression pointers are checked with
hard bounds. It prints the first matching four-byte A record. Distinguish
NXDOMAIN (3), no matching A (4), malformed or missing replies (5),
truncated response (6), no trusted entropy (7), and socket/send failures (8).
The parser does not chase CNAMEs, implement DNSSEC, EDNS or TCP fallback,
handle resolver configuration or export libc `getaddrinfo`. This is neither a
general validating resolver nor DNS support for all applications.

Published protocol facts: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035)
wire format and [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452) reply
association and random ID/source port. The host/VMM supplies the trusted
randomness boundary described in `virtio_rng.md`.

## Reproduction using only a loopback QEMU peer

From the kernel directory (usual original Rust + Mach-O toolchain):

```sh
mkdir -p target
python3 tests/make_dns_fixture.py target/dns
KITSUNE_NET_ADMIN=1 KITSUNE_BOOT_INIT=1 KITSUNE_PAYLOAD_DIR="$PWD/target/dns/rootfs" \
  cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
for cpu in max,pauth-impdef=on cortex-a72; do
  for mode in answer nxdomain truncated no-rng; do
    python3 tests/check_kitsune_dns.py --qemu "$(command -v qemu-system-aarch64)" \
      --elf "$ELF" --cpu "$cpu" --mode "$mode" --log "target/dns-$cpu-$mode.log"
  done
done
```

The original test peer is an in-process Python server bound only to a
kernel-assigned loopback port; no real DNS service receives requests. It
checks the actual DNS packet on its Ethernet link, sends benign wrong-source,
wrong ID, and invalid compressed name records before valid A, and separately
sends NXDOMAIN and truncated status. The no-device case verifies that the
command never emits a frame. The fixture uses documentation IPs and the
reserved `kit.test` DNS name.
