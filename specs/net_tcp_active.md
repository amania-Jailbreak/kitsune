# Kitsune: one bounded active IPv4 TCP stream

Published facts: [RFC 9293](https://datatracker.ietf.org/doc/html/rfc9293),
IPv4 [RFC 791](https://datatracker.ietf.org/doc/html/rfc791), and the project's
Darwin ARM64 BSD syscall-number and sockaddr records. This original
implementation is enabled only with both `KITSUNE_NET_ADMIN=1` and
`KITSUNE_TCP_ACTIVE=1`.

An ordinary guest process may create exactly one shared-OFD
`socket(AF_INET, SOCK_STREAM, 0|IPPROTO_TCP)` endpoint, then call `connect`,
`read`, `write`, `shutdown(SHUT_WR)` and `close`. This first profile has only
active opens; it does not listen or accept. Descriptor duplication preserves
the endpoint until the final reference closes. There is one bounded flow;
other stream sockets receive ENOBUFS. Before connect the descriptor reports
ENOTCONN for I/O. The flow uses the configured IPv4 and existing next-hop ARP,
then selects its initial sequence and source port using the real VirtIO RNG.
No RNG means ENODEV before any frame; no fallback. The outgoing SYN and fully
validated matching SYN-ACK are followed by a real ACK. Check the Ethernet and
IP tuple, IPv4 and TCP checksums, advertised MSS, sequence and acknowledgment
numbers. The fixture tests a peer ISN near wraparound.

There are no transmit queues beyond one unacknowledged write. A single write
can be short, bounded by advertised peer window, offered peer MSS and 512
bytes. It does not report success until acknowledged. Receive is restricted
to in-order segments; one 512-byte stream buffer supports short reads and
real window publication. Checksum errors, unexpected sequence/ACK and stale reset
do not advance the flow. A valid reset while established returns
ECONNRESET; a matching reset during SYN-SENT returns ECONNREFUSED. Handshake
or unacknowledged send times out (bytes may already have reached the peer); bounded empty reads return EAGAIN.
`shutdown(SHUT_WR)` emits FIN and waits for its acknowledgment. After the
peer FIN and consumed bytes, read returns zero. Writes after shutdown return
EPIPE (no SIGPIPE is implemented here). Close without completing the
shutdown is a best-effort abort, not a silent graceful close.

Not a general-purpose, RFC-complete or production transport. No passive open,
multi-flow/concurrent traffic service, queued nonblocking connect, scheduler
readiness, retransmission, segmentation/reassembly beyond this small receive
path, congestion control, selective/window-scaled ACK options, TIME_WAIT,
TCP DNS fallback, TLS, Internet traffic or stock Darwin clients verified.
A controlled peer validates the actual wire protocol, not interoperability
with a production TCP stack. Use only in the isolated VM test environment.

## Reproduction

From kernel directory with the normal Rust and Mach-O toolchains:

```sh
mkdir -p target
python3 tests/make_tcp_stream_fixture.py target/tcp-fixture
KITSUNE_NET_ADMIN=1 KITSUNE_TCP_ACTIVE=1 KITSUNE_BOOT_INIT=1 \
  KITSUNE_PAYLOAD_DIR="$PWD/target/tcp-fixture/rootfs" cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
for cpu in max,pauth-impdef=on cortex-a72; do
  for mode in fin reset refused timeout no-rng; do
    python3 tests/check_tcp_stream.py --qemu "$(command -v qemu-system-aarch64)" \
      --elf "$ELF" --cpu "$cpu" --mode "$mode" --log "target/tcp-$cpu-$mode.log"
  done
done
```

The parent installs a closed documentation-subnet interface and spawns the
ordinary guest TCP caller. The Python peer is connected only by an ephemeral
127.0.0.1 socket, validates actual TCP/IP checksums, exchanged payloads,
sequence numbers/window updates and FIN/ACK. Incorrect checksums/ACKs,
out-of-order data and a stale reset are injected as benign fixture controls,
and must not be accepted. Separate runs test the exact reset, rejection,
timeout and missing entropy cases. No real network or router is involved.
