# Scoped native TCP nonblocking operation

This extends the existing opt-in, single active IPv4 TCP profile. It does
not enable network access by default or implement general async sockets.

- `fcntl(F_SETFL,O_NONBLOCK)` changes the TCP open file description and is
  shared by real fd aliases. The original synchronous connect remains the
  default if that flag is absent.
- Nonblocking connect submits an ARP request and returns EINPROGRESS; it
  doesn't wait for either ARP or SYN response. A repeated connect while
  pending returns EALREADY; after handshake completion it returns EISCONN.
  `poll(...,0)` and narrow `getsockopt(SOL_SOCKET,SO_ERROR)` drive bounded
  receive batches, with separate 500 ms monotonic expiration for ARP and SYN.
  Completion is signaled even if the handshake advertises zero send window.
  Refusal/reset/timeouts use actual received packet or deadline state.
- SO_ERROR publishes a Darwin int and 32-bit socklen_t. Publication checks
  both directions and overlap before consuming the one-shot error. If a
  caller asks while the handshake remains pending, it gets EINPROGRESS.
- Nonblocking read returns real bytes, EOF, or EAGAIN. Nonblocking write
  accepts at most the peer window, MSS and local 512-byte segment limit,
  with only one outstanding segment. Further writes return EAGAIN before
  retransmission/acknowledgment; no acknowledgment is fabricated. Polled
  abandoned in-flight data expire after 500 ms; no retransmission added.
- Existing Nagle, SIGPIPE and networking capability limitations are
  unchanged. Not performed: positive-timeout scheduler polling, curl TLS
  transfer, arbitrary socket options or implicit guest network exposure.
  Socket shutdown is still the original bounded synchronous operation.

Test using existing native TCP fixture and localhost-only Ethernet peer:
use `TCP_NONBLOCK=1` for `kernel/tests/make_tcp_stream_fixture.py` to enable the
async variant, and leave it unset for the blocking control. Set working
Mach-O `CLANG` and `LD64`; build the kernel with generated
`KITSUNE_PAYLOAD_DIR` and `KITSUNE_BOOT_INIT=1 KITSUNE_NET_ADMIN=1
KITSUNE_TCP_ACTIVE=1`, feature `quiet-payload` for the repeated timed fixture
probes. Run `kernel/tests/check_tcp_stream.py` on both QEMU CPU variants,
against `fin`, `reset`, `refused`, and `timeout` modes.
