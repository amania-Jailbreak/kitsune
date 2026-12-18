# Native TCP poll readiness

Darwin `poll(2)` now recognizes the existing opt-in native IPv4 TCP active
socket. A bounded eight-frame scan feeds the same receive/ACK handling as
read/write; readiness neither consumes user data nor waits for the peer.

- `POLLIN/POLLRDNORM`: buffered receive bytes or confirmed peer FIN, so
  read can complete with bytes or EOF.
- `POLLOUT`: local write half open, no acknowledgement outstanding,
  and positive peer window. The stop-and-wait write syscall itself can still
  wait for an acknowledgement after submission.
- `POLLHUP`: both halves closed and local FIN acknowledged.
- `POLLERR`: existing failed stream state or failed network connect attempt
  (only attempts that reach the network/interface stage). A later successful
  synchronous connect clears the connect readiness error; fresh sockets
  report no events. No async connect, SO_ERROR integration, or general socket
  waiting is introduced.

The default build/network exposure is unchanged. UDP/TTY and unready
nonzero-timeout polls remain unsupported by this patch.

Use the existing `kernel/tests/make_tcp_stream_fixture.py` with
`CLANG`/`LD64` pointing at the Mach-O-capable LLVM toolchain, build using
`KITSUNE_BOOT_INIT=1 KITSUNE_NET_ADMIN=1 KITSUNE_TCP_ACTIVE=1` and the generated
`KITSUNE_PAYLOAD_DIR`, and call `kernel/tests/check_tcp_stream.py` separately
for `fin`, `reset`, `refused` and `timeout` with both `--cpu cortex-a72`
and `--cpu max,pauth-impdef=on`. The fixture only connects to its isolated
localhost Ethernet peer, uses a real guest child and checks actual stream
bytes, no-data, positive and zero peer windows, FIN/EOF, and actual errors.
