# Closed-peer socket ABI scope

Darwin LP64 socket syscalls are unmodified ABI veneers. send/recv pass zero
address arguments to sendto/recvfrom. For the bounded TCP endpoint only,
zero-flags/no-address sendto and recvfrom reuse actual stream read/write,
including the open file description's asynchronous mode. Other flags and
addresses explicitly return EOPNOTSUPP; UDP paths are unchanged.

The TCP transport always sends immediately without Nagle coalescing and
does not generate SIGPIPE on TCP write. This profile exposes selection of
these actual invariants via SO_NOSIGPIPE=1 and TCP_NODELAY=1 (32-bit input).
It rejects disabling these invariants, unknown options, non-sockets, invalid
size and invalid user pointers. It does not claim to implement SO_KEEPALIVE,
general socket options or an RFC-complete TCP stack.

The private numeric resolver handles strict dotted-decimal AF_INET and numeric
TCP ports, with Darwin addrinfo/sockaddr_in layout, separately owned storage,
and errors for unsupported families, flags, named DNS hosts and named services.
The resolver does not perform DNS or replace OS name-service policy.
strcspn and XSI strerror_r use the original runtime's locale-C strings.

Initial unmodified upstream curl 8.24.0 + Mbed TLS 3.6.8 QEMU trace: real
socket, SO_NOSIGPIPE/TCP_NODELAY, asynchronous F_SETFL, then connect returns
EINPROGRESS and an isolated peer receives actual ARP and TCP SYN. Positive
timed poll with the socket and curl wakeup pipe is not supplied by this
patch. Thus this is not evidence of a successful TLS handshake, CA/name
verification, HTTP transfer, real network access, or a Homebrew install.
