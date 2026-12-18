# Standard Darwin IPv4 interface requests on Kitsune UDP sockets (subset)

Numeric command values and flags are public Darwin ARM64 constants documented in
[Go's vendored platform binding](https://go.dev/src/cmd/vendor/golang.org/x/sys/unix/zerrors_darwin_arm64.go).
Request/data layout corroborated by public [Rust libc ifreq documentation](https://docs.rs/libc/latest/aarch64-apple-darwin/libc/struct.ifreq.html)
and the public Darwin [netintro manual](https://manp.gs/mac/4/netintro). No
source or binaries from Apple's implementation or SDK are used. The existing
Kitsune syscall 54 receives a real bound or unbound AF_INET/SOCK_DGRAM file
descriptor; non-network fds retain their existing ioctl dispatch.

| Request | Hex command | Behavior |
| --- | --- | --- |
| SIOCGIFFLAGS | c0206911 | Read UP (admin), BROADCAST, RUNNING (driver ready), SIMPLEX |
| SIOCGIFADDR | c0206921 | Selected IPv4 address; EADDRNOTAVAIL if absent |
| SIOCGIFNETMASK | c0206925 | Contiguous subnet mask in network order |
| SIOCGIFBRDADDR | c0206923 | Broadcast address derived from the connected subnet |
| SIOCGIFMTU | c0206933 | Current supported fixed MTU (1500) |
| SIOCSIFFLAGS | 80206910 | Change UP only; reject changes to unsupported flag bits |
| SIOCAIFADDR | 8040691a | Install or configure the single primary IPv4 address with mask and optional derived broadcast address |
| SIOCDIFADDR | 80206919 | Remove the exact configured IPv4 address; then no IPv4 route |

For `ifreq`, use 32 bytes (16 bytes of NUL-terminated interface name, 16-byte
union payload). Returned flags are LE 16-bit at offset 16; MTU LE signed 32-bit
at offset 16; address fields use the established 16-byte public IPv4 sockaddr.
For `ifaliasreq`, the three IPv4 address records start at offsets 16, 32, and
48 (local, broadcast, mask). Interface name `en0` only. Change authorization is
the same true boot-selected PID 1 role plus existing UID model as the
Kitsune-private admin calls; actual per-process effective UID must be wired
once its independently tested credential patch is merged (keep the role
gate). An ordinary child can query but may not modify state. No stock
ifconfig execution, getifaddrs/route socket, IPv6, multi-address, interfaces
other than en0, or mutable MTU is asserted. Carrier and real MAC remain
available through the separate project-specific read-only node.

Reproduce with the same local-only UDP guest tests in `net_udp_socket.md`,
using a fresh output directory. The combined fixture now installs the interface
address via the standard-shaped ioctl, verifies the real readbacks,
error paths, delete/re-add, and child mutation denial, then reuses that
state in an actual packet exchange with an isolated loopback QEMU peer.
