# Original system CLI command contracts

* Hostname is kernel-owned volatile identity, starting as `kitsune`. Darwin
  `CTL_KERN,KERN_HOSTNAME` read returns the current NUL-terminated kernel value.
  Sysctl write is atomic and limited to actual effective UID 0. The bounded
  profile accepts ASCII DNS-style names: 1–253 bytes, alphanumeric at each
  label boundary and hyphens inside 1–63-byte labels. A supplied terminal NUL
  is optional. Reject combined read/write, malformed names, and all non-root
  writes without replacing state. The same MIB drives the existing uname.
* Date default is UTC; read actual Unix seconds using gettimeofday with null
  obsolete timezone (kernel PL031 profile, see `rtc_wall_clock.md`). No
  invented wall time if the RTC is absent. Basic format substitutions
  `%Y %m %d %H %M %S %F %T %Z %z %s %%`, Gregorian leap days, date output and
  errors are produced in original user code. No local timezone or time-setting.
* Sleep takes one decimal number of seconds (including fractional seconds,
  at most nine fractional digits, maximum 86400 seconds) and uses the
  Mach timebase and counter to compute a rounded-up absolute deadline,
  then uses the actual kernel timer wait. Zero is immediate. Reject invalid
  or unrepresentable durations; do not substitute a busy delay.
* Host prints one A record for `host NAME RESOLVER_IPV4`, using the existing
  original explicit-resolver DNS client (`net_dns_probe.md`). Trust real
  device randomness; no remote lookup is initiated without a nominated
  resolver, and no ICMP/ping, DNS search path, or automatic resolver selection
  is implied.

Public behavior direction: POSIX [hostname](https://developer.apple.com/library/archive/documentation/System/Conceptual/ManPages_iPhoneOS/man3/sethostname.3.html),
[date](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/date.html),
and [sleep](https://pubs.opengroup.org/onlinepubs/9799919799/utilities/sleep.html);
Kitsune ABI facts are already recorded in `dyld_runtime_abi.jsonl`,
`52_mach_clock_wait.jsonl` and `rtc_wall_clock.md`. This is a bounded subset,
not complete BSD/GNU utility option parity.

## Build and verification

`ports/kitsune-runtime/build-kitsune-system-tools.sh NEW_DIRECTORY` builds
the bare original arm64 Mach-O executables as `bin/hostname`, `bin/date`,
`bin/sleep` and `usr/bin/host`; it includes no SDK or other OS code.
The normal Kitsune CLI staging script also adds them to its separate rootfs.
The host network device must be explicitly staged/configured; no resolver is
invented, and the app never attempts DNS without the explicit numeric server.
A hostname update is kernel memory only, reverting to the built-in name on
reboot. No system/host device or external resolver is modified.

Controlled reproduction from the kernel directory with the usual Rust and
Mach-O tools:

```sh
mkdir -p target
sh tests/make_system_cli_fixture.sh target/system-cli
KITSUNE_NET_ADMIN=1 KITSUNE_BOOT_INIT=1 \
  KITSUNE_PAYLOAD_DIR="$PWD/target/system-cli/rootfs" cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
for cpu in max,pauth-impdef=on cortex-a72; do
  for mode in normal leap nxdomain; do
    python3 tests/check_system_cli_qemu.py --qemu "$(command -v qemu-system-aarch64)" \
      --elf "$ELF" --cpu "$cpu" --mode "$mode" --log "target/system-cli-$cpu-$mode.log"
  done
done
```

The fixture runs the actual commands as ordinary children. It reads the
kernel node independently to confirm hostname default/change/short display
across processes. It drops real/effective credentials to UID 501 before
exec of the same hostname binary, checks the setter is denied, and refuses
a malformed name without replacing the valid one. On the time side the
runner checks epoch seconds against host UTC, a separately anchored
guest leap-day RTC case, and the Mach counter's elapsed duration around a
real sleep command. It checks invalid date and negative sleep arguments.
The DNS peer uses an ephemeral 127.0.0.1 socket against the QEMU Ethernet
device, validates the real A question and source, and distinguishes A and
NXDOMAIN. No external links are opened. Normal VM timezone is UTC-only.
Microsecond clock precision, DST, wall-clock writes, general date formatting,
automatic resolver discovery, ICMP/ping, and stock command equivalence are
not claimed.
