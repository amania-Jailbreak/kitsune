# Read-only guest account database

The existing original passwd implementation reads seven-field public
`/etc/passwd`. The new original group implementation reads
`name:password:gid:members` records in `/etc/group`. Both use ordinary
filesystem open/read/close, not kernel fallbacks. The probe deliberately
stages these files beneath `/private/etc` and accesses them via `/etc`.

Group names and comma-delimited member names must be nonempty printable
ASCII, excluding whitespace and separators. GIDs are checked decimal
32-bit values. Empty member lists are supported. Short reads, EINTR,
final lines without newline, and CRLF are handled; malformed, overlong,
embedded-NUL, and overflow records are skipped without using partial
data. Each line is limited to 1023 bytes, each group to 128 members. Lookup
uses the first valid matching record; enumeration walks all valid
records in file order. File-open/read errors are returned; clean misses
and EOF preserve errno. This single-thread userland subset uses borrowed
static result storage, no reentrant APIs or remote directory services.

## QEMU verification

Run `kernel/tests/make_accounts_probe.py NEW_DIRECTORY` with the project's
Darwin arm64 Clang and ld64 tools. Build the kernel with
`KITSUNE_PAYLOAD_DIR=NEW_DIRECTORY/rootfs`, `KITSUNE_PAYLOAD_MAIN=/bin/accounts`
and `KITSUNE_ORDINARY_SUPERVISOR=1`, then boot it in QEMU virt on both tested
CPU profiles. Expected markers are "guest passwd/group and parser controls
PASS" and "selected uid/gid inherited through exec PASS"; supervising
guest and child exit 0. This test compiles the passwd and group sources
directly, not the general libSystem packaging. The fixture sets primary GID and UID explicitly through kernel syscalls
before fork and exec. Supplementary-group authorization is outside the
probe and is not implemented by the database lookup. Not a login program or an authentication implementation.

## Persistence boundary

Only trusted build inputs populate this immutable guest root. It is not
a password store: the fixture uses locked public password fields and
does not deploy a protected database. No host accounts are accessed or
changed. Runtime integration can link the group source beside passwd;
doing so does not make account files writable or turn their membership
lists into authorization state.

Do not enable user creation or editing until the guest HFS+ driver can
persist root-owned metadata and provide secure creation/rename and
durability on the same filesystem, with tested crash recovery. The VFS
must enforce directory search, mutation policy and guest ownership all
along the path, not just the data file's mode, before delegating access to
untrusted accounts. Administrative edits should use a root-only lock,
validate unique names and numeric IDs, and publish an atomic replacement;
coordinated passwd/group updates need an explicit transaction or tested
recovery policy. Password authentication, supplementary groups, and
home-directory ownership/restrictions are independent outstanding work.
