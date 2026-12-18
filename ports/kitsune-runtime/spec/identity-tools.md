# Original Kitsune identity and environment commands

`build-identity-tools.sh NEW_DIRECTORY STAGED_RUNTIME_ROOTFS` builds four
ARM64 Mach-O executables in the copied root's `/usr/bin`. The existing
Kitsune runtime must export identity, guest passwd/group lookup, environ
and getenv. The Bash ABI runtime profile currently packages the group
lookup. Source rootfs and host account files are not changed.

* `id` reports actual real/effective UID/GID. It supports -u, -g, -G with
  -n and real ID selection (-r for -u/-g). Resolved names come from the
  guest database; a missing name falls back to the actual numeric ID.
* `whoami` looks up the effective UID. With no matching guest account it
  diagnoses the failure and exits 1 rather than inventing a username.
* `groups` and `id -G` report real/effective primary GIDs, deduplicated.
  Unresolved names are shown numerically. No supplementary groups are
  invented from /etc/group membership; the kernel does not enforce them.
  Named-user selection is not supported by this command profile.
* `printenv` reports the current libc environment or requested values.
  -0 uses a NUL terminator. Missing variables (not empty values) return
  exit 1, while present names in the same request are still printed.

Run `kernel/tests/make_identity_tools_probe.sh NEW_DIRECTORY BASE_ROOTFS`
with CLANG/LD64 pointing to the arm64 Darwin toolchain. Build the kernel
with KITSUNE_ORDINARY_SUPERVISOR=1,
KITSUNE_PAYLOAD_MAIN=/bin/identity-tools-probe and KITSUNE_PAYLOAD_DIR
pointing to that copied root. Build the test with `--features quiet-payload`
so all trials can run beyond the ordinary diagnostic trace ceiling. The
probe uses real guest fork, exec, wait,
pipe and permanent/effective credential changes, asserts exact output
bytes and child exit statuses, and prints an overall PASS on status 0.
The fixture uses synthetic guest passwd/group files (including a
membership that must not appear in enforced groups), and tests UID 501,
unknown UID/GID fallback, empty/missing environment values, and
NUL-terminated environment enumeration.
