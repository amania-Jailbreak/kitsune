# Opt-in Darwin identity view
Use build-compat-identity.sh NEW_OUTPUT_DIRECTORY STAGED_ROOTFS to stage the
original static Launcher. Stage authentic Bash and uname separately, then
boot using KITSUNE_ORDINARY_SUPERVISOR=1. Run:
```sh
uname -s
/usr/bin/kitsune-compat darwin /bin/bash -c '/usr/bin/uname -s'
uname -s
```
Expected Kitsune, Darwin, Kitsune. The mode is process-local, not a machine
setting: an ordinary session task makes a self-only private control call then
execs; descendants inherit the view, unrelated tasks do not. Only kern.ostype
changes; kernel release, credentials, filesystem, network and permissions do
not. This is not macOS and does not imply Homebrew or GUI apps are working.
