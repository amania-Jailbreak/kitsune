# Homebrew offline shell-startup proof

The optional KITSUNE_BASH_RUNTIME=1 runtime build links the original scoped
Darwin ABI additions and stages the original /usr/bin/env implementation.
It does not download or bundle Bash, Homebrew, any Linux kernel, or Apple
software. The regular builder's default remains the zsh runtime profile.

Use unchanged GNU Bash 5.3 compiled for arm64 Darwin ABI with genuine
Readline, progcomp and linked ncurses tinfo. The upstream make identity
variables can name the actual runtime: OS=kitsune,
MACHTYPE=aarch64-unknown-kitsune, VENDOR=unknown. Never claim to be macOS or
Linux to make an upstream guard pass. Stage the executable at /bin/bash
with execute bits. The original uname and env must be real, not stubs.

Stage an unchanged Homebrew source archive in /opt/homebrew. The review
fixture is upstream commit 013bf00d550d9645bbbb3bc62071157d5069ec9f (7.0.21
source archive; no .git repository). Preserve the external sources and
license notices separately. With all networking disabled in QEMU, run
ordinary supervised upstream zsh with quiet-payload and either:

    -f -c 'exec /opt/homebrew/bin/brew --version'
    -f -c 'exec /opt/homebrew/bin/brew help'

This invokes the script's actual shebang and interpreter, not an explicit
shell workaround or copied output. Require exit 0, no missing syscalls or
EL0 faults, and respective upstream output: the archive fallback banner
not an exact version, and actual usage with the Further help section.
Run on both Cortex-A72 and max/IMPDEF. Reproduction does not make Kitsune
an officially supported platform.

These are early Bash commands. Package installation, Ruby-based commands,
Git release/version behavior, HTTPS, signed bottles, general scripts and
Homebrew platform support are not covered by this proof.
