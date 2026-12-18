# Plain ZIP casks: CLI-only bring-up status

Kitsune's upstream-zsh and resident-init builders stage a real, empty
`/Applications` directory with mode 0755. This is the guest path, not a host
macOS path. The staged bootstrap remains read-only; this directory is not an
installation result or a mutable volume.

The read-only test program `kernel/tests/applications_layout_probe.c` is a
static Darwin arm64 Mach-O. Boot it against a scratch root with a staged
`/tmp/KitsuneLayoutProbe.app/Contents/Info.plist` containing an XML declaration
and no similarly named target under `/Applications`. The fixture need not
have an executable. The probe checks the actual directory mode, `chdir`,
the presence of the staged directory, and accurate rejection of rename,
mkdir, symlink and chmod (EROFS). It then checks the rejected target and link
are absent and reads staged bytes to verify the failed move preserved the source.

## Genuine path to `brew install --cask`

The pinned upstream Homebrew source (7.0.21,
`013bf00d550d9645bbbb3bc62071157d5069ec9f`) defaults the app destination to
`/Applications` (`Library/Homebrew/cask/config.rb`). The ZIP strategy invokes
`unzip` into a temporary staging directory; the app artifact moves the bundle,
creates a backlink from the Caskroom, and normalizes mode/group. See
`Library/Homebrew/unpack_strategy/zip.rb`,
`Library/Homebrew/cask/artifact/moved.rb` and
`Library/Homebrew/cask/artifact/app.rb`. A directory created during image
construction is not evidence that any of these actions work in the guest.

A real install requires (in order):

1. Genuine compatible Ruby and its needed dependencies, a working non-root
   Homebrew bootstrap, and an explicit Kitsune-compatible upstream platform
   path. `os.rb` selects macOS/Linux from Ruby host_os and `App` invokes
   macOS-specific helpers; do not supply false platform/version metadata.
2. Verified local cask and pinned SHA-256 archive, with a bounded ZIP extractor
   that refuses path escapes, absolute names, colliding names and unsupported
   member types before changing the final destination. Use only a plain
   bundle with no package installer or arbitrary hooks for the first proof.
3. General guest directory/file creation and metadata, same-volume directory
   rename (no unchecked cross-volume copy), safe symlink creation, removal
   for rollback, and truthful ownership/quarantine behavior. The verified
   HFS filesystem profile does not yet implement these as general live guest
   operations. A signed or notarized upstream app does not make the guest
   capable of running it.
4. Invoke real upstream `brew install --cask` on the local fixture; check
   successful exit, the unchanged payload hashes and metadata after reboot,
   the Caskroom link and installed state, then repeat with occupied target
   and invalid archive and prove the previous bundle is unchanged.

This milestone includes no external downloads, package or script execution,
changed files on the host, GUI launching, or claim of a working cask install.
