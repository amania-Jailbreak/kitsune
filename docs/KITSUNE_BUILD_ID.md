# Kernel release and build identity
`uname -r` and `kern.osrelease` are `Kitsune-26.H2b`.
`uname -v` and `kern.version` are `26.H2-` followed by the first
12 hexadecimal digits of the source Git commit. A Git checkout derives
this from HEAD without network access. For archived sources, set
`KITSUNE_BUILD_COMMIT` to the full hexadecimal Git object ID; do not guess
or supply a placeholder commit. An archive without this provenance says
`26.H2-unknown`. The ID identifies the source commit, not the precise
compiler or unrelated uncommitted edits.
