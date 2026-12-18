#!/bin/sh
# Guard the clean-room boundary of this repository.
#
# This tree is MIT / Apache-2.0 and contains nothing derived from another
# operating system's source. Components that carry their own licence are built
# in a separate repository and never appear here, so any licence text, notice
# or source-comment boilerplate from such a component is a mistake.
#
# Run from the repository root:  sh scripts/license_guard.sh
# Exits 0 when clean, 1 when something was found.
#
# The patterns match notice and licence boilerplate, not the word "Apple":
# naming a compatible system is not a licensing problem, copying its text is.

set -u

# Files that legitimately carry licence text of their own.
allow='^(LICENSE-APACHE|LICENSE-MIT|NOTICE|scripts/license_guard.sh)$'

# 1) Notice, licence and source-comment boilerplate from another project.
#    Kept as extended regular expressions so a plain grep is enough.
patterns='APPLE PUBLIC SOURCE LICENSE|Apple Public Source License|APSL-[0-9]|Copyright \(c\) [0-9]{4}(-[0-9]{4})? Apple|Copyright [0-9]{4} Apple|Apple Inc\. All rights reserved|All rights reserved\.[[:space:]]*$|Redistribution and use in source and binary forms|THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS|This file contains Original Code|Regents of the University of California|SPDX-License-Identifier: APSL'

status=0

echo "== licence and notice boilerplate =="
if git ls-files -z | while IFS= read -r -d '' f; do
    case "$f" in
        LICENSE-APACHE|LICENSE-MIT|NOTICE|scripts/license_guard.sh) continue ;;
    esac
    printf '%s\0' "$f"
done | xargs -0 -r grep -nEI "$patterns" -- 2>/dev/null | grep -vE "^(${allow}):" ; then
    status=1
fi
[ "$status" -eq 0 ] && echo "  none"

# 2) Vendor trees must stay untracked: the reference sources under xnu-src/
#    are consulted, never shipped.
echo "== tracked vendor paths =="
vendored=$(git ls-files | grep -E '^(xnu-src|target|kernel/target)/' || true)
if [ -n "$vendored" ]; then
    echo "$vendored"
    status=1
else
    echo "  none"
fi

# 3) The two licence files must exist, and the tree must declare a licence.
echo "== licence declaration =="
for f in LICENSE-MIT LICENSE-APACHE NOTICE; do
    if [ -f "$f" ]; then
        echo "  $f present"
    else
        echo "  $f MISSING"
        status=1
    fi
done

if [ "$status" -eq 0 ]; then
    echo "license guard: OK"
else
    echo "license guard: FAILED"
fi
exit "$status"
