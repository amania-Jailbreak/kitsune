#!/bin/sh
# Guard the clean-room boundary of this repository.
#
# This tree is MIT / Apache-2.0 and contains nothing derived from another
# operating system's source. Components that carry their own licence are built
# in a separate repository and never appear here, so any licence text, notice
# or source-comment boilerplate from such a component is a mistake.
#
# Run from the repository root:  sh scripts/license_guard.sh
# Exits 0 when clean, 1 on a finding or an incomplete check.
#
# The patterns match notice and licence boilerplate, not the word "Apple":
# naming a compatible system is not a licensing problem, copying its text is.

set -u

# Resolve the repository first so a call from a subdirectory checks the whole tree.
root=$(git rev-parse --show-toplevel) || exit 1
cd "$root" || exit 1

# 1) Notice, licence and source-comment boilerplate from another project.
patterns='APPLE PUBLIC SOURCE LICENSE|Apple Public Source License|APSL-[0-9]|Copyright \(c\) [0-9]{4}(-[0-9]{4})? Apple|Copyright [0-9]{4} Apple|Apple Inc\. All rights reserved|All rights reserved\.[[:space:]]*$|Redistribution and use in source and binary forms|THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS|This file contains Original Code|Regents of the University of California|SPDX-License-Identifier: APSL'

status=0

echo "== licence and notice boilerplate =="
git grep -n -I -E -e "$patterns" -- . \
    ':(exclude,top,literal)LICENSE-APACHE' \
    ':(exclude,top,literal)LICENSE-MIT' \
    ':(exclude,top,literal)NOTICE' \
    ':(exclude,top,literal)scripts/license_guard.sh'
case $? in
    0) status=1 ;;
    1) echo "  none" ;;
    *) echo "  licence scan failed" >&2; status=1 ;;
esac

# 2) Vendor reference and build-output trees must stay untracked.
echo "== tracked vendor paths =="
if vendored=$(git ls-files -- \
    ':(top,glob)xnu-src/**' ':(top,glob)target/**' ':(top,glob)kernel/target/**'); then
    if [ -n "$vendored" ]; then
        printf '%s\n' "$vendored"
        status=1
    else
        echo "  none"
    fi
else
    echo "  tracked-path scan failed" >&2
    status=1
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
