#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Generate source for a measured-sized, wholly original Mach-O fixture."""
import sys
from pathlib import Path

out = Path(sys.argv[1])
for lib in range(4):
    (out / f"scale_leaf_{lib}.c").write_text("".join(
        f"int scale_api_{i:03d}(void) {{ return {i + 1}; }}\n"
        for i in range(lib,193,4)
    ), encoding="ascii")

def symbol(name):
    return f".p2align 3\n.globl _{name}\n.private_extern _{name}\n_{name}:\n"

asm = ".section __DATA_CONST,__const\n" + symbol("scale_const")
asm += "".join(f".quad _scale_api_{i % 193:03d}\n" for i in range(195))
asm += ".quad _scale_marker\n"*387
asm += ".section __DATA,__data\n.p2align 14\n" + symbol("scale_data_a")
asm += ".quad _scale_marker\n"*430 + symbol("scale_marker") + ".long 0x12345678\n"
asm += ".p2align 14\n" + symbol("scale_data_b") + ".quad _scale_marker\n"*431
(out / "scale_slots.s").write_text(asm,encoding="ascii")
