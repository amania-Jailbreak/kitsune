#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Check ls against real staged directory fixtures, not host file listings.

Build three kernels with /bin/ls as KITSUNE_PAYLOAD_MAIN. In each kernel,
stage /demo/.hidden, /demo/alpha and /demo/zeta as regular files.
Pass these respective KITSUNE_PAYLOAD_ARGV values:
    ["/demo"], ["-a","/demo"], ["/not-present"].
"""
import argparse
from pathlib import Path
import re
import subprocess

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--qemu",default="qemu-system-aarch64")
    p.add_argument("--cpu",default="max,pauth-impdef=on")
    for name in ("visible","all","missing"):
        p.add_argument("--"+name, required=True, type=Path, help="path to release kernel ELF")
    args=p.parse_args()
    for image, expected, status in (
        (args.visible,["alpha","zeta"],0),
        (args.all,[".","..",".hidden","alpha","zeta"],0),
        (args.missing,["ls: /not-present: No such file or directory"],1),
    ):
        command=[args.qemu,"-machine","virt,gic-version=2,secure=off,virtualization=off",
                 "-smp","1","-cpu",args.cpu,"-nographic","-monitor","none","-nic","none",
                 "-kernel",str(image)]
        with subprocess.Popen(command,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
            try:
                out,_=proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                proc.terminate()
                out,_=proc.communicate(timeout=5)
        s=out.decode(errors="replace").replace("\r\n","\n")
        start=s.index("> payload: program /bin/ls")
        stop=s.index("> payload: /bin/ls stopped",start)
        segment=re.sub(r"\[trace(?: #[0-9]+)?\][^\n]*\n","",s[start:stop])
        observed=[line for line in segment.splitlines() if line in {".","..",".hidden","alpha","zeta"} or line.startswith("ls:")]
        if (observed!=expected or not re.search(
                rf"^> payload: /bin/ls stopped with status {status}: \d+ call\(s\) traced, 0 without a handler, 0 EL0 fault\(s\)$",
                s[stop:],re.M) or "[vfs] the filesystem layer: PASS" not in s):
            p.exit(1,f"unexpected result {image}: {observed!r}\n")
        print("PASS",status,observed)

if __name__=="__main__":
    main()
