#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Build an original static EL0 install directory probe with a read-only staged control."""
import os
from pathlib import Path
import subprocess
import sys
from make_rootfs_probe import remove_dylinker
from prepare_brew_prefix_rootfs import prepare

out = Path(sys.argv[1]).absolute()
exe = out / "rootfs/bin/brew-install-dirs-probe"
exe.parent.mkdir(parents=True)
prepare(exe.parents[1])
(exe.parents[1] / "opt/homebrew/lower-only").write_bytes(b"hidden")
(exe.parents[1] / "opt/readonly").write_bytes(b"staged")
(exe.parents[1] / "opt/readonly").chmod(0o666)
(exe.parents[1] / "staged.txt").write_bytes(b"staged-data")
(exe.parents[1] / "staged.txt").chmod(0o666)
obj = out / "probe.o"
subprocess.run([os.getenv("CLANG","clang"),"--target=arm64-apple-macos11",
                "-O2","-ffreestanding","-fno-builtin","-fno-stack-protector","-Wall","-Wextra","-Werror",
                "-c",Path(__file__).with_name("brew_install_dirs_probe.c"),"-o",obj],check=True)
subprocess.run([os.getenv("LD64","ld64.lld"),"-arch","arm64","-platform_version","macos","11.0","11.0",
                "-no_uuid","-no_adhoc_codesign","-no_fixup_chains","-e","_probe","-o",exe,obj],check=True)
remove_dylinker(exe)
exe.chmod(0o755)
rootfs=exe.parents[1]
etc=rootfs/"etc"
etc.mkdir()
(etc/"passwd").write_text("rootguest:x:0:0:Guest root:/root:/bin/sh\ndeveloper:x:501:20:Guest developer:/home/guest:/bin/sh\n")
(etc/"group").write_text("wheel:x:0:rootguest\nstaff:x:20:developer\nadmins:x:77:developer\n")
install=rootfs/"usr/bin/install"
install.parent.mkdir(parents=True)
build=Path(__file__).resolve().parents[2]/"ports/kitsune-runtime/build-kitsune-install.sh"
subprocess.run(["sh",build,install],check=True)
