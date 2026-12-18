#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Boot three real upstream-zsh images and verify batch and serial-TTY behavior."""

import argparse
import os
from pathlib import Path
import re
import secrets
import selectors
import subprocess
import sys
import time

ZSH = re.compile(rb"^> payload: program /bin/zsh \([0-9]+ byte\(s\)\) read through the VFS$", re.M)
EXIT = re.compile(rb"^> payload: (?:/bin/zsh|/usr/lib/dyld) stopped with status ([0-9]+): "
                  rb"[0-9]+ call\(s\) traced, 0 without a handler, 0 EL0 fault\(s\)$", re.M)
IDLE = b"[boot] Kitsune foundation initialised. Entering idle loop."
ENTRY = b"> payload: eret entry"
TRACE = re.compile(rb"\[trace(?: #[0-9]+)?\][^\n]*\n")
ANSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")
LIMIT = 16 * 1024 * 1024


def clean(raw):
    return raw.replace(b"\r\n", b"\n").replace(b"\r", b"\n")


def full_line(transcript, marker):
    return marker in transcript.splitlines()


def payload(transcript):
    match = ZSH.search(transcript)
    return transcript[match.end():].lstrip(b"\n") if match else b""


def check_exit(transcript, status):
    body = payload(transcript)
    return (full_line(body, IDLE)
            and [int(m.group(1)) for m in EXIT.finditer(body)] == [status])


def fake_controls():
    header = b"> payload: program /bin/zsh (100 byte(s)) read through the VFS\n"
    end = b"> payload: /usr/lib/dyld stopped with status 0: 9 call(s) traced, 0 without a handler, 0 EL0 fault(s)\n"
    marker = b"ZSH-EVALUATED"
    for echo in (b"print ZSH-EVALUATED", b"prompt ZSH-EVALUATED", b"ZSH-EVALUATED suffix"):
        assert not full_line(payload(header + echo + b"\n" + end + IDLE), marker)
    assert not check_exit(marker + b"\n" + end + IDLE, 0)
    assert not check_exit(header + marker + b"\n" + end + IDLE, 23)
    assert not check_exit(header + end.replace(b"0 EL0", b"1 EL0") + IDLE, 0)


def image(directory):
    relative = Path("aarch64-unknown-none/release/kitsune-kernel")
    for candidate in (directory / relative, directory / "build" / relative):
        if candidate.is_file():
            return candidate.resolve()
    raise ValueError(f"no release kernel under {directory} (direct Cargo target or build/)")


class Guest:
    def __init__(self, opt, directory):
        self.file = image(directory)
        command = [opt.qemu, "-machine", "virt,gic-version=2,secure=off,virtualization=off",
                   "-smp", "1", "-cpu", opt.cpu, "-nographic", "-monitor", "none",
                   "-nic", "none", "-kernel", str(self.file)]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT)
        self.reader = selectors.DefaultSelector()
        self.reader.register(self.process.stdout, selectors.EVENT_READ)
        self.raw = bytearray()
        self.timeout = opt.timeout

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.reader.close()
        if self.process.poll() is None:
            self.process.terminate()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdin.close()
        self.process.stdout.close()

    def send(self, data):
        self.process.stdin.write(data)
        self.process.stdin.flush()

    def await_output(self, condition, description):
        deadline = time.monotonic() + self.timeout
        while True:
            view = clean(bytes(self.raw))
            if condition(view):
                return view
            if full_line(payload(view), IDLE):
                self.require(False, f"{description}: guest completed before expected output")
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not self.reader.select(remaining):
                raise ValueError(f"{description}: timed out")
            data = os.read(self.process.stdout.fileno(), 65536)
            if not data:
                raise ValueError(f"{description}: QEMU stopped before success")
            if len(self.raw) + len(data) > LIMIT:
                raise ValueError("QEMU exceeded the transcript safety limit")
            self.raw.extend(data)

    def require(self, condition, description):
        if not condition:
            summary = [line for line in payload(clean(self.raw)).splitlines()
                       if b"stopped with status" in line or b"kitsune bootstrap:" in line]
            raise ValueError(f"{description}; guest summary: {summary[-8:]}")


def run_batch(opt, directory, marker, status):
    with Guest(opt, directory) as guest:
        view = guest.await_output(lambda x: full_line(x, IDLE), f"batch status {status}")
        guest.require(full_line(payload(view), marker) and check_exit(view, status),
                      f"missing standalone {marker!r} and/or exact clean exit {status}")


def run_interactive(opt):
    with Guest(opt, opt.interactive) as guest:
        guest.await_output(lambda x: ENTRY in payload(x), "interactive zsh entry")
        nonce = secrets.token_hex(6).encode()
        marker = b"KITSUNE-ZSH-INTERACTIVE-" + nonce
        # The entire output is computed by zsh printf, and its literal bytes
        # never occur in the input text or its terminal echo.
        encoded = b"\\0%03o" % marker[0] + marker[1:]
        command = b"printf '%b\\n' '" + encoded + b"'"
        guest.require(marker not in command, "interactive sentinel was not isolated")
        guest.send(command)
        guest.await_output(
            lambda x: command in ANSI.sub(b"", TRACE.sub(b"", payload(x))),
            "TTY echo before pressing Enter")
        guest.send(b"\n")
        guest.await_output(lambda x: full_line(payload(x), marker), "evaluated zsh output")
        guest.send(b"exit 0\n")
        view = guest.await_output(lambda x: full_line(x, IDLE), "interactive clean exit")
        guest.require(check_exit(view, 0), "interactive guest did not exit 0 cleanly")


def run_interactive_cancel(opt):
    """Cancel a genuine partially entered line, then evaluate a fresh command."""
    with Guest(opt, opt.interactive) as guest:
        guest.await_output(lambda x: b"kitsune# " in payload(x), "Kitsune zsh prompt")
        partial = b"print BAD"
        guest.send(partial)
        view = guest.await_output(
            lambda x: partial in ANSI.sub(b"", TRACE.sub(b"", payload(x))),
            "echo of incomplete line before Ctrl+C")
        before = len(payload(view))
        guest.send(b"\x03")
        interrupted = re.compile(rb"bsd #3 \(read\)[^\n]*-> errno 4(?:\n|$)")
        guest.await_output(lambda x: interrupted.search(payload(x)[before-1:]) is not None,
                           "TTY read interrupted by Ctrl+C")
        guest.send(b"echo $((6*7))\n")
        guest.await_output(lambda x: full_line(payload(x), b"42"), "post-Ctrl+C evaluation")
        guest.send(b"exit\n")
        view = guest.await_output(lambda x: full_line(x, IDLE), "post-Ctrl+C exit")
        guest.require(not full_line(payload(view), b"BAD") and check_exit(view, 0),
                      "partial line executed and/or final exit was not clean")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zero", type=Path, required=True,
                        help="Cargo target/build directory for /bin/zsh -f -c printing the zero marker and exiting 0")
    parser.add_argument("--nonzero", type=Path, required=True,
                        help="separate build directory for /bin/zsh -f -c printing the nonzero marker and exiting 23")
    parser.add_argument("--interactive", type=Path, required=True,
                        help="build directory for /bin/zsh -f -i on a guest serial TTY, with no -c")
    parser.add_argument("--zero-marker", default="KITSUNE-ZSH-OK")
    parser.add_argument("--nonzero-marker", default="KITSUNE-ZSH-EXIT23")
    parser.add_argument("--qemu", default="qemu-system-aarch64", help="QEMU executable/path")
    parser.add_argument("--ctrl-c", action="store_true", help="also verify Ctrl+C cancels only the unfinished shell input")
    parser.add_argument("--cpu", default="max,pauth-impdef=on", help="QEMU CPU string")
    parser.add_argument("--timeout", type=float, default=30, help="seconds per stage")
    opt = parser.parse_args()
    if (opt.zero_marker == opt.nonzero_marker or opt.timeout <= 0
            or any(not x or len(x.splitlines()) != 1 or x != x.strip() or not x.isprintable()
                   for x in (opt.zero_marker, opt.nonzero_marker))):
        parser.error("need distinct standalone marker strings and positive timeout")
    fake_controls()
    try:
        paths = [image(p) for p in (opt.zero, opt.nonzero, opt.interactive)]
        if len(set(paths)) != 3:
            raise ValueError("three separate images are required")
        run_batch(opt, opt.zero, opt.zero_marker.encode(), 0)
        print("PASS: upstream zsh batch marker and exit 0")
        run_batch(opt, opt.nonzero, opt.nonzero_marker.encode(), 23)
        print("PASS: upstream zsh distinct batch marker and exit 23")
        run_interactive(opt)
        print("PASS: upstream zsh real TTY echo, evaluated output and exit 0")
        if opt.ctrl_c:
            run_interactive_cancel(opt)
            print("PASS: Ctrl+C cancels an unfinished zsh input; next command and clean exit work")
    except (ValueError, OSError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
