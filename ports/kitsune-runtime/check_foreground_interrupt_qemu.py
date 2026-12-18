#!/usr/bin/env python3
# SPDX-License-Identifier: MIT OR Apache-2.0
"""Verify real upstream zsh survives a serial VINTR during child Mach wait."""
import os
import select
import subprocess
import sys
import time

qemu, image, cpu = sys.argv[1:]
argv = [qemu, '-machine', 'virt,gic-version=2', '-cpu', cpu, '-smp', '1',
        '-m', '128M', '-display', 'none', '-serial', 'stdio',
        '-monitor', 'none', '-nic', 'none', '-kernel', image]
with subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT) as guest:
    transcript = bytearray()

    def until(predicate, label, timeout=12):
        limit = time.monotonic() + timeout
        while not predicate(bytes(transcript).replace(b'\r', b'')):
            remaining = limit - time.monotonic()
            if remaining <= 0 or not select.select([guest.stdout], [], [], remaining)[0]:
                raise RuntimeError(f'{label}: {bytes(transcript[-3500:])!r}')
            data = os.read(guest.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError(f'{label}: premature QEMU EOF')
            transcript.extend(data)

    def send(data):
        guest.stdin.write(data)
        guest.stdin.flush()

    try:
        until(lambda x: b'kitsune# ' in x, 'initial prompt')
        send(b'wait-probe 5\r')
        until(lambda x: b'\nREAL-WAIT-CHILD-ARMED\n' in x, 'real Mach wait child')
        at = transcript.replace(b'\r', b'').index(b'REAL-WAIT-CHILD-ARMED')
        time.sleep(.08)
        # Ordinary prefix arrives in the same physical input stream after VINTR.
        send(b'\x03print -r -- INTERRUPT:')
        until(lambda x: b'kitsune# ' in x[at:], 'prompt after Ctrl+C', 3)
        send(b'$?\r')
        until(lambda x: b'\nINTERRUPT:130\n' in x, 'actual exit 130', 3)
        send(b'print -r -- $((6700+89))\r')
        until(lambda x: b'\n6789\n' in x, 'command following interrupt')
        if b'\nREAL-WAIT-CHILD-FINISHED\r\n' in transcript:
            raise RuntimeError('interrupted child finished naturally')
        send(b'wait-probe 1; print -r -- NORMAL:$?\r')
        until(lambda x: b'\nREAL-WAIT-CHILD-FINISHED\n' in x and b'\nNORMAL:0\n' in x,
              'uninterrupted timer control')
        send(b'exit 0\r')
        until(lambda x: b'stopped with status 0:' in x and b'Entering idle loop' in x, 'clean exit')
        print(f'{cpu}: real child cancelled, zsh status 130, input preserved, next command, normal wait and exit succeeded')
    finally:
        guest.terminate()
