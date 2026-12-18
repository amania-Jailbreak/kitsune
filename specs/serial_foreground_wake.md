# Foreground serial interrupt while a supervisor waits

The verified QEMU virt GICv2 board wires UART0 to SPI 1 (INTID 33). See [QEMU virt board definition](https://github.com/qemu/qemu/blob/master/hw/arm/virt.c) and [PL011 UART implementation](https://github.com/qemu/qemu/blob/master/hw/char/pl011.c).

- While the ordinary supervisor is parked and the scheduler sleeps for an existing child deadline, it arms both the verified physical timer and UART0 RX. An IRQ acknowledges the source, masks UART RX, and latches an event before `SEV`; scheduler waits in `WFE`, not a byte-poll loop. It handles UART data with IRQ masked in normal scheduler context.
- RX inspects a byte only if a 256-byte software FIFO has room to retain it. A configured VINTR with ISIG enabled is routed only to the controlling terminal's foreground group. Other bytes are preserved in FIFO order, unechoed and unprocessed until a real TTY reader requests them. At capacity the kernel leaves bytes in device RX storage and stops arming RX wake. This does not promise an unbounded hardware queue or protect physical serial senders from hardware overrun.
- The next real TTY read serves preserved bytes first. Explicit TCSAFLUSH discards the software FIFO and performs the existing bounded hardware flush. Async VINTR does not discard buffered ordinary bytes.
- Scope is a verified GICv2 scheduler deadline wait, not CPU-bound guest code, pipe-only deadlocks, external terminals, SMP, or stop/continue job control. The original `kernel/tests/serial_wake_probe.c` injects ordinary input around Ctrl+C during a child Mach wait and checks early exact indicated death, unaffected sibling, and exact surviving bytes after foreground returns to the parent.

## Interactive upstream zsh acceptance

Build the ordinary interactive zsh root with the unchanged upstream Mach-O.
Compile original kernel/tests/zsh_wait_probe.c for generic Armv8-A Darwin,
link its _probe entry as a static Mach-O without a dylinker, and stage it
as executable /usr/bin/wait-probe. Boot with the quiet-payload feature and
the ordinary two-child supervisor. Use ordinary interactive zsh -f -i and
run ports/kitsune-runtime/check_foreground_interrupt_qemu.py with the QEMU
executable, the ELF, and the CPU profile. Run on both cortex-a72 and
max,pauth-impdef=on. The test requires actual guest status 130 before
the five-second deadline, preserved typed input, an unrelated command's
exact result, a normal one-second child exit, and a clean shell exit.
