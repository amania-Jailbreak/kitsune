//! PL011 UART driver for QEMU `virt`.
//!
//! QEMU `virt` maps a PL011 at 0x0900_0000 (UART0); the interrupt-less polled
//! path is enough for early boot and a panic console.
//!
//! Register offsets (ARM PrimeCell PL011 TRM):
//!   0x000 DR   (data, 8 bit) / (RX in low byte, TX in low byte)
//!   0x004 RSR  (receive status / error clear)
//!   0x018 FR   (flag register)
//!   0x024 IBRD integer baud divisor
//!   0x028 FBRD fractional baud divisor
//!   0x02C LCR_H line control
//!   0x030 CR   control register
//!   0x034 IFLS interrupt FIFO level select
//!   0x038 IMSC interrupt mask set/clear
//!   0x040 DMACR DMA control
//!
//! Licence: MIT OR Apache-2.0.

use core::ptr::{read_volatile, write_volatile};

/// Base address of UART0 on QEMU `virt`.
pub const UART0_BASE: usize = 0x0900_0000;

const DR: usize = 0x000;
const FR: usize = 0x018;
const IBRD: usize = 0x024;
const FBRD: usize = 0x028;
const LCR_H: usize = 0x02C;
const CR: usize = 0x030;
const IFLS: usize = 0x034;
const IMSC: usize = 0x038;
const DMACR: usize = 0x040;

// FR bits
const FR_TXFE: u32 = 1 << 7; // transmit FIFO empty
const FR_RXFE: u32 = 1 << 4; // receive FIFO empty
const FR_TXFF: u32 = 1 << 5; // transmit FIFO full
const FR_BUSY: u32 = 1 << 3; // UART busy

/// A polled PL011 instance.
pub struct Pl011 {
    base: usize,
}

impl Pl011 {
    /// Create a handle to the UART at `base` (default: `UART0_BASE`).
    pub const fn new(base: usize) -> Self {
        Self { base }
    }

    /// The QEMU virt default UART.
    pub const fn uart0() -> Self {
        Self::new(UART0_BASE)
    }

    #[inline]
    fn reg(&self, off: usize) -> *mut u32 {
        (self.base + off) as *mut u32
    }

    #[inline]
    unsafe fn read(&self, off: usize) -> u32 {
        read_volatile(self.reg(off))
    }

    #[inline]
    unsafe fn write(&self, off: usize, v: u32) {
        write_volatile(self.reg(off), v)
    }

    /// Initialise the UART for 115200-8N1 with FIFOs enabled.
    ///
    /// # Safety
    /// `base` must point at a PL011 register block.
    pub unsafe fn init(&self) {
        // Disable the UART while configuring.
        self.write(CR, 0);

        // Baud: UARTCLK = 24 MHz on QEMU virt.
        // divisor = UARTCLK / (16 * baud) = 24_000_000 / (16 * 115200) = 13.02
        // IBRD = 13, FBRD = round(0.02 * 64) = 1.
        self.write(IBRD, 13);
        self.write(FBRD, 1);

        // 8 bits, no parity, 1 stop bit, FIFOs enabled.
        self.write(LCR_H, (1 << 4) | (1 << 5) | (1 << 6));

        // Enable RX/TX and the UART itself.
        self.write(CR, (1 << 0) | (1 << 8) | (1 << 9));

        // Mask all interrupts (polled mode).
        self.write(IMSC, 0);
        self.write(IFLS, 0);
        self.write(DMACR, 0);

        // Drain any pending RX bytes.
        while self.read(FR) & FR_RXFE == 0 {
            let _ = self.read(DR);
        }
    }

    /// Poll until the TX FIFO has room.
    #[inline]
    pub fn putc(&self, c: u8) {
        unsafe {
            while self.read(FR) & FR_TXFF != 0 {
                core::hint::spin_loop();
            }
            self.write(DR, c as u32);
        }
    }

    /// Write a byte slice.
    pub fn write_bytes(&self, mut s: &[u8]) {
        while let Some((&b, rest)) = s.split_first() {
            if b == b'\n' {
                self.putc(b'\r');
            }
            self.putc(b);
            s = rest;
        }
    }

    /// Read one byte if available.
    pub fn getc(&self) -> Option<u8> {
        unsafe {
            if self.read(FR) & FR_RXFE == 0 {
                Some((self.read(DR) & 0xFF) as u8)
            } else {
                None
            }
        }
    }

    /// Enable only receive-level and receive-timeout interrupts.
    pub(super) fn receive_irq(&self, enabled: bool) {
        unsafe { self.write(IMSC, if enabled { (1 << 4) | (1 << 6) } else { 0 }); }
    }

    /// Wait until the TX FIFO is empty and the UART is idle.
    pub fn flush(&self) {
        unsafe {
            while self.read(FR) & (FR_BUSY | FR_TXFF) != 0 {
                core::hint::spin_loop();
            }
        }
    }
}
