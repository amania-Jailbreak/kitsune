# Scoped UTC clock for QEMU ARM virt
Sources: ARM DDI 0224C (PL031 TRM 3.2 and peripheral identification);
QEMU ARM virt device-tree boot protocol; Flattened Device Tree v17 format;
QEMU -rtc documentation (start with base=utc, not localtime).
The QEMU-generated device tree on the tested board reports PL031 at
0x09010000 and a 4 KiB region, at the root bus with two address and two size
cells. Use this pinned QEMU virt address and match the PrimeCell ID. This ELF boot route was observed with an empty DTB pointer and zeroed RAM base; do not claim dynamic discovery. This implementation does not discover other boards or
nested bus translations. Read the 32-bit data register, never load/reset the
RTC. It cannot extend the unsigned seconds counter past its 2106 wrap.
BSD 116 with a writable timeval and null timezone emits signed 64-bit epoch
seconds plus zero 32-bit microseconds; unavailable RTC yields ENODEV without
writing. Reject non-null deprecated timezone as ENOTSUP.

The first sample after EL1 MMU enable is preserved for an optional
boot-time query; none is published without the RTC.

The integrated CLI configuration also publishes its UTC initialization
sample as KERN_BOOTTIME. The obsolete timezone copyout is the two native
zero values for the guest's explicit UTC/no-DST policy, not host zone
information. Both requested ranges are validated before any copyout.
