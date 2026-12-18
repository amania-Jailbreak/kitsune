# Trusted VM entropy for Kitsune

References: [OASIS VirtIO 1.2](https://docs.oasis-open.org/virtio/virtio/v1.2/virtio-v1.2.html)
§2.7, §4.2 and §5.4; [QEMU entropy-backend options](https://www.qemu.org/docs/master/system/invocation.html).
The boot CPU claims the first modern VirtIO MMIO device with entropy ID 4 and
one queue, negotiating only VERSION_1. Firmware/device control is in the VM
operator's trust boundary. On the tested board the explicit trusted backend is
QEMU `rng-random,filename=/dev/urandom` (Linux host randomness); the guest
does not itself prove the host's randomness or defend against a malicious VMM.

The driver publishes one device-writable descriptor, inspects the used ID and
actual count (valid short completions may advance), and accumulates only bytes
reported as written. The whole request shares a bounded counter/poll budget.
A timeout, invalid completion or device failure returns no partial output and
prevents DMA storage reuse for this boot. No insecure fallback PRNG, time seed,
zero padding, or stale memory. Kernel callers use `fill_exact(&mut [u8])` with a
256-byte maximum; temporary copies are wiped and no random bytes are logged.
This is a direct device entropy seam, not a seeded or certified guest DRBG.

BSD 500 `getentropy`: length zero succeeds, unreadable or unwritable output
mapping returns EFAULT, >256 returns EIO, absent modern device returns ENODEV,
invalid or exhausted device returns EIO. Validate the whole writable mapping
before starting device work; copy to the user only after exact-length success.
Ordinary guest and child code may request entropy, but no stock data or SDK is
needed.

Build the original user fixture with the usual toolchain, from kernel directory:

```sh
mkdir -p target
python3 tests/make_rng_fixture.py target/rng-fixture
KITSUNE_PAYLOAD_DIR="$PWD/target/rng-fixture/rootfs" KITSUNE_PAYLOAD_MAIN=/bin/rng-guest \
  cargo build --release --locked --offline
ELF=target/aarch64-unknown-none/release/kitsune-kernel
for cpu in max,pauth-impdef=on cortex-a72; do
  for mode in good absent throttle short; do
    python3 tests/check_virtio_rng.py --qemu "$(command -v qemu-system-aarch64)" \
      --elf "$ELF" --cpu "$cpu" --mode "$mode" --log "target/rng-$cpu-$mode.log"
  done
done
```

No network device is present during RNG tests. The positive checks guard bytes
and repeated sequences without exposing them. Absent and throttled-backend
controls require untouched buffers, and the short-completion profile checks
continued exact fills. These are integration/ownership tests, not a statistical
certification of randomness.
