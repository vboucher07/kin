# Microcontroller footprint probe

Measures how much flash and RAM `kin-net` takes on a microcontroller.

The probe is a bare-metal image (`#![no_std] #![no_main]`, in its own Cargo workspace) whose `_start` calls
every public `Node` entry point, so the linker cannot drop any part of the core. It uses a microcontroller
configuration: `Node<InlineFactory<512, 2, 8, 8>, _, 1, 2, 1, 4>`, that is 2 sessions, 2 streams with 512-byte
buffers, 8 packets in flight, 8 receive ranges, a 64-packet replay window, 1 destination and 4 cached
announces. It is built with `--profile min-size` (opt-level `z`, LTO, `panic = "abort"`) and linked by
`rust-lld` with `link.ld`.

## Running

```sh
tools/footprint/measure.sh                                 # thumbv6m-none-eabi and thumbv7em-none-eabihf
TARGETS=thumbv6m-none-eabi tools/footprint/measure.sh      # one target
FEATURES=relay tools/footprint/measure.sh                  # a relay: `relay` feature, relaying on
```

The script prints the sizes of `.text`, `.rodata`, `.data` and `.bss` in bytes, and the size of the `Node`
static (`NODE`, whose `size_of` is also exported as `NODE_SIZE`). Flash is `.text` + `.rodata` + `.data`.
`.bss` also contains the probe's 1.4 KB input buffer.

The features `m1`, `m2` and `m3` leave out calls that were added to the API later, for measuring old commits.

`syms.py <elf>` lists every function and object symbol by size, largest first. To see where a size change
went, diff the lists of two builds after removing the crate hashes (`Cs…_` in v0 mangling).

## Current size

Endpoint build (no `relay`), Cortex-M0+ (`thumbv6m-none-eabi`), without the `pq` feature: 119 420 bytes of
flash and 25 552 bytes for the `Node` (1.0.0). The target for an endpoint is 128 KiB of flash and 32 KiB of RAM,
including the stack and the application.

A relay needs more RAM for its label table (64 labels without `alloc`) and its packet queue, and does not fit
in 32 KiB with a stack and an application. Use a part with 64 KiB of RAM or more (RP2040, ESP32, larger STM32)
for a relay.
