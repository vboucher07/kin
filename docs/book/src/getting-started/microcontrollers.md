# Microcontrollers and LoRa

`kin-net` is `no_std`, has no `unsafe` code, and does not need an allocator. Boards run the same protocol as
PCs and can relay between their own links (USB, UART, Wi-Fi, Bluetooth LE, LoRa) and a PC's.

## Size

For a Cortex-M0+ (`thumbv6m-none-eabi`), the endpoint build (no relaying) with crypto, wire format, handshake,
streams and path repair is about 117 KiB of flash and 25 KiB of RAM for the node. Without the `pq` feature,
handshakes use the classical suites. A 1-byte sensor reading sent end-to-end encrypted takes 22 bytes on the
wire: 21 bytes of header, frame and authentication tag, plus the byte itself.

On boards, the node is built in place in a zero-initialized static (`NodeSlot`) so it lives in `.bss` and is
not copied from flash at boot.

## Boards

Each board has its own Cargo workspace under `firmware/`, because each needs its own target, HAL and linker
setup.

| Board | Target | Links | Notes |
|---|---|---|---|
| RP2040 (`firmware/rp2040/`) | `thumbv6m-none-eabi`, stable Rust | USB CDC, two UARTs at 921 600 baud | Relays between USB and the UARTs; tested as a three-board chain. |
| Heltec WiFi LoRa 32 V3 (`firmware/heltec-v3/`) | `xtensa-esp32s3-none-elf`, `esp` toolchain | USB serial, SX1262 LoRa, Wi-Fi (UDP), BLE L2CAP | OLED status screen, battery reading, `kinboot` bootloader with A/B slots, signed OTA updates. |
| Seeed XIAO ESP32-C6 (`firmware/esp32c6/`) | `riscv32imac-unknown-none-elf`, stable Rust | USB-Serial-JTAG, Wi-Fi (UDP) | Relays between USB and Wi-Fi. No OTA or BLE yet. |
| RP2350, Raspberry Pi Pico 2 (`firmware/rp2350/`) | `thumbv8m.main-none-eabihf`, stable Rust | USB CDC, two UARTs | Relays between USB and the UARTs. Built in CI; not yet tested on a board. |
| nRF52840, RAK4631 WisBlock (`firmware/nrf52840/`) | `thumbv7em-none-eabihf`, stable Rust | USB CDC, SX1262 LoRa, BLE | Relays between its links. Built in CI; not yet tested on a board. |

## Host setup

```sh
rustup target add thumbv6m-none-eabi thumbv7em-none-eabihf thumbv8m.main-none-eabihf
cargo install elf2uf2-rs --locked         # RP2040 (RP2350 and nRF52840 use scripts/elf2uf2.py)
cargo install espup espflash --locked     # ESP32
espup install --targets esp32s3,esp32c6
```

Serial ports need the `dialout` group (Debian, Ubuntu) or `uucp` (Arch). In config files, refer to boards by
`/dev/serial/by-id/...` or `/dev/serial/by-path/...`; `/dev/ttyUSB0` and `/dev/ttyACM0` can change between
boots.

## Heltec WiFi LoRa 32 V3

Attach an antenna for the right band (868 or 915 MHz) before the radio transmits; transmitting without one can
damage the SX1262.

### Flashing

```sh
. ~/export-esp.sh
cd firmware/heltec-v3
./flash.sh /dev/serial/by-path/<port>
```

This writes `kinboot`, the partition table, the updater into the recovery slot, and node firmware into slot A. The board's
identity is never overwritten, so its address stays the same across reflashes.

### Connecting to a PC

Over USB:

```text
iface lora1 serial device=/dev/serial/by-path/<port> baud=921600 mtu=512
```

Over Bluetooth LE (Linux):

```text
iface bt-lora1 ble addr=02:00:00:00:00:01
```

A board given Wi-Fi credentials with `kin fw config` joins the network and is found by LAN discovery, with no
config entry needed on the PC.

Each board hosts a `kin.node` destination (ping and messages) and a `kin.fw` destination (management):

```sh
kin ping <node-address>
kin fw info <fw-address>
kin fw screen <fw-address>      # prints the OLED contents
```

### Firmware updates

`kin fw sign` signs a `.knfw` image with Ed25519 and LMS/HSS. LMS keys are one-time keys; the key state is
advanced and synced to disk before each signature, so a crash cannot cause a key to be reused. On the ESP32-S3,
checking a signature takes 113 ms (92 ms Ed25519, about 21 ms LMS).

`kin fw push <fw-address> <image>` sends the image over any enabled link the board has, writes it to the
inactive slot, and reboots into it on trial. If the new image does not confirm itself within 3 boots,
`kinboot` goes back to the previous slot, or to the recovery image.

The recovery slot contains the dedicated updater image. It advertises only `kin.fw`, accepts the same
owner-signed app, recovery, and config updates, and can be requested with `kin fw recovery <fw-address>`.
On the Heltec V3, build it with `firmware/heltec-v3/build-updater.sh [link-features]`; available features
are `link-uart`, `link-lora`, `link-wifi`, and `link-ble` (`link-uart` is required). The all-link image
is about 1.03 MB of the recovery slot's 1.94 MiB budget; a UART-only image is 489 KB. The board's app can enter the updater without
running Kin by writing a one-shot recovery request through the `kinboot-core` boot-state API and rebooting.

## LoRa and other slow links

- Set `rate=` to the rate the link really delivers, counting half-duplex turnaround and acknowledgments.
  Timers and relay shares are derived from it.
- Set `mtu=255` for LoRa.
- On lossy links, `arq=on` makes each hop resend its own lost frames, so loss does not add up over several hops.
