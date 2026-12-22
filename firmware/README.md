# Firmware

Kin nodes for microcontroller boards. Each board is its own crate with its own `[workspace]`, because each
needs a different target and HAL, so `cargo` commands run from the board's folder.

| Folder | Board | Target | Links |
|---|---|---|---|
| `rp2040/` | RP2040 (Raspberry Pi Pico layout) | `thumbv6m-none-eabi` | USB, two UARTs; relays between them |
| `rp2350/` | RP2350 (Raspberry Pi Pico 2) | `thumbv8m.main-none-eabihf` | USB, two UARTs; relays between them |
| `nrf52840/` | nRF52840 (RAKwireless RAK4631 WisBlock) | `thumbv7em-none-eabihf` | USB, LoRa (SX1262), Bluetooth LE; relays between them |
| `heltec-v3/` | Heltec WiFi LoRa 32 V3 (ESP32-S3 + SX1262) | `xtensa-esp32s3-none-elf` (`esp` toolchain) | USB serial, LoRa, Wi-Fi, Bluetooth LE |
| `esp32c6/` | Seeed XIAO ESP32-C6 | `riscv32imac-unknown-none-elf` | USB-Serial-JTAG, Wi-Fi; relays between them |

`kinboot-core/` is the portable `no_std` boot-state engine used by board bootloaders. A board supplies its flash
adapter, layout and architecture-specific jump; the Heltec V3 uses it for its A/B slots, trial boots and rollback.

Each board hosts two destinations: `kin.node` (ping and messages) and `kin.fw` (status, screen, configuration,
updates; see `kin fw`). A board creates its identity on first boot and keeps it across reflashes.

The node is built in place in a static (`NodeSlot`) that must be in `.bss`, not copied from flash. Check
after a build: `llvm-nm -S -C <elf> | grep NODE` must show type `b`, not `d` (for the ESP32-S3, use the esp
toolchain's `xtensa-esp32s3-elf-nm`). A `d` means some field of an empty `Node` is not all zero, usually an
`Option` whose `None` is stored in a niche; use `ZeroOpt` for it.

## Prebuilt images

Each GitHub release attaches ready-to-flash images and `.sha256` checksums for every board above:

| File | Flash |
|---|---|
| `kin-<ver>-rp2040.uf2` | Hold BOOTSEL while plugging in, then copy to the `RPI-RP2` drive |
| `kin-<ver>-rp2350.uf2` | Hold BOOTSEL while plugging in, then copy to the `RP2350` drive |
| `kin-<ver>-nrf52840.uf2` | Double-tap RST to mount the `RAK4631` UF2 drive, then copy the `.uf2` file to it |
| `kin-<ver>-heltec-v3.bin` | First flash (bootloader, partitions, recovery, slot A): `espflash write-bin --chip esp32s3 0x0 <file>` |
| `kin-<ver>-heltec-v3-app.bin` | Update without touching identity or config: `kin fw push <addr> <file>` (OTA) or `espflash write-bin --chip esp32s3 0x200000 <file>` |
| `kin-<ver>-esp32c6.bin` | `espflash write-bin --chip esp32c6 0x0 <file>` |

`scripts/build-firmware.sh <board> <out-dir> [prefix]` builds the same images from source. For Heltec it
also emits separate app and updater binaries alongside the full flash image.

## Setup

```sh
rustup target add thumbv6m-none-eabi thumbv7em-none-eabihf thumbv8m.main-none-eabihf riscv32imac-unknown-none-elf
cargo install elf2uf2-rs --locked         # RP2040 (RP2350 & nRF52840 use scripts/elf2uf2.py)
cargo install espup espflash --locked     # ESP32
espup install --targets esp32s3,esp32c6   # the esp toolchain for the ESP32-S3
```

Building `firmware/nrf52840/` also requires `clang` and `libclang-dev` (for `nrf-mpsl-sys` / `nrf-sdc-sys` bindgen).

Before building for the ESP32-S3, load the toolchain's environment: `. ~/export-esp.sh`.

Serial ports need the `dialout` group (Debian, Ubuntu) or `uucp` (Arch). Refer to boards by
`/dev/serial/by-id/...` or `/dev/serial/by-path/...` in config files; `ttyUSBn` and `ttyACMn` numbers change
when boards are plugged in again.

## RP2040

```sh
firmware/rp2040/flash.sh 3     # build, then flash every attached board (here, expect 3)
```

Boards already running this firmware are rebooted into the bootloader through their log port. A board with
other firmware must be in BOOTSEL mode: hold BOOTSEL while plugging it in.

The board shows up as two USB serial ports: interface 0 is the Kin link and interface 2 is a log. On the PC:

```text
iface pico serial device=/dev/serial/by-id/usb-kin_..._<flash id>-if00 baud=4000000 mtu=512
```

The baud rate of a USB port only sets the PC's pacing; use 4000000, or the PC limits the link to
baud × 0.8. The USB serial number is the board's flash ID, so each board has its own by-id names.

UARTs run at 921 600 baud:

| Link | TX | RX | GND |
|---|---|---|---|
| UART0 | GP0 (pin 1) | GP1 (pin 2) | pin 3 |
| UART1 | GP4 (pin 6) | GP5 (pin 7) | pin 8 |

Connect two boards TX to RX, RX to TX, GND to GND. A chain of three boards relays at about 80 kB/s end to end.

The log port prints a status line every 5 seconds: uptime, packets relayed, bytes and bad frames per link,
UART errors, and the peak stack use. If the previous boot ended in a panic, a hard fault or the watchdog, it
says so with the location. If `bad frames usb` grows during transfers, the PC is sending packets over 512
bytes: add `mtu=512` to its interface.

If a board does not enumerate, try another cable (many are charge-only) and watch `dmesg -w` while plugging
in. On clones with a different flash chip, add `"boot2-generic-03h"` to the `embassy-rp` features.

## Heltec WiFi LoRa 32 V3

Attach an antenna before the radio transmits.

| Crate | Contents |
|---|---|
| `kinboot/` | Second-stage bootloader: A and B slots, a recovery image, trial boots and rollback |
| `node/` | The node and updater Cargo targets. The updater advertises `kin.fw` only and does not relay traffic. |
| `common/` | Flash layout, boot state, image parser, OLED font; shared by both targets |
| `sx1262/` | SX1262 LoRa driver (`no_std`) |
| `loratest/` | Radio test program: `LORA_ROLE=tx\|rx\|cad cargo build` |
| `pqbench/` | Times post-quantum record checks and announce-chain steps on the board |

The board's USB is a CP2102 USB-UART; its DTR and RTS lines reset the chip into the ROM loader, so flashing
needs no button.

The recovery image has a dedicated Cargo target, `updater`, which serves signed updates at `kin.fw` and
does not announce `kin.node` or relay traffic. Build it with `./build-updater.sh`; pass a comma-separated
subset of `link-uart`, `link-lora`, `link-wifi`, and `link-ble` to select links (UART is required). The
default all-link image is 1,030,448 bytes, 50.7% of the recovery slot's 2,031,616-byte budget. A UART-only
image is 489,088 bytes (24.1%).

```sh
. ~/export-esp.sh
./flash.sh /dev/serial/by-path/<port>        # bootloader, partition table, updater in recovery, node in slot A
./flash.sh /dev/serial/by-path/<port> app    # only the node into slot A
./build-updater.sh link-uart,link-wifi       # optional smaller updater variant
./flash.sh /dev/serial/by-path/<port> recovery
kin fw push <kin.fw address> target/node.bin   # an update over any link, signed
```

Pass the board's serial device, preferably by its `/dev/serial/by-path/` or `/dev/serial/by-id/` name.

On the PC, use one of:

```text
iface lora1 serial device=/dev/serial/by-path/<port> baud=921600 mtu=512
iface bt-lora1 ble addr=02:00:00:00:00:01
```

or nothing at all over Wi-Fi: once the board has Wi-Fi credentials (`kin fw config`), LAN discovery finds
it. `kin fw info` shows the board's Bluetooth address.

**Screen.** 21 × 8 characters. The top line shows the name, battery, running slot and uptime, or the trial and
rollback state. Then one line per link (USB, Wi-Fi, BLE, LoRa) with signal bars and a field that cycles through
status, signal strength, settings and traffic. The last three lines show events: pings, messages, sessions and
updates. `kin fw screen <kin.fw address>` prints the screen in a terminal.

**Battery.** Read every 10 seconds through the board's divider on GPIO1 (enabled by GPIO37 on V3.1 and later
boards) and shown as a charge percentage. On USB without a battery the charger holds about 4.2 V, which reads
as 100 %.

**Memory.** The board has no PSRAM. The node takes about 71 KiB in a static; the radio drivers' heap uses the
64 KiB the bootloader used plus half of the data cache; the main stack gets the rest, about 115 KiB.
`kin fw info` shows how much stack was never touched; keep it above about 10 KiB.

Log lines from the board travel on the same serial link as `\0text\0` frames, which the PC ignores. To read the
bootloader's log, open the port at 115 200 baud right after a reset.

Updates go to the board's `kin.fw` address; a push to `kin.node` is refused.

## Seeed XIAO ESP32-C6

Stable Rust; no esp toolchain needed. The chip's own USB (USB-Serial-JTAG, `/dev/ttyACM*`) is both the flashing
port and the Kin link.

```sh
./flash.sh /dev/serial/by-id/<port>                   # ESP-IDF bootloader, partitions, the node
kin fw config c6.cfg name=sensor-1 wifi-ssid=... wifi-password=...
./flash.sh /dev/serial/by-id/<port> config c6.cfg     # read at the next boot
```

On the PC:

```text
iface c6a serial device=/dev/serial/by-id/usb-Espressif_..._<MAC>-if00 baud=4000000 mtu=512
```

or nothing over Wi-Fi. The port disappears on every flash or reset, and the daemon does not reopen it; restart
the daemon.

The XIAO has an RF switch: the firmware sets GPIO3 low (switch on) and GPIO14 low (built-in antenna). Without
this, Wi-Fi fails to join with `AuthenticationExpired`.

The node also runs a graph node (`kin.graph`, [graph.md §15](../docs/spec/graph.md#15-microcontrollers)):
the chip's temperature as topic `board/temperature` (`board.Temperature`, latest only, 20 a second, sampled
only while someone subscribes) and the `kin/time` service, the board's clock. It prints its `kin.graph`
address at start. With the `iface` line above:

```sh
kin graph                                             # the board's topic and service
kin topic echo <kin.graph address>/board/temperature
cargo run --release -p kin-std --example graph_latency -- --config kin.conf \
    --node <kin.graph address> --topic board/temperature    # age of each value on arrival
```

Not yet supported on this board: updates over the network, Bluetooth LE and 802.15.4.

## RP2350 (Raspberry Pi Pico 2)

Same USB + dual-UART relay layout as RP2040, using the RP2350's Cortex-M33 (`thumbv8m.main-none-eabihf`),
hardware TRNG, OTP chip ID, and 520 KiB SRAM (8 concurrent sessions, 4 streams × 2 KiB buffers, 16 heard
announces).

```sh
firmware/rp2350/flash.sh 1     # build, package UF2, and flash attached Pico 2 boards
```

First flash requires holding BOOTSEL while plugging in (mounts `RP2350`); subsequent flashes reboot into
BOOTSEL automatically via a 1200-baud touch on the log port.

On the PC:

```text
iface pico2 serial device=/dev/serial/by-id/usb-kin_..._<otp id>-if00 baud=4000000 mtu=512
```

UART pins match Pico / Pico 2: UART0 on GP0/GP1 (pins 1/2), UART1 on GP4/GP5 (pins 6/7), 921 600 baud.

### Hardware checklist (RP2350)

- [ ] Flash `kin-rp2350.uf2` via BOOTSEL (`RP2350` drive) and confirm USB enumerates two CDC ports (`if00` link, `if02` log).
- [ ] Read the 5 s status line on `if02` and verify stack headroom stays above 16 KiB and `NODE` is in `.bss`.
- [ ] Run `kin ping` and `kin msg` to the board's `kin.node` address over USB (`mtu=512`).
- [ ] Wire UART0/UART1 to a second board and verify multi-hop relay traffic and announces.
- [ ] Re-flash via `firmware/rp2350/flash.sh` without touching BOOTSEL (1200-baud reboot).
- [ ] Trigger watchdog recovery and confirm the reset reason appears on the next status line.

## nRF52840 (RAKwireless RAK4631 WisBlock)

Attach a 915 MHz antenna before transmitting on LoRa.

Targets the RAK4631's stock Adafruit nRF52 UF2 bootloader (`FLASH ORIGIN = 0x00026000`, SoftDevice S140
v6.1.1 flash layout) while running `nrf-sdc` + `trouble-host` directly without enabling the legacy S140 blob.
Relays across three interfaces:

- **USB CDC** (interface 0): port 0 (`if00`) is the Kin serial link (`mtu=512`), port 1 (`if02`) is the text
  log. Opening `if02` at 1200 baud writes `0x57` to `POWER.GPREGRET` and reboots into the Adafruit UF2 bootloader.
- **LoRa SX1262** (interface 1): internal `SPI3` (`NSS=P1.10`, `SCK=P1.11`, `MOSI=P1.12`, `MISO=P1.13`,
  `NRESET=P1.06`, `BUSY=P1.14`, `DIO1=P1.15`, `RF_SW=P1.05`), 915 MHz SF7 / 500 kHz, 4-byte link header
  compatible over the air with `firmware/heltec-v3`.
- **Bluetooth LE** (interface 2): advertises as `kin rak4631`, L2CAP CoC on PSM `0x0081` (MTU 500, DLE 251,
  2M PHY), compatible with `kin-std`'s `ble` interface.

```sh
firmware/nrf52840/flash.sh     # build, package UF2, and copy to the RAK4631 drive
```

Double-tap the reset button to enter the UF2 bootloader on the first flash (mounts `RAK4631`).

On the PC:

```text
iface rak4631 serial device=/dev/serial/by-id/usb-kin_..._<ficr id>-if00 baud=4000000 mtu=512
iface bt-rak4631 ble addr=<board BLE address>
```

### Hardware checklist (nRF52840 / RAK4631)

- [ ] Flash `kin-nrf52840.uf2` via the `RAK4631` UF2 drive and verify USB enumerates two CDC ports (`if00` link, `if02` log).
- [ ] Confirm the log line reports `lora=ok ble=ok` and prints the `kin.node` address every 5 s.
- [ ] Run `kin ping` and `kin msg` over USB (`mtu=512`).
- [ ] Connect over BLE L2CAP (`kin rak4631`, PSM `0x0081`) from a Linux host and run `kin ping` / stream transfer.
- [ ] Exchange announces and `kin ping` over LoRa with a second RAK4631 or a Heltec V3 (915 MHz SF7 / 500 kHz).
- [ ] Relay a session between USB/BLE and LoRa through the RAK4631.
- [ ] Re-flash via `firmware/nrf52840/flash.sh` (1200-baud touch to Adafruit UF2 bootloader).

## Mail pickup on the RP reference nodes

Set `KIN_MAILBOX` to the home daemon's 32-digit hex `kin.mailbox` address
at build time in `rp2040/` or `rp2350/`. For example, with that address in
`$MAILBOX`, run `KIN_MAILBOX="$MAILBOX" cargo build --release --locked`.
Omit the variable to disable pickup. The home must allow a classical session
with this device. Use the board's printed recipient public key and `kin.node`
address as the inbox for the [deposit grant](../docs/book/src/reference/cli.md#offline-mailbox).

The node checks on boot, requests a route if necessary, retries after failures
and sets a wake timer for one hour after draining the queue. These boards
use the normal event-loop timer. They do not enter a new deep-sleep mode.
Without a real-time clock the device trusts the home to expire messages.
The demo queues verified values as hex on the USB console with the sender
and digest. It acknowledges after queueing, so the host must keep up.
It discards unauthentic boxes and logs their digest.

Use test data on these development boards. The console displays plaintext,
and development identities derived from board IDs are unsuitable for secrets.
A product should provision a private identity and replace `accept_mail` with
a durable, sender-authorized consumer that deduplicates by digest.

Bench check with a connected board

- [ ] Deposit a message while powered off, boot and check sender, digest and value.
- [ ] Restart after pickup and verify that the home queue is empty.
- [ ] Leave the node running and check the next hourly wake.
