# Firmware

Kin nodes for microcontroller boards. Each board is its own crate with its own `[workspace]`, because each
needs a different target and HAL, so `cargo` commands run from the board's folder.

| Folder | Board | Target | Links |
|---|---|---|---|
| `rp2040/` | RP2040 (Raspberry Pi Pico layout) | `thumbv6m-none-eabi` | USB, two UARTs; relays between them |
| `heltec-v3/` | Heltec WiFi LoRa 32 V3 (ESP32-S3 + SX1262) | `xtensa-esp32s3-none-elf` (`esp` toolchain) | USB serial, LoRa, Wi-Fi, Bluetooth LE |
| `esp32c6/` | Seeed XIAO ESP32-C6 | `riscv32imac-unknown-none-elf` | USB-Serial-JTAG, Wi-Fi; relays between them |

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
| `kin-<ver>-heltec-v3.bin` | First flash (bootloader, partitions, recovery, slot A): `espflash write-bin --chip esp32s3 0x0 <file>` |
| `kin-<ver>-heltec-v3-app.bin` | Update without touching identity or config: `kin fw push <addr> <file>` (OTA) or `espflash write-bin --chip esp32s3 0x200000 <file>` |
| `kin-<ver>-esp32c6.bin` | `espflash write-bin --chip esp32c6 0x0 <file>` |

`scripts/build-firmware.sh <board> <out-dir> [prefix]` builds the same images from source.

## Setup

```sh
rustup target add thumbv6m-none-eabi riscv32imac-unknown-none-elf
cargo install elf2uf2-rs --locked         # RP2040
cargo install espup espflash --locked     # ESP32
espup install --targets esp32s3,esp32c6   # the esp toolchain for the ESP32-S3
```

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
| `node/` | The Kin node, the `kin.fw` service and the OLED status screen; also used as the recovery image |
| `common/` | Flash layout, boot state, image parser, OLED font; shared by both |
| `sx1262/` | SX1262 LoRa driver (`no_std`) |
| `loratest/` | Radio test program: `LORA_ROLE=tx\|rx\|cad cargo build` |
| `pqbench/` | Times post-quantum record checks and announce-chain steps on the board |

The board's USB is a CP2102 USB-UART; its DTR and RTS lines reset the chip into the ROM loader, so flashing
needs no button.

```sh
. ~/export-esp.sh
./flash.sh /dev/serial/by-path/<port>        # bootloader, partition table, node as recovery and slot A
./flash.sh /dev/serial/by-path/<port> app    # only the node into slot A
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

Not yet supported on this board: updates over the network, Bluetooth LE and 802.15.4.
