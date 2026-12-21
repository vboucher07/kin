# Porting Kin's bootloader and updater

Kin's portable boot-state logic lives in `firmware/kinboot-core`. Each board supplies the flash layout,
flash driver, image reader, and architecture jump. The updater is a separate image in the recovery slot;
normal application firmware does not need to run Kin to request it.

## Port contract

1. **Choose and test a flash layout.** Implement `kinboot_core::Layout` with two state-sector offsets,
   the sector size, three slot regions (A, B, recovery), and flash capacity. Keep state sectors and slots
   aligned to the flash erase and image-mapping requirements. Reserve identity and configuration areas
   outside the slots.
2. **Implement `kinboot_core::Flash`.** `read` must return exactly the requested bytes. `erase` and
   `write` must honor the driver's erase and program granularities; report those through `erase_size` and
   `write_size`. Keep board-specific error types local to the adapter.
3. **Validate an image before jumping.** Parse the board's image format, reject malformed or out-of-range
   segments, check the signed manifest in the updater, and verify the stored image hash in the bootloader.
   Do not let an image overwrite the bootloader, state, identity, config, or another slot.
4. **Implement the architecture transfer.** Use `kinboot_core::Jump` only after the image has been fully
   validated and its RAM segments loaded or flash segments mapped. Set the stack and machine state the
   architecture requires, and disable interrupts or peripherals that must not cross the jump.
5. **Use the boot-state API.** Read `BootState` at startup, mark trial attempts before jumping, and let the
   app confirm itself only after it is healthy. The app can call `write_mark(..., RecoveryRequest)` before
   rebooting to enter the updater once. Power cuts while replacing a state record must leave the older
   record usable.
6. **Build an updater for the links the product supports.** Select only link features available on that
   board. Keep the shared `kin.fw` service, signed manifest, owner check, app/recovery/config targets, and
   discovery format so the existing `kin fw` commands continue to work.

## First flash and release artifacts

The first flash writes the bootloader, partition table, an updater image in recovery, and an application
in slot A. Keep the identity and configuration outside the overwritten regions. Produce a bootloader and
updater image for each supported board, check both against their reserved flash regions, and publish those
images with the board target and enabled links in their filenames.

For Heltec V3, run `. ~/export-esp.sh` and `firmware/heltec-v3/flash.sh <port>`. `build-updater.sh` accepts
comma-separated Cargo features: `link-uart`, `link-lora`, `link-wifi`, and `link-ble`; UART is required.
The current all-link image is 1,030,448 bytes in a 2,031,616-byte recovery slot. A UART-only image is
489,088 bytes. The boot-state decoder and update record power-cut tests are in `kinboot-core`.

## Board status

| Board | Bootloader and updater status | On-board validation |
|---|---|---|
| ESP32-S3, Heltec V3 | `kinboot-core` port and selectable-link updater | kinboot booted the node; final updater bytes were written to recovery and the first 64 KiB read back. The host could not reach the board's Wi-Fi address to request a recovery boot. |
| ESP32-C6, Seeed XIAO | Existing USB-Serial-JTAG and Wi-Fi node only; no Kin bootloader or updater yet | Board identified as ESP32-C6 rev 0.2 with 4 MiB flash. |
| RP2040 | Existing Kin node; no Kin bootloader or updater yet | No board available in this session. |
| RP2350 | Existing Kin node; no Kin bootloader or updater yet | No board available in this session. |
| nRF52840 | Existing Kin node; no Kin bootloader or updater yet | No board available in this session. |

A port is complete only after exercising A/B install, trial rollback, updater recovery when app slots are bad,
and each supported update link on that board. Do not mark those hardware checks complete from a cross-build.
