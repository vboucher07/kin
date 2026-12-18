/* RP2040: second-stage bootloader in the first 256 bytes of flash. 2 MiB is the smallest flash
   these boards ship with; a bigger chip works with this layout too. */
MEMORY {
    BOOT2 : ORIGIN = 0x10000000, LENGTH = 0x100
    FLASH : ORIGIN = 0x10000100, LENGTH = 2048K - 0x100
    RAM   : ORIGIN = 0x20000000, LENGTH = 256K
}
