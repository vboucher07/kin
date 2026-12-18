/* rtboot memory map. The ROM loads these segments into SRAM and calls `call_start_cpu0`.
 *
 * Everything sits at the top of internal SRAM, where the app's loaded segments never go (esp-hal
 * apps load IRAM below 0x403C2000 and DRAM below 0x3FCDB700; the region is free for the app's heap
 * once it runs). Same window ESP-IDF's own second-stage bootloader uses on the ESP32-S3:
 *   IRAM 0x403C8700..0x403D2700  (= DRAM view 0x3FCD8700..0x3FCE2700): code + literals
 *   DRAM 0x3FCE2700..0x3FCE7700: rodata, data, bss
 *   0x3FCE7700..0x3FCE9700: the ROM's stack, which rtboot keeps using
 * image.rs checks every RAM segment of an app against 0x3FCD8700..0x3FCE9710 before loading it.
 */
MEMORY
{
  iram : ORIGIN = 0x403C8700, LENGTH = 0xA000
  dram : ORIGIN = 0x3FCE2700, LENGTH = 0x5000
}

ENTRY(call_start_cpu0)

SECTIONS
{
  .text : ALIGN(4)
  {
    KEEP(*(.entry.literal .entry))
    *(.literal .text .literal.* .text.*)
    . = ALIGN(4);
  } > iram

  .rodata : ALIGN(4)
  {
    *(.rodata .rodata.*)
    . = ALIGN(4);
  } > dram

  .data : ALIGN(4)
  {
    *(.data .data.*)
    . = ALIGN(4);
  } > dram

  .bss (NOLOAD) : ALIGN(4)
  {
    _bss_start = .;
    *(.bss .bss.* COMMON)
    . = ALIGN(4);
    _bss_end = .;
  } > dram

  /DISCARD/ : { *(.eh_frame .eh_frame.* .xt.prop .xt.prop.* .xt.lit .xt.lit.*) }
}

/* ESP32-S3 ROM functions (addresses from ESP-IDF's esp32s3.rom.ld, as shipped in esp-rom-sys). */
PROVIDE(ets_printf = 0x400005d0);
PROVIDE(ets_delay_us = 0x40000600);
PROVIDE(rtc_get_reset_reason = 0x4000057c);
PROVIDE(software_reset = 0x400006d8);
PROVIDE(esp_rom_spiflash_write = 0x40000a14);
PROVIDE(esp_rom_spiflash_read = 0x40000a20);
PROVIDE(esp_rom_spiflash_unlock = 0x40000a2c);
PROVIDE(Cache_Invalidate_ICache_All = 0x400016d4);
PROVIDE(Cache_Invalidate_DCache_All = 0x400016e0);
PROVIDE(Cache_Disable_ICache = 0x4000186c);
PROVIDE(Cache_Enable_ICache = 0x40001878);
PROVIDE(Cache_Disable_DCache = 0x40001884);
PROVIDE(Cache_Enable_DCache = 0x40001890);
PROVIDE(Cache_MMU_Init = 0x40001998);
PROVIDE(Cache_Ibus_MMU_Set = 0x400019a4);
PROVIDE(Cache_Dbus_MMU_Set = 0x400019b0);
