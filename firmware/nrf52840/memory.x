/* RAK4631 (nRF52840) with the stock Adafruit nRF52 UF2 bootloader (S140 v6.1.1 layout):
 *   0x00000000..0x00001000  MBR
 *   0x00001000..0x00026000  unused SoftDevice region (preserved so the UF2 bootloader works)
 *   0x00026000..0x000F4000  application (824 KiB)
 *   0x000F4000..0x00100000  Adafruit UF2 bootloader + settings
 *
 * The application uses nrf-sdc directly (the legacy S140 SoftDevice is not started), so all
 * 256 KiB of SRAM is available from 0x20000000.
 */
MEMORY {
    FLASH : ORIGIN = 0x00026000, LENGTH = 0x000CE000
    RAM   : ORIGIN = 0x20000000, LENGTH = 256K
}
