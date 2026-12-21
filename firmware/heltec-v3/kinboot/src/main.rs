//! kinboot: the Heltec V3's second-stage bootloader.
//!
//! The ESP32-S3 ROM loads this image from flash offset 0 into SRAM and calls `call_start_cpu0`.
//! kinboot then:
//! 1. stops the ROM's flash-boot watchdogs (keeps the super watchdog fed),
//! 2. counts crashes from the reset reason and the RTC boot word,
//! 3. reads the boot state and picks a slot (`hv3_common::state::choose`): the active image, a trial
//!    boot of a new one, a rollback, or the recovery image,
//! 4. shows what it does on the OLED (except on wake from deep sleep, which must stay fast),
//! 5. checks a new image's BLAKE2s hash, loads its RAM segments, maps its flash segments through the
//!    MMU, arms the RTC watchdog (so an image that hangs before `esp_hal::init` still resets) and jumps.
//!
//! The ROM's serial download mode is never touched, so a board can always be reflashed over USB
//! (the CP2102's DTR/RTS auto-reset, no button) whatever is in flash.
#![no_std]
#![no_main]

use core::ptr::{read_volatile, write_volatile};

use esp32s3 as pac;
use hv3_common::display::{self, Frame, Line, Num};
use hv3_common::image::{self, Image, Kind};
use hv3_common::layout::{self, Slot};
use hv3_common::rtc::{self, BootWord};
use hv3_common::state::{self, Choice, Inputs, Why};
use kin_crypto::blake2s::Blake2s;
use kinboot_core::{BootState, Flash as CoreFlash, Jump};

const VERSION: &str = "kinboot 1";

unsafe extern "C" {
    fn ets_printf(fmt: *const u8, ...) -> i32;
    fn ets_delay_us(us: u32);
    fn rtc_get_reset_reason(cpu: u32) -> u32;
    fn software_reset();
    fn esp_rom_spiflash_read(src: u32, dst: *mut u32, len: u32) -> i32;
    fn esp_rom_spiflash_write(dst: u32, src: *const u32, len: u32) -> i32;
    fn esp_rom_spiflash_erase_sector(sector: u32) -> i32;
    fn esp_rom_spiflash_unlock() -> i32;
    fn Cache_Disable_ICache() -> u32;
    fn Cache_Enable_ICache(autoload: u32);
    fn Cache_Disable_DCache() -> u32;
    fn Cache_Enable_DCache(autoload: u32);
    fn Cache_Invalidate_ICache_All();
    fn Cache_Invalidate_DCache_All();
    fn Cache_MMU_Init();
    fn Cache_Ibus_MMU_Set(
        ext_ram: u32,
        vaddr: u32,
        paddr: u32,
        psize: u32,
        num: u32,
        fixed: u32,
    ) -> i32;
    fn Cache_Dbus_MMU_Set(
        ext_ram: u32,
        vaddr: u32,
        paddr: u32,
        psize: u32,
        num: u32,
        fixed: u32,
    ) -> i32;
    static mut _bss_start: u32;
    static mut _bss_end: u32;
}

/// kinboot's own SRAM (data-bus view), which an app's RAM segments must not overwrite: our IRAM
/// window (0x403C8700 → 0x3FCD8700) up to the top of the ROM stack.
const RESERVED: (u32, u32) = (0x3FCD_8700, 0x3FCE_9710);
const MMU_ACCESS_FLASH: u32 = 0;
/// RTC watchdog armed for the app: reset if `esp_hal::init` hasn't disabled it within ~10 s
/// (RC slow clock ≈ 136 kHz at reset).
const APP_START_WDT_TICKS: u32 = 136_000 * 10;

macro_rules! log {
    ($fmt:literal $(, $arg:expr)*) => {
        unsafe { ets_printf(concat!("kinboot: ", $fmt, "\n\0").as_ptr() $(, $arg)*) }
    };
}

// ---------------------------------------------------------------------------------------------
// Flash

/// 4 KiB bounce buffer: the ROM reads into word-aligned memory.
static mut BUF: [u32; 1024] = [0; 1024];

fn buf() -> &'static mut [u32; 1024] {
    // SAFETY: single-threaded bootloader, no interrupts; callers never hold two borrows.
    unsafe { &mut *core::ptr::addr_of_mut!(BUF) }
}

/// Reads `out.len()` bytes at flash address `addr` (4-byte aligned).
fn flash_read(mut addr: u32, out: &mut [u8]) -> bool {
    let b = buf();
    for chunk in out.chunks_mut(4096) {
        let n = (chunk.len() as u32 + 3) & !3;
        if unsafe { esp_rom_spiflash_read(addr, b.as_mut_ptr(), n) } != 0 {
            return false;
        }
        let bytes = unsafe { core::slice::from_raw_parts(b.as_ptr() as *const u8, chunk.len()) };
        chunk.copy_from_slice(bytes);
        addr += chunk.len() as u32;
    }
    true
}

static mut UNLOCKED: bool = false;

/// Programs one word (clears bits only, no erase).
fn flash_write_word(addr: u32, value: u32) -> bool {
    unsafe {
        if !read_volatile(core::ptr::addr_of!(UNLOCKED)) {
            esp_rom_spiflash_unlock();
            write_volatile(core::ptr::addr_of_mut!(UNLOCKED), true);
        }
        esp_rom_spiflash_write(addr, &value, 4) == 0
    }
}

/// The ROM's flash driver assumes a 2 MiB chip until told otherwise, and refuses reads past it.
/// `rom_spiflash_legacy_data` (0x3FCEFFE4) points at its chip descriptor: device ID, chip size, ….
fn set_flash_size() {
    // SAFETY: ROM data at a fixed address (ESP32-S3 ROM linker script); the descriptor is two
    // words at least.
    let old = unsafe {
        let chip = read_volatile(0x3FCE_FFE4 as *const *mut u32);
        let old = read_volatile(chip.add(1));
        write_volatile(chip.add(1), layout::FLASH_SIZE);
        old
    };
    log!(
        "flash %d KiB (ROM said %d)",
        layout::FLASH_SIZE / 1024,
        old / 1024
    );
}

struct RomFlash;

impl CoreFlash for RomFlash {
    type Error = ();

    fn read(&mut self, offset: u32, out: &mut [u8]) -> Result<(), Self::Error> {
        flash_read(offset, out).then_some(()).ok_or(())
    }

    fn erase(&mut self, offset: u32, len: u32) -> Result<(), Self::Error> {
        if !offset.is_multiple_of(layout::SECTOR) || !len.is_multiple_of(layout::SECTOR) {
            return Err(());
        }
        for sector in offset / layout::SECTOR..(offset + len) / layout::SECTOR {
            if unsafe { esp_rom_spiflash_erase_sector(sector) } != 0 {
                return Err(());
            }
        }
        Ok(())
    }

    fn write(&mut self, offset: u32, data: &[u8]) -> Result<(), Self::Error> {
        if !offset.is_multiple_of(4) || !data.len().is_multiple_of(4) {
            return Err(());
        }
        let (words, remainder) = data.as_chunks::<4>();
        if !remainder.is_empty() {
            return Err(());
        }
        for (index, word) in words.iter().enumerate() {
            let value = u32::from_le_bytes(*word);
            if !flash_write_word(offset + index as u32 * 4, value) {
                return Err(());
            }
        }
        Ok(())
    }

    fn erase_size(&self) -> u32 {
        layout::SECTOR
    }
    fn write_size(&self) -> u32 {
        4
    }
}

fn parse_slot(slot: Slot) -> Result<Image, image::Error> {
    let r = layout::region(slot);
    let mut read = |off: u32, out: &mut [u8]| flash_read(r.offset + off, out);
    image::parse(&mut read, r.size, RESERVED)
}

// ---------------------------------------------------------------------------------------------
// Watchdogs

const WDT_KEY: u32 = 0x50D8_3AA1;
const SWD_KEY: u32 = 0x8F1D_312A;

fn watchdogs_off() {
    let rtc = unsafe { &*pac::RTC_CNTL::ptr() };
    // The super watchdog can't be disabled from here; let the hardware feed it.
    rtc.swd_wprotect().write(|w| unsafe { w.bits(SWD_KEY) });
    rtc.swd_conf().modify(|_, w| w.swd_auto_feed_en().set_bit());
    rtc.swd_wprotect().write(|w| unsafe { w.bits(0) });
    // The ROM arms the RTC watchdog and TIMG0's watchdog in "flash boot" mode.
    rtc.wdtwprotect().write(|w| unsafe { w.bits(WDT_KEY) });
    rtc.wdtconfig0()
        .modify(|_, w| w.wdt_flashboot_mod_en().clear_bit().wdt_en().clear_bit());
    rtc.wdtwprotect().write(|w| unsafe { w.bits(0) });
    let tg = unsafe { &*pac::TIMG0::ptr() };
    tg.wdtwprotect().write(|w| unsafe { w.bits(WDT_KEY) });
    tg.wdtconfig0()
        .modify(|_, w| w.wdt_flashboot_mod_en().clear_bit().wdt_en().clear_bit());
    tg.wdtwprotect().write(|w| unsafe { w.bits(0) });
}

fn arm_app_watchdog() {
    let rtc = unsafe { &*pac::RTC_CNTL::ptr() };
    rtc.wdtwprotect().write(|w| unsafe { w.bits(WDT_KEY) });
    rtc.wdtconfig1()
        .write(|w| unsafe { w.bits(APP_START_WDT_TICKS) });
    rtc.wdtconfig0().write(|w| unsafe {
        w.wdt_stg0()
            .bits(3) // stage 0: reset the digital system (RTC memory survives)
            .wdt_sys_reset_length()
            .bits(7)
            .wdt_cpu_reset_length()
            .bits(7)
            .wdt_flashboot_mod_en()
            .clear_bit()
            .wdt_en()
            .set_bit()
    });
    rtc.wdtfeed().write(|w| w.wdt_feed().set_bit());
    rtc.wdtwprotect().write(|w| unsafe { w.bits(0) });
}

// ---------------------------------------------------------------------------------------------
// GPIO, button, bit-banged I²C for the OLED

const PIN_PRG: u32 = 0;
const PIN_SDA: u32 = 17;
const PIN_SCL: u32 = 18;
const PIN_OLED_RST: u32 = 21;
const PIN_LED: u32 = 35;
const PIN_VEXT: u32 = 36;

/// Pad as a plain GPIO; `pull_up` for inputs and open-drain lines.
fn gpio_setup(pin: u32, pull_up: bool) {
    let io = unsafe { &*pac::IO_MUX::ptr() };
    io.gpio(pin as usize).modify(|_, w| unsafe {
        w.mcu_sel()
            .bits(1)
            .fun_ie()
            .set_bit()
            .fun_wpu()
            .bit(pull_up)
            .fun_wpd()
            .clear_bit()
            .fun_drv()
            .bits(2)
    });
    let g = unsafe { &*pac::GPIO::ptr() };
    g.func_out_sel_cfg(pin as usize)
        .write(|w| unsafe { w.out_sel().bits(256) }); // GPIO_OUT register
}

fn gpio_level(pin: u32, high: bool) {
    let g = unsafe { &*pac::GPIO::ptr() };
    unsafe {
        if pin < 32 {
            if high {
                g.out_w1ts().write(|w| w.bits(1 << pin));
            } else {
                g.out_w1tc().write(|w| w.bits(1 << pin));
            }
        } else if high {
            g.out1_w1ts().write(|w| w.bits(1 << (pin - 32)));
        } else {
            g.out1_w1tc().write(|w| w.bits(1 << (pin - 32)));
        }
    }
}

fn gpio_drive(pin: u32, on: bool) {
    let g = unsafe { &*pac::GPIO::ptr() };
    unsafe {
        if pin < 32 {
            if on {
                g.enable_w1ts().write(|w| w.bits(1 << pin));
            } else {
                g.enable_w1tc().write(|w| w.bits(1 << pin));
            }
        } else if on {
            g.enable1_w1ts().write(|w| w.bits(1 << (pin - 32)));
        } else {
            g.enable1_w1tc().write(|w| w.bits(1 << (pin - 32)));
        }
    }
}

fn gpio_read(pin: u32) -> bool {
    let g = unsafe { &*pac::GPIO::ptr() };
    if pin < 32 {
        g.in_().read().bits() & (1 << pin) != 0
    } else {
        g.in1().read().bits() & (1 << (pin - 32)) != 0
    }
}

fn output(pin: u32, high: bool) {
    gpio_setup(pin, false);
    gpio_level(pin, high);
    gpio_drive(pin, true);
}

fn button_held() -> bool {
    !gpio_read(PIN_PRG)
}

/// Open-drain I²C by hand: a line is pulled low by enabling the (low) output, released by disabling it.
struct BitBang;

impl BitBang {
    fn line(pin: u32, high: bool) {
        gpio_drive(pin, !high);
        unsafe { ets_delay_us(2) };
    }
    fn start(&self) {
        Self::line(PIN_SDA, true);
        Self::line(PIN_SCL, true);
        Self::line(PIN_SDA, false);
        Self::line(PIN_SCL, false);
    }
    fn stop(&self) {
        Self::line(PIN_SDA, false);
        Self::line(PIN_SCL, true);
        Self::line(PIN_SDA, true);
    }
    fn byte(&self, b: u8) -> bool {
        for i in (0..8).rev() {
            Self::line(PIN_SDA, b & (1 << i) != 0);
            Self::line(PIN_SCL, true);
            Self::line(PIN_SCL, false);
        }
        Self::line(PIN_SDA, true);
        Self::line(PIN_SCL, true);
        let ack = !gpio_read(PIN_SDA);
        Self::line(PIN_SCL, false);
        ack
    }
}

struct Oled {
    present: bool,
}

impl display::Bus for Oled {
    fn write(&mut self, bytes: &[u8]) {
        if !self.present {
            return;
        }
        let bb = BitBang;
        bb.start();
        if bb.byte(display::ADDR << 1) {
            for &b in bytes {
                bb.byte(b);
            }
        } else {
            self.present = false; // no display: don't spend time on it
        }
        bb.stop();
    }
}

static mut FRAME: Frame = Frame::new();

fn frame() -> &'static mut Frame {
    // SAFETY: single-threaded bootloader.
    unsafe { &mut *core::ptr::addr_of_mut!(FRAME) }
}

fn oled_start() -> Oled {
    output(PIN_VEXT, false); // Vext low = OLED powered
    output(PIN_OLED_RST, false);
    for pin in [PIN_SDA, PIN_SCL] {
        gpio_setup(pin, true);
        gpio_level(pin, false);
        gpio_drive(pin, false);
    }
    unsafe { ets_delay_us(5_000) };
    gpio_level(PIN_OLED_RST, true);
    unsafe { ets_delay_us(5_000) };
    let mut oled = Oled { present: true };
    display::init(&mut oled);
    oled
}

// ---------------------------------------------------------------------------------------------
// Boot

fn slot_name(s: Option<Slot>) -> &'static str {
    match s {
        Some(Slot::A) => "slot A",
        Some(Slot::B) => "slot B",
        Some(Slot::Recovery) => "RECOVERY",
        None => "NO IMAGE",
    }
}

fn draw_choice(oled: &mut Option<Oled>, c: &Choice, crashes: u32, reason: u32) {
    let Some(o) = oled.as_mut() else { return };
    let f = frame();
    let mut l = Line::new();
    l.push("-> ").push(slot_name(c.slot));
    f.line(2, l.as_str(), false);
    let mut l = Line::new();
    l.push(c.why.label());
    if let Why::Trial(n) = c.why {
        l.push(" ")
            .push(Num::dec(n).as_str())
            .push("/")
            .push(Num::dec(state::TRIALS).as_str());
    }
    f.line(3, l.as_str(), false);
    let mut l = Line::new();
    l.push("reset ").push(Num::dec(reason).as_str());
    if crashes > 0 {
        l.push(" crash ").push(Num::dec(crashes).as_str());
    }
    f.line(7, l.as_str(), false);
    f.flush(o);
}

/// BLAKE2s-256 of the first `len` bytes of a slot, with a progress bar.
fn hash_slot(slot: Slot, len: u32, oled: &mut Option<Oled>) -> Option<[u8; 32]> {
    let base = layout::region(slot).offset;
    let mut h = Blake2s::new(32);
    let mut done = 0u32;
    let mut chunk = [0u8; 1024];
    if let Some(o) = oled.as_mut() {
        frame().line(4, "verifying", false);
        frame().flush(o);
    }
    while done < len {
        let n = (len - done).min(chunk.len() as u32);
        if !flash_read(base + done, &mut chunk[..n as usize]) {
            return None;
        }
        h.update(&chunk[..n as usize]);
        done += n;
        if done.is_multiple_of(0x2_0000)
            && let Some(o) = oled.as_mut()
        {
            frame().bar(5, done, len);
            frame().flush(o);
        }
    }
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    Some(out)
}

/// The ESP32-S3's Xtensa handoff after this board's image loader has prepared memory and caches.
struct XtensaJump;

impl kinboot_core::Jump for XtensaJump {
    unsafe fn jump(entry: u32) -> ! {
        unsafe { kinboot_core::jump::xtensa(entry) }
    }
}

/// Copies RAM segments, maps flash segments, and jumps to the app. Doesn't return.
fn start(slot: Slot, img: &Image, deep_sleep_wake: bool) -> ! {
    let base = layout::region(slot).offset;
    let b = buf();
    for seg in &img.segments[..img.count] {
        match image::kind(seg.addr) {
            Some(Kind::Ram) | Some(Kind::Rtc) => {
                if image::kind(seg.addr) == Some(Kind::Rtc) && deep_sleep_wake {
                    continue; // keep what the app left in RTC memory before sleeping
                }
                // Write through the data-bus view: IRAM's instruction view only takes word stores.
                let dst = image::dram_view(seg.addr);
                let mut off = 0;
                while off < seg.len {
                    let n = (seg.len - off).min(4096);
                    let n4 = (n + 3) & !3;
                    if unsafe { esp_rom_spiflash_read(base + seg.data + off, b.as_mut_ptr(), n4) }
                        != 0
                    {
                        log!("flash read failed at %x", base + seg.data + off);
                        unsafe { software_reset() };
                    }
                    for (i, w) in b[..(n4 / 4) as usize].iter().enumerate() {
                        unsafe { write_volatile((dst + off + 4 * i as u32) as *mut u32, *w) };
                    }
                    off += n;
                }
            }
            _ => {}
        }
    }

    unsafe {
        let ia = Cache_Disable_ICache();
        let da = Cache_Disable_DCache();
        Cache_MMU_Init(); // every entry invalid
        for seg in &img.segments[..img.count] {
            let kind = image::kind(seg.addr);
            if !matches!(kind, Some(Kind::Irom) | Some(Kind::Drom)) {
                continue;
            }
            let vaddr = seg.addr & !0xFFFF;
            let paddr = (base + seg.data) & !0xFFFF;
            let pages = ((seg.addr & 0xFFFF) + seg.len).div_ceil(0x1_0000);
            let rc = if kind == Some(Kind::Irom) {
                Cache_Ibus_MMU_Set(MMU_ACCESS_FLASH, vaddr, paddr, 64, pages, 0)
            } else {
                Cache_Dbus_MMU_Set(MMU_ACCESS_FLASH, vaddr, paddr, 64, pages, 0)
            };
            if rc != 0 {
                ets_printf(c"kinboot: MMU map %x -> %x failed\n".as_ptr(), vaddr, paddr);
            }
        }
        let ext = &*pac::EXTMEM::ptr();
        ext.icache_ctrl1().modify(|_, w| {
            w.icache_shut_core0_bus()
                .clear_bit()
                .icache_shut_core1_bus()
                .clear_bit()
        });
        ext.dcache_ctrl1().modify(|_, w| {
            w.dcache_shut_core0_bus()
                .clear_bit()
                .dcache_shut_core1_bus()
                .clear_bit()
        });
        Cache_Invalidate_ICache_All();
        Cache_Invalidate_DCache_All();
        Cache_Enable_ICache(ia);
        Cache_Enable_DCache(da);
    }

    // Leave SPI1 the way ESP-IDF's bootloader does for the app: the ROM's reads leave USER set up
    // for a fast read, so a plain command such as RDID (esp-storage sizes the flash that way) reads
    // a shifted ID and the app sees a 0-byte flash. The ROM's unlock (status register read, and a
    // write only if protection bits are set) ends with SPI1 in its command state, after which both
    // RDID and the ROM reads work.
    unsafe { esp_rom_spiflash_unlock() };
    arm_app_watchdog();
    log!("start %s at %x", slot_cstr(slot), img.entry);
    unsafe { XtensaJump::jump(img.entry) }
}

fn slot_cstr(s: Slot) -> *const u8 {
    match s {
        Slot::A => c"A".as_ptr(),
        Slot::B => c"B".as_ptr(),
        Slot::Recovery => c"recovery".as_ptr(),
    }
}

fn read_boot_word() -> BootWord {
    unsafe { read_volatile(rtc::ADDR as *const BootWord) }
}

fn write_boot_word(w: BootWord) {
    unsafe { write_volatile(rtc::ADDR as *mut BootWord, w.seal()) }
}

/// Nothing bootable: say so and wait for a USB flash (the ROM download mode still works).
fn halt(oled: &mut Option<Oled>) -> ! {
    log!("no bootable image: flash one over USB");
    if let Some(o) = oled.as_mut() {
        let f = frame();
        f.line(2, "NO IMAGE", false);
        f.line(3, "flash over USB", false);
        f.flush(o);
    }
    output(PIN_LED, false);
    let mut on = false;
    loop {
        on = !on;
        gpio_level(PIN_LED, on);
        unsafe { ets_delay_us(if on { 100_000 } else { 900_000 }) };
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".entry")]
pub extern "C" fn call_start_cpu0() -> ! {
    // .bss is not part of the image: zero it before any static is used.
    unsafe {
        let mut p = core::ptr::addr_of_mut!(_bss_start);
        let end = core::ptr::addr_of_mut!(_bss_end);
        while p < end {
            write_volatile(p, 0);
            p = p.add(1);
        }
    }
    watchdogs_off();
    set_flash_size();
    boot()
}

fn boot() -> ! {
    let reason = unsafe { rtc_get_reset_reason(0) };
    let deep = reason == rtc::RESET_DEEPSLEEP;
    let prev = read_boot_word();
    let crashes = rtc::crashes_after_reset(Some(prev), reason);
    log!(
        "%s, reset %d, crashes %d",
        concat!(env!("CARGO_PKG_NAME"), "\0").as_ptr(),
        reason,
        crashes
    );

    gpio_setup(PIN_PRG, true);
    let mut oled = None;
    let mut button = false;
    if !deep {
        button |= button_held();
        let o = oled_start();
        if o.present {
            frame().line(0, VERSION, true);
            frame().line(6, "PRG: recovery", false);
            let mut o = o;
            frame().flush(&mut o);
            oled = Some(o);
        }
        // A short window to press PRG after reset (holding it *during* reset enters the ROM's download
        // mode instead).
        for _ in 0..30 {
            button |= button_held();
            unsafe { ets_delay_us(10_000) };
        }
        if let Some(o) = oled.as_mut() {
            frame().clear_row(6);
            frame().flush(o);
        }
    }

    // Boot state and slot decisions are portable; only ROM flash access and image loading are
    // specific to this board.
    let mut rom_flash = RomFlash;
    let mut cur = BootState::read(&mut rom_flash, &layout::Heltec);
    let inputs = Inputs { crashes, button };
    let mut failed = 0u8;

    for _ in 0..4 {
        let c = {
            let mut usable = |s: Slot| parse_slot(s).is_ok();
            state::choose(
                cur.rec.as_ref().map(|r| (r, &cur.marks)),
                &inputs,
                failed,
                &mut usable,
            )
        };
        if cur.rec.is_some() {
            for (mark, _) in c.writes.into_iter().flatten() {
                if !cur.write_mark(&mut rom_flash, &layout::Heltec, mark) {
                    log!("boot state write failed");
                }
            }
        }
        draw_choice(&mut oled, &c, crashes, reason);
        let Some(slot) = c.slot else { halt(&mut oled) };
        let img = match parse_slot(slot) {
            Ok(i) => i,
            Err(_) => {
                failed |= 1 << slot as u8;
                continue;
            }
        };
        if c.verify {
            let want = cur.rec.map(|r| r.slots[slot as usize]);
            let good = want.is_some_and(|w| {
                w.len >= img.len
                    && w.len <= layout::region(slot).size
                    && hash_slot(slot, w.len, &mut oled) == Some(w.hash)
            });
            if !good {
                log!("slot %s: hash mismatch", slot_cstr(slot));
                if let Some(o) = oled.as_mut() {
                    frame().line(4, "BAD HASH", true);
                    frame().flush(o);
                }
                failed |= 1 << slot as u8;
                continue;
            }
        }
        let trial = if let Why::Trial(n) = c.why { n } else { 0 };
        write_boot_word(BootWord {
            crashes,
            flags: 0,
            slot: slot as u32,
            why: rtc::why_code(c.why),
            reset_reason: reason,
            trial,
            ..Default::default()
        });
        start(slot, &img, deep);
    }
    halt(&mut oled)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    log!("panic");
    unsafe { ets_delay_us(1_000_000) };
    unsafe { software_reset() };
    loop {}
}
