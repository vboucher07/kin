//! Stack high-water mark: [`paint`] fills the free part of the main stack with a pattern at boot;
//! [`untouched`] counts how much of it nothing has written since (`rtr fw info` shows it).

const PATTERN: u32 = 0xA5A5_A5A5;
/// Left alone above the guard word esp-hal keeps at the stack's end.
const MARGIN: usize = 256;

unsafe extern "C" {
    static _stack_end_cpu0: u32;
    static _stack_start_cpu0: u32;
}

fn bounds() -> (usize, usize) {
    // Linker symbols: only their addresses are used.
    (&raw const _stack_end_cpu0 as usize + MARGIN, &raw const _stack_start_cpu0 as usize)
}

pub fn size() -> usize {
    let (lo, hi) = bounds();
    hi - lo + MARGIN
}

/// Paints from the stack's end up to a little below the current stack pointer.
#[inline(never)]
pub fn paint() {
    let here = 0u32;
    let sp = &raw const here as usize;
    let (lo, _) = bounds();
    let mut p = lo & !3;
    while p + 1024 < sp {
        // SAFETY: free stack below our frame (the stack grows down), word aligned.
        unsafe { core::ptr::write_volatile(p as *mut u32, PATTERN) };
        p += 4;
    }
}

/// Bytes from the stack's end that still hold the pattern.
pub fn untouched() -> usize {
    let (lo, hi) = bounds();
    let mut p = lo & !3;
    // SAFETY: inside the stack, below anything live when called from shallow code.
    while p < hi && unsafe { core::ptr::read_volatile(p as *const u32) } == PATTERN {
        p += 4;
    }
    p - lo
}
