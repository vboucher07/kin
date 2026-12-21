//! Shared by `kinboot` (the second-stage bootloader) and the node firmware on the Heltec V3.
//! `no_std`, no HAL: everything here is plain data formats, so the host can test it too.
#![no_std]

pub mod counter;
pub mod display;
pub mod font;
pub mod image;
pub mod layout;
pub mod rtc;
pub mod state;
