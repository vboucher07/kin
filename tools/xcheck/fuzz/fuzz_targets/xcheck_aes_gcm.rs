#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    kin_xcheck::check_aes_gcm(data);
});
