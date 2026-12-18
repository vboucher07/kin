//! OS randomness.

use kin_net::rng::Rng;
#[cfg(unix)]
use std::fs::File;
#[cfg(unix)]
use std::io::Read;

/// Random source backed by `/dev/urandom` on Unix or `BCryptGenRandom` on Windows.
#[derive(Debug)]
pub struct OsRng {
    #[cfg(unix)]
    file: File,
}

impl OsRng {
    /// Initializes the OS random source.
    ///
    /// # Panics
    /// If it cannot be opened: a node without randomness must not run.
    pub fn new() -> Self {
        #[cfg(unix)]
        {
            match File::open("/dev/urandom") {
                Ok(file) => Self { file },
                Err(e) => {
                    panic!("kin: cannot open /dev/urandom, refusing to run without randomness: {e}")
                }
            }
        }
        #[cfg(windows)]
        {
            Self {}
        }
    }
}

impl Default for OsRng {
    fn default() -> Self {
        Self::new()
    }
}

impl Rng for OsRng {
    /// # Panics
    /// If obtaining OS randomness fails.
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        #[cfg(unix)]
        if let Err(e) = self.file.read_exact(buf) {
            panic!(
                "kin: reading /dev/urandom failed, refusing to continue without randomness: {e}"
            );
        }
        #[cfg(windows)]
        if let Err(e) = crate::sys::windows::fill_random(buf) {
            panic!("kin: BCryptGenRandom failed, refusing to continue without randomness: {e}");
        }
    }
}
