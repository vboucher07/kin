//! OS randomness.

use kin_net::rng::Rng;
use std::fs::File;
use std::io::Read;

/// Random source backed by `/dev/urandom`. The file stays open for the lifetime of the value.
#[derive(Debug)]
pub struct OsRng {
    file: File,
}

impl OsRng {
    /// Opens `/dev/urandom`.
    ///
    /// # Panics
    /// If it cannot be opened: a node without randomness must not run.
    pub fn new() -> Self {
        match File::open("/dev/urandom") {
            Ok(file) => Self { file },
            Err(e) => {
                panic!("kin: cannot open /dev/urandom, refusing to run without randomness: {e}")
            }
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
    /// If reading `/dev/urandom` fails.
    fn fill_bytes(&mut self, buf: &mut [u8]) {
        if let Err(e) = self.file.read_exact(buf) {
            panic!(
                "kin: reading /dev/urandom failed, refusing to continue without randomness: {e}"
            );
        }
    }
}
