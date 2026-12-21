//! Signed firmware updates.
//!
//! An update is a [`Manifest`] followed by the image. The manifest names the board, the target (app slot, recovery image or
//! device config), a version counter, the image's length and BLAKE2s-256 hash, and is signed by the device's owner: with
//! Ed25519 alone (format 1, 160 bytes), or with Ed25519 and LMS together (format 2, *hybrid*, 2 884 bytes with the firmware LMS
//! parameters), which stays unforgeable as long as either scheme holds. A device installs an image only if the signer is its
//! owner ([`Manifest::check_owner`]: a device whose config holds an LMS owner key takes hybrid manifests only), the board
//! matches, and the version is not lower than what it runs (rollback protection, Q8.2). The transport doesn't matter: the same
//! bytes go over USB serial, Wi-Fi, BLE or LoRa, directly or relayed, on the `kin.fw` service ([`proto`]).
//!
//! [`config::Config`] is the device's settings blob (owner key, name, Wi-Fi network …), installed the same
//! way with [`Target::Config`], so even a settings change needs the owner's signature.

use kin_crypto::blake2s::Blake2s;
use kin_crypto::lms;

use crate::identity::{Identity, PublicKey};

/// Destination name of the update service on a device.
pub const SERVICE: &str = "kin.fw";

/// Prefix identifying a Kin firmware manifest.
pub const MAGIC: [u8; 4] = *b"KNFW";
/// Ed25519 only.
pub const FORMAT: u8 = 1;
/// Ed25519 and LMS (hybrid).
pub const FORMAT_HYBRID: u8 = 2;
/// A format-1 manifest's length.
pub const MANIFEST_LEN: usize = 160;
const SIGNED_LEN: usize = 96;
const DOMAIN: &[u8] = b"kin fw manifest v1";
/// An LMS public key with a 32-byte hash (every `LMS_SHA256_M32_*` set): type codes, I, root.
pub const LMS_KEY_LEN: usize = 56;
/// Bytes of a hybrid manifest before the signatures (what both of them sign).
const HYBRID_SIGNED_LEN: usize = SIGNED_LEN + LMS_KEY_LEN;
const DOMAIN_HYBRID: &[u8] = b"kin fw manifest v2";
/// Bytes needed to know a manifest's length ([`manifest_len`]).
pub const HEAD_LEN: usize = HYBRID_SIGNED_LEN;
/// A hybrid manifest with the firmware LMS parameters (`LMS_SHA256_M32_H15`, `LMOTS_SHA256_N32_W4`).
pub const HYBRID_LEN: usize = HYBRID_SIGNED_LEN + 64 + lms::FIRMWARE_SIGNATURE_LEN;
/// The longest manifest a device takes (LMS parameter sets with longer signatures are refused).
pub const MAX_MANIFEST_LEN: usize = 4096;

/// The length of the manifest that starts with `head` (at least [`HEAD_LEN`] bytes, or the first
/// [`MANIFEST_LEN`] of a format-1 one), or None if it isn't one a device takes.
pub fn manifest_len(head: &[u8]) -> Option<usize> {
    if head.len() < 5 || head[0..4] != MAGIC {
        return None;
    }
    match head[4] {
        FORMAT => Some(MANIFEST_LEN),
        FORMAT_HYBRID => {
            let (lms, lmots) = lms_params(head.get(SIGNED_LEN..HYBRID_SIGNED_LEN)?)?;
            let n = HYBRID_SIGNED_LEN + 64 + lms.signature_len(lmots);
            (n <= MAX_MANIFEST_LEN).then_some(n)
        }
        _ => None,
    }
}

/// The parameters of an LMS public key with a 32-byte hash (the only ones a manifest carries).
fn lms_params(key: &[u8]) -> Option<(lms::LmsParam, lms::LmotsParam)> {
    let lms = lms::LmsParam::from_typecode(u32::from_be_bytes(key.get(0..4)?.try_into().ok()?))?;
    let lmots =
        lms::LmotsParam::from_typecode(u32::from_be_bytes(key.get(4..8)?.try_into().ok()?))?;
    (key.len() == LMS_KEY_LEN && lms.m() == 32 && lmots.n() == 32).then_some((lms, lmots))
}
/// Size of the padded board name in bytes.
pub const BOARD_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
/// Where the device installs an update.
pub enum Target {
    /// The app slot that isn't running (A ↔ B), booted on trial after the update.
    App = 0,
    /// The recovery image (the updater that is always bootable).
    Recovery = 1,
    /// The device's [`config::Config`] blob.
    Config = 2,
}

impl Target {
    /// Decodes a target byte and rejects unknown targets.
    pub fn from_u8(v: u8) -> Option<Target> {
        match v {
            0 => Some(Target::App),
            1 => Some(Target::Recovery),
            2 => Some(Target::Config),
            _ => None,
        }
    }
}

/// BLAKE2s-256 of an image, as the manifest and the bootloader compute it.
pub fn image_hash(image: &[u8]) -> [u8; 32] {
    let mut h = Blake2s::new(32);
    h.update(image);
    let mut out = [0u8; 32];
    h.finalize(&mut out);
    out
}

/// ```text
///  0  "KNFW"        4  format (1)   5  target   6  reserved (2)
///  8  board name, 16 bytes ASCII, zero-padded ("heltec-v3")
/// 24  version u32 LE  28  image length u32 LE  32  image BLAKE2s-256 (32)
/// 64  signer's Ed25519 public key (32)
/// 96  Ed25519 signature over "kin fw manifest v1" ‖ bytes 0..96 (64)
/// ```
/// Format 2 (hybrid) has the same first 96 bytes (with format 2), then:
/// ```text
///  96  signer's LMS public key (56: LMS type ‖ LM-OTS type ‖ I ‖ root)
/// 152  Ed25519 signature over "kin fw manifest v2" ‖ bytes 0..152 (64)
/// 216  LMS signature over the same message (2 668 with the firmware parameters)
/// ```
/// A [`Manifest`] keeps the signer's LMS key but not the LMS signature: [`Manifest::decode`]
/// checks it, and [`Manifest::sign_hybrid`] writes it out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Installation target for the payload.
    pub target: Target,
    /// ASCII board name padded with zeros.
    pub board: [u8; BOARD_LEN],
    /// Image version used for rollback checks.
    pub version: u32,
    /// Payload size in bytes.
    pub len: u32,
    /// BLAKE2s-256 digest of the payload.
    pub hash: [u8; 32],
    /// Ed25519 public key used to check the signature.
    pub signer: PublicKey,
    /// The Ed25519 signature.
    pub signature: [u8; 64],
    /// The signer's LMS public key, in a hybrid (format 2) manifest.
    pub lms_signer: Option<[u8; LMS_KEY_LEN]>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
/// Reason a firmware manifest could not be decoded or verified.
pub enum ManifestError {
    /// The manifest length is invalid.
    Length,
    /// The manifest prefix is missing or incorrect.
    Magic,
    /// The manifest format is unsupported.
    Format,
    /// The target byte is unknown.
    Target,
    /// Signature verification failed.
    Signature,
    /// The LMS key or signature is malformed, or the signature doesn't verify.
    Lms,
}

impl Manifest {
    /// Builds and signs a manifest for `image`.
    pub fn sign(
        owner: &Identity,
        target: Target,
        board: &str,
        version: u32,
        image: &[u8],
    ) -> Manifest {
        let mut m = Manifest {
            target,
            board: board_name(board),
            version,
            len: image.len() as u32,
            hash: image_hash(image),
            signer: owner.public_key(),
            signature: [0; 64],
            lms_signer: None,
        };
        let msg = m.signed_message();
        m.signature = owner.sign(&msg);
        m
    }

    /// Builds and signs a hybrid manifest for `image` and writes it to `out` (at least
    /// `HYBRID_SIGNED_LEN` + 64 + the LMS signature's length); returns it and its length.
    ///
    /// `lms` is a one-time key already reserved: the caller saved the LMS signer's advanced state
    /// before calling this (`LmsPrivateKey::reserve`), so a crash can't make it sign twice with one
    /// key. `randomizer` is 32 fresh random bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_hybrid(
        owner: &Identity,
        lms_key: &[u8; LMS_KEY_LEN],
        lms: lms::LmsSignTicket,
        randomizer: &[u8; 32],
        target: Target,
        board: &str,
        version: u32,
        image: &[u8],
        out: &mut [u8],
    ) -> Result<(Manifest, usize), ManifestError> {
        let (lp, lo) = lms_params(lms_key).ok_or(ManifestError::Lms)?;
        let len = HYBRID_SIGNED_LEN + 64 + lp.signature_len(lo);
        if out.len() < len || len > MAX_MANIFEST_LEN {
            return Err(ManifestError::Length);
        }
        let mut m = Manifest {
            target,
            board: board_name(board),
            version,
            len: image.len() as u32,
            hash: image_hash(image),
            signer: owner.public_key(),
            signature: [0; 64],
            lms_signer: Some(*lms_key),
        };
        m.write_head(&mut out[..HYBRID_SIGNED_LEN]);
        let msg = hybrid_message(out[..HYBRID_SIGNED_LEN].try_into().unwrap());
        m.signature = owner.sign(&msg);
        out[HYBRID_SIGNED_LEN..HYBRID_SIGNED_LEN + 64].copy_from_slice(&m.signature);
        let n = lms
            .sign(&msg, randomizer, &mut out[HYBRID_SIGNED_LEN + 64..len])
            .map_err(|_| ManifestError::Lms)?;
        debug_assert_eq!(HYBRID_SIGNED_LEN + 64 + n, len);
        Ok((m, len))
    }

    /// The fields both formats share (bytes 0..96), and the LMS key of a hybrid one (96..152).
    fn write_head(&self, b: &mut [u8]) {
        b[0..4].copy_from_slice(&MAGIC);
        b[4] = if self.lms_signer.is_some() {
            FORMAT_HYBRID
        } else {
            FORMAT
        };
        b[5] = self.target as u8;
        b[6] = 0;
        b[7] = 0;
        b[8..24].copy_from_slice(&self.board);
        b[24..28].copy_from_slice(&self.version.to_le_bytes());
        b[28..32].copy_from_slice(&self.len.to_le_bytes());
        b[32..64].copy_from_slice(&self.hash);
        b[64..96].copy_from_slice(&self.signer.0);
        if let Some(k) = &self.lms_signer {
            b[96..152].copy_from_slice(k);
        }
    }

    /// Whether this manifest is signed by the device's owner: its Ed25519 key `owner` and, if the
    /// device's config holds one, its LMS key `owner_lms`. A device with an LMS owner key takes
    /// hybrid manifests only, so a forged Ed25519 signature alone can't install anything.
    pub fn check_owner(
        &self,
        owner: &[u8; 32],
        owner_lms: Option<&[u8]>,
    ) -> Result<(), proto::Refusal> {
        if self.signer.0 != *owner {
            return Err(proto::Refusal::NotOwner);
        }
        match (owner_lms, &self.lms_signer) {
            (None, _) => Ok(()),
            (Some(want), Some(k)) if want == k.as_slice() => Ok(()),
            (Some(_), Some(_)) => Err(proto::Refusal::NotOwner),
            (Some(_), None) => Err(proto::Refusal::NeedsLms),
        }
    }

    fn signed_message(&self) -> [u8; DOMAIN.len() + SIGNED_LEN] {
        let mut msg = [0u8; DOMAIN.len() + SIGNED_LEN];
        msg[..DOMAIN.len()].copy_from_slice(DOMAIN);
        msg[DOMAIN.len()..].copy_from_slice(&self.encode()[..SIGNED_LEN]);
        msg
    }

    /// A format-1 manifest's bytes. A hybrid manifest can't be re-encoded (it doesn't keep its LMS
    /// signature): keep the bytes [`Manifest::sign_hybrid`] wrote.
    pub fn encode(&self) -> [u8; MANIFEST_LEN] {
        debug_assert!(
            self.lms_signer.is_none(),
            "a hybrid manifest isn't re-encoded"
        );
        let mut b = [0u8; MANIFEST_LEN];
        let mut m = *self;
        m.lms_signer = None;
        m.write_head(&mut b[..SIGNED_LEN]);
        b[96..160].copy_from_slice(&self.signature);
        b
    }

    /// Parses either format and checks its signatures (by whoever signed it: the caller checks it
    /// is the owner, [`Manifest::check_owner`]).
    pub fn decode(b: &[u8]) -> Result<Manifest, ManifestError> {
        if b.len() < 5 {
            return Err(ManifestError::Length);
        }
        if b[0..4] != MAGIC {
            return Err(ManifestError::Magic);
        }
        // Bytes 6–7 are reserved, sent as 0. The format-1 signature covers the manifest as
        // re-encoded, where they are 0, so other values would pass it: refuse them in both
        // formats (found by the Kani proof `proofs::fw::manifest_any`).
        if b.get(6..8).is_some_and(|r| r != [0, 0]) {
            return Err(ManifestError::Format);
        }
        match b[4] {
            FORMAT => {}
            FORMAT_HYBRID => return Self::decode_hybrid(b),
            _ => return Err(ManifestError::Format),
        }
        let b: &[u8; MANIFEST_LEN] = b.try_into().map_err(|_| ManifestError::Length)?;
        let target = Target::from_u8(b[5]).ok_or(ManifestError::Target)?;
        let mut board = [0u8; BOARD_LEN];
        board.copy_from_slice(&b[8..24]);
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&b[32..64]);
        let mut signer = [0u8; 32];
        signer.copy_from_slice(&b[64..96]);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(&b[96..160]);
        let m = Manifest {
            target,
            board,
            version: u32::from_le_bytes([b[24], b[25], b[26], b[27]]),
            len: u32::from_le_bytes([b[28], b[29], b[30], b[31]]),
            hash,
            signer: PublicKey(signer),
            signature,
            lms_signer: None,
        };
        if !m.signer.verify(&m.signed_message(), &m.signature) {
            return Err(ManifestError::Signature);
        }
        Ok(m)
    }

    fn decode_hybrid(b: &[u8]) -> Result<Manifest, ManifestError> {
        if b.len() < HEAD_LEN {
            return Err(ManifestError::Length);
        }
        let (lp, lo) = lms_params(&b[SIGNED_LEN..HYBRID_SIGNED_LEN]).ok_or(ManifestError::Lms)?;
        if manifest_len(b) != Some(b.len()) {
            return Err(ManifestError::Length);
        }
        debug_assert_eq!(b.len(), HYBRID_SIGNED_LEN + 64 + lp.signature_len(lo));
        let head: &[u8; HYBRID_SIGNED_LEN] = b[..HYBRID_SIGNED_LEN].try_into().unwrap();
        let target = Target::from_u8(b[5]).ok_or(ManifestError::Target)?;
        let m = Manifest {
            target,
            board: b[8..24].try_into().unwrap(),
            version: u32::from_le_bytes(b[24..28].try_into().unwrap()),
            len: u32::from_le_bytes(b[28..32].try_into().unwrap()),
            hash: b[32..64].try_into().unwrap(),
            signer: PublicKey(b[64..96].try_into().unwrap()),
            signature: b[HYBRID_SIGNED_LEN..HYBRID_SIGNED_LEN + 64]
                .try_into()
                .unwrap(),
            lms_signer: Some(b[SIGNED_LEN..HYBRID_SIGNED_LEN].try_into().unwrap()),
        };
        let msg = hybrid_message(head);
        if !m.signer.verify(&msg, &m.signature) {
            return Err(ManifestError::Signature);
        }
        lms::verify_lms(
            &b[SIGNED_LEN..HYBRID_SIGNED_LEN],
            &msg,
            &b[HYBRID_SIGNED_LEN + 64..],
        )
        .map_err(|_| ManifestError::Lms)?;
        Ok(m)
    }

    /// Checks whether the manifest names this board.
    pub fn board_is(&self, name: &str) -> bool {
        self.board == board_name(name)
    }
}

/// What both signatures of a hybrid manifest sign.
fn hybrid_message(head: &[u8; HYBRID_SIGNED_LEN]) -> [u8; DOMAIN_HYBRID.len() + HYBRID_SIGNED_LEN] {
    let mut msg = [0u8; DOMAIN_HYBRID.len() + HYBRID_SIGNED_LEN];
    msg[..DOMAIN_HYBRID.len()].copy_from_slice(DOMAIN_HYBRID);
    msg[DOMAIN_HYBRID.len()..].copy_from_slice(head);
    msg
}

/// A board name as stored in a manifest (truncated to 16 bytes, zero-padded).
pub fn board_name(name: &str) -> [u8; BOARD_LEN] {
    let mut b = [0u8; BOARD_LEN];
    let n = name.len().min(BOARD_LEN);
    b[..n].copy_from_slice(&name.as_bytes()[..n]);
    b
}

/// Device settings: a small tag-length-value blob in its own flash sector.
///
/// ```text
/// "KNCF" ‖ len u16 LE ‖ entries (tag u8, len u8, value) ‖ BLAKE2s-128 over everything before
/// ```
/// Unknown tags are kept and ignored, so older firmware reads newer configs.
pub mod config {
    use super::Blake2s;

    /// Prefix identifying a Kin configuration block.
    pub const MAGIC: [u8; 4] = *b"KNCF";
    /// Maximum encoded configuration length in bytes.
    pub const MAX_LEN: usize = 1024;
    /// Owner's Ed25519 public key (32 bytes): signs updates and config changes.
    pub const OWNER: u8 = 1;
    /// Human name, shown on the screen and in announces.
    pub const NAME: u8 = 2;
    /// Tag for the Wi-Fi network name.
    pub const WIFI_SSID: u8 = 3;
    /// Tag for the Wi-Fi password.
    pub const WIFI_PASSWORD: u8 = 4;
    /// UDP peer for the Wi-Fi interface: "host:port" text.
    pub const WIFI_PEER: u8 = 5;
    /// LoRa preset (1 byte), all at 500 kHz: 0 = SF7 (default), 1 = SF10 long range, 2 = SF5 fast.
    pub const LORA_PRESET: u8 = 6;
    /// Owner's LMS public key (56 bytes): when present, updates must be hybrid (Ed25519 + LMS)
    /// manifests signed by it too ([`super::Manifest::check_owner`]).
    pub const OWNER_LMS: u8 = 7;

    fn check(data: &[u8]) -> [u8; 16] {
        let mut h = Blake2s::new(16);
        h.update(b"kin config v1");
        h.update(data);
        let mut out = [0u8; 16];
        h.finalize(&mut out);
        out
    }

    /// Writes entries into `out`; returns the blob's length, or None if it doesn't fit.
    pub fn encode(entries: &[(u8, &[u8])], out: &mut [u8]) -> Option<usize> {
        let mut n = 6;
        for (tag, v) in entries {
            if v.len() > 255 || n + 2 + v.len() + 16 > out.len().min(MAX_LEN) {
                return None;
            }
            out[n] = *tag;
            out[n + 1] = v.len() as u8;
            out[n + 2..n + 2 + v.len()].copy_from_slice(v);
            n += 2 + v.len();
        }
        out[0..4].copy_from_slice(&MAGIC);
        out[4..6].copy_from_slice(&((n - 6) as u16).to_le_bytes());
        let c = check(&out[..n]);
        out[n..n + 16].copy_from_slice(&c);
        Some(n + 16)
    }

    /// A checked config blob.
    #[derive(Clone, Copy, Debug)]
    pub struct Config<'a> {
        body: &'a [u8],
    }

    impl<'a> Config<'a> {
        /// Checks magic, length and checksum (trailing bytes after the blob, e.g. erased flash, are fine).
        pub fn parse(b: &'a [u8]) -> Option<Config<'a>> {
            if b.len() < 22 || b[0..4] != MAGIC {
                return None;
            }
            let len = u16::from_le_bytes([b[4], b[5]]) as usize;
            let end = 6 + len;
            if end + 16 > b.len() || end + 16 > MAX_LEN || check(&b[..end]) != b[end..end + 16] {
                return None;
            }
            let body = &b[6..end];
            // Entries must tile the body exactly.
            let mut i = 0;
            while i < body.len() {
                i += 2 + *body.get(i + 1)? as usize;
            }
            (i == body.len()).then_some(Config { body })
        }

        /// Returns the first value with this tag.
        pub fn get(&self, tag: u8) -> Option<&'a [u8]> {
            self.iter().find(|(t, _)| *t == tag).map(|(_, v)| v)
        }

        /// Reads the first value as UTF-8, returning `None` for missing or invalid text.
        pub fn get_str(&self, tag: u8) -> Option<&'a str> {
            core::str::from_utf8(self.get(tag)?).ok()
        }

        /// Returns the owner key if the field contains exactly 32 bytes.
        pub fn owner(&self) -> Option<[u8; 32]> {
            self.get(OWNER)?.try_into().ok()
        }

        /// The owner's LMS key, as stored (a malformed one matches no manifest, so the device
        /// refuses every update rather than falling back to Ed25519 alone).
        pub fn owner_lms(&self) -> Option<&'a [u8]> {
            self.get(OWNER_LMS)
        }

        /// Visits the configuration fields in encoded order.
        pub fn iter(&self) -> impl Iterator<Item = (u8, &'a [u8])> + 'a {
            let body = self.body;
            let mut i = 0;
            core::iter::from_fn(move || {
                let tag = *body.get(i)?;
                let len = *body.get(i + 1)? as usize;
                let v = body.get(i + 2..i + 2 + len)?;
                i += 2 + len;
                Some((tag, v))
            })
        }
    }
}

/// The `kin.fw` service: one stream per update, and datagrams for status.
///
/// Update (client opens a stream on a session to the device's `kin.fw` destination):
/// ```text
/// client → device   manifest (160 bytes)
/// device → client   'O' offset u32 LE        accepted: send the image from `offset` (resume)
///                   'E' code u8 ‖ text        refused (see [`Refusal`]), stream finished
/// client → device   image[offset..len], then FIN
/// device → client   'D'                       verified and installed; the device reboots in ~1 s
///                   'E' code u8 ‖ text        failed (hash mismatch, flash error)
/// ```
/// Datagrams on the same session:
/// ```text
/// 'I'  → 'i' ‖ UTF-8 status text (running slot, versions, uptime …)      anyone
/// 'R'  → 'r', then reboot                                                 owner only
/// 'B'  → 'r', then reboot into the recovery image once                    owner only
/// ```
/// "Owner only" = the session's initiator static key (authenticated by the handshake) is the
/// owner's key: the client connects with the owner's identity.
pub mod proto {
    /// Accept the update and specify the byte offset to resume from.
    pub const ACCEPT: u8 = b'O';
    /// Confirm that the image was verified and installed.
    pub const DONE: u8 = b'D';
    /// Report a refusal code and diagnostic text.
    pub const ERROR: u8 = b'E';
    /// Request the running slot, version and device status.
    pub const INFO: u8 = b'I';
    /// Return device status as UTF-8 text.
    pub const INFO_REPLY: u8 = b'i';
    /// Request a normal reboot.
    pub const REBOOT: u8 = b'R';
    /// Request a one-time boot into recovery.
    pub const RECOVERY: u8 = b'B';
    /// Acknowledge the reboot before restarting.
    pub const REBOOT_ACK: u8 = b'r';
    /// Reject a command that requires the owner identity.
    pub const NOT_OWNER: u8 = b'n';
    /// `S` + page (0–7): one 128-byte page of the device's 128×64 screen (anyone may ask);
    /// the reply is `s` + page + the page's 128 bytes (one byte per column, bit 0 at the top).
    pub const SCREEN: u8 = b'S';
    /// Return one numbered page of screen pixels.
    pub const SCREEN_REPLY: u8 = b's';
    /// Number of pages in a complete screen image.
    pub const SCREEN_PAGES: u8 = 8;

    /// Why a device refused or failed an update (the byte after `E`).
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    #[repr(u8)]
    pub enum Refusal {
        /// Manifest decoding or signature verification failed.
        BadManifest = 1,
        /// The signer is not the configured owner.
        NotOwner = 2,
        /// The image targets another board.
        WrongBoard = 3,
        /// The version is older than the running image.
        TooOld = 4,
        /// The payload exceeds the slot capacity.
        TooLarge = 5,
        /// Another update is in progress.
        Busy = 6,
        /// The received image digest differs from the manifest.
        HashMismatch = 7,
        /// Writing the image to flash failed.
        Flash = 8,
        /// Recovery can't replace itself while running; update it from the app.
        TargetRunning = 9,
        /// No owner key has been provisioned.
        NoOwner = 10,
        /// A stream to the board's other destination (`kin.node`): updates go to `kin.fw`.
        NotUpdateService = 11,
        /// The device has an LMS owner key and the manifest is Ed25519 only.
        NeedsLms = 12,
    }

    impl Refusal {
        /// Decodes a refusal byte, returning `None` for unknown codes.
        pub fn from_u8(v: u8) -> Option<Refusal> {
            use Refusal::*;
            const ALL: [Refusal; 12] = [
                BadManifest,
                NotOwner,
                WrongBoard,
                TooOld,
                TooLarge,
                Busy,
                HashMismatch,
                Flash,
                TargetRunning,
                NoOwner,
                NotUpdateService,
                NeedsLms,
            ];
            ALL.into_iter().find(|r| *r as u8 == v)
        }
        /// Returns a short explanation suitable for the update client.
        pub fn text(self) -> &'static str {
            match self {
                Refusal::BadManifest => "bad manifest or signature",
                Refusal::NotOwner => "not signed by this device's owner",
                Refusal::WrongBoard => "image is for another board",
                Refusal::TooOld => "version lower than the running one",
                Refusal::TooLarge => "image larger than the slot",
                Refusal::Busy => "another update is in progress",
                Refusal::HashMismatch => "image hash mismatch",
                Refusal::Flash => "flash write failed",
                Refusal::TargetRunning => "can't replace the running image",
                Refusal::NoOwner => "device has no owner key (provision it over USB)",
                Refusal::NotUpdateService => {
                    "that is the board's kin.node address; push to its kin.fw address"
                }
                Refusal::NeedsLms => "the device takes hybrid (Ed25519 + LMS) manifests only",
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn owner() -> Identity {
        Identity::from_seed(&[7u8; 32])
    }

    /// A small LMS signer (32 one-time keys, fast to make): the format takes any `M32` set.
    fn lms_signer(seed: u8) -> (lms::LmsPrivateKey, [u8; LMS_KEY_LEN]) {
        let (sk, pk) = lms::LmsPrivateKey::generate(
            lms::LmsParam::Sha256M32H5,
            lms::LmotsParam::Sha256N32W8,
            [seed; 16],
            &[seed; 32],
        )
        .unwrap();
        let mut k = [0u8; LMS_KEY_LEN];
        assert_eq!(pk.encode(&mut k).unwrap(), LMS_KEY_LEN);
        (sk, k)
    }

    fn hybrid(sk: &mut lms::LmsPrivateKey, k: &[u8; LMS_KEY_LEN], img: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; MAX_MANIFEST_LEN];
        let (m, n) = Manifest::sign_hybrid(
            &owner(),
            k,
            sk.reserve().unwrap(),
            &[9; 32],
            Target::App,
            "heltec-v3",
            7,
            img,
            &mut out,
        )
        .unwrap();
        out.truncate(n);
        assert_eq!(m.lms_signer, Some(*k));
        out
    }

    #[test]
    fn hybrid_manifest_round_trips_and_checks_both_signatures() {
        let img = [0x5Au8; 3000];
        let (mut sk, k) = lms_signer(1);
        let b = hybrid(&mut sk, &k, &img);
        assert_eq!(manifest_len(&b[..HEAD_LEN]), Some(b.len()));
        assert_eq!(manifest_len(&b[..HEAD_LEN - 1]), None);
        let m = Manifest::decode(&b).unwrap();
        assert_eq!(m.lms_signer, Some(k));
        assert_eq!(
            (m.version, m.len, m.hash, m.target),
            (7, 3000, image_hash(&img), Target::App)
        );
        assert_eq!(m.signer, owner().public_key());
        // Any changed byte breaks it: the shared fields, the LMS key, either signature.
        for i in [
            5,
            10,
            25,
            40,
            70,
            100,
            140,
            160,
            200,
            220,
            1000,
            b.len() - 1,
        ] {
            let mut x = b.clone();
            x[i] ^= 1;
            assert!(Manifest::decode(&x).is_err(), "byte {i}");
        }
        // Wrong lengths.
        assert_eq!(
            Manifest::decode(&b[..b.len() - 1]),
            Err(ManifestError::Length)
        );
        let mut long = b.clone();
        long.push(0);
        assert_eq!(Manifest::decode(&long), Err(ManifestError::Length));
        // A second signature from the same signer uses the next one-time key, and checks too.
        let b2 = hybrid(&mut sk, &k, &img);
        assert_ne!(b2[HYBRID_SIGNED_LEN + 64..], b[HYBRID_SIGNED_LEN + 64..]);
        assert!(Manifest::decode(&b2).is_ok());
    }

    #[test]
    fn hybrid_signatures_cover_the_same_message() {
        // An LMS signature from one manifest doesn't fit another one (a different image).
        let (mut sk, k) = lms_signer(2);
        let a = hybrid(&mut sk, &k, &[1u8; 100]);
        let mut b = hybrid(&mut sk, &k, &[2u8; 100]);
        b[HYBRID_SIGNED_LEN + 64..].copy_from_slice(&a[HYBRID_SIGNED_LEN + 64..]);
        assert_eq!(Manifest::decode(&b), Err(ManifestError::Lms));
        // Nor does an Ed25519 signature.
        let mut b = hybrid(&mut sk, &k, &[2u8; 100]);
        b[HYBRID_SIGNED_LEN..HYBRID_SIGNED_LEN + 64]
            .copy_from_slice(&a[HYBRID_SIGNED_LEN..HYBRID_SIGNED_LEN + 64]);
        assert_eq!(Manifest::decode(&b), Err(ManifestError::Signature));
    }

    #[test]
    fn firmware_parameters_give_the_documented_length() {
        let mut head = [0u8; HEAD_LEN];
        head[0..4].copy_from_slice(&MAGIC);
        head[4] = FORMAT_HYBRID;
        head[96..100].copy_from_slice(&lms::FIRMWARE_LMS_PARAM.typecode().to_be_bytes());
        head[100..104].copy_from_slice(&lms::FIRMWARE_LMOTS_PARAM.typecode().to_be_bytes());
        assert_eq!(HYBRID_LEN, 2884);
        assert_eq!(manifest_len(&head), Some(HYBRID_LEN));
        // 24-byte-hash sets, and ones whose signature is too long for a device, are refused.
        head[96..100].copy_from_slice(&lms::LmsParam::Sha256M24H15.typecode().to_be_bytes());
        assert_eq!(manifest_len(&head), None);
        head[96..100].copy_from_slice(&lms::LmsParam::Sha256M32H15.typecode().to_be_bytes());
        head[100..104].copy_from_slice(&lms::LmotsParam::Sha256N32W1.typecode().to_be_bytes());
        assert_eq!(manifest_len(&head), None);
        head[4] = 3;
        assert_eq!(manifest_len(&head), None);
        head[4] = FORMAT;
        assert_eq!(manifest_len(&head[..5]), Some(MANIFEST_LEN));
    }

    #[test]
    fn a_device_with_an_lms_owner_takes_hybrid_manifests_from_that_key_only() {
        use proto::Refusal;
        let ed = owner().public_key().0;
        let (mut sk, k) = lms_signer(3);
        let (_, other) = lms_signer(4);
        let hy = Manifest::decode(&hybrid(&mut sk, &k, &[3u8; 10])).unwrap();
        let classic = Manifest::sign(&owner(), Target::App, "heltec-v3", 7, &[3u8; 10]);
        // No LMS key configured (devices provisioned before it): either format.
        assert_eq!(classic.check_owner(&ed, None), Ok(()));
        assert_eq!(hy.check_owner(&ed, None), Ok(()));
        // LMS key configured: hybrid from that key only.
        assert_eq!(hy.check_owner(&ed, Some(&k)), Ok(()));
        assert_eq!(classic.check_owner(&ed, Some(&k)), Err(Refusal::NeedsLms));
        assert_eq!(hy.check_owner(&ed, Some(&other)), Err(Refusal::NotOwner));
        assert_eq!(hy.check_owner(&ed, Some(&k[..55])), Err(Refusal::NotOwner));
        // The Ed25519 key must match whatever the LMS one says.
        assert_eq!(hy.check_owner(&[0; 32], Some(&k)), Err(Refusal::NotOwner));
        assert_eq!(
            Refusal::from_u8(Refusal::NeedsLms as u8),
            Some(Refusal::NeedsLms)
        );
    }

    #[test]
    fn manifest_round_trips_and_checks_signature() {
        let img = [0xA5u8; 1000];
        let m = Manifest::sign(&owner(), Target::App, "heltec-v3", 42, &img);
        let b = m.encode();
        let d = Manifest::decode(&b).unwrap();
        assert_eq!(d, m);
        assert!(d.board_is("heltec-v3"));
        assert_eq!(d.hash, image_hash(&img));
        assert_eq!(d.signer, owner().public_key());
        // Bytes 6–7 (reserved) included: the signature covers them only as 0.
        for i in [5, 6, 7, 10, 25, 40, 70, 100] {
            let mut bad = b;
            bad[i] ^= 1;
            assert!(Manifest::decode(&bad).is_err(), "byte {i}");
        }
        assert_eq!(Manifest::decode(&b[..159]), Err(ManifestError::Length));
    }

    #[test]
    fn config_round_trips() {
        let mut buf = [0xFFu8; 4096];
        let key = [9u8; 32];
        let n = config::encode(
            &[(config::OWNER, &key), (config::NAME, b"node-1")],
            &mut buf,
        )
        .unwrap();
        let c = config::Config::parse(&buf).unwrap(); // erased flash after the blob is fine
        assert_eq!(c.owner(), Some(key));
        assert_eq!(c.get_str(config::NAME), Some("node-1"));
        assert_eq!(c.get(config::WIFI_SSID), None);
        buf[10] ^= 1;
        assert!(config::Config::parse(&buf).is_none());
        assert!(n < 100);
    }
}
