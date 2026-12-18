//! `kin fw`: signed firmware updates and device settings for MCU boards (kin_net::fw,
//! docs/bootloader.md). The owner is this machine's kin identity.
//!
//! ```text
//! kin fw config OUT [name=N] [wifi-ssid=S] [wifi-password=P] [wifi-peer=HOST:PORT] [lora=0|1] [lms=yes|no]
//! kin fw sign IMAGE OUT [target=app|recovery|config] [version=N] [board=heltec-v3] [format=2|1]
//! kin fw push ADDR FILE [target=…] [version=N] [board=…] [format=…]   FILE: a raw image (signed here) or a .rtfw
//! kin fw info ADDR | kin fw reboot ADDR | kin fw recovery ADDR
//! ```
//! ADDR is the device's `kin.fw` address (its log and screen show it). `version` defaults to the
//! current Unix time, so later builds are always newer (rollback protection refuses older ones).
//!
//! Images are signed with the identity's Ed25519 key and its LMS key together (`format=2`, hybrid;
//! the LMS key is `fw_lms.rs`), and a config carries both keys (unless `lms=no`), after which the
//! device takes hybrid images only. `format=1` (Ed25519 alone) is for devices still running
//! firmware older than hybrid manifests.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kin_net::fw::{self, Manifest, Target, proto, proto::Refusal};

use crate::fw_lms::{self, LmsSigner};
use crate::{Opts, Result, client, connect, identity_path, load_identity, parse_addr};

const DEFAULT_BOARD: &str = "heltec-v3";

pub(crate) fn run(o: &Opts, args: &[&str]) -> Result<()> {
    match args {
        ["config", out, kv @ ..] => config(o, Path::new(out), kv),
        ["sign", image, out, kv @ ..] => {
            let (m, mut f, img) = sign(o, Path::new(image), kv)?;
            f.extend_from_slice(&img);
            fs::write(out, f).map_err(|e| format!("{out}: {e}"))?;
            println!(
                "{out}: {:?} v{} {} bytes for {}, {}",
                m.target,
                m.version,
                m.len,
                board_str(&m),
                kind(&m)
            );
            Ok(())
        }
        ["push", addr, file, kv @ ..] => push(o, addr, Path::new(file), kv),
        ["info", addr] => info(o, addr),
        ["reboot", addr] => control(o, addr, proto::REBOOT),
        ["recovery", addr] => control(o, addr, proto::RECOVERY),
        ["screen", addr] => screen(o, addr),
        _ => Err(
            "usage: kin fw config|sign|push|info|screen|reboot|recovery … (see docs/bootloader.md)"
                .into(),
        ),
    }
}

fn kv<'a>(args: &[&'a str], key: &str) -> Result<Option<&'a str>> {
    let mut found = None;
    for a in args {
        let (k, v) = a
            .split_once('=')
            .ok_or_else(|| format!("expected key=value, got {a:?}"))?;
        if k == key {
            found = Some(v);
        }
    }
    Ok(found)
}

fn check_keys(args: &[&str], allowed: &[&str]) -> Result<()> {
    for a in args {
        let k = a.split_once('=').map_or(*a, |(k, _)| k);
        if !allowed.contains(&k) {
            return Err(format!(
                "unknown option {k:?} (allowed: {})",
                allowed.join(", ")
            ));
        }
    }
    Ok(())
}

fn kind(m: &Manifest) -> &'static str {
    if m.lms_signer.is_some() {
        "signed Ed25519 + LMS"
    } else {
        "signed Ed25519 only"
    }
}

fn lms_signer(o: &Opts) -> Result<LmsSigner> {
    LmsSigner::open(&fw_lms::path_for(&identity_path(o)?))
}

fn board_str(m: &Manifest) -> String {
    String::from_utf8_lossy(&m.board)
        .trim_end_matches('\0')
        .to_string()
}

fn config(o: &Opts, out: &Path, args: &[&str]) -> Result<()> {
    check_keys(
        args,
        &[
            "name",
            "wifi-ssid",
            "wifi-password",
            "wifi-peer",
            "lora",
            "lms",
        ],
    )?;
    let owner = load_identity(o)?.public_key().0;
    let owner_lms = match kv(args, "lms")?.unwrap_or("yes") {
        "yes" => Some(*lms_signer(o)?.public_key()),
        "no" => None,
        v => return Err(format!("lms={v:?}: yes or no")),
    };
    let lora: Option<[u8; 1]> = kv(args, "lora")?
        .map(|v| {
            v.parse::<u8>()
                .map(|b| [b])
                .map_err(|_| "lora=0|1|2".to_string())
        })
        .transpose()?;
    let mut entries: Vec<(u8, &[u8])> = vec![(fw::config::OWNER, &owner)];
    if let Some(k) = &owner_lms {
        entries.push((fw::config::OWNER_LMS, k));
    }
    for (key, tag) in [
        ("name", fw::config::NAME),
        ("wifi-ssid", fw::config::WIFI_SSID),
        ("wifi-password", fw::config::WIFI_PASSWORD),
        ("wifi-peer", fw::config::WIFI_PEER),
    ] {
        if let Some(v) = kv(args, key)? {
            entries.push((tag, v.as_bytes()));
        }
    }
    if let Some(l) = &lora {
        entries.push((fw::config::LORA_PRESET, l));
    }
    let mut buf = vec![0u8; fw::config::MAX_LEN];
    let n = fw::config::encode(&entries, &mut buf)
        .ok_or("config too large (values ≤ 255 bytes, total ≤ 1 KiB)")?;
    fs::write(out, &buf[..n]).map_err(|e| format!("{}: {e}", out.display()))?;
    println!(
        "{}: {n} bytes, owner {}{} (flash over USB: firmware/heltec-v3/flash.sh <usb-path> config {}; \
         or over the air: kin fw push ADDR {} target=config)",
        out.display(),
        crate::hex(&owner),
        if owner_lms.is_some() {
            " with its LMS key: the device will take hybrid images only"
        } else {
            ""
        },
        out.display(),
        out.display()
    );
    Ok(())
}

/// The manifest, its bytes, and the image.
fn sign(o: &Opts, path: &Path, args: &[&str]) -> Result<(Manifest, Vec<u8>, Vec<u8>)> {
    check_keys(args, &["target", "version", "board", "format"])?;
    let img = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if img.len() >= 5 && img[..4] == fw::MAGIC {
        // Already signed (.rtfw): manifest ‖ image.
        let n = fw::manifest_len(&img[..img.len().min(fw::HEAD_LEN)])
            .filter(|&n| n <= img.len())
            .ok_or("signed file: bad manifest")?;
        let m = Manifest::decode(&img[..n]).map_err(|e| format!("bad manifest: {e:?}"))?;
        let body = img[n..].to_vec();
        if fw::image_hash(&body) != m.hash || body.len() as u32 != m.len {
            return Err("signed file: image doesn't match its manifest".into());
        }
        return Ok((m, img[..n].to_vec(), body));
    }
    let hybrid = match kv(args, "format")?.unwrap_or("2") {
        "2" => true,
        "1" => false,
        f => {
            return Err(format!(
                "format={f:?}: 2 (Ed25519 + LMS) or 1 (Ed25519 only)"
            ));
        }
    };
    let target = match kv(args, "target")?.unwrap_or("app") {
        "app" => Target::App,
        "recovery" => Target::Recovery,
        "config" => Target::Config,
        t => return Err(format!("target {t:?}: app, recovery or config")),
    };
    if target != Target::Config && img.first() != Some(&0xE9) {
        return Err(format!(
            "{}: not an ESP image (make one with espflash save-image)",
            path.display()
        ));
    }
    let version = match kv(args, "version")? {
        Some(v) => v.parse().map_err(|_| format!("version {v:?}"))?,
        None => SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as u32),
    };
    let board = kv(args, "board")?.unwrap_or(DEFAULT_BOARD);
    let id = load_identity(o)?;
    if !hybrid {
        let m = Manifest::sign(&id, target, board, version, &img);
        return Ok((m, m.encode().to_vec(), img));
    }
    let mut lms = lms_signer(o)?;
    let key = *lms.public_key();
    let ticket = lms.reserve()?;
    let left = lms.remaining();
    let mut out = vec![0u8; fw::MAX_MANIFEST_LEN];
    eprintln!("signing with the LMS key ({left} one-time keys left; a few seconds) …");
    let (m, n) = Manifest::sign_hybrid(
        &id,
        &key,
        ticket,
        &fw_lms::randomizer(),
        target,
        board,
        version,
        &img,
        &mut out,
    )
    .map_err(|e| format!("signing: {e:?}"))?;
    out.truncate(n);
    if left < 1000 {
        eprintln!(
            "warning: {left} LMS one-time keys left; make a new key and provision devices with it soon"
        );
    }
    Ok((m, out, img))
}

fn push(o: &Opts, addr: &str, path: &Path, args: &[&str]) -> Result<()> {
    let (m, manifest, img) = sign(o, path, args)?;
    let addr = parse_addr(addr)?;
    let ep = client(o)?;
    let (c, hs) = connect(&ep, &addr)?;
    eprintln!(
        "connected in {:.0} ms; {:?} v{} {} bytes",
        hs.as_secs_f64() * 1e3,
        m.target,
        m.version,
        m.len
    );
    let mut s = c.open_stream().map_err(|e| e.to_string())?;
    let serr = |e: io::Error| format!("stream: {e}");
    s.write_all(&manifest).map_err(serr)?;
    s.flush().map_err(serr)?;

    // 'O' offset, or 'E' code text. The device erases the target first (a few seconds).
    let mut head = [0u8; 1];
    s.read_exact(&mut head).map_err(serr)?;
    let offset = match head[0] {
        proto::ACCEPT => {
            let mut o4 = [0u8; 4];
            s.read_exact(&mut o4).map_err(serr)?;
            u32::from_le_bytes(o4)
        }
        proto::ERROR => {
            let why = refusal(&mut s);
            return Err(
                if m.lms_signer.is_some() && why.contains(Refusal::BadManifest.text()) {
                    format!(
                        "{why} (a device running firmware from before hybrid manifests takes format=1 only)"
                    )
                } else {
                    why
                },
            );
        }
        b => return Err(format!("unexpected reply byte {b:#x}")),
    };
    if offset > 0 {
        eprintln!("resuming at {offset} bytes");
    }
    let start = Instant::now();
    s.write_all(&img[offset as usize..]).map_err(serr)?;
    s.finish().map_err(serr)?;
    // The endpoint takes the whole image at once; the device's answer comes once it has all of
    // it and checked it (seconds over USB, minutes over LoRa). Show that something is moving.
    let done = std::sync::atomic::AtomicBool::new(false);
    let mut rest = Vec::new();
    let read = std::thread::scope(|sc| {
        sc.spawn(|| {
            while !done.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(500));
                if let Ok(st) = c.stats() {
                    let t = st.transport;
                    eprint!(
                        "\r{:>5.0} s  {} packets sent, {} lost, rtt {:.0} ms   ",
                        start.elapsed().as_secs_f64(),
                        t.packets_sent,
                        t.packets_lost,
                        t.srtt_us as f64 / 1000.0
                    );
                }
            }
        });
        let r = s.read_to_end(&mut rest);
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        r
    });
    read.map_err(serr)?;
    eprintln!(
        "\rtransferred and checked in {:.1} s ({:.1} kB/s)                        ",
        start.elapsed().as_secs_f64(),
        img.len() as f64 / 1e3 / start.elapsed().as_secs_f64()
    );
    let _ = c.close();
    match rest.first() {
        Some(&proto::DONE) => {
            println!(
                "installed {:?} v{}: the device reboots{}",
                m.target,
                m.version,
                if m.target == Target::App {
                    " into it on trial (it confirms itself after ~20 s, else kinboot rolls back)"
                } else {
                    ""
                }
            );
            Ok(())
        }
        Some(&proto::ERROR) => Err(refusal(&mut &rest[1..])),
        _ => Err("no result from the device (stream ended)".into()),
    }
}

fn refusal(r: &mut impl Read) -> String {
    let mut rest = Vec::new();
    let _ = r.read_to_end(&mut rest);
    let code = rest.first().copied().and_then(Refusal::from_u8);
    let text = rest
        .get(1..)
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    match code {
        Some(c) => format!("device refused: {} ({c:?})", c.text()),
        None => format!("device refused: {text}"),
    }
}

fn info(o: &Opts, addr: &str) -> Result<()> {
    let r = request(o, addr, proto::INFO)?;
    match r.split_first() {
        Some((&proto::INFO_REPLY, text)) => {
            println!("{}", String::from_utf8_lossy(text));
            Ok(())
        }
        _ => Err("unexpected reply".into()),
    }
}

/// Prints the device's screen (128×64) with half-block characters: 128 columns × 32 lines
/// (a terminal at least 130 wide).
fn screen(o: &Opts, addr: &str) -> Result<()> {
    let addr = parse_addr(addr)?;
    let ep = client(o)?;
    let (c, _) = connect(&ep, &addr)?;
    let mut fb = vec![0u8; 128 * usize::from(proto::SCREEN_PAGES)];
    let mut buf = [0u8; 512];
    for page in 0..proto::SCREEN_PAGES {
        let mut got = false;
        for _ in 0..5 {
            c.send_datagram(&[proto::SCREEN, page])
                .map_err(|e| format!("send: {e}"))?;
            match c.recv_datagram_timeout(&mut buf, Duration::from_secs(2)) {
                Ok(n) if n == 130 && buf[0] == proto::SCREEN_REPLY && buf[1] == page => {
                    let p = usize::from(page) * 128;
                    fb[p..p + 128].copy_from_slice(&buf[2..130]);
                    got = true;
                    break;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
                Err(e) => return Err(format!("session closed: {e}")),
            }
        }
        if !got {
            let _ = c.close();
            return Err(format!(
                "no reply for screen page {page} (firmware without `kin fw screen`?)"
            ));
        }
    }
    let _ = c.close();
    print!("{}", render_screen(&fb));
    Ok(())
}

/// 128×64 framebuffer (pages of 128 columns, bit 0 at the top) as 32 lines of 128 half-block
/// characters, framed.
fn render_screen(fb: &[u8]) -> String {
    let px = |x: usize, y: usize| {
        fb.get((y / 8) * 128 + x)
            .is_some_and(|b| b >> (y % 8) & 1 == 1)
    };
    let mut s = String::new();
    s.push('┌');
    s.extend(std::iter::repeat_n('─', 128));
    s.push_str("┐\n");
    for row in 0..32 {
        s.push('│');
        for x in 0..128 {
            s.push(match (px(x, row * 2), px(x, row * 2 + 1)) {
                (false, false) => ' ',
                (true, false) => '▀',
                (false, true) => '▄',
                (true, true) => '█',
            });
        }
        s.push_str("│\n");
    }
    s.push('└');
    s.extend(std::iter::repeat_n('─', 128));
    s.push_str("┘\n");
    s
}

fn control(o: &Opts, addr: &str, op: u8) -> Result<()> {
    match request(o, addr, op)?.first() {
        Some(&proto::REBOOT_ACK) => {
            println!(
                "{}",
                if op == proto::RECOVERY {
                    "rebooting into recovery"
                } else {
                    "rebooting"
                }
            );
            Ok(())
        }
        Some(&proto::NOT_OWNER) => Err("refused: this identity isn't the device's owner".into()),
        _ => Err("unexpected reply".into()),
    }
}

/// One datagram, retried, waiting for any reply.
fn request(o: &Opts, addr: &str, op: u8) -> Result<Vec<u8>> {
    let addr = parse_addr(addr)?;
    let ep = client(o)?;
    let (c, _) = connect(&ep, &addr)?;
    let mut buf = [0u8; 512];
    for _ in 0..5 {
        c.send_datagram(&[op]).map_err(|e| format!("send: {e}"))?;
        match c.recv_datagram_timeout(&mut buf, Duration::from_secs(2)) {
            Ok(n) => {
                let _ = c.close();
                return Ok(buf[..n].to_vec());
            }
            Err(e) if e.kind() == io::ErrorKind::TimedOut => {}
            Err(e) => return Err(format!("session closed: {e}")),
        }
    }
    let _ = c.close();
    Err("no reply".into())
}

#[cfg(test)]
mod screen_tests {
    use super::render_screen;

    #[test]
    fn half_blocks() {
        let mut fb = vec![0u8; 1024];
        fb[0] = 0b0000_0011; // pixels (0,0) and (0,1): a full block
        fb[1] = 0b0000_0001; // (1,0): upper half
        fb[2] = 0b0000_0010; // (2,1): lower half
        fb[1023] = 0x80; // (127,63)
        let s = render_screen(&fb);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(lines.len(), 34);
        assert!(lines[1].starts_with("│█▀▄ "));
        assert!(lines[32].ends_with("▄│"));
    }
}
