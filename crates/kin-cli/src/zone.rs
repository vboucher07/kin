//! Global names (docs/naming.md): running a zone's registry, signing root lists, resolving.
//!
//! ```text
//! kin zone init <DIR> <ZONE> --key <KEYFILE>        a registry for ZONE (`ca`, `qc.ca`); the key is
//!                                                   the zone's site key (kin site new)
//! kin zone grant <DIR> <LABEL> <HOLDER> --key K [--recovery KEY] [--days N] [--hint KEY@HOST:PORT]...
//! kin zone handover <DIR> <LABEL> <NEW KEY> <HANDOVER> --key K
//! kin zone submit <DIR> <REQUEST FILE> --key K      log a recovery request or a cancel
//! kin zone tick <DIR> --key K                       log the requests in DIR/inbox/, grant recoveries due
//! kin zone list <DIR>                               grants and pending recoveries
//! kin zone scripts <DIR> [SCRIPT...]                show or set the scripts the zone grants
//!                                                   (latin, cyrillic, greek, han, …; default latin)
//!
//! Claims by proof of control (naming.md §8 Q1, §4.5), signed by the key that wants the name
//! (DNS claims are checked with the resolver in `<DIR>/dns`, IP:PORT, else the system's):
//! kin zone claim-sign <NAME> --key KEYFILE --dns [--recovery KEY] [--out FILE]
//!                       the DNS name's `_kin` TXT record must name the key's site
//! kin zone claim-sign <NUMBER.tel.ZONE> --key KEYFILE --number [--code CODE] [--out FILE]
//!                       without --code: asks the registry to send a code to the number
//! kin zone send <FILE>                              sends a claim, recovery or cancel to its zone
//! The registry acts on them at its next `tick` (`--every SECS` keeps ticking). Number codes go
//! out through `<DIR>/send-code` (an executable the operator provides: `send-code ZONE NUMBER
//! CODE`), or are printed for the operator to send by hand.
//!
//! Watching the logs (§5.5):
//! kin zone watch <ZONE> [LABEL...]                  the zone's whole log, checked against its
//!                                                   signed head and the head kept; its grants
//! kin zone heads                                    the heads kept, and forks seen
//!
//! kin zone handover-sign <NEW KEY> --key OLDKEYFILE           prints HANDOVER for the registry
//! kin zone recover-sign <NAME> <NEW KEY> --key RECOVERYKEYFILE [--out FILE]
//! kin zone cancel-sign <NAME> --key HOLDERKEYFILE [--out FILE]
//!
//! kin zone key <KEYFILE>                          its public key (for `keyholder` and `zone` lines)
//! kin zone root <SPEC> --out FILE                   a root list (naming.md §5.6), unsigned
//! kin zone root-sign <FILE> --key KEYFILE           adds this keyholder's signature
//! kin zone root-show <FILE>
//! kin zone install-root <FILE>                      trust it: ~/.config/kin/root.rtl (an update must
//!                                                   be signed by k of the installed list's keyholders)
//!
//! kin resolve <NAME> [--service S]                  §2.1 input rules, the grants, the holder's site
//! rtr dial <DIGITS> [--home tel.ca] [--names-only]  §4.5: the names, each resolved for `call`
//! rtr emergency                                     §4.4: who answers calls for help here
//! ```
//!
//! A registry's directory holds `zone` (its name), `log` (every signed entry, each preceded by
//! its length as a varint) and `head` (the log's signed tree head). `kin serve-web --zone DIR`
//! serves its grants; the key stays with whoever runs the commands above.

use std::path::{Path, PathBuf};

use kin_apps::web::base32_encode;
use kin_apps::web::names::{Hint, SiteRecord, site_id};
use kin_apps::web::wire::put_varint;
use kin_apps::zone::claim::{CODE_TRIES, CODE_WINDOW, Claim, Proof, number_code};
use kin_apps::zone::grant::{Grant, Proven, Recovery};
use kin_apps::zone::label::normalize_name;
use kin_apps::zone::log::TreeHead;
use kin_apps::zone::registry::Registry;
use kin_apps::zone::resolve::{Dial, Input, classify_input, resolve_dial, word_choices};
use kin_apps::zone::root::{RootList, parse_text};
use kin_crypto::ed25519::SigningKey;

use crate::Result;
use crate::forward::{config_dir, flag_pairs, last_flag};
use crate::site::{now, parse_key, read_seed};

const DEFAULT_DAYS: u64 = 365;
/// Log entries per `/.log/entries/` answer.
pub const ENTRIES_PAGE: usize = 256;

/// A registry's directory.
#[derive(Debug, Clone)]
pub struct ZoneDir(pub PathBuf);

impl ZoneDir {
    pub fn name(&self) -> Result<String> {
        let p = self.0.join("zone");
        let t = std::fs::read_to_string(&p)
            .map_err(|e| format!("{}: {e} (kin zone init)", p.display()))?;
        Ok(t.trim().to_string())
    }

    pub fn entries(&self) -> Result<Vec<Vec<u8>>> {
        let p = self.0.join("log");
        let b = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            let mut j = i;
            let n = proto_varint(&b, &mut j).ok_or_else(|| format!("{}: corrupt", p.display()))?
                as usize;
            let e = b
                .get(j..j + n)
                .ok_or_else(|| format!("{}: truncated", p.display()))?;
            out.push(e.to_vec());
            i = j + n;
        }
        Ok(out)
    }

    pub fn head(&self) -> Result<TreeHead> {
        let p = self.0.join("head");
        let b = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        TreeHead::decode(&b).map_err(|e| format!("{}: {e}", p.display()))
    }

    /// The registry as its log says, checked against the zone key in the head's signature.
    pub fn load(&self, key: [u8; 32]) -> Result<Registry> {
        let mut r = Registry::replay(&self.name()?, key, self.entries()?)?;
        r.scripts = self.scripts();
        Ok(r)
    }

    /// The scripts the zone grants (`<DIR>/scripts`, one per line or space-separated).
    pub fn scripts(&self) -> Vec<String> {
        let t = std::fs::read_to_string(self.0.join("scripts")).unwrap_or_default();
        let v: Vec<String> = t.split_whitespace().map(str::to_ascii_lowercase).collect();
        if v.is_empty() {
            vec!["latin".into()]
        } else {
            v
        }
    }

    /// The consistency proof between two sizes of the log, both within the served head.
    pub fn consistency(&self, from: u64, to: u64) -> Result<Vec<u8>> {
        let r = self.load(self.key_of()?)?;
        if to > self.head()?.size {
            return Err("beyond the signed head".into());
        }
        let p = r.consistency_between(from, to).ok_or("no such sizes")?;
        Ok(p.concat())
    }

    /// Up to [`ENTRIES_PAGE`] log entries from index `from`, within the served head, each
    /// preceded by its length as a varint.
    pub fn entries_from(&self, from: u64) -> Result<Vec<u8>> {
        let size = self.head()?.size as usize;
        let mut out = Vec::new();
        for e in self
            .entries()?
            .into_iter()
            .take(size)
            .skip(from as usize)
            .take(ENTRIES_PAGE)
        {
            put_varint(&mut out, e.len() as u64);
            out.extend_from_slice(&e);
        }
        Ok(out)
    }

    /// The zone key, from the head's signature: the key that signed the first grant, or `key`.
    fn key_of(&self) -> Result<[u8; 32]> {
        let entries = self.entries()?;
        let head = self.head()?;
        // An empty log: the head is all there is; try the grants' granter otherwise.
        for e in &entries {
            if let Ok(g) = Grant::decode(e) {
                return Ok(g.granter);
            }
        }
        std::fs::read(self.0.join("key.pub"))
            .ok()
            .and_then(|b| b.try_into().ok())
            .filter(|k| head.verify(k))
            .ok_or_else(|| format!("{}: no zone key", self.0.display()))
    }

    /// Writes the new entries and a fresh signed head (log first, so a crash leaves a log the head
    /// doesn't yet cover, never the reverse).
    fn save(&self, r: &Registry, seed: &[u8; 32]) -> Result<()> {
        let mut b = Vec::new();
        for e in &r.entries {
            put_varint(&mut b, e.len() as u64);
            b.extend_from_slice(e);
        }
        write_atomic(&self.0.join("log"), &b)?;
        write_atomic(&self.0.join("head"), &r.head(seed, now()).encode())
    }

    /// Serves one label's grant: `None` if the zone has none.
    pub fn proven(&self, label: &str) -> Result<Option<Proven>> {
        let r = self.load(self.key_of()?)?;
        let head = self.head()?;
        if r.get(label).is_none() {
            return Ok(None);
        }
        r.prove_at(label, &head)
            .map(Some)
            .ok_or_else(|| "the head doesn't cover the log (kin zone tick)".into())
    }
}

fn proto_varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for k in 0..10 {
        let x = *b.get(*i + k)?;
        v |= u64::from(x & 0x7f) << (7 * k);
        if x & 0x80 == 0 {
            *i += k + 1;
            return Some(v);
        }
    }
    None
}

fn write_atomic(p: &Path, b: &[u8]) -> Result<()> {
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, b)
        .and_then(|()| std::fs::rename(&tmp, p))
        .map_err(|e| format!("{}: {e}", p.display()))
}

fn key_arg(s: &str) -> Result<[u8; 32]> {
    parse_key(s).ok_or_else(|| format!("bad key {s:?}: 64 hex digits or 52 base32 characters"))
}

fn open_with_key(dir: &str, pairs: &[(&str, &str)]) -> Result<(ZoneDir, Registry, [u8; 32])> {
    let seed = read_seed(last_flag(pairs, "--key").ok_or("needs --key KEYFILE (the zone's key)")?)?;
    let zd = ZoneDir(PathBuf::from(dir));
    let key = SigningKey::from_seed(&seed).public_key();
    let r = zd.load(key)?;
    Ok((zd, r, seed))
}

fn print_grant(g: &Grant) {
    println!("{}", grant_line(g));
}

fn grant_line(g: &Grant) -> String {
    format!(
        "{}  holder {}  ({:?}) until {}{}",
        g.name(),
        base32_encode(&site_id(&g.holder)),
        g.kind,
        g.expires,
        if g.recovery.is_some() {
            ", recovery key set"
        } else {
            ""
        }
    )
}

/// Sends a number's code through `<DIR>/send-code ZONE NUMBER CODE`, or prints it for the
/// operator.
fn send_code(zd: &ZoneDir, c: &Claim, code: &str) -> String {
    let hook = zd.0.join("send-code");
    if !hook.exists() {
        return format!(
            "code for {}.{}: {code} (no {}: send it to the number by hand)",
            c.label,
            c.zone,
            hook.display()
        );
    }
    match std::process::Command::new(&hook)
        .args([&c.zone, &c.label, code])
        .status()
    {
        Ok(s) if s.success() => format!("code sent to {}.{}", c.label, c.zone),
        Ok(s) => format!("{}: exited with {s}", hook.display()),
        Err(e) => format!("{}: {e}", hook.display()),
    }
}

/// Counts a wrong code for `label` in this window; false once [`CODE_TRIES`] are used.
fn try_code(zd: &ZoneDir, label: &str, t: u64) -> bool {
    let p = zd.0.join("tries").join(label);
    let window = t / CODE_WINDOW;
    let (w, n) = std::fs::read_to_string(&p)
        .ok()
        .and_then(|s| {
            let (a, b) = s.trim().split_once(' ')?;
            Some((a.parse::<u64>().ok()?, b.parse::<u32>().ok()?))
        })
        .unwrap_or((window, 0));
    let n = if w == window { n } else { 0 };
    let _ = std::fs::create_dir_all(zd.0.join("tries"));
    let _ = std::fs::write(&p, format!("{window} {}", n + 1));
    n < CODE_TRIES
}

/// Acts on one request (a recovery, a cancel or a claim): what happened, for the log of `tick`.
fn process(
    zd: &ZoneDir,
    r: &mut Registry,
    seed: &[u8; 32],
    b: &[u8],
    t: u64,
    valid: u64,
) -> Result<String> {
    if !b.starts_with(b"KINK") {
        let i = r.request(b, t).map_err(|e| e.to_string())?;
        return Ok(format!("logged as entry {i}"));
    }
    let c = Claim::decode(b).map_err(|e| e.to_string())?;
    let name = format!("{}.{}", c.label, c.zone);
    let txts = match &c.proof {
        Proof::Dns => {
            // `<DIR>/dns` (IP:PORT) picks the resolver; else $KIN_DNS or the system's.
            let server = match std::fs::read_to_string(zd.0.join("dns")) {
                Ok(t) => t
                    .trim()
                    .parse()
                    .map_err(|_| format!("{}/dns: not IP:PORT", zd.0.display()))?,
                Err(_) => kin_web::names::dns_server()?,
            };
            kin_web::names::query_txt(server, &format!("_kin.{}", c.dns_name()))?
        }
        Proof::Number { code: None } => {
            if c.zone != r.zone {
                return Err("a claim for another zone".into());
            }
            if !kin_apps::zone::resolve::is_number(&c.label) {
                return Err(format!("{name}: not a number"));
            }
            let code = number_code(seed, &c.zone, &c.label, &c.holder, t / CODE_WINDOW);
            return Ok(send_code(zd, &c, &code));
        }
        Proof::Number { code: Some(_) } => {
            if !try_code(zd, &c.label, t) {
                return Err(format!(
                    "{name}: too many wrong codes; ask for a new one in {} minutes",
                    CODE_WINDOW / 60
                ));
            }
            Vec::new()
        }
    };
    let p = r
        .claim(seed, &c, &txts, t, valid)
        .map_err(|e| format!("{name}: {e}"))?;
    let g = Grant::decode(&p.grant).map_err(|e| e.to_string())?;
    Ok(format!(
        "{name} granted to {} by proof of control ({:?})",
        base32_encode(&site_id(&g.holder)),
        g.kind
    ))
}

fn days_of(pairs: &[(&str, &str)]) -> Result<u64> {
    last_flag(pairs, "--days").map_or(Ok(DEFAULT_DAYS), |d| {
        d.parse().map_err(|_| "bad --days".to_string())
    })
}

/// One `tick`: the inbox, then recoveries due. Returns what happened.
fn tick_once(dir: &str, pairs: &[(&str, &str)]) -> Result<Vec<String>> {
    let (zd, mut r, seed) = open_with_key(dir, pairs)?;
    let t = now();
    let valid = days_of(pairs)? * 86400;
    let mut out = Vec::new();
    let inbox = Path::new(dir).join("inbox");
    let mut files: Vec<_> = std::fs::read_dir(&inbox)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .collect();
    files.sort();
    for f in files {
        let b = std::fs::read(&f).unwrap_or_default();
        out.push(match process(&zd, &mut r, &seed, &b, t, valid) {
            Ok(w) => format!("{}: {w}", f.display()),
            Err(w) => format!("{}: refused: {w}", f.display()),
        });
        let _ = std::fs::remove_file(&f);
    }
    for l in r.tick(&seed, t, valid) {
        out.push(format!("recovered: {l}"));
    }
    zd.save(&r, &seed)?;
    Ok(out)
}

/// `kin zone ...`
pub fn run(args: &[&str]) -> Result<()> {
    match args {
        ["init", dir, zone, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key", "--scripts"])?;
            let seed = read_seed(last_flag(&pairs, "--key").ok_or("init needs --key KEYFILE")?)?;
            let zone = normalize_name(zone).map_err(|e| e.to_string())?;
            let p = Path::new(dir);
            if p.join("log").exists() {
                return Err(format!("{dir} already holds a zone"));
            }
            std::fs::create_dir_all(p.join("inbox")).map_err(|e| format!("{dir}: {e}"))?;
            std::fs::write(p.join("zone"), format!("{zone}\n")).map_err(|e| e.to_string())?;
            let key = SigningKey::from_seed(&seed).public_key();
            std::fs::write(p.join("key.pub"), key).map_err(|e| e.to_string())?;
            if let Some(s) = last_flag(&pairs, "--scripts") {
                std::fs::write(p.join("scripts"), s.replace(',', " ") + "\n").map_err(|e| e.to_string())?;
            }
            let zd = ZoneDir(p.into());
            zd.save(&Registry::new(&zone, key), &seed)?;
            println!("zone {zone} in {dir}; zone key {} (site {})", kin_apps::to_hex(&key), base32_encode(&site_id(&key)));
            println!("its site record must claim it: `domain {zone}` in the spec (kin site sign), served with kin serve-web --zone {dir}");
            Ok(())
        }
        ["grant", dir, label, holder, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key", "--recovery", "--days", "--hint"])?;
            let (zd, mut r, seed) = open_with_key(dir, &pairs)?;
            let label = kin_apps::zone::label::normalize_label(label).map_err(|e| e.to_string())?;
            let recovery = last_flag(&pairs, "--recovery").map(key_arg).transpose()?;
            let days = last_flag(&pairs, "--days").map_or(Ok(DEFAULT_DAYS), |d| d.parse().map_err(|_| "bad --days".to_string()))?;
            let hints = pairs
                .iter()
                .filter(|p| p.0 == "--hint")
                .map(|p| Hint::parse(p.1).ok_or_else(|| format!("bad hint {:?}", p.1)))
                .collect::<Result<Vec<_>>>()?;
            let p = r.grant(&seed, &label, key_arg(holder)?, recovery, hints, now(), days * 86400).map_err(|e| e.to_string())?;
            zd.save(&r, &seed)?;
            print_grant(&Grant::decode(&p.grant).map_err(|e| e.to_string())?);
            Ok(())
        }
        ["handover", dir, label, new_key, handover, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key", "--days"])?;
            let (zd, mut r, seed) = open_with_key(dir, &pairs)?;
            let h = kin_apps::parse_hex::<96>(handover).ok_or("HANDOVER: the 192 hex digits kin zone handover-sign prints")?;
            let old: [u8; 32] = h[..32].try_into().expect("32");
            let sig: [u8; 64] = h[32..].try_into().expect("64");
            let days = last_flag(&pairs, "--days").map_or(Ok(DEFAULT_DAYS), |d| d.parse().map_err(|_| "bad --days".to_string()))?;
            let p = r.handover(&seed, label, key_arg(new_key)?, old, &sig, now(), days * 86400).map_err(|e| e.to_string())?;
            zd.save(&r, &seed)?;
            print_grant(&Grant::decode(&p.grant).map_err(|e| e.to_string())?);
            Ok(())
        }
        ["submit", dir, file, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key", "--days"])?;
            let (zd, mut r, seed) = open_with_key(dir, &pairs)?;
            let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let w = process(&zd, &mut r, &seed, &b, now(), days_of(&pairs)? * 86400)?;
            zd.save(&r, &seed)?;
            println!("{w}");
            for p in &r.pending {
                println!("pending: {} → {} at {}", p.label, base32_encode(&site_id(&p.new_key)), p.due);
            }
            Ok(())
        }
        ["tick", dir, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key", "--days", "--every"])?;
            let every = last_flag(&pairs, "--every").map(|s| s.parse::<u64>().map_err(|_| "bad --every".to_string())).transpose()?;
            loop {
                for l in tick_once(dir, &pairs)? {
                    println!("{l}");
                }
                match every {
                    Some(n) => std::thread::sleep(std::time::Duration::from_secs(n.max(1))),
                    None => return Ok(()),
                }
            }
        }
        ["scripts", dir, scripts @ ..] => {
            let zd = ZoneDir(PathBuf::from(dir));
            zd.name()?;
            if !scripts.is_empty() {
                std::fs::write(zd.0.join("scripts"), scripts.join(" ").to_ascii_lowercase() + "\n").map_err(|e| e.to_string())?;
            }
            println!("{} grants labels in: {}", zd.name()?, zd.scripts().join(", "));
            Ok(())
        }
        ["claim-sign", name, rest @ ..] => {
            let dns = rest.contains(&"--dns");
            let number = rest.contains(&"--number");
            let rest: Vec<&str> = rest.iter().copied().filter(|a| *a != "--dns" && *a != "--number").collect();
            let pairs = flag_pairs(&rest, &["--key", "--recovery", "--code", "--out"])?;
            let seed = read_seed(last_flag(&pairs, "--key").ok_or("needs --key KEYFILE (the key that wants the name)")?)?;
            let name = normalize_name(name).map_err(|e| e.to_string())?;
            let (label, zone) = name.split_once('.').ok_or("NAME: label.zone")?;
            let proof = match (dns, number) {
                (true, false) => Proof::Dns,
                (false, true) => Proof::Number { code: last_flag(&pairs, "--code").map(str::to_string) },
                _ => return Err("claim-sign needs --dns or --number".into()),
            };
            let recovery = last_flag(&pairs, "--recovery").map(key_arg).transpose()?;
            let asks_code = matches!(proof, Proof::Number { code: None });
            let b = Claim::sign(zone, label, recovery, now(), proof, &seed);
            let out = last_flag(&pairs, "--out").unwrap_or("claim.kin");
            std::fs::write(out, &b).map_err(|e| format!("{out}: {e}"))?;
            println!("wrote {out}: send it with kin zone send {out}{}", if asks_code { "; the registry texts a code to the number, then sign again with --code CODE and send that" } else { "" });
            Ok(())
        }
        ["heads"] => {
            let store = crate::site::store().ok_or("no config dir: set HOME")?;
            let (heads, forks) = store.heads();
            for (k, h) in &heads {
                println!("zone key {}…  size {}  time {}", &k[..16], h.size, h.time);
            }
            if heads.is_empty() {
                println!("no zone heads kept yet");
            }
            for f in &forks {
                println!("FORK evidence: {}", f.display());
            }
            Ok(())
        }
        ["list", dir] => {
            let zd = ZoneDir(PathBuf::from(dir));
            let r = zd.load(zd.key_of()?)?;
            let head = zd.head()?;
            println!("zone {}: {} log entries, head size {} at {}", r.zone, r.entries.len(), head.size, head.time);
            for g in r.grants() {
                print_grant(g);
            }
            for p in &r.pending {
                println!("pending recovery: {} → {} at {}", p.label, base32_encode(&site_id(&p.new_key)), p.due);
            }
            Ok(())
        }
        ["key", file] => {
            let seed = read_seed(file)?;
            let pk = SigningKey::from_seed(&seed).public_key();
            println!("{}", kin_apps::to_hex(&pk));
            Ok(())
        }
        ["handover-sign", new_key, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key"])?;
            let seed = read_seed(last_flag(&pairs, "--key").ok_or("needs --key OLDKEYFILE")?)?;
            let (old, sig) = SiteRecord::rotation_signature(&seed, &key_arg(new_key)?);
            println!("{}{}", kin_apps::to_hex(&old), kin_apps::to_hex(&sig));
            Ok(())
        }
        [kind @ ("recover-sign" | "cancel-sign"), name, rest @ ..] => {
            let cancel = *kind == "cancel-sign";
            let (new_key, rest) = if cancel { (None, rest) } else {
                let (k, r) = rest.split_first().ok_or("recover-sign <NAME> <NEW KEY> --key RECOVERYKEYFILE")?;
                (Some(key_arg(k)?), r)
            };
            let pairs = flag_pairs(rest, &["--key", "--out"])?;
            let seed = read_seed(last_flag(&pairs, "--key").ok_or("needs --key KEYFILE")?)?;
            let name = normalize_name(name).map_err(|e| e.to_string())?;
            let (label, zone) = name.split_once('.').ok_or("NAME: label.zone")?;
            let me = SigningKey::from_seed(&seed).public_key();
            let b = Recovery::sign(zone, label, new_key.unwrap_or(me), now(), cancel, &seed);
            let out = last_flag(&pairs, "--out").unwrap_or(if cancel { "cancel.kin" } else { "recover.kin" });
            std::fs::write(out, &b).map_err(|e| format!("{out}: {e}"))?;
            println!("wrote {out}: send it with kin zone send {out} (or the registry runs kin zone submit with it)");
            Ok(())
        }
        ["root", spec, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--out"])?;
            let text = std::fs::read_to_string(spec).map_err(|e| format!("{spec}: {e}"))?;
            let r = parse_text(&text, now()).map_err(|e| format!("{spec}: {e}"))?;
            let out = last_flag(&pairs, "--out").unwrap_or("root.rtl");
            std::fs::write(out, r.encode(&[])).map_err(|e| format!("{out}: {e}"))?;
            println!("wrote {out}: now each keyholder runs kin zone root-sign {out} --key THEIR-KEYFILE ({} of {} needed)", r.threshold, r.keyholders.len());
            Ok(())
        }
        ["root-sign", file, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--key"])?;
            let seed = read_seed(last_flag(&pairs, "--key").ok_or("needs --key KEYFILE")?)?;
            let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let (r, body, mut sigs) = RootList::decode(&b).map_err(|e| e.to_string())?;
            let me = SigningKey::from_seed(&seed).public_key();
            let idx = r.keyholders.iter().position(|k| *k == me).ok_or("this key is not a keyholder of the list")? as u64;
            sigs.retain(|s| s.0 != idx);
            sigs.push((idx, RootList::signature(&body, &seed)));
            std::fs::write(file, r.encode(&sigs)).map_err(|e| format!("{file}: {e}"))?;
            println!("signed as keyholder {idx}: {} of {} signatures", sigs.len(), r.threshold);
            Ok(())
        }
        ["root-show", file] => {
            let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let (r, _, sigs) = RootList::decode(&b).map_err(|e| e.to_string())?;
            let ok = RootList::verify_self(&b).is_ok();
            println!("root list serial {}, {} of {} keyholders, {} signature(s): {}", r.serial, r.threshold, r.keyholders.len(), sigs.len(), if ok { "valid" } else { "NOT ENOUGH VALID SIGNATURES" });
            for z in &r.zones {
                println!("zone {:<8} {} ({} hint(s))", z.name, kin_apps::to_hex(&z.key), z.hints.len());
            }
            for (c, z) in &r.dialling {
                println!("dial +{c:<4} {}", z.join(" "));
            }
            Ok(())
        }
        ["install-root", file] => {
            let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let dir = config_dir().ok_or("no config dir: set HOME")?;
            let installed = dir.join("root.rtl");
            let r = match std::fs::read(&installed).ok().and_then(|o| RootList::verify_self(&o).ok()) {
                Some(cur) => cur.verify_update(&b).map_err(|e| format!("{file} doesn't update the installed root list: {e}"))?,
                None => RootList::verify_self(&b).map_err(|e| e.to_string())?,
            };
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            std::fs::write(&installed, &b).map_err(|e| format!("{}: {e}", installed.display()))?;
            println!("installed root list serial {} ({} zones) at {}", r.serial, r.zones.len(), installed.display());
            Ok(())
        }
        _ => Err("usage: kin zone init|grant|handover|submit|tick|list|scripts|claim-sign|send|watch|heads|key|handover-sign|recover-sign|cancel-sign|root|root-sign|root-show|install-root (see `kin help`)".into()),
    }
}

fn installed_root() -> Result<(kin_web::names::Store, RootList)> {
    let store = crate::site::store().ok_or("no config dir: set HOME")?;
    let root = store
        .root_list()
        .ok_or("no root list installed (kin zone install-root FILE)")?;
    Ok((store, root))
}

/// `kin zone send <FILE>`: a claim, recovery or cancel to its zone's serving nodes.
pub fn send(o: &crate::Opts, args: &[&str]) -> Result<()> {
    let [file] = args else {
        return Err(
            "usage: kin zone send <FILE> (from claim-sign, recover-sign or cancel-sign)".into(),
        );
    };
    let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
    let (zone, path) = if b.starts_with(b"KINK") {
        (
            Claim::decode(&b).map_err(|e| format!("{file}: {e}"))?.zone,
            "/.claim",
        )
    } else {
        (
            Recovery::decode(&b)
                .map_err(|e| format!("{file}: {e}"))?
                .zone,
            "/.recover",
        )
    };
    let (store, root) = installed_root()?;
    let ep = crate::endpoint(o, 1)?;
    let answer = kin_web::zone::zone_submit(&ep, &root, &zone, path, &b, &store)?;
    println!("{zone}: {answer}");
    Ok(())
}

/// `kin zone watch <ZONE> [LABEL...]`: reads a zone's whole log, checks it against the signed
/// head (and the head kept from earlier lookups or watches), and lists its grants: what a
/// holder or a monitor runs to see every grant of their names (naming.md §5.5).
pub fn watch(o: &crate::Opts, args: &[&str]) -> Result<()> {
    let (zone, labels) = args
        .split_first()
        .ok_or("usage: kin zone watch <ZONE> [LABEL...]")?;
    let zone = normalize_name(zone).map_err(|e| e.to_string())?;
    let labels: Vec<String> = labels
        .iter()
        .map(|l| kin_apps::zone::label::normalize_label(l).map_err(|e| e.to_string()))
        .collect::<Result<_>>()?;
    let (store, root) = installed_root()?;
    let ep = crate::endpoint(o, 1)?;
    for line in watch_on(&ep, &root, &store, &zone, &labels)? {
        println!("{line}");
    }
    Ok(())
}

fn watch_on(
    ep: &kin_std::endpoint::Endpoint,
    root: &RootList,
    store: &kin_web::names::Store,
    zone: &str,
    labels: &[String],
) -> Result<Vec<String>> {
    use kin_apps::zone::log::{TreeHead, leaf_hash, root as tree_root};
    let mut out = Vec::new();
    let (key, hints) = kin_web::zone::zone_target(ep, root, zone, store)?;
    let get = |path: &str| -> Result<Vec<u8>> {
        kin_web::zone::zone_get(ep, zone, &key, &hints, path, store)?
            .ok_or_else(|| format!("{zone}: {path}: not found"))
    };
    let head =
        TreeHead::decode(&get(kin_apps::zone::resolve::HEAD_PATH)?).map_err(|e| e.to_string())?;
    if !head.verify(&key) {
        return Err(format!("{zone}: its head isn't signed by the zone's key"));
    }
    let mut entries: Vec<Vec<u8>> = Vec::new();
    while (entries.len() as u64) < head.size {
        let page = get(&format!("{}{}", kin_web::zone::ENTRIES_PATH, entries.len()))?;
        let before = entries.len();
        let mut i = 0;
        while i < page.len() {
            let n = proto_varint(&page, &mut i).ok_or("a malformed page")? as usize;
            entries.push(page.get(i..i + n).ok_or("a truncated page")?.to_vec());
            i += n;
        }
        if entries.len() == before {
            return Err(format!(
                "{zone}: the log stops at {before} entries, short of its head"
            ));
        }
    }
    entries.truncate(head.size as usize);
    let leaves: Vec<_> = entries.iter().map(|e| leaf_hash(e)).collect();
    if tree_root(&leaves) != head.root {
        return Err(format!(
            "WARNING: {zone}'s log doesn't match the head it signed: it is hiding or changing entries"
        ));
    }
    let r = Registry::replay(zone, key, entries).map_err(|e| format!("{zone}: {e}"))?;
    // The head kept from lookups must be a prefix of this log.
    match store.kept_head(&key) {
        Some(k) if k.size <= head.size && tree_root(&leaves[..k.size as usize]) != k.root => {
            return Err(format!(
                "WARNING: {zone} showed you a different history before (head of size {} kept): run kin zone heads",
                k.size
            ));
        }
        Some(k) if k.size > head.size => out.push(format!(
            "note: you've seen a newer head ({} entries) than the zone serves now ({})",
            k.size, head.size
        )),
        _ => {}
    }
    out.push(format!(
        "{zone}: {} log entries, consistent with its signed head of {}",
        head.size, head.time
    ));
    for g in r
        .grants()
        .filter(|g| labels.is_empty() || labels.contains(&g.label))
    {
        out.push(grant_line(g));
    }
    for p in r
        .pending
        .iter()
        .filter(|p| labels.is_empty() || labels.contains(&p.label))
    {
        out.push(format!(
            "PENDING RECOVERY: {}.{zone} → {} at {} (the holder can cancel it until then)",
            p.label,
            base32_encode(&site_id(&p.new_key)),
            p.due
        ));
    }
    Ok(out)
}

/// `kin resolve <NAME> [--service S]`
pub fn resolve(o: &crate::Opts, args: &[&str]) -> Result<()> {
    let (name, rest) = args
        .split_first()
        .ok_or("usage: kin resolve <NAME> [--service web|mail|call|…]")?;
    let pairs = flag_pairs(rest, &["--service"])?;
    let service = last_flag(&pairs, "--service").unwrap_or("web");
    let store = crate::site::store().ok_or("no config dir: set HOME")?;
    let root = store
        .root_list()
        .ok_or("no root list installed (kin zone install-root FILE)")?;
    let aliases = crate::forward::load_aliases(None)?;
    let input = classify_input(name, &root, |n| aliases.contains(n));
    let global = match &input {
        Input::Global(n) => n.clone(),
        Input::Account { host, user } => match host.as_ref() {
            Input::Global(n) => {
                println!("account {user:?} on {n}'s {service} service");
                n.clone()
            }
            other => return Err(format!("{name}: the host is {other:?}, not a global name")),
        },
        Input::Word(w) => {
            println!("{w:?} is one word: it never resolves globally. Did you mean:");
            let choices = word_choices(w, None, &root, &[]);
            for c in &choices {
                println!("  {c}");
            }
            if choices.is_empty() {
                println!("  (nothing to suggest: type it with its zone, like {w}.ca)");
            }
            return Ok(());
        }
        other => {
            return Err(format!(
                "{name}: {other:?} (not a global name; kin fetch handles the others)"
            ));
        }
    };
    let ep = crate::endpoint(o, 1)?;
    match kin_web::zone::resolve(&ep, &root, &global, service, &store)? {
        kin_web::names::Resolved::Site { site, serving, how } => {
            println!("{global}  →  site {}", base32_encode(&site));
            println!("  {how}");
            for s in serving {
                println!("  serving {} weight {}", kin_apps::to_hex(&s.key), s.weight);
            }
        }
        kin_web::names::Resolved::Node(a) => println!("{global} → node {a}"),
    }
    Ok(())
}

/// `kin emergency`
pub fn emergency(o: &crate::Opts) -> Result<()> {
    let store = crate::site::store().ok_or("no config dir: set HOME")?;
    let root = store
        .root_list()
        .ok_or("no root list installed (kin zone install-root FILE)")?;
    let ep = crate::endpoint(o, 1)?;
    let (town, here, r) = kin_web::emergency::find(&ep, &root, &store)?;
    let kin_web::names::Resolved::Site { site, serving, how } = r else {
        return Err(format!(
            "{town}: its emergency service is a node, not a site"
        ));
    };
    println!(
        "calls for help here go to {town}'s emergency service{}",
        if here {
            ""
        } else {
            " (remembered: no node in this area answered)"
        }
    );
    println!("  site {}  ({how})", base32_encode(&site));
    for s in serving {
        println!("  serving {}", kin_apps::to_hex(&s.key));
    }
    Ok(())
}

/// `kin dial <DIGITS> [--home tel.ca] [--names-only]`: the names a number means, each resolved
/// for its `call` service.
pub fn dial(o: &crate::Opts, args: &[&str]) -> Result<()> {
    let digits: Vec<&str> = args
        .iter()
        .copied()
        .take_while(|a| !a.starts_with("--"))
        .collect();
    let rest: Vec<&str> = args[digits.len()..]
        .iter()
        .copied()
        .filter(|a| *a != "--names-only")
        .collect();
    let names_only = args.contains(&"--names-only");
    let pairs = flag_pairs(&rest, &["--home"])?;
    let home = last_flag(&pairs, "--home").unwrap_or("tel.ca");
    let store = crate::site::store().ok_or("no config dir: set HOME")?;
    let root = store
        .root_list()
        .ok_or("no root list installed (kin zone install-root FILE)")?;
    let names = match resolve_dial(&digits.join(" "), home, &root) {
        Dial::Emergency => {
            println!("an emergency number: asking this area who answers");
            return emergency(o);
        }
        Dial::Names(n) => n,
        Dial::Invalid(w) => return Err(w.into()),
    };
    if names_only {
        names.iter().for_each(|n| println!("{n}"));
        return Ok(());
    }
    let ep = crate::endpoint(o, 1)?;
    let mut found = 0;
    for n in &names {
        match kin_web::zone::resolve(&ep, &root, n, "call", &store) {
            Ok(kin_web::names::Resolved::Site { site, serving, how }) => {
                found += 1;
                println!("{n}  →  site {}  ({how})", base32_encode(&site));
                for s in serving {
                    println!("  call {}", kin_apps::to_hex(&s.key));
                }
            }
            Ok(kin_web::names::Resolved::Node(a)) => println!("{n} → node {a}"),
            Err(e) => println!("{n}: {e}"),
        }
    }
    if found == 0 {
        return Err("no holder found for this number".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::forward::testutil::bind;
    use kin_apps::web::SERVICE_WEB;
    use kin_std::endpoint::Endpoint;
    use kin_web::names::{Resolved, Store};
    use std::sync::Arc;
    use std::time::Duration;

    /// A site served by its own node on loopback: (node key, hint, site key file, site key).
    fn site(
        tmp: &Path,
        n: u8,
        name: &str,
        labels: &str,
        zone: Option<&Path>,
    ) -> (String, PathBuf, [u8; 32], Endpoint) {
        site_with(tmp, n, name, labels, zone, "")
    }

    /// [`site`] with more lines in its record's spec (`name …`, `moved …`).
    fn site_with(
        tmp: &Path,
        n: u8,
        name: &str,
        labels: &str,
        zone: Option<&Path>,
        extra: &str,
    ) -> (String, PathBuf, [u8; 32], Endpoint) {
        let server = bind(n, Vec::new());
        let node = kin_apps::to_hex(&server.public_key().0);
        let port = server.local_addr().port();
        let keyfile = tmp.join(format!("{name}.key"));
        let seed = kin_std::identity_file::load_or_create(&keyfile).unwrap();
        let pk = SigningKey::from_seed(&seed).public_key();
        let pq = server
            .pq_id()
            .map(|p| format!(" pq={}", kin_apps::to_hex(&p.0)))
            .unwrap_or_default();
        let mut spec =
            format!("domain {name}\nserve {node} at=udp:127.0.0.1:{port}{pq}\nlabel @ {node}\n");
        for l in labels.split_whitespace() {
            spec.push_str(&format!("label {l} {node}\n"));
        }
        spec.push_str(extra);
        let rec = crate::site::parse_spec(&spec, pk, now()).unwrap();
        let dir = tmp.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("index.rwp"), name.as_bytes()).unwrap();
        std::fs::write(tmp.join(format!("{name}.rts")), rec.sign(&seed)).unwrap();
        let dest = server.add_destination(SERVICE_WEB).unwrap();
        server
            .announce_every(&dest, b"", Duration::from_millis(100))
            .unwrap();
        let mut cfg = crate::serve_web::WebCfg::new(&dir, true, None, String::new()).unwrap();
        cfg.site = Some(tmp.join(format!("{name}.rts")));
        cfg.zone = zone.map(|z| ZoneDir(z.to_path_buf()));
        let cfg = Arc::new(cfg);
        let s2 = server.clone();
        std::thread::spawn(move || {
            let _ = crate::serve_web::serve_loop(&s2, cfg);
        });
        let hint = format!("{}@127.0.0.1:{port}", base32_encode(&server.public_key().0));
        (hint, keyfile, pk, server)
    }

    #[test]
    fn resolves_a_global_name_through_its_grants() {
        let tmp = std::env::temp_dir().join(format!("kin-zone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let s = |p: &Path| p.to_str().unwrap().to_string();
        let (zca, zqc) = (tmp.join("zone-ca"), tmp.join("zone-qc"));
        // ca and qc.ca are registries; café.qc.ca is a holder with a `mail` label.
        let (ca_hint, ca_key, ca_pk, _a) = site(&tmp, 61, "ca", "", Some(&zca));
        let (qc_hint, qc_key, qc_pk, _b) = site(&tmp, 62, "qc.ca", "emergency", Some(&zqc));
        let (cafe_hint, _, cafe_pk, _c) = site(&tmp, 63, "café.qc.ca", "mail", None);
        run(&["init", &s(&zca), "ca", "--key", &s(&ca_key)]).unwrap();
        run(&["init", &s(&zqc), "qc.ca", "--key", &s(&qc_key)]).unwrap();
        let hex = kin_apps::to_hex;
        run(&[
            "grant",
            &s(&zca),
            "qc",
            &hex(&qc_pk),
            "--key",
            &s(&ca_key),
            "--hint",
            &qc_hint,
        ])
        .unwrap();
        run(&[
            "grant",
            &s(&zqc),
            "Café",
            &hex(&cafe_pk),
            "--key",
            &s(&qc_key),
            "--hint",
            &cafe_hint,
            "--recovery",
            &hex(&[9; 32]),
        ])
        .unwrap();
        // A look-alike of a held name is refused.
        let other = SigningKey::from_seed(&[77; 32]).public_key();
        assert!(
            run(&[
                "grant",
                &s(&zqc),
                "cafe",
                &hex(&other),
                "--key",
                &s(&qc_key)
            ])
            .unwrap_err()
            .contains("too close")
        );
        run(&["list", &s(&zqc)]).unwrap();

        // The root list: `ca` → its key, 1 of 1 keyholder.
        let root_key = tmp.join("root.key");
        let root_seed = kin_std::identity_file::load_or_create(&root_key).unwrap();
        let spec = format!(
            "serial 1\nthreshold 1\nkeyholder {}\nzone ca {} {ca_hint}\n",
            hex(&SigningKey::from_seed(&root_seed).public_key()),
            hex(&ca_pk)
        );
        std::fs::write(tmp.join("root.txt"), spec).unwrap();
        let rl = tmp.join("root.rtl");
        run(&["root", &s(&tmp.join("root.txt")), "--out", &s(&rl)]).unwrap();
        assert!(RootList::verify_self(&std::fs::read(&rl).unwrap()).is_err());
        run(&["root-sign", &s(&rl), "--key", &s(&root_key)]).unwrap();
        let conf = tmp.join("client");
        std::fs::create_dir_all(&conf).unwrap();
        std::fs::copy(&rl, conf.join("root.rtl")).unwrap();
        let store = Store::in_dir(&conf);
        let root = store.root_list().unwrap();

        let client = bind(64, Vec::new());
        // The DNS spelling, any case: grants ca → qc → café, then the holder's `mail` label.
        let Resolved::Site { site, serving, how } = kin_web::zone::resolve(
            &client,
            &root,
            &normalize_name("mail.XN--CAF-DMA.qc.ca").unwrap(),
            "web",
            &store,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(site, site_id(&cafe_pk));
        assert_eq!(how, "mail.café.qc.ca · café.qc.ca granted by .qc.ca");
        let (_, c) = kin_web::names::connect_serving(&client, &serving).unwrap();
        let (r, body) = crate::serve_web::request(
            &c,
            &kin_apps::web::proto::Request::new(kin_apps::web::proto::Method::Get, "/"),
        )
        .unwrap();
        assert_eq!(
            (r.status, body.as_slice()),
            (kin_apps::web::proto::Status::Ok, "café.qc.ca".as_bytes())
        );
        // Through the URL resolver (`kin fetch kin://café.qc.ca/`): routed to the grants, pinned.
        let aliases = kin_apps::config::AliasTable::default();
        let Resolved::Site { site, .. } =
            kin_web::names::resolve(&client, "café.qc.ca", &aliases, &store, None).unwrap()
        else {
            panic!()
        };
        assert_eq!(site, site_id(&cafe_pk));
        assert!(
            std::fs::read_to_string(&store.pins)
                .unwrap()
                .contains("café.qc.ca")
        );
        // The registry itself is a name too (held by the root list's key for `ca`).
        let Resolved::Site { site, .. } =
            kin_web::zone::resolve(&client, &root, "qc.ca", "web", &store).unwrap()
        else {
            panic!()
        };
        assert_eq!(site, site_id(&qc_pk));
        // DNS on the TUN: the DNS spelling of the name gives the serving node's fd… address.
        let node = serving[0].key;
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dns_at = sock.local_addr().unwrap();
        let (ep2, st2) = (client.clone(), Store::in_dir(&conf));
        std::thread::spawn(move || {
            crate::tun_dns::serve(ep2, sock, kin_apps::config::AliasTable::default(), st2)
        });
        let mut q = kin_apps::web::dns::txt_query(5, "mail.xn--caf-dma.qc.ca").unwrap();
        let n = q.len();
        q[n - 4..n - 2].copy_from_slice(&kin_apps::web::dns::AAAA.to_be_bytes());
        let u = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        u.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
        u.send_to(&q, dns_at).unwrap();
        let mut b = [0u8; 512];
        let (len, _) = u.recv_from(&mut b).unwrap();
        assert_eq!(b[3] & 0x0f, 0, "rcode");
        assert_eq!(
            b[len - 16..len],
            crate::tun_dns::ip_of(&node, serving[0].pq_id.as_ref()).octets()
        );
        // An unknown .home name is NXDOMAIN, never forwarded.
        let q = kin_apps::web::dns::txt_query(6, "nope.home").unwrap();
        u.send_to(&q, dns_at).unwrap();
        let (_, _) = u.recv_from(&mut b).unwrap();
        assert_eq!(b[3] & 0x0f, 3);
        // Emergency: a node of this area names qc.ca; its `emergency` label answers.
        let lo = |e: &Endpoint| std::net::SocketAddr::from(([127, 0, 0, 1], e.local_addr().port()));
        let boundary = bind(65, vec![lo(&client)]);
        client.add_peer(lo(&boundary)).unwrap();
        let b2 = boundary.clone();
        std::thread::spawn(move || {
            kin_web::emergency::serve(b2, "qc.ca".into(), Duration::from_millis(100))
        });
        let t0 = std::time::Instant::now();
        while kin_web::emergency::towns_here(&client).is_empty() {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "no kin.emergency announce heard"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        let (town, here, r) = kin_web::emergency::find(&client, &root, &store).unwrap();
        assert_eq!((town.as_str(), here), ("qc.ca", true));
        assert!(matches!(r, Resolved::Site { site, .. } if site == site_id(&qc_pk)));
        // Elsewhere, with no node naming a town: the remembered one.
        let away = bind(66, Vec::new());
        let (town, here, _) = kin_web::emergency::find(&away, &root, &store).unwrap();
        assert_eq!((town.as_str(), here), ("qc.ca", false));
        // An ungranted label under a zone is the zone's own label: qc.ca has none.
        assert!(
            kin_web::zone::resolve(&client, &root, "nope.qc.ca", "web", &store)
                .unwrap_err()
                .contains("no label")
        );
        drop(boundary);
        let _ = std::fs::remove_dir_all(&tmp);
    }

    /// Waits until `ep` has heard an announce of `service`.
    fn hear(ep: &Endpoint, service: &str) {
        let want = kin_net::identity::NameHash::of(service);
        let t0 = std::time::Instant::now();
        while !ep
            .status()
            .unwrap()
            .routes
            .iter()
            .any(|r| r.name_hash == want)
        {
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "no {service} announce heard"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    fn boundary_gossip_claims_scripts_and_renames() {
        let tmp = std::env::temp_dir().join(format!("kin-zone2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let s = |p: &Path| p.to_str().unwrap().to_string();
        let hex = kin_apps::to_hex;
        let zca = tmp.join("zone-ca");
        let (ca_hint, ca_key, ca_pk, _a) = site(&tmp, 71, "ca", "", Some(&zca));
        let (ol_hint, _, ol_pk, _b) =
            site_with(&tmp, 72, "olimpico.ca", "", None, "name Café Olimpico\n");
        let (old_hint, _, old_pk, _c) =
            site_with(&tmp, 73, "vieux.ca", "", None, "moved olimpico.ca\n");
        let (mo_hint, _, mo_pk, _d) = site(&tmp, 74, "москва.ca", "", None);
        run(&[
            "init",
            &s(&zca),
            "ca",
            "--key",
            &s(&ca_key),
            "--scripts",
            "latin,cyrillic",
        ])
        .unwrap();
        for (l, pk, h) in [
            ("olimpico", ol_pk, &ol_hint),
            ("vieux", old_pk, &old_hint),
            ("Москва", mo_pk, &mo_hint),
        ] {
            run(&[
                "grant",
                &s(&zca),
                l,
                &hex(&pk),
                "--key",
                &s(&ca_key),
                "--hint",
                h,
            ])
            .unwrap();
        }
        // The zone's scripts are its policy.
        assert!(
            run(&[
                "grant",
                &s(&zca),
                "αθήνα",
                &hex(&ol_pk),
                "--key",
                &s(&ca_key)
            ])
            .unwrap_err()
            .contains("greek")
        );

        let root_key = tmp.join("root.key");
        let root_seed = kin_std::identity_file::load_or_create(&root_key).unwrap();
        std::fs::write(
            tmp.join("root.txt"),
            format!(
                "serial 1\nthreshold 1\nkeyholder {}\nzone ca {} {ca_hint}\n",
                hex(&SigningKey::from_seed(&root_seed).public_key()),
                hex(&ca_pk)
            ),
        )
        .unwrap();
        let rl = tmp.join("root.rtl");
        run(&["root", &s(&tmp.join("root.txt")), "--out", &s(&rl)]).unwrap();
        run(&["root-sign", &s(&rl), "--key", &s(&root_key)]).unwrap();
        let store_in = |d: &str| {
            let conf = tmp.join(d);
            std::fs::create_dir_all(&conf).unwrap();
            std::fs::copy(&rl, conf.join("root.rtl")).unwrap();
            Store::in_dir(&conf)
        };

        // The area's boundary resolves for its clients (§5.9).
        let (store, bstore) = (store_in("client"), store_in("boundary"));
        let root = store.root_list().unwrap();
        let lo = |e: &Endpoint| std::net::SocketAddr::from(([127, 0, 0, 1], e.local_addr().port()));
        let client = bind(75, Vec::new());
        let boundary = bind(76, vec![lo(&client)]);
        client.add_peer(lo(&boundary)).unwrap();
        let b2 = boundary.clone();
        std::thread::spawn(move || kin_web::zone::serve(b2, bstore, Duration::from_millis(100)));
        hear(&client, kin_web::zone::SERVICE_NAMES);
        let Resolved::Site { site, how, .. } =
            kin_web::zone::resolve(&client, &root, "olimpico.ca", "web", &store).unwrap()
        else {
            panic!()
        };
        assert_eq!(site, site_id(&ol_pk));
        // The display name, next to the name and its grantor; nothing about the boundary failing.
        assert_eq!(how, "Café Olimpico · olimpico.ca · granted by .ca");
        assert!(
            tmp.join("boundary/grants/olimpico.ca").exists(),
            "the boundary walked and cached"
        );
        assert!(
            store.kept_head(&ca_pk).is_some(),
            "the client kept ca's head"
        );

        // A rename: vieux.ca's record says it moved; followed with a notice.
        let Resolved::Site { site, how, .. } =
            kin_web::zone::resolve(&client, &root, "vieux.ca", "web", &store).unwrap()
        else {
            panic!()
        };
        assert_eq!(site, site_id(&ol_pk));
        assert!(
            how.contains("NOTICE: vieux.ca moved to olimpico.ca"),
            "{how}"
        );
        // Another script.
        let Resolved::Site { site, .. } = kin_web::zone::resolve(
            &client,
            &root,
            &normalize_name("МОСКВА.ca").unwrap(),
            "web",
            &store,
        )
        .unwrap() else {
            panic!()
        };
        assert_eq!(site, site_id(&mo_pk));

        // Claims (§8 Q1): example.ca's DNS `_kin` record names the claimant's site.
        let claimant = tmp.join("claimant.key");
        let cseed = kin_std::identity_file::load_or_create(&claimant).unwrap();
        let cpk = SigningKey::from_seed(&cseed).public_key();
        let dns = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        std::fs::write(zca.join("dns"), dns.local_addr().unwrap().to_string()).unwrap();
        let txt = format!("kin1 site={}", base32_encode(&site_id(&cpk)));
        std::thread::spawn(move || {
            let mut b = [0u8; 512];
            while let Ok((n, from)) = dns.recv_from(&mut b) {
                let _ = dns.send_to(&kin_apps::web::dns::txt_answer(&b[..n], &[&txt]), from);
            }
        });
        let cf = tmp.join("claim.kin");
        run(&[
            "claim-sign",
            "example.ca",
            "--key",
            &s(&claimant),
            "--dns",
            "--out",
            &s(&cf),
        ])
        .unwrap();
        let sent = kin_web::zone::zone_submit(
            &client,
            &root,
            "ca",
            "/.claim",
            &std::fs::read(&cf).unwrap(),
            &store,
        )
        .unwrap();
        assert!(sent.contains("queued"), "{sent}");
        let out = tick_once(&s(&zca), &[("--key", &s(&ca_key))]).unwrap();
        assert!(
            out.iter().any(|l| l.contains("example.ca granted")),
            "{out:?}"
        );
        // A number: the registry sends a code through the operator's hook; the claimant signs
        // it back (uses a POSIX `/bin/sh` hook script).
        #[cfg(unix)]
        {
            let ztel = tmp.join("zone-tel");
            run(&["init", &s(&ztel), "tel.ca", "--key", &s(&ca_key)]).unwrap();
            let hook = ztel.join("send-code");
            std::fs::write(
                &hook,
                format!("#!/bin/sh\necho \"$3\" > {}\n", s(&tmp.join("code"))),
            )
            .unwrap();
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
            let nf = tmp.join("number.kin");
            run(&[
                "claim-sign",
                "5145551234.tel.ca",
                "--key",
                &s(&claimant),
                "--number",
                "--out",
                &s(&nf),
            ])
            .unwrap();
            run(&["submit", &s(&ztel), &s(&nf), "--key", &s(&ca_key)]).unwrap();
            let code = std::fs::read_to_string(tmp.join("code"))
                .unwrap()
                .trim()
                .to_string();
            run(&[
                "claim-sign",
                "5145551234.tel.ca",
                "--key",
                &s(&claimant),
                "--number",
                "--code",
                "000000",
                "--out",
                &s(&nf),
            ])
            .unwrap();
            assert!(
                run(&["submit", &s(&ztel), &s(&nf), "--key", &s(&ca_key)]).is_err()
                    || code == "000000"
            );
            run(&[
                "claim-sign",
                "5145551234.tel.ca",
                "--key",
                &s(&claimant),
                "--number",
                "--code",
                &code,
                "--out",
                &s(&nf),
            ])
            .unwrap();
            run(&["submit", &s(&ztel), &s(&nf), "--key", &s(&ca_key)]).unwrap();
            let reg = ZoneDir(ztel.clone()).load(ca_pk).unwrap();
            assert_eq!(reg.get("5145551234").unwrap().holder, cpk);
        }

        // Gossip (§5.5): the log grew (the claim), so the next fresh grant comes with a larger
        // head, joined to the kept one by a consistency proof through the boundary.
        let kept = store.kept_head(&ca_pk).unwrap().size;
        let _ = std::fs::remove_dir_all(tmp.join("client/grants"));
        let _ = std::fs::remove_dir_all(tmp.join("boundary/grants"));
        kin_web::zone::resolve(&client, &root, "olimpico.ca", "web", &store).unwrap();
        assert!(store.kept_head(&ca_pk).unwrap().size > kept);
        // A monitor reads the whole log and finds the claimed name.
        let lines = watch_on(&client, &root, &store, "ca", &["example".into()]).unwrap();
        assert!(
            lines[0].contains("consistent with its signed head"),
            "{lines:?}"
        );
        assert!(lines[1].starts_with("example.ca"), "{lines:?}");
        // A zone that shows another history (a head of the same size, another root, signed by
        // its key) is caught, with both heads kept as evidence.
        let ca_seed = read_seed(&s(&ca_key)).unwrap();
        let k = store.kept_head(&ca_pk).unwrap();
        let other = kin_apps::zone::log::TreeHead::sign(k.size, [7; 32], k.time, &ca_seed);
        std::fs::write(tmp.join("client/heads").join(hex(&ca_pk)), other.encode()).unwrap();
        let _ = std::fs::remove_dir_all(tmp.join("client/grants"));
        let e = kin_web::zone::resolve(&client, &root, "olimpico.ca", "web", &store).unwrap_err();
        assert!(e.contains("two different histories"), "{e}");
        assert_eq!(store.heads().1.len(), 1);
        drop(boundary);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
