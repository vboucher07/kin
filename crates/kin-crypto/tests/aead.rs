//! ChaCha20-Poly1305 AEAD against RFC 8439 (§2.8.2, Appendix A.5) and Project Wycheproof, plus
//! tamper tests and a throughput benchmark (`cargo test --release --test aead -- --ignored
//! --nocapture`).

#[path = "vectors/chacha20/rfc8439.rs"]
mod rfc8439;

use kin_crypto::aead::{
    AeadError, KEY_LEN, NONCE_LEN, TAG_LEN, noise_nonce, open_in_place, seal_in_place,
};
use rfc8439::{array, bytes};

#[test]
fn rfc_2_8_2_seal_and_open() {
    let pt = bytes(&["2.8.2.", "Plaintext:"]);
    let aad = bytes(&["2.8.2.", "AAD:"]);
    let key: [u8; 32] = array(&["2.8.2.", "Key:"]);
    let iv = bytes(&["2.8.2.", "IV:"]);
    let fixed = bytes(&["2.8.2.", "32-bit fixed-common part:"]);
    let ct = bytes(&["2.8.2.", "Ciphertext:"]);
    let tag: [u8; 16] = array(&["2.8.2.", "Tag:"]);
    // The nonce is the 32-bit constant followed by the 64-bit IV (§2.8.2).
    let nonce: [u8; 12] = [fixed, iv].concat().try_into().unwrap();

    let mut buf = pt.clone();
    assert_eq!(seal_in_place(&key, &nonce, &aad, &mut buf), tag);
    assert_eq!(buf, ct);
    open_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);
}

#[test]
fn rfc_a_5_decryption() {
    let key: [u8; 32] = array(&["A.5.", "The ChaCha20 Key"]);
    let ct = bytes(&["A.5.", "Ciphertext:"]);
    let nonce: [u8; 12] = array(&["A.5.", "The nonce:"]);
    let aad = bytes(&["A.5.", "The AAD:"]);
    let tag: [u8; 16] = array(&["A.5.", "Received Tag:"]);
    let pt = bytes(&["A.5.", "Plaintext::"]);
    assert_eq!((ct.len(), pt.len()), (265, 265));

    let mut buf = ct.clone();
    open_in_place(&key, &nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);

    let mut buf = pt.clone();
    assert_eq!(seal_in_place(&key, &nonce, &aad, &mut buf), tag);
    assert_eq!(buf, ct);
}

/// Any single flipped bit in ciphertext, AAD, tag or nonce must be rejected, and the buffer must
/// come back zeroed.
#[test]
fn tampering_is_rejected_and_buffer_wiped() {
    let key = [7u8; KEY_LEN];
    let nonce = noise_nonce(0x0102_0304_0506_0708);
    let aad = b"header bytes".to_vec();
    let pt: Vec<u8> = (0..77u8).collect();
    let mut ct = pt.clone();
    let tag = seal_in_place(&key, &nonce, &aad, &mut ct);

    let try_open = |aad: &[u8], ct: &[u8], tag: &[u8; TAG_LEN], nonce: &[u8; NONCE_LEN]| {
        let mut buf = ct.to_vec();
        let r = open_in_place(&key, nonce, aad, &mut buf, tag);
        (r, buf)
    };

    let (r, buf) = try_open(&aad, &ct, &tag, &nonce);
    assert_eq!(r, Ok(()));
    assert_eq!(buf, pt);

    for i in 0..ct.len() * 8 {
        let mut c = ct.clone();
        c[i / 8] ^= 1 << (i % 8);
        let (r, buf) = try_open(&aad, &c, &tag, &nonce);
        assert_eq!(r, Err(AeadError));
        assert!(buf.iter().all(|b| *b == 0));
    }
    for i in 0..aad.len() * 8 {
        let mut a = aad.clone();
        a[i / 8] ^= 1 << (i % 8);
        assert_eq!(try_open(&a, &ct, &tag, &nonce).0, Err(AeadError));
    }
    for i in 0..TAG_LEN * 8 {
        let mut t = tag;
        t[i / 8] ^= 1 << (i % 8);
        assert_eq!(try_open(&aad, &ct, &t, &nonce).0, Err(AeadError));
    }
    for i in 0..NONCE_LEN * 8 {
        let mut n = nonce;
        n[i / 8] ^= 1 << (i % 8);
        assert_eq!(try_open(&aad, &ct, &tag, &n).0, Err(AeadError));
    }
    // Moving bytes between AAD and ciphertext must also fail (the length block prevents it).
    let mut moved_aad = aad.clone();
    moved_aad.push(ct[0]);
    assert_eq!(
        try_open(&moved_aad, &ct[1..], &tag, &nonce).0,
        Err(AeadError)
    );
}

#[test]
fn empty_message_and_aad() {
    let key = [1u8; KEY_LEN];
    let nonce = noise_nonce(0);
    let mut buf = [];
    let tag = seal_in_place(&key, &nonce, &[], &mut buf);
    assert_eq!(open_in_place(&key, &nonce, &[], &mut buf, &tag), Ok(()));
    assert_eq!(
        open_in_place(&key, &nonce, b"x", &mut buf, &tag),
        Err(AeadError)
    );
}

#[test]
fn noise_nonce_layout() {
    assert_eq!(noise_nonce(0), [0; 12]);
    assert_eq!(
        noise_nonce(0x0807_0605_0403_0201),
        [0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]
    );
    assert_eq!(
        noise_nonce(u64::MAX),
        [0, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255]
    );
}

// ---- Project Wycheproof ----

/// A minimal JSON reader: just enough for Wycheproof files (objects, arrays, strings without
/// unusual escapes, numbers, true/false/null).
mod json {
    #[derive(Debug, Clone)]
    #[allow(dead_code)] // some payloads are only read through Debug
    pub enum Value {
        Null,
        Bool(bool),
        Num(f64),
        Str(String),
        Arr(Vec<Value>),
        Obj(Vec<(String, Value)>),
    }

    impl Value {
        pub fn get(&self, key: &str) -> Option<&Value> {
            match self {
                Value::Obj(kv) => kv.iter().find(|(k, _)| k == key).map(|(_, v)| v),
                _ => None,
            }
        }
        pub fn str(&self) -> &str {
            match self {
                Value::Str(s) => s,
                v => panic!("not a string: {v:?}"),
            }
        }
        pub fn num(&self) -> f64 {
            match self {
                Value::Num(n) => *n,
                v => panic!("not a number: {v:?}"),
            }
        }
        pub fn arr(&self) -> &[Value] {
            match self {
                Value::Arr(a) => a,
                v => panic!("not an array: {v:?}"),
            }
        }
    }

    pub fn parse(text: &str) -> Value {
        let mut p = Parser {
            s: text.as_bytes(),
            i: 0,
        };
        let v = p.value();
        p.ws();
        assert_eq!(p.i, p.s.len(), "trailing data");
        v
    }

    struct Parser<'a> {
        s: &'a [u8],
        i: usize,
    }

    impl Parser<'_> {
        fn ws(&mut self) {
            while self.i < self.s.len() && self.s[self.i].is_ascii_whitespace() {
                self.i += 1;
            }
        }
        fn eat(&mut self, c: u8) {
            self.ws();
            assert_eq!(self.s[self.i], c, "expected {:?} at {}", c as char, self.i);
            self.i += 1;
        }
        fn peek(&mut self) -> u8 {
            self.ws();
            self.s[self.i]
        }
        fn lit(&mut self, word: &str, v: Value) -> Value {
            assert!(self.s[self.i..].starts_with(word.as_bytes()));
            self.i += word.len();
            v
        }
        fn value(&mut self) -> Value {
            match self.peek() {
                b'{' => {
                    self.i += 1;
                    let mut kv = Vec::new();
                    if self.peek() == b'}' {
                        self.i += 1;
                        return Value::Obj(kv);
                    }
                    loop {
                        let k = self.string();
                        self.eat(b':');
                        kv.push((k, self.value()));
                        match self.peek() {
                            b',' => self.i += 1,
                            b'}' => {
                                self.i += 1;
                                return Value::Obj(kv);
                            }
                            c => panic!("unexpected {:?} at {}", c as char, self.i),
                        }
                    }
                }
                b'[' => {
                    self.i += 1;
                    let mut a = Vec::new();
                    if self.peek() == b']' {
                        self.i += 1;
                        return Value::Arr(a);
                    }
                    loop {
                        a.push(self.value());
                        match self.peek() {
                            b',' => self.i += 1,
                            b']' => {
                                self.i += 1;
                                return Value::Arr(a);
                            }
                            c => panic!("unexpected {:?} at {}", c as char, self.i),
                        }
                    }
                }
                b'"' => Value::Str(self.string()),
                b't' => self.lit("true", Value::Bool(true)),
                b'f' => self.lit("false", Value::Bool(false)),
                b'n' => self.lit("null", Value::Null),
                _ => {
                    let start = self.i;
                    while self.i < self.s.len()
                        && matches!(
                            self.s[self.i],
                            b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                        )
                    {
                        self.i += 1;
                    }
                    let t = std::str::from_utf8(&self.s[start..self.i]).unwrap();
                    Value::Num(t.parse().unwrap_or_else(|_| panic!("bad number {t:?}")))
                }
            }
        }
        fn string(&mut self) -> String {
            self.eat(b'"');
            let mut out = Vec::new();
            loop {
                let c = self.s[self.i];
                self.i += 1;
                match c {
                    b'"' => break,
                    b'\\' => {
                        let e = self.s[self.i];
                        self.i += 1;
                        match e {
                            b'"' | b'\\' | b'/' => out.push(e),
                            b'n' => out.push(b'\n'),
                            b't' => out.push(b'\t'),
                            b'r' => out.push(b'\r'),
                            b'b' => out.push(8),
                            b'f' => out.push(12),
                            b'u' => {
                                let hex = std::str::from_utf8(&self.s[self.i..self.i + 4]).unwrap();
                                self.i += 4;
                                let cp = u32::from_str_radix(hex, 16).unwrap();
                                let ch = char::from_u32(cp).unwrap_or('\u{fffd}');
                                out.extend_from_slice(ch.to_string().as_bytes());
                            }
                            _ => panic!("bad escape"),
                        }
                    }
                    _ => out.push(c),
                }
            }
            String::from_utf8(out).unwrap()
        }
    }
}

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn wycheproof() {
    let doc = json::parse(include_str!("vectors/aead/chacha20_poly1305_test.json"));
    assert_eq!(doc.get("algorithm").unwrap().str(), "CHACHA20-POLY1305");
    let declared = doc.get("numberOfTests").unwrap().num() as usize;

    let (mut total, mut valid, mut invalid, mut skipped_nonce) = (0, 0, 0, 0);
    for group in doc.get("testGroups").unwrap().arr() {
        assert_eq!(group.get("keySize").unwrap().num(), 256.0);
        assert_eq!(group.get("tagSize").unwrap().num(), 128.0);
        for t in group.get("tests").unwrap().arr() {
            total += 1;
            let id = t.get("tcId").unwrap().num();
            let field = |k: &str| unhex(t.get(k).unwrap().str());
            let (key, iv, aad, msg, ct, tag) = (
                field("key"),
                field("iv"),
                field("aad"),
                field("msg"),
                field("ct"),
                field("tag"),
            );
            let result = t.get("result").unwrap().str();
            let key: [u8; 32] = key.try_into().unwrap();

            // The API only accepts 96-bit nonces (by type), so other sizes cannot even be passed
            // in. Wycheproof marks all of those "invalid", which is exactly that behaviour.
            let Ok(nonce) = <[u8; 12]>::try_from(iv.as_slice()) else {
                assert_eq!(
                    result, "invalid",
                    "tcId {id}: non-96-bit nonce marked {result}"
                );
                skipped_nonce += 1;
                continue;
            };
            let tag: [u8; 16] = tag.try_into().unwrap();

            let mut buf = ct.clone();
            let opened = open_in_place(&key, &nonce, &aad, &mut buf, &tag);
            match result {
                "valid" => {
                    valid += 1;
                    assert_eq!(opened, Ok(()), "tcId {id}");
                    assert_eq!(buf, msg, "tcId {id}");
                    let mut buf = msg.clone();
                    assert_eq!(
                        seal_in_place(&key, &nonce, &aad, &mut buf),
                        tag,
                        "tcId {id}"
                    );
                    assert_eq!(buf, ct, "tcId {id}");
                }
                "invalid" => {
                    invalid += 1;
                    assert_eq!(opened, Err(AeadError), "tcId {id}");
                    assert!(buf.iter().all(|b| *b == 0), "tcId {id}: buffer not wiped");
                }
                r => panic!("tcId {id}: unexpected result {r:?}"),
            }
        }
    }
    assert_eq!(total, declared);
    println!(
        "wycheproof: {total} cases: {valid} valid ok, {invalid} invalid rejected, \
         {skipped_nonce} wrong-nonce-size (unrepresentable, all marked invalid)"
    );
}

/// Throughput of `seal_in_place` over 64 MiB in 64 KiB and 1400-byte messages. Run with
/// `cargo test --release -p kin-crypto --test aead -- --ignored --nocapture`.
#[test]
#[ignore]
fn throughput_seal_64mib() {
    for msg in [64 << 10, 1400] {
        seal_throughput(msg);
    }
}

fn seal_throughput(msg: usize) {
    const TOTAL: usize = 64 << 20;
    let key = [0x5au8; 32];
    let mut buf = vec![0u8; msg];
    let mut acc = 0u8;
    let n = TOTAL / msg;
    let start = std::time::Instant::now();
    for i in 0..n as u64 {
        let tag = seal_in_place(&key, &noise_nonce(i), b"hdr", &mut buf);
        acc ^= tag[0];
    }
    let secs = start.elapsed().as_secs_f64();
    std::hint::black_box(acc);
    println!(
        "ChaCha20-Poly1305 seal: {:.1} MB/s ({} MiB in {:.3} s, {} B messages)",
        (n * msg) as f64 / secs / 1e6,
        (n * msg) >> 20,
        secs,
        msg
    );
}
