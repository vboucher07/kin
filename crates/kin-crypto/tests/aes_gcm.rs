//! AES-256-GCM AEAD against McGrew–Viega Test Cases 13–16, NIST CAVP 256-bit vectors, and
//! Project Wycheproof, plus tampering tests, backend differential tests, and a throughput
//! benchmark (`cargo test --release -p kin-crypto --features std --test aes_gcm -- --ignored
//! --nocapture`).

use kin_crypto::aead;
use kin_crypto::aes_gcm::{
    AeadError, Aes256Gcm, KEY_LEN, NONCE_LEN, TAG_LEN, noise_nonce, open_in_place, seal_in_place,
};

fn unhex(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0);
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Runs a seal/open test case on every available backend (portable + every hardware backend).
fn check_vector_all_backends(
    label: &str,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    pt: &[u8],
    ct: &[u8],
    tag: &[u8; TAG_LEN],
) {
    // One-shot default API.
    let mut buf = pt.to_vec();
    assert_eq!(
        seal_in_place(key, nonce, aad, &mut buf),
        *tag,
        "{label} (one-shot seal tag)"
    );
    assert_eq!(buf, ct, "{label} (one-shot seal ct)");
    assert_eq!(
        open_in_place(key, nonce, aad, &mut buf, tag),
        Ok(()),
        "{label} (one-shot open)"
    );
    assert_eq!(buf, pt, "{label} (one-shot open pt)");

    // Portable backend.
    let port = Aes256Gcm::new_portable(key);
    let mut buf = pt.to_vec();
    assert_eq!(
        port.seal_in_place(nonce, aad, &mut buf),
        *tag,
        "{label} (portable seal tag)"
    );
    assert_eq!(buf, ct, "{label} (portable seal ct)");
    assert_eq!(
        port.open_in_place(nonce, aad, &mut buf, tag),
        Ok(()),
        "{label} (portable open)"
    );
    assert_eq!(buf, pt, "{label} (portable open pt)");

    // Every hardware backend available on this CPU.
    for &name in Aes256Gcm::available_hw_backends() {
        let hw = Aes256Gcm::new_hw_named(key, name).unwrap();
        let mut buf = pt.to_vec();
        assert_eq!(
            hw.seal_in_place(nonce, aad, &mut buf),
            *tag,
            "{label} ({name} seal tag)"
        );
        assert_eq!(buf, ct, "{label} ({name} seal ct)");
        assert_eq!(
            hw.open_in_place(nonce, aad, &mut buf, tag),
            Ok(()),
            "{label} ({name} open)"
        );
        assert_eq!(buf, pt, "{label} ({name} open pt)");
    }
}

/// McGrew & Viega "The Galois/Counter Mode of Operation (GCM)" Appendix B Test Cases 13–16
/// (all 256-bit key, 96-bit IV cases).
#[test]
fn mcgrew_viega_256() {
    let cases = [
        (
            "TC13",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "",
            "",
            "530f8afbc74536b9a963b4f1c4cb738b",
        ),
        (
            "TC14",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "000000000000000000000000",
            "",
            "00000000000000000000000000000000",
            "cea7403d4d606b6e074ec5d3baf39d18",
            "d0d1c8a799996bf0265b98b5d48ab919",
        ),
        (
            "TC15",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
            "b094dac5d93471bdec1a502270e3cc6c",
        ),
        (
            "TC16",
            "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
            "cafebabefacedbaddecaf888",
            "feedfacedeadbeeffeedfacedeadbeefabaddad2",
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72\
             1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa\
             8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
            "76fc6ece0f4e1768cddf8853bb2d551b",
        ),
    ];

    for (name, key_h, iv_h, aad_h, pt_h, ct_h, tag_h) in cases {
        let key: [u8; 32] = unhex(key_h).try_into().unwrap();
        let nonce: [u8; 12] = unhex(iv_h).try_into().unwrap();
        let aad = unhex(aad_h);
        let pt = unhex(pt_h);
        let ct = unhex(ct_h);
        let tag: [u8; 16] = unhex(tag_h).try_into().unwrap();
        check_vector_all_backends(name, &key, &nonce, &aad, &pt, &ct, &tag);
    }
}

/// NIST CAVP `gcmEncryptExtIV256.rsp` (375 cases: Keylen=256, IVlen=96, Taglen=128).
#[test]
fn nist_cavp_encrypt_256() {
    let text = include_str!("vectors/aes_gcm/gcmEncryptExtIV256.rsp");
    let mut key = None;
    let mut iv = None;
    let mut pt = None;
    let mut aad = None;
    let mut ct = None;
    let mut count = 0usize;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            match k {
                "Count" => {}
                "Key" => key = Some(unhex(v)),
                "IV" => iv = Some(unhex(v)),
                "PT" => pt = Some(unhex(v)),
                "AAD" => aad = Some(unhex(v)),
                "CT" => ct = Some(unhex(v)),
                "Tag" => {
                    let k_arr: [u8; 32] = key.take().unwrap().try_into().unwrap();
                    let n_arr: [u8; 12] = iv.take().unwrap().try_into().unwrap();
                    let p = pt.take().unwrap();
                    let a = aad.take().unwrap();
                    let c = ct.take().unwrap();
                    let t_arr: [u8; 16] = unhex(v).try_into().unwrap();
                    check_vector_all_backends(
                        &format!("CAVP-enc#{count}"),
                        &k_arr,
                        &n_arr,
                        &a,
                        &p,
                        &c,
                        &t_arr,
                    );
                    count += 1;
                }
                other => panic!("unexpected key {other:?}"),
            }
        } else if let Some(k) = line.strip_suffix(" =") {
            match k {
                "PT" => pt = Some(Vec::new()),
                "AAD" => aad = Some(Vec::new()),
                "CT" => ct = Some(Vec::new()),
                other => panic!("unexpected empty key {other:?}"),
            }
        }
    }
    assert_eq!(count, 375);
}

/// NIST CAVP `gcmDecrypt256.rsp` (375 cases: Keylen=256, IVlen=96, Taglen=128, valid + FAIL).
#[test]
fn nist_cavp_decrypt_256() {
    let text = include_str!("vectors/aes_gcm/gcmDecrypt256.rsp");
    let mut key: Option<Vec<u8>> = None;
    let mut iv: Option<Vec<u8>> = None;
    let mut ct: Option<Vec<u8>> = None;
    let mut aad: Option<Vec<u8>> = None;
    let mut tag: Option<Vec<u8>> = None;
    let mut passed = 0usize;
    let mut failed = 0usize;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('[') {
            continue;
        }
        if line == "FAIL" {
            let k_arr: [u8; 32] = key.take().unwrap().try_into().unwrap();
            let n_arr: [u8; 12] = iv.take().unwrap().try_into().unwrap();
            let c = ct.take().unwrap();
            let a = aad.take().unwrap();
            let t_arr: [u8; 16] = tag.take().unwrap().try_into().unwrap();

            let mut buf = c.clone();
            assert_eq!(
                open_in_place(&k_arr, &n_arr, &a, &mut buf, &t_arr),
                Err(AeadError)
            );
            assert!(buf.iter().all(|&b| b == 0));

            let port = Aes256Gcm::new_portable(&k_arr);
            let mut buf = c.clone();
            assert_eq!(
                port.open_in_place(&n_arr, &a, &mut buf, &t_arr),
                Err(AeadError)
            );
            assert!(buf.iter().all(|&b| b == 0));

            for &name in Aes256Gcm::available_hw_backends() {
                let hw = Aes256Gcm::new_hw_named(&k_arr, name).unwrap();
                let mut buf = c.clone();
                assert_eq!(
                    hw.open_in_place(&n_arr, &a, &mut buf, &t_arr),
                    Err(AeadError)
                );
                assert!(buf.iter().all(|&b| b == 0));
            }
            failed += 1;
            continue;
        }
        if let Some((k, v)) = line.split_once(" = ") {
            match k {
                "Count" => {}
                "Key" => key = Some(unhex(v)),
                "IV" => iv = Some(unhex(v)),
                "CT" => ct = Some(unhex(v)),
                "AAD" => aad = Some(unhex(v)),
                "Tag" => tag = Some(unhex(v)),
                "PT" => {
                    let k_arr: [u8; 32] = key.take().unwrap().try_into().unwrap();
                    let n_arr: [u8; 12] = iv.take().unwrap().try_into().unwrap();
                    let c = ct.take().unwrap();
                    let a = aad.take().unwrap();
                    let t_arr: [u8; 16] = tag.take().unwrap().try_into().unwrap();
                    let p = unhex(v);
                    check_vector_all_backends(
                        &format!("CAVP-dec#{passed}"),
                        &k_arr,
                        &n_arr,
                        &a,
                        &p,
                        &c,
                        &t_arr,
                    );
                    passed += 1;
                }
                other => panic!("unexpected key {other:?}"),
            }
        } else if let Some(k) = line.strip_suffix(" =") {
            match k {
                "CT" => ct = Some(Vec::new()),
                "AAD" => aad = Some(Vec::new()),
                "PT" => {
                    let k_arr: [u8; 32] = key.take().unwrap().try_into().unwrap();
                    let n_arr: [u8; 12] = iv.take().unwrap().try_into().unwrap();
                    let c = ct.take().unwrap();
                    let a = aad.take().unwrap();
                    let t_arr: [u8; 16] = tag.take().unwrap().try_into().unwrap();
                    check_vector_all_backends(
                        &format!("CAVP-dec#{passed}"),
                        &k_arr,
                        &n_arr,
                        &a,
                        &[],
                        &c,
                        &t_arr,
                    );
                    passed += 1;
                }
                other => panic!("unexpected empty key {other:?}"),
            }
        }
    }
    assert_eq!(passed + failed, 375);
    assert!(passed > 0 && failed > 0);
}

/// Any single flipped bit in ciphertext, AAD, tag or nonce must be rejected, and the buffer must
/// come back zeroed.
#[test]
fn tampering_is_rejected_and_buffer_wiped() {
    let key = [7u8; KEY_LEN];
    let nonce = noise_nonce(0x0102_0304_0506_0708);
    let aad = b"header bytes".to_vec();
    let pt: Vec<u8> = (0..177u8).collect();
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
        assert!(buf.iter().all(|&b| b == 0));
    }
    for i in 0..aad.len() * 8 {
        let mut a = aad.clone();
        a[i / 8] ^= 1 << (i % 8);
        let (r, buf) = try_open(&a, &ct, &tag, &nonce);
        assert_eq!(r, Err(AeadError));
        assert!(buf.iter().all(|&b| b == 0));
    }
    for i in 0..TAG_LEN * 8 {
        let mut t = tag;
        t[i / 8] ^= 1 << (i % 8);
        let (r, buf) = try_open(&aad, &ct, &t, &nonce);
        assert_eq!(r, Err(AeadError));
        assert!(buf.iter().all(|&b| b == 0));
    }
    for i in 0..NONCE_LEN * 8 {
        let mut n = nonce;
        n[i / 8] ^= 1 << (i % 8);
        let (r, buf) = try_open(&aad, &ct, &tag, &n);
        assert_eq!(r, Err(AeadError));
        assert!(buf.iter().all(|&b| b == 0));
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

/// Every available hardware backend must match the portable backend on random lengths 0–4096 B
/// with random AAD.
#[test]
fn hw_backends_match_portable_0_to_4096() {
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn fill(&mut self, buf: &mut [u8]) {
            for b in buf.iter_mut() {
                *b = self.next() as u8;
            }
        }
    }

    let mut rng = Rng(0x736f_6d65_7073_6575);
    let mut key = [0u8; KEY_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    let mut aad = vec![0u8; 512];
    let mut pt = vec![0u8; 4096];

    let mut lengths: Vec<usize> = (0..=272).collect();
    for _ in 0..256 {
        lengths.push((rng.next() as usize) % 4097);
    }
    lengths.extend([1350, 2048, 4095, 4096]);

    let hw_names = Aes256Gcm::available_hw_backends();
    for (i, &len) in lengths.iter().enumerate() {
        rng.fill(&mut key);
        rng.fill(&mut nonce);
        let aad_len = match i % 4 {
            0 => 0,
            1 => (rng.next() as usize) % 33,
            2 => 128 + ((rng.next() as usize) % 33),
            _ => (rng.next() as usize) % aad.len(),
        };
        rng.fill(&mut aad[..aad_len]);
        rng.fill(&mut pt[..len]);

        let port = Aes256Gcm::new_portable(&key);
        let mut ct_port = pt[..len].to_vec();
        let tag_port = port.seal_in_place(&nonce, &aad[..aad_len], &mut ct_port);

        let def = Aes256Gcm::new(&key);
        let mut ct_def = pt[..len].to_vec();
        let tag_def = def.seal_in_place(&nonce, &aad[..aad_len], &mut ct_def);
        assert_eq!(ct_def, ct_port, "default ct mismatch len={len}");
        assert_eq!(tag_def, tag_port, "default tag mismatch len={len}");

        for &name in hw_names {
            let hw = Aes256Gcm::new_hw_named(&key, name).unwrap();
            let mut ct_hw = pt[..len].to_vec();
            let tag_hw = hw.seal_in_place(&nonce, &aad[..aad_len], &mut ct_hw);
            assert_eq!(ct_hw, ct_port, "{name} ct mismatch len={len} aad={aad_len}");
            assert_eq!(
                tag_hw, tag_port,
                "{name} tag mismatch len={len} aad={aad_len}"
            );

            let mut open_hw = ct_hw.clone();
            assert_eq!(
                hw.open_in_place(&nonce, &aad[..aad_len], &mut open_hw, &tag_hw),
                Ok(())
            );
            assert_eq!(open_hw, &pt[..len]);
        }
    }
}

// ---- Project Wycheproof ----

mod json {
    #[derive(Debug, Clone)]
    #[allow(dead_code)]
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

#[test]
fn wycheproof_aes256_gcm() {
    let doc = json::parse(include_str!("vectors/aes_gcm/aes_gcm_test.json"));
    assert_eq!(doc.get("algorithm").unwrap().str(), "AES-GCM");

    let (mut valid, mut invalid) = (0usize, 0usize);
    for group in doc.get("testGroups").unwrap().arr() {
        let key_size = group.get("keySize").unwrap().num() as usize;
        let iv_size = group.get("ivSize").unwrap().num() as usize;
        let tag_size = group.get("tagSize").unwrap().num() as usize;
        if key_size != 256 || iv_size != 96 || tag_size != 128 {
            continue;
        }
        for t in group.get("tests").unwrap().arr() {
            let id = t.get("tcId").unwrap().num();
            let field = |k: &str| unhex(t.get(k).unwrap().str());
            let key: [u8; 32] = field("key").try_into().unwrap();
            let nonce: [u8; 12] = field("iv").try_into().unwrap();
            let aad = field("aad");
            let msg = field("msg");
            let ct = field("ct");
            let tag: [u8; 16] = field("tag").try_into().unwrap();
            let result = t.get("result").unwrap().str();

            match result {
                "valid" => {
                    valid += 1;
                    check_vector_all_backends(
                        &format!("wycheproof tcId {id}"),
                        &key,
                        &nonce,
                        &aad,
                        &msg,
                        &ct,
                        &tag,
                    );
                }
                "invalid" => {
                    invalid += 1;
                    let mut buf = ct.clone();
                    assert_eq!(
                        open_in_place(&key, &nonce, &aad, &mut buf, &tag),
                        Err(AeadError),
                        "tcId {id}"
                    );
                    assert!(buf.iter().all(|&b| b == 0), "tcId {id}: buffer not wiped");

                    let port = Aes256Gcm::new_portable(&key);
                    let mut buf = ct.clone();
                    assert_eq!(
                        port.open_in_place(&nonce, &aad, &mut buf, &tag),
                        Err(AeadError),
                        "tcId {id} (portable)"
                    );
                    assert!(buf.iter().all(|&b| b == 0));

                    for &name in Aes256Gcm::available_hw_backends() {
                        let hw = Aes256Gcm::new_hw_named(&key, name).unwrap();
                        let mut buf = ct.clone();
                        assert_eq!(
                            hw.open_in_place(&nonce, &aad, &mut buf, &tag),
                            Err(AeadError),
                            "tcId {id} ({name})"
                        );
                        assert!(buf.iter().all(|&b| b == 0));
                    }
                }
                r => panic!("tcId {id}: unexpected result {r:?}"),
            }
        }
    }
    assert_eq!(valid + invalid, 66);
    println!("wycheproof AES-256-GCM (96-bit nonce): {valid} valid ok, {invalid} invalid rejected");
}

// ---- Throughput benchmark ----

fn bench_cipher(label: &str, msg: usize, total: usize, key_ctx: &Aes256Gcm) {
    let aad = [0x11u8; 16];
    let mut buf = vec![0x5au8; msg];
    let n = total / msg;

    // Seal
    let mut acc = 0u8;
    let start = std::time::Instant::now();
    for i in 0..n as u64 {
        let tag = key_ctx.seal_in_place(&noise_nonce(i), &aad, &mut buf);
        acc ^= tag[0];
    }
    let seal_secs = start.elapsed().as_secs_f64();
    std::hint::black_box(acc);
    let seal_mbs = (n * msg) as f64 / seal_secs / 1e6;

    // Prepare one valid (ct, tag) for open benchmark
    let mut ct_template = vec![0x5au8; msg];
    let nonce0 = noise_nonce(42);
    let tag0 = key_ctx.seal_in_place(&nonce0, &aad, &mut ct_template);

    let mut open_acc = 0u8;
    let start = std::time::Instant::now();
    for _ in 0..n {
        buf.copy_from_slice(&ct_template);
        key_ctx
            .open_in_place(&nonce0, &aad, &mut buf, &tag0)
            .unwrap();
        open_acc ^= buf[0];
    }
    let open_secs = start.elapsed().as_secs_f64();
    std::hint::black_box(open_acc);
    let open_mbs = (n * msg) as f64 / open_secs / 1e6;

    println!(
        "{label:<36} ({msg:>5} B): seal {seal_mbs:>8.1} MB/s | open(+copy) {open_mbs:>8.1} MB/s"
    );
}

fn bench_open_pure(label: &str, msg: usize, total: usize, key_ctx: &Aes256Gcm) {
    let aad = [0x11u8; 16];
    let nonce = noise_nonce(42);
    // Pre-encrypt `batch` independent messages in RAM (~16 MiB) so open_in_place runs with zero
    // per-message memcpy inside the timed region.
    let batch = (16 << 20) / msg;
    let rounds = (total / (batch * msg)).max(1);
    let mut template = vec![0x5au8; msg];
    let tag = key_ctx.seal_in_place(&nonce, &aad, &mut template);

    let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| template.clone()).collect();
    let mut elapsed = std::time::Duration::ZERO;
    let mut acc = 0u8;
    for _ in 0..rounds {
        for b in &mut bufs {
            b.copy_from_slice(&template);
        }
        let start = std::time::Instant::now();
        for b in &mut bufs {
            key_ctx.open_in_place(&nonce, &aad, b, &tag).unwrap();
            acc ^= b[0];
        }
        elapsed += start.elapsed();
    }
    std::hint::black_box(acc);
    let bytes = (batch * rounds * msg) as f64;
    let open_mbs = bytes / elapsed.as_secs_f64() / 1e6;
    println!("{label:<36} ({msg:>5} B): open (pure) {open_mbs:>8.1} MB/s");
}

/// Throughput of AES-256-GCM (portable and hardware backends) next to ChaCha20-Poly1305 on
/// 1350-byte messages.
///
/// Run with:
/// `cargo test --release -p kin-crypto --features std --test aes_gcm -- --ignored --nocapture`
#[test]
#[ignore]
fn throughput_1350b() {
    let key = [0x5au8; KEY_LEN];
    let msg = 1350usize;
    let aad = [0x11u8; 16];

    // ChaCha20-Poly1305 reference (1350 B).
    {
        const TOTAL: usize = 128 << 20;
        let n = TOTAL / msg;
        let mut buf = vec![0x5au8; msg];
        let mut acc = 0u8;
        let start = std::time::Instant::now();
        for i in 0..n as u64 {
            let tag = aead::seal_in_place(&key, &noise_nonce(i), &aad, &mut buf);
            acc ^= tag[0];
        }
        let seal_mbs = (n * msg) as f64 / start.elapsed().as_secs_f64() / 1e6;
        std::hint::black_box(acc);

        let batch = (16 << 20) / msg;
        let rounds = (TOTAL / (batch * msg)).max(1);
        let nonce = noise_nonce(42);
        let mut tmpl = vec![0x5au8; msg];
        let tag = aead::seal_in_place(&key, &nonce, &aad, &mut tmpl);
        let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| tmpl.clone()).collect();
        let mut elapsed = std::time::Duration::ZERO;
        let mut oacc = 0u8;
        for _ in 0..rounds {
            for b in &mut bufs {
                b.copy_from_slice(&tmpl);
            }
            let start = std::time::Instant::now();
            for b in &mut bufs {
                aead::open_in_place(&key, &nonce, &aad, b, &tag).unwrap();
                oacc ^= b[0];
            }
            elapsed += start.elapsed();
        }
        std::hint::black_box(oacc);
        let open_mbs = (batch * rounds * msg) as f64 / elapsed.as_secs_f64() / 1e6;
        println!(
            "{:<36} ({msg:>5} B): seal {seal_mbs:>8.1} MB/s | open (pure) {open_mbs:>8.1} MB/s",
            "ChaCha20-Poly1305"
        );
    }

    // Portable AES-256-GCM (smaller total so it finishes in < 1 s).
    let port = Aes256Gcm::new_portable(&key);
    bench_cipher("AES-256-GCM portable (keyed)", msg, 16 << 20, &port);
    bench_open_pure("AES-256-GCM portable (keyed)", msg, 16 << 20, &port);

    // Each hardware backend (pre-expanded key).
    for &name in Aes256Gcm::available_hw_backends() {
        let hw = Aes256Gcm::new_hw_named(&key, name).unwrap();
        let label = format!("AES-256-GCM {name} (keyed)");
        bench_cipher(&label, msg, 512 << 20, &hw);
        bench_open_pure(&label, msg, 256 << 20, &hw);
    }

    // Default one-shot API (re-expands key every packet).
    {
        const TOTAL: usize = 256 << 20;
        let n = TOTAL / msg;
        let mut buf = vec![0x5au8; msg];
        let mut acc = 0u8;
        let start = std::time::Instant::now();
        for i in 0..n as u64 {
            let tag = seal_in_place(&key, &noise_nonce(i), &aad, &mut buf);
            acc ^= tag[0];
        }
        let seal_mbs = (n * msg) as f64 / start.elapsed().as_secs_f64() / 1e6;
        std::hint::black_box(acc);

        let batch = (16 << 20) / msg;
        let rounds = (TOTAL / (batch * msg)).max(1);
        let nonce = noise_nonce(42);
        let mut tmpl = vec![0x5au8; msg];
        let tag = seal_in_place(&key, &nonce, &aad, &mut tmpl);
        let mut bufs: Vec<Vec<u8>> = (0..batch).map(|_| tmpl.clone()).collect();
        let mut elapsed = std::time::Duration::ZERO;
        let mut oacc = 0u8;
        for _ in 0..rounds {
            for b in &mut bufs {
                b.copy_from_slice(&tmpl);
            }
            let start = std::time::Instant::now();
            for b in &mut bufs {
                open_in_place(&key, &nonce, &aad, b, &tag).unwrap();
                oacc ^= b[0];
            }
            elapsed += start.elapsed();
        }
        std::hint::black_box(oacc);
        let open_mbs = (batch * rounds * msg) as f64 / elapsed.as_secs_f64() / 1e6;
        println!(
            "{:<36} ({msg:>5} B): seal {seal_mbs:>8.1} MB/s | open (pure) {open_mbs:>8.1} MB/s",
            format!(
                "AES-256-GCM one-shot ({})",
                Aes256Gcm::new(&key).backend_name()
            )
        );
    }
}

/// `open_into` gives what `open_in_place` gives at every length around the 16-, 128- and
/// 256-byte block boundaries, and zeroes its output on a bad tag.
#[test]
fn open_into_matches_open_in_place() {
    let key = [0x42u8; 32];
    let nonce = [0x24u8; 12];
    let aad = b"header";
    let gcm = Aes256Gcm::new(&key);
    for len in (0..600).chain([1371, 1400, 9000]) {
        let pt: Vec<u8> = (0..len).map(|i| (i * 31 + 7) as u8).collect();
        let mut ct = pt.clone();
        let tag = gcm.seal_in_place(&nonce, aad, &mut ct);
        let mut out = vec![0xaau8; len];
        gcm.open_into(&nonce, aad, &ct, &mut out, &tag).unwrap();
        assert_eq!(out, pt, "len {len}");
        if len > 0 {
            let mut bad = tag;
            bad[0] ^= 1;
            let mut out = vec![0xaau8; len];
            assert!(gcm.open_into(&nonce, aad, &ct, &mut out, &bad).is_err());
            assert!(out.iter().all(|&b| b == 0), "len {len}: output not zeroed");
        }
    }
}
