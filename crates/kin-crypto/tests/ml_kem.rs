//! ML-KEM-768 (FIPS 203) against official NIST ACVP vectors (keyGen, encapsulation,
//! decapsulation including invalid ciphertexts, encapsulationKeyCheck, decapsulationKeyCheck),
//! round-trip and implicit-rejection tests, stack usage measurement, and a desktop benchmark
//! (`cargo test --release -p kin-crypto --test ml_kem -- --ignored --nocapture`).

use kin_crypto::ml_kem::{
    CT_LEN, DK_LEN, DecapsulationKey, EK_LEN, EncapsulationKey, MlKemError, SS_LEN, keygen,
    keygen_from_seed,
};
use kin_crypto::sha3::Shake256;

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
        pub fn bool(&self) -> bool {
            match self {
                Value::Bool(b) => *b,
                v => panic!("not a bool: {v:?}"),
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
fn nist_acvp_ml_kem_768_keygen() {
    let prompt = json::parse(include_str!("vectors/ml_kem/keygen_768_prompt.json"));
    let expected = json::parse(include_str!("vectors/ml_kem/keygen_768_expected.json"));

    let p_groups = prompt.get("testGroups").unwrap().arr();
    let e_groups = expected.get("testGroups").unwrap().arr();
    assert_eq!(p_groups.len(), 1);
    assert_eq!(e_groups.len(), 1);

    let p_tests = p_groups[0].get("tests").unwrap().arr();
    let e_tests = e_groups[0].get("tests").unwrap().arr();
    assert_eq!(p_tests.len(), 25);
    assert_eq!(e_tests.len(), 25);

    for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
        let id = pt.get("tcId").unwrap().num();
        assert_eq!(id, et.get("tcId").unwrap().num());

        let d: [u8; 32] = unhex(pt.get("d").unwrap().str()).try_into().unwrap();
        let z: [u8; 32] = unhex(pt.get("z").unwrap().str()).try_into().unwrap();
        let want_ek = unhex(et.get("ek").unwrap().str());
        let want_dk = unhex(et.get("dk").unwrap().str());

        let (ek, dk) = keygen(&d, &z);
        assert_eq!(
            ek.as_bytes().as_slice(),
            want_ek.as_slice(),
            "keyGen ek tcId {id}"
        );
        assert_eq!(
            dk.as_bytes().as_slice(),
            want_dk.as_slice(),
            "keyGen dk tcId {id}"
        );
        // Keys produced by keygen must pass §7.2 and §7.3 validation.
        assert!(EncapsulationKey::from_bytes(ek.as_bytes()).is_ok());
        assert!(DecapsulationKey::from_bytes(dk.as_bytes()).is_ok());
    }
}

#[test]
fn nist_acvp_ml_kem_768_encap_decap_and_checks() {
    let prompt = json::parse(include_str!("vectors/ml_kem/encap_decap_768_prompt.json"));
    let expected = json::parse(include_str!("vectors/ml_kem/encap_decap_768_expected.json"));

    let p_groups = prompt.get("testGroups").unwrap().arr();
    let e_groups = expected.get("testGroups").unwrap().arr();
    assert_eq!(p_groups.len(), e_groups.len());

    let (mut n_encap, mut n_decap, mut n_ek_chk, mut n_dk_chk) = (0, 0, 0, 0);

    for (pg, eg) in p_groups.iter().zip(e_groups.iter()) {
        assert_eq!(pg.get("tgId").unwrap().num(), eg.get("tgId").unwrap().num());
        let func = pg.get("function").unwrap().str();
        let p_tests = pg.get("tests").unwrap().arr();
        let e_tests = eg.get("tests").unwrap().arr();
        assert_eq!(p_tests.len(), e_tests.len());

        for (pt, et) in p_tests.iter().zip(e_tests.iter()) {
            let id = pt.get("tcId").unwrap().num();
            assert_eq!(id, et.get("tcId").unwrap().num());
            match func {
                "encapsulation" => {
                    n_encap += 1;
                    let ek_bytes: [u8; EK_LEN] =
                        unhex(pt.get("ek").unwrap().str()).try_into().unwrap();
                    let m: [u8; 32] = unhex(pt.get("m").unwrap().str()).try_into().unwrap();
                    let want_c: [u8; CT_LEN] =
                        unhex(et.get("c").unwrap().str()).try_into().unwrap();
                    let want_k: [u8; SS_LEN] =
                        unhex(et.get("k").unwrap().str()).try_into().unwrap();

                    let ek = EncapsulationKey::from_bytes(&ek_bytes).unwrap();
                    let (c, k) = ek.encapsulate(&m);
                    assert_eq!(c, want_c, "encap c tcId {id}");
                    assert_eq!(k, want_k, "encap k tcId {id}");
                }
                "decapsulation" => {
                    n_decap += 1;
                    let dk_bytes: [u8; DK_LEN] =
                        unhex(pt.get("dk").unwrap().str()).try_into().unwrap();
                    let c: [u8; CT_LEN] = unhex(pt.get("c").unwrap().str()).try_into().unwrap();
                    let want_k: [u8; SS_LEN] =
                        unhex(et.get("k").unwrap().str()).try_into().unwrap();

                    let dk = DecapsulationKey::from_bytes(&dk_bytes).unwrap();
                    let k = dk.decapsulate(&c);
                    assert_eq!(k, want_k, "decap k tcId {id}");
                }
                "encapsulationKeyCheck" => {
                    n_ek_chk += 1;
                    let ek_bytes: [u8; EK_LEN] =
                        unhex(pt.get("ek").unwrap().str()).try_into().unwrap();
                    let want = et.get("testPassed").unwrap().bool();
                    assert_eq!(
                        EncapsulationKey::from_bytes(&ek_bytes).is_ok(),
                        want,
                        "encapsulationKeyCheck tcId {id}"
                    );
                }
                "decapsulationKeyCheck" => {
                    n_dk_chk += 1;
                    let dk_bytes: [u8; DK_LEN] =
                        unhex(pt.get("dk").unwrap().str()).try_into().unwrap();
                    let want = et.get("testPassed").unwrap().bool();
                    assert_eq!(
                        DecapsulationKey::from_bytes(&dk_bytes).is_ok(),
                        want,
                        "decapsulationKeyCheck tcId {id}"
                    );
                }
                other => panic!("unexpected ACVP function {other:?}"),
            }
        }
    }

    assert_eq!((n_encap, n_decap, n_ek_chk, n_dk_chk), (25, 10, 10, 10));
}

#[test]
fn round_trip_many_seeds_and_implicit_rejection() {
    let mut seed_stream = Shake256::new();
    seed_stream.update(b"kin-ml-kem-768-roundtrip-test");
    let mut reader = seed_stream.finalize_xof();

    for i in 0..64usize {
        let mut seed = [0u8; 64];
        let mut m = [0u8; 32];
        reader.read(&mut seed);
        reader.read(&mut m);

        let (ek, dk) = keygen_from_seed(&seed);
        assert_eq!(dk.encapsulation_key(), ek);

        let (ct, ss_enc) = ek.encapsulate(&m);
        let ss_dec = dk.decapsulate(&ct);
        assert_eq!(ss_dec, ss_enc, "round-trip mismatch on seed {i}");

        // Flip a bit in the ciphertext: decapsulate must return the exact FIPS 203 implicit
        // rejection value SHAKE256(z || bad_ct, 32), distinct from ss_enc.
        let mut bad_ct = ct;
        bad_ct[(i * 17) % CT_LEN] ^= 1 << (i % 8);
        let ss_rej = dk.decapsulate(&bad_ct);
        assert_ne!(
            ss_rej, ss_enc,
            "tampered ciphertext yielded valid secret on seed {i}"
        );

        let mut j = Shake256::new();
        j.update(&seed[32..64]); // z
        j.update(&bad_ct);
        let mut expected_rej = [0u8; 32];
        j.finalize_xof().read(&mut expected_rej);
        assert_eq!(
            ss_rej, expected_rej,
            "implicit rejection value mismatch on seed {i}"
        );
    }
}

#[test]
fn debug_hides_secrets_and_invalid_keys_rejected() {
    let (ek, dk) = keygen(&[1u8; 32], &[2u8; 32]);
    assert_eq!(format!("{ek:?}"), "EncapsulationKey { .. }");
    assert_eq!(format!("{dk:?}"), "DecapsulationKey { .. }");

    // Corrupt a 12-bit coefficient to >= 3329 (0xfff = 4095) -> rejected.
    let mut bad_ek = *ek.as_bytes();
    bad_ek[0] = 0xff;
    bad_ek[1] |= 0x0f;
    assert_eq!(EncapsulationKey::from_bytes(&bad_ek), Err(MlKemError));

    // Corrupt embedded H(ek) in dk -> rejected.
    let mut bad_dk = *dk.as_bytes();
    bad_dk[DK_LEN - 33] ^= 1;
    assert!(matches!(
        DecapsulationKey::from_bytes(&bad_dk),
        Err(MlKemError)
    ));
}

/// Measures desktop latency and throughput for ML-KEM-768 keygen, encaps, and decaps.
///
/// Run with:
/// `cargo test --release -p kin-crypto --test ml_kem -- --ignored --nocapture`
#[test]
#[ignore]
fn bench_ml_kem_768() {
    const N_ITERS: usize = 10_000;
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];

    let (ek, dk) = keygen(&d, &z);
    let (ct, _) = ek.encapsulate(&m);

    // KeyGen
    let mut acc = 0u8;
    let start = std::time::Instant::now();
    for i in 0..N_ITERS {
        let mut di = d;
        di[0] ^= i as u8;
        let (ek_i, _dk_i) = keygen(std::hint::black_box(&di), std::hint::black_box(&z));
        acc ^= ek_i.as_bytes()[0];
    }
    let kg_us = start.elapsed().as_secs_f64() * 1e6 / N_ITERS as f64;
    std::hint::black_box(acc);

    // Encaps
    let mut acc = 0u8;
    let start = std::time::Instant::now();
    for i in 0..N_ITERS {
        let mut mi = m;
        mi[0] ^= i as u8;
        let (ct_i, ss_i) = ek.encapsulate(std::hint::black_box(&mi));
        acc ^= ct_i[0] ^ ss_i[0];
    }
    let enc_us = start.elapsed().as_secs_f64() * 1e6 / N_ITERS as f64;
    std::hint::black_box(acc);

    // Decaps (valid ciphertext)
    let mut acc = 0u8;
    let start = std::time::Instant::now();
    for _ in 0..N_ITERS {
        let ss_i = dk.decapsulate(std::hint::black_box(&ct));
        acc ^= ss_i[0];
    }
    let dec_us = start.elapsed().as_secs_f64() * 1e6 / N_ITERS as f64;
    std::hint::black_box(acc);

    // Decaps (invalid ciphertext / implicit rejection — timing should match valid!)
    let mut bad_ct = ct;
    bad_ct[0] ^= 1;
    let mut acc = 0u8;
    let start = std::time::Instant::now();
    for _ in 0..N_ITERS {
        let ss_i = dk.decapsulate(std::hint::black_box(&bad_ct));
        acc ^= ss_i[0];
    }
    let dec_rej_us = start.elapsed().as_secs_f64() * 1e6 / N_ITERS as f64;
    std::hint::black_box(acc);

    println!("ML-KEM-768 ({N_ITERS} iterations each):");
    println!(
        "  keygen:            {kg_us:6.2} us ({:7.0} ops/s)",
        1e6 / kg_us
    );
    println!(
        "  encaps:            {enc_us:6.2} us ({:7.0} ops/s)",
        1e6 / enc_us
    );
    println!(
        "  decaps (valid):    {dec_us:6.2} us ({:7.0} ops/s)",
        1e6 / dec_us
    );
    println!(
        "  decaps (reject):   {dec_rej_us:6.2} us ({:7.0} ops/s)",
        1e6 / dec_rej_us
    );
}
