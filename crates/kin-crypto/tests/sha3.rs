//! SHA3-256, SHA3-512, SHAKE128 and SHAKE256 against official NIST ACVP FIPS 202 test vectors.

use kin_crypto::sha3::{Sha3_256, Sha3_512, Shake128, Shake256};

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
fn nist_acvp_sha3_256() {
    let doc = json::parse(include_str!("vectors/sha3/sha3_256.json"));
    let tests = doc.get("tests").unwrap().arr();
    assert_eq!(tests.len(), 146);
    for t in tests {
        let id = t.get("tcId").unwrap().num();
        let msg = unhex(t.get("msg").unwrap().str());
        let expected = unhex(t.get("md").unwrap().str());
        assert_eq!(
            Sha3_256::digest(&msg).as_slice(),
            expected.as_slice(),
            "SHA3-256 tcId {id}"
        );
        // Also check incremental updates with an odd chunk size.
        let mut h = Sha3_256::new();
        for c in msg.chunks(17) {
            h.update(c);
        }
        assert_eq!(
            h.finalize().as_slice(),
            expected.as_slice(),
            "SHA3-256 inc tcId {id}"
        );
    }
}

#[test]
fn nist_acvp_sha3_512() {
    let doc = json::parse(include_str!("vectors/sha3/sha3_512.json"));
    let tests = doc.get("tests").unwrap().arr();
    assert_eq!(tests.len(), 79);
    for t in tests {
        let id = t.get("tcId").unwrap().num();
        let msg = unhex(t.get("msg").unwrap().str());
        let expected = unhex(t.get("md").unwrap().str());
        assert_eq!(
            Sha3_512::digest(&msg).as_slice(),
            expected.as_slice(),
            "SHA3-512 tcId {id}"
        );
        let mut h = Sha3_512::new();
        for c in msg.chunks(11) {
            h.update(c);
        }
        assert_eq!(
            h.finalize().as_slice(),
            expected.as_slice(),
            "SHA3-512 inc tcId {id}"
        );
    }
}

#[test]
fn nist_acvp_shake128() {
    let doc = json::parse(include_str!("vectors/sha3/shake128.json"));
    let tests = doc.get("tests").unwrap().arr();
    assert_eq!(tests.len(), 225);
    for t in tests {
        let id = t.get("tcId").unwrap().num();
        let msg = unhex(t.get("msg").unwrap().str());
        let out_len = t.get("outLen").unwrap().num() as usize;
        let expected = unhex(t.get("md").unwrap().str());
        assert_eq!(expected.len(), out_len);

        let mut got = vec![0u8; out_len];
        Shake128::xof(&msg, &mut got);
        assert_eq!(got, expected, "SHAKE128 tcId {id}");

        // Streaming absorb + streaming squeeze.
        let mut s = Shake128::new();
        for c in msg.chunks(23) {
            s.update(c);
        }
        let mut r = s.finalize_xof();
        let mut got2 = vec![0u8; out_len];
        for c in got2.chunks_mut(19) {
            r.read(c);
        }
        assert_eq!(got2, expected, "SHAKE128 streaming tcId {id}");
    }
}

#[test]
fn nist_acvp_shake256() {
    let doc = json::parse(include_str!("vectors/sha3/shake256.json"));
    let tests = doc.get("tests").unwrap().arr();
    assert_eq!(tests.len(), 30);
    for t in tests {
        let id = t.get("tcId").unwrap().num();
        let msg = unhex(t.get("msg").unwrap().str());
        let out_len = t.get("outLen").unwrap().num() as usize;
        let expected = unhex(t.get("md").unwrap().str());
        assert_eq!(expected.len(), out_len);

        let mut got = vec![0u8; out_len];
        Shake256::xof(&msg, &mut got);
        assert_eq!(got, expected, "SHAKE256 tcId {id}");

        let mut s = Shake256::new();
        for c in msg.chunks(29) {
            s.update(c);
        }
        let mut r = s.finalize_xof();
        let mut got2 = vec![0u8; out_len];
        for c in got2.chunks_mut(13) {
            r.read(c);
        }
        assert_eq!(got2, expected, "SHAKE256 streaming tcId {id}");
    }
}
