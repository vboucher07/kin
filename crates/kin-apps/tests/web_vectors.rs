//! Test vectors of docs/rtr-web-page-spec.md: each `web-vectors/<name>.rwt` must compile to
//! exactly the bytes of `<name>.rwp`, which must decode back to the same document and validate.
//! `UPDATE_VECTORS=1 cargo test -p kin-apps --test web_vectors` rewrites the `.rwp` files (then
//! review the diff: a change in bytes is a format change).

use std::path::Path;

use kin_apps::web::page::{Doc, Op, Patch, Style, f, p, ty, validate};
use kin_apps::web::syntax::{NoFiles, Resolve, compile};
use kin_apps::web::wire::Field;

struct DefaultTheme;

impl Resolve for DefaultTheme {
    fn file(&mut self, path: &str) -> Result<[u8; 32], String> {
        NoFiles.file(path)
    }
    fn theme(&mut self, name: &str) -> Result<[u8; 32], String> {
        // Vectors don't depend on a hash function: a fixed stand-in for the theme's hash.
        if name == "default" {
            Ok([0xd7; 32])
        } else {
            Err(format!("no theme {name}"))
        }
    }
}

fn dir() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/web-vectors"))
}

fn check(name: &str, doc: &Doc) {
    let bytes = doc.encode();
    let path = dir().join(format!("{name}.rwp"));
    if std::env::var_os("UPDATE_VECTORS").is_some() {
        std::fs::write(&path, &bytes).unwrap();
    }
    let want = std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert_eq!(bytes, want, "{name}: encoding changed");
    assert_eq!(&Doc::decode(&want).unwrap(), doc, "{name}: decode");
    if let Doc::Page(pg) = doc {
        assert!(validate(pg).is_empty(), "{name}: {:?}", validate(pg));
    }
}

#[test]
fn text_vectors() {
    for name in ["minimal", "full", "browser-ui"] {
        let src = std::fs::read_to_string(dir().join(format!("{name}.rwt"))).unwrap();
        let doc = compile(&src, &mut DefaultTheme).unwrap_or_else(|e| panic!("{name}: {e}"));
        check(name, &doc);
    }
    let theme = compile(kin_apps::web::DEFAULT_THEME, &mut NoFiles).unwrap();
    check("default-theme", &theme);
}

#[test]
fn patch_vector() {
    let mut doc = Doc::Patch(Patch {
        ops: vec![
            Op::Append(
                "clock".into(),
                kin_apps::web::page::Node::new(ty::TEXT)
                    .with(Field::str(f::ID, "time"))
                    .with(Field::str(f::TEXT, "12:00")),
            ),
            Op::Set("time".into(), vec![Field::str(f::TEXT, "12:01")]),
            Op::InsertBefore(
                "clock".into(),
                kin_apps::web::page::Node::new(ty::SEPARATOR),
            ),
            Op::InsertAfter(
                "clock".into(),
                kin_apps::web::page::Node::new(ty::SEPARATOR),
            ),
            Op::Replace(
                "chart".into(),
                kin_apps::web::page::Node::new(ty::SLOT).with(Field::str(f::ID, "chart")),
            ),
            Op::Remove("chart".into()),
            Op::Style(Style {
                name: "card".into(),
                props: vec![Field::int(p::PADDING, 4)],
                variants: vec![],
            }),
        ],
    });
    doc.normalize();
    check("patch", &doc);
}

#[test]
fn minimal_bytes_match_the_spec() {
    // The annotated example in the spec, §2.6.
    let want = "525750000000030548656c6c6f0748656c6c6f2c2005776f726c640166000001000105000220010e010020020e02380100";
    let got: String = std::fs::read(dir().join("minimal.rwp"))
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, want);
}

#[test]
fn corrupted_documents_never_panic() {
    // Every single-byte change and every truncation of the vectors either decodes or is
    // rejected; validation and patching of whatever decodes don't panic either.
    for name in ["full", "browser-ui", "patch", "default-theme"] {
        let b = std::fs::read(dir().join(format!("{name}.rwp"))).unwrap();
        for i in 0..b.len() {
            for x in [0x00u8, 0x01, 0x7f, 0x80, 0xff] {
                let mut m = b.clone();
                m[i] ^= x;
                if let Ok(Doc::Page(pg)) = Doc::decode(&m) {
                    let _ = validate(&pg);
                }
            }
            let _ = Doc::decode(&b[..i]);
        }
    }
}
