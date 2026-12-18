//! `kin web build` and `kin web show`: compile `.rwt` sources to RWP and inspect RWP files
//! (docs/rtr-web-page-spec.md).
//!
//! `kin web build <SRC> [--out DIR]` compiles every `.rwt` under SRC (a folder or one file).
//! Themes first, so pages can name them (`theme "home"` is the theme whose first line is
//! `theme "home"`). Output:
//!
//! * `DIR/<path>.rwp` for each page, mirroring SRC (the path a site serves it at);
//! * `DIR/.hash/<hex>` for every resource a page names by hash: themes and the files of
//!   `image` and `poster` (BLAKE2s-256, the name a browser fetches them by).
//!
//! Every page is validated; any error fails the build. Default DIR: `rwp-out`.
//!
//! `kin web show <FILE.rwp>` decodes, validates and prints a document as an indented tree.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use kin_apps::to_hex;
use kin_apps::web::page::{Doc, TOKEN_KINDS, dump, validate};
use kin_apps::web::syntax::{Resolve, compile};
use kin_crypto::blake2s::blake2s;

use crate::Result;
use crate::forward::{flag_pairs, last_flag};

/// Resolves files next to the source and themes compiled earlier; collects what it hashed.
struct Files<'a> {
    dir: PathBuf,
    themes: &'a HashMap<String, [u8; 32]>,
    blobs: &'a mut HashMap<[u8; 32], PathBuf>,
}

impl Resolve for Files<'_> {
    fn file(&mut self, path: &str) -> std::result::Result<[u8; 32], String> {
        let p = self.dir.join(path);
        let data = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        let h = blake2s(&data);
        self.blobs.insert(h, p);
        Ok(h)
    }

    fn theme(&mut self, name: &str) -> std::result::Result<[u8; 32], String> {
        self.themes.get(name).copied().ok_or_else(|| {
            format!("no theme {name:?} among the sources (a .rwt starting with `theme \"{name}\"`)")
        })
    }
}

fn sources(src: &Path) -> Result<Vec<PathBuf>> {
    if src.is_file() {
        return Ok(vec![src.to_path_buf()]);
    }
    let mut out = Vec::new();
    let mut todo = vec![src.to_path_buf()];
    while let Some(d) = todo.pop() {
        let rd = std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                todo.push(p);
            } else if p.extension().is_some_and(|x| x == "rwt") {
                out.push(p);
            }
        }
    }
    out.sort();
    Ok(out)
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    std::fs::write(path, data).map_err(|e| format!("{}: {e}", path.display()))
}

/// A page `build_dir` wrote: relative path, hash, size in bytes, node count.
type Built = (PathBuf, [u8; 32], usize, usize);

/// Compiles `src` into `out`; returns the pages built.
pub fn build_dir(src: &Path, out: &Path) -> Result<Vec<Built>> {
    let files = sources(src)?;
    if files.is_empty() {
        return Err(format!("no .rwt files in {}", src.display()));
    }
    let base = if src.is_file() {
        src.parent().unwrap_or(Path::new("")).to_path_buf()
    } else {
        src.to_path_buf()
    };
    let read = |p: &Path| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
    let is_theme = |text: &str| {
        text.lines()
            .map(str::trim)
            .find(|l| !l.is_empty() && !l.starts_with('#'))
            .is_some_and(|l| l.starts_with("theme"))
    };
    let mut themes = HashMap::new();
    let mut blobs: HashMap<[u8; 32], PathBuf> = HashMap::new();
    let hash_dir = out.join(".hash");
    // Themes first.
    for p in &files {
        let text = read(p)?;
        if !is_theme(&text) {
            continue;
        }
        let dir = p.parent().unwrap_or(Path::new("")).to_path_buf();
        let mut res = Files {
            dir,
            themes: &themes,
            blobs: &mut blobs,
        };
        let doc = compile(&text, &mut res).map_err(|e| format!("{}: {e}", p.display()))?;
        let Doc::Theme(t) = &doc else { unreachable!() };
        let name = t
            .fields
            .iter()
            .find_map(|f| match &f.value {
                kin_apps::web::wire::Value::Str(s) if f.id == kin_apps::web::page::f::NAME => {
                    Some(s.clone())
                }
                _ => None,
            })
            .unwrap_or_default();
        let bytes = doc.encode();
        let h = blake2s(&bytes);
        if themes.insert(name.clone(), h).is_some() {
            return Err(format!("{}: a second theme named {name:?}", p.display()));
        }
        write(&hash_dir.join(to_hex(&h)), &bytes)?;
    }
    let mut built = Vec::new();
    for p in &files {
        let text = read(p)?;
        if is_theme(&text) {
            continue;
        }
        let dir = p.parent().unwrap_or(Path::new("")).to_path_buf();
        let mut res = Files {
            dir,
            themes: &themes,
            blobs: &mut blobs,
        };
        let doc = compile(&text, &mut res).map_err(|e| format!("{}: {e}", p.display()))?;
        let Doc::Page(pg) = &doc else { unreachable!() };
        let errs = validate(pg);
        if !errs.is_empty() {
            let list: Vec<String> = errs.iter().map(|e| format!("  {e}")).collect();
            return Err(format!(
                "{}: invalid page\n{}",
                p.display(),
                list.join("\n")
            ));
        }
        let bytes = doc.encode();
        let rel = p.strip_prefix(&base).unwrap_or(p).with_extension("rwp");
        write(&out.join(&rel), &bytes)?;
        built.push((rel, blake2s(&bytes), bytes.len(), pg.root.count()));
    }
    for (h, p) in &blobs {
        let data = std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()))?;
        write(&hash_dir.join(to_hex(h)), &data)?;
    }
    Ok(built)
}

/// `kin web build|show ...`
pub fn run(args: &[&str]) -> Result<()> {
    match args {
        ["build", src, rest @ ..] => {
            let pairs = flag_pairs(rest, &["--out"])?;
            let out = PathBuf::from(last_flag(&pairs, "--out").unwrap_or("rwp-out"));
            let built = build_dir(Path::new(src), &out)?;
            for (rel, h, len, nodes) in &built {
                println!(
                    "{}  {len} bytes, {nodes} nodes, {}",
                    rel.display(),
                    &to_hex(h)[..16]
                );
            }
            println!("{} page(s) in {}", built.len(), out.display());
            Ok(())
        }
        ["show", file] => {
            let b = std::fs::read(file).map_err(|e| format!("{file}: {e}"))?;
            let doc = Doc::decode(&b).map_err(|e| format!("{file}: {e}"))?;
            println!("{} bytes, hash {}", b.len(), to_hex(&blake2s(&b)));
            match doc {
                Doc::Page(pg) => {
                    for f in &pg.fields {
                        println!("page field {}: {:?}", f.id, f.value);
                    }
                    for s in &pg.styles {
                        println!(
                            "style {}: {} properties, {} variants",
                            s.name,
                            s.props.len(),
                            s.variants.len()
                        );
                    }
                    let mut out = String::new();
                    dump(&pg.root, 0, &mut out);
                    print!("{out}");
                    for e in validate(&pg) {
                        println!("invalid: {e}");
                    }
                }
                Doc::Theme(t) => {
                    for tok in &t.tokens {
                        let kind = TOKEN_KINDS.get(tok.kind as usize).unwrap_or(&"?");
                        println!("{kind} {}: {:?}", tok.name, tok.fields);
                    }
                }
                Doc::Patch(p) => {
                    for op in &p.ops {
                        println!("{op:?}");
                    }
                }
            }
            Ok(())
        }
        _ => Err("usage: web build <SRC> [--out DIR] | web show <FILE.rwp>".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_a_site() {
        let tmp = std::env::temp_dir().join(format!("kin-web-build-{}", std::process::id()));
        let src = tmp.join("src");
        std::fs::create_dir_all(src.join("cams")).unwrap();
        std::fs::write(src.join("home.rwt"), "theme \"home\"\n  space m 12\n").unwrap();
        std::fs::write(src.join("cams/a.jpg"), b"jpeg").unwrap();
        std::fs::write(
            src.join("cams/index.rwt"),
            "page \"Cams\"\n  theme \"home\"\n  image \"a.jpg\" alt=\"A\"\n",
        )
        .unwrap();
        let out = tmp.join("out");
        let built = build_dir(&src, &out).unwrap();
        assert_eq!(built.len(), 1);
        assert_eq!(built[0].0, Path::new("cams/index.rwp"));
        let page = std::fs::read(out.join("cams/index.rwp")).unwrap();
        assert!(matches!(Doc::decode(&page).unwrap(), Doc::Page(_)));
        let img = out.join(".hash").join(to_hex(&blake2s(b"jpeg")));
        assert_eq!(std::fs::read(img).unwrap(), b"jpeg");
        // The theme is stored by hash too.
        assert_eq!(std::fs::read_dir(out.join(".hash")).unwrap().count(), 2);
        // A missing theme is an error naming the file.
        std::fs::write(src.join("bad.rwt"), "page\n  theme \"nope\"\n").unwrap();
        let e = build_dir(&src, &out).unwrap_err();
        assert!(
            e.contains("bad.rwt") && e.contains("no theme \"nope\""),
            "{e}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
