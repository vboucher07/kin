//! The RWP text syntax (`.rwt`): compiles to a [`Doc`].
//!
//! ```text
//! page "Cameras"
//!   theme "home"
//!   style card
//!     padding m
//!     when narrow
//!       padding s
//!   heading 1 "Cameras"
//!   grid columns="1fr 1fr" gap=m
//!     stack style=card
//!       image "front.jpg" alt="Front door"
//!       link "/cam/front" "**Front** door"
//! ```
//! One node per line; children are indented by two spaces. A line is a node type, then
//! positional arguments, `key=value` pairs and flags. Quoted strings of text content use a small
//! inline markup: `*emphasis*`, `**strong**`, `` `code` ``, `~~strike~~`, `[label](href)`, `\n`
//! for a line break, and `\` to escape.
//!
//! Files (images, posters) and theme names are resolved by the caller ([`Resolve`]): the
//! compiler is sans-I/O.

use super::page::{
    BREAKPOINTS, BUTTON_KINDS, Doc, FIELD_KINDS, Node, Page, ROLES, Style, TOKEN_KINDS, Theme,
    Token, f, marks, p, ty,
};
use super::wire::{Field, Value};

/// A compile error at a 1-based line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyntaxError {
    /// Source line where parsing failed.
    pub line: usize,
    /// Description of the syntax error.
    pub what: String,
}

impl core::fmt::Display for SyntaxError {
    fn fmt(&self, fm: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(fm, "line {}: {}", self.line, self.what)
    }
}

/// What the compiler asks the caller for.
pub trait Resolve {
    /// The BLAKE2s-256 hash of a file named in the source (relative to it).
    fn file(&mut self, path: &str) -> Result<[u8; 32], String>;
    /// The hash of the compiled theme with this name.
    fn theme(&mut self, name: &str) -> Result<[u8; 32], String>;
}

/// A resolver that refuses everything: for sources that name no files or themes.
#[derive(Debug)]
pub struct NoFiles;

impl Resolve for NoFiles {
    fn file(&mut self, path: &str) -> Result<[u8; 32], String> {
        Err(format!("no files available ({path})"))
    }
    fn theme(&mut self, name: &str) -> Result<[u8; 32], String> {
        Err(format!("no themes available ({name})"))
    }
}

// ---------------------------------------------------------------------------------------------
// Lines and tokens
// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Word(String),
    /// Raw content of a quoted string, escapes kept.
    Quoted(String),
    Pair(String, String, bool),
}

#[derive(Debug)]
struct Line {
    no: usize,
    indent: usize,
    toks: Vec<Tok>,
    /// For `| text` lines: the raw text.
    raw: Option<String>,
}

fn err(line: usize, what: impl Into<String>) -> SyntaxError {
    SyntaxError {
        line,
        what: what.into(),
    }
}

/// Reads a quoted string starting after the opening quote; returns (raw content, rest).
fn quoted(s: &str, no: usize) -> Result<(String, &str), SyntaxError> {
    let mut esc = false;
    for (i, c) in s.char_indices() {
        if esc {
            esc = false;
        } else if c == '\\' {
            esc = true;
        } else if c == '"' {
            return Ok((s[..i].to_string(), &s[i + 1..]));
        }
    }
    Err(err(no, "unclosed string"))
}

fn tokenize(mut s: &str, no: usize) -> Result<Vec<Tok>, SyntaxError> {
    let mut out = Vec::new();
    loop {
        s = s.trim_start_matches(' ');
        if s.is_empty() {
            return Ok(out);
        }
        if let Some(rest) = s.strip_prefix('"') {
            let (q, rest) = quoted(rest, no)?;
            out.push(Tok::Quoted(q));
            s = rest;
            continue;
        }
        let end = s.find([' ', '"', '=']).unwrap_or(s.len());
        let word = &s[..end];
        s = &s[end..];
        if let Some(rest) = s.strip_prefix('=') {
            if word.is_empty() {
                return Err(err(no, "`=` without a key"));
            }
            if let Some(rest) = rest.strip_prefix('"') {
                let (q, rest) = quoted(rest, no)?;
                out.push(Tok::Pair(word.to_string(), q, true));
                s = rest;
            } else {
                let end = rest.find(' ').unwrap_or(rest.len());
                if end == 0 {
                    return Err(err(no, format!("{word}= needs a value")));
                }
                out.push(Tok::Pair(word.to_string(), rest[..end].to_string(), false));
                s = &rest[end..];
            }
        } else if word.is_empty() {
            return Err(err(no, "unexpected `\"`"));
        } else {
            out.push(Tok::Word(word.to_string()));
        }
    }
}

fn lines(src: &str) -> Result<Vec<Line>, SyntaxError> {
    let mut out = Vec::new();
    for (i, l) in src.lines().enumerate() {
        let no = i + 1;
        if l[..l.len() - l.trim_start().len()].contains('\t') {
            return Err(err(no, "indent with spaces, not tabs"));
        }
        let body = l.trim_start_matches(' ').trim_end();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let spaces = l.len() - l.trim_start_matches(' ').len();
        if spaces % 2 != 0 {
            return Err(err(no, "indentation must be a multiple of two spaces"));
        }
        if body.starts_with('|') {
            // Keep trailing spaces of code lines as written.
            let full = &l[spaces + 1..];
            let full = full.strip_prefix(' ').unwrap_or(full);
            out.push(Line {
                no,
                indent: spaces / 2,
                toks: Vec::new(),
                raw: Some(full.to_string()),
            });
            continue;
        }
        out.push(Line {
            no,
            indent: spaces / 2,
            toks: tokenize(body, no)?,
            raw: None,
        });
    }
    Ok(out)
}

/// Lines grouped by indentation.
#[derive(Debug)]
struct Block {
    line: Line,
    kids: Vec<Block>,
}

fn group(ls: Vec<Line>) -> Result<Vec<Block>, SyntaxError> {
    fn take(
        it: &mut std::iter::Peekable<std::vec::IntoIter<Line>>,
        indent: usize,
    ) -> Result<Vec<Block>, SyntaxError> {
        let mut out = Vec::new();
        while let Some(l) = it.peek() {
            if l.indent < indent {
                break;
            }
            if l.indent > indent {
                return Err(err(l.no, "indented too far"));
            }
            let line = it.next().expect("peeked");
            let kids = take(it, indent + 1)?;
            out.push(Block { line, kids });
        }
        Ok(out)
    }
    let mut it = ls.into_iter().peekable();
    take(&mut it, 0)
}

// ---------------------------------------------------------------------------------------------
// Strings and markup
// ---------------------------------------------------------------------------------------------

/// A quoted string as plain text: `\n` is a newline, `\x` is `x`.
fn plain(raw: &str) -> String {
    let mut out = String::new();
    let mut it = raw.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('n') => out.push('\n'),
                Some(x) => out.push(x),
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

struct Markup<'a> {
    s: &'a [char],
    i: usize,
    no: usize,
}

impl Markup<'_> {
    fn at(&self, pat: &str) -> bool {
        let p: Vec<char> = pat.chars().collect();
        self.s[self.i..].starts_with(&p)
    }

    /// Parses until `end` (or the end of input when `None`).
    fn run(&mut self, mut m: u64, end: Option<char>) -> Result<Vec<Node>, SyntaxError> {
        let mut out = Vec::new();
        let mut buf = String::new();
        let flush = |buf: &mut String, out: &mut Vec<Node>, m: u64| {
            if !buf.is_empty() {
                let mut n = Node::new(ty::TEXT).with(Field::str(f::TEXT, std::mem::take(buf)));
                if m != 0 {
                    n.fields.push(Field::int(f::MARKS, m));
                }
                out.push(n);
            }
        };
        let start_marks = m;
        while self.i < self.s.len() {
            let c = self.s[self.i];
            if Some(c) == end {
                self.i += 1;
                flush(&mut buf, &mut out, m);
                if m != start_marks {
                    return Err(err(self.no, "unclosed * or ~~ inside a link label"));
                }
                return Ok(out);
            }
            let toggle = if self.at("**") {
                Some((marks::STRONG, 2))
            } else if self.at("~~") {
                Some((marks::STRIKE, 2))
            } else if c == '*' {
                Some((marks::EMPHASIS, 1))
            } else {
                None
            };
            if let Some((bit, len)) = toggle {
                flush(&mut buf, &mut out, m);
                m ^= bit;
                self.i += len;
                continue;
            }
            match c {
                '\\' => {
                    self.i += 1;
                    match self.s.get(self.i) {
                        Some('n') => {
                            flush(&mut buf, &mut out, m);
                            out.push(Node::new(ty::BREAK));
                        }
                        Some(&x) => buf.push(x),
                        None => buf.push('\\'),
                    }
                    self.i += 1;
                }
                '`' => {
                    flush(&mut buf, &mut out, m);
                    self.i += 1;
                    let close = self.s[self.i..]
                        .iter()
                        .position(|&x| x == '`')
                        .ok_or_else(|| err(self.no, "unclosed `"))?;
                    let code: String = self.s[self.i..self.i + close].iter().collect();
                    self.i += close + 1;
                    let mut n = Node::new(ty::TEXT).with(Field::str(f::TEXT, code));
                    n.fields.push(Field::int(f::MARKS, m | marks::CODE));
                    out.push(n);
                }
                '[' if end.is_none() => {
                    flush(&mut buf, &mut out, m);
                    self.i += 1;
                    let label = self.run(m, Some(']'))?;
                    if self.s.get(self.i) != Some(&'(') {
                        return Err(err(self.no, "expected (href) after [label]"));
                    }
                    self.i += 1;
                    let close = self.s[self.i..]
                        .iter()
                        .position(|&x| x == ')')
                        .ok_or_else(|| err(self.no, "unclosed (href)"))?;
                    let href: String = self.s[self.i..self.i + close].iter().collect();
                    self.i += close + 1;
                    let mut l = Node::new(ty::LINK).with(Field::str(f::HREF, href));
                    l.children = label;
                    out.push(l);
                }
                _ => {
                    buf.push(c);
                    self.i += 1;
                }
            }
        }
        if end.is_some() {
            return Err(err(self.no, "unclosed [label]"));
        }
        flush(&mut buf, &mut out, m);
        if m != start_marks {
            return Err(err(self.no, "unclosed * , ** or ~~"));
        }
        Ok(out)
    }
}

/// Inline markup to `text`, `link` and `break` nodes.
pub fn markup(raw: &str, line: usize) -> Result<Vec<Node>, SyntaxError> {
    let s: Vec<char> = raw.chars().collect();
    Markup {
        s: &s,
        i: 0,
        no: line,
    }
    .run(0, None)
}

// ---------------------------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------------------------

fn parse_int(v: &str, no: usize) -> Result<u64, SyntaxError> {
    v.strip_suffix("px")
        .unwrap_or(v)
        .parse()
        .map_err(|_| err(no, format!("{v:?} is not a whole number")))
}

fn parse_color(v: &str, no: usize) -> Result<Value, SyntaxError> {
    let Some(h) = v.strip_prefix('#') else {
        return Ok(Value::Str(v.to_string()));
    };
    let full = match h.len() {
        6 => format!("{h}ff"),
        8 => h.to_string(),
        _ => return Err(err(no, format!("color {v:?}: #rrggbb or #rrggbbaa"))),
    };
    u32::from_str_radix(&full, 16)
        .map(|c| Value::Int(u64::from(c)))
        .map_err(|_| err(no, format!("color {v:?}: not hex")))
}

/// `auto`, `120`/`120px`, `1fr`, `50%`.
pub fn parse_size(v: &str, no: usize) -> Result<u64, SyntaxError> {
    let (n, unit) = if v == "auto" {
        ("0", p::UNIT_AUTO)
    } else if let Some(n) = v.strip_suffix("fr") {
        (n, p::UNIT_FR)
    } else if let Some(n) = v.strip_suffix('%') {
        (n, p::UNIT_PERCENT)
    } else {
        (v.strip_suffix("px").unwrap_or(v), p::UNIT_PX)
    };
    let n: u64 = n
        .parse()
        .map_err(|_| err(no, format!("size {v:?}: auto, 120, 1fr or 50%")))?;
    Ok((n << 2) | unit)
}

fn enum_index(names: &[&str], v: &str, what: &str, no: usize) -> Result<u64, SyntaxError> {
    names
        .iter()
        .position(|n| *n == v)
        .map(|i| i as u64)
        .ok_or_else(|| err(no, format!("{what} {v:?}: one of {}", names.join(", "))))
}

/// A style property `key value` as fields (sizes for tracks can give several).
fn prop(key: &str, v: &str, no: usize) -> Result<Option<Vec<Field>>, SyntaxError> {
    let Some(&(_, id, kind)) = p::NAMES.iter().find(|n| n.0 == key) else {
        return Ok(None);
    };
    let tok_or_px = |v: &str| -> Value {
        match parse_int(v, no) {
            Ok(n) => Value::Int(n),
            Err(_) => Value::Str(v.to_string()),
        }
    };
    let one = |value| Ok(Some(vec![Field { id, value }]));
    match kind {
        p::Kind::Enum(names) => one(Value::Int(enum_index(names, v, key, no)?)),
        p::Kind::Int => one(Value::Int(parse_int(v, no)?)),
        p::Kind::Space | p::Kind::Radius | p::Kind::TypeSize => one(tok_or_px(v)),
        p::Kind::Color => one(parse_color(v, no)?),
        p::Kind::Font => one(Value::Str(v.to_string())),
        p::Kind::Size => Ok(Some(
            v.split_whitespace()
                .map(|s| parse_size(s, no).map(|n| Field::int(id, n)))
                .collect::<Result<_, _>>()?,
        )),
    }
}

/// 52 lowercase base32 characters → 32 bytes (a site ID).
pub fn parse_site_id(s: &str) -> Option<[u8; 32]> {
    super::base32_decode::<32>(s)
}

// ---------------------------------------------------------------------------------------------
// Pages
// ---------------------------------------------------------------------------------------------

struct Ctx<'r> {
    res: &'r mut dyn Resolve,
}

impl Ctx<'_> {
    fn hash(&mut self, path: &str, no: usize) -> Result<Vec<u8>, SyntaxError> {
        if let Some(h) = crate::parse_hex::<32>(path) {
            return Ok(h.to_vec());
        }
        self.res
            .file(path)
            .map(|h| h.to_vec())
            .map_err(|e| err(no, e))
    }

    /// Applies `key=value` pairs and flags to `n`.
    fn attrs(&mut self, n: &mut Node, toks: &[Tok], no: usize) -> Result<(), SyntaxError> {
        for t in toks {
            match t {
                Tok::Pair(k, v, quoted) => {
                    let v = if *quoted { plain(v) } else { v.clone() };
                    if k == "style" {
                        for s in v.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            n.fields.push(Field::str(f::STYLE, s));
                        }
                    } else if let Some(fs) = prop(k, &v, no)? {
                        n.fields.extend(fs);
                    } else if let Some(&(_, id, wire)) = f::NAMES.iter().find(|x| x.0 == k) {
                        let value = match (id, wire) {
                            (f::SITE, _) => Value::Bytes(
                                parse_site_id(&v)
                                    .ok_or_else(|| err(no, "site= needs a 52-character site ID"))?
                                    .to_vec(),
                            ),
                            (f::HASH | f::POSTER, _) => Value::Bytes(self.hash(&v, no)?),
                            (f::ROLE, _) => Value::Int(enum_index(ROLES, &v, "role", no)?),
                            (f::KIND, _) if n.ty == ty::BUTTON => {
                                Value::Int(enum_index(BUTTON_KINDS, &v, "button kind", no)?)
                            }
                            (f::KIND, _) => {
                                Value::Int(enum_index(FIELD_KINDS, &v, "field kind", no)?)
                            }
                            (_, 0) => Value::Int(parse_int(&v, no)?),
                            (_, 2) => Value::Str(v),
                            _ => return Err(err(no, format!("{k}= can't be written in text"))),
                        };
                        n.fields.push(Field { id, value });
                    } else {
                        return Err(err(no, format!("unknown key {k}")));
                    }
                }
                Tok::Word(w)
                    if matches!(
                        w.as_str(),
                        "required" | "disabled" | "checked" | "header" | "ordered"
                    ) =>
                {
                    let id = f::NAMES.iter().find(|x| x.0 == w).expect("listed").1;
                    n.fields.push(Field::int(id, 1));
                }
                Tok::Word(w) => return Err(err(no, format!("unexpected word {w:?}"))),
                Tok::Quoted(_) => return Err(err(no, "unexpected string")),
            }
        }
        Ok(())
    }

    fn children(&mut self, kids: &[Block], parent: u64) -> Result<Vec<Node>, SyntaxError> {
        let mut out = Vec::new();
        for b in kids {
            if let Some(raw) = &b.line.raw {
                return Err(err(b.line.no, format!("`| {raw}` only goes under code")));
            }
            out.extend(self.node(b, parent)?);
        }
        Ok(out)
    }

    /// One content line (with its children). `text` lines can give several inline nodes.
    fn node(&mut self, b: &Block, parent: u64) -> Result<Vec<Node>, SyntaxError> {
        let no = b.line.no;
        let toks = &b.line.toks;
        let Some(Tok::Word(name)) = toks.first() else {
            return Err(err(no, "a line starts with a node type"));
        };
        let name = match name.as_str() {
            "p" => "paragraph",
            "h" => "heading",
            n => n,
        };
        if matches!(
            name,
            "page" | "theme" | "style" | "lang" | "module" | "capability"
        ) {
            return Err(err(no, format!("`{name}` only goes at the top of a page")));
        }
        let t = ty::by_name(name).ok_or_else(|| err(no, format!("unknown node type {name:?}")))?;
        let mut rest = &toks[1..];
        let mut n = Node::new(t);
        // Positional arguments.
        let mut pos = Vec::new();
        while let Some(Tok::Quoted(_) | Tok::Word(_)) = rest.first() {
            if let Some(Tok::Word(w)) = rest.first()
                && matches!(
                    w.as_str(),
                    "required" | "disabled" | "checked" | "header" | "ordered"
                )
                // A section's role `header` is a positional argument, not the flag.
                && t != ty::SECTION
            {
                break;
            }
            pos.push(rest[0].clone());
            rest = &rest[1..];
        }
        let s = |t: &Tok| match t {
            Tok::Quoted(q) | Tok::Word(q) => q.clone(),
            Tok::Pair(..) => String::new(),
        };
        let too_many = |max: usize| -> Result<(), SyntaxError> {
            if pos.len() > max {
                Err(err(
                    no,
                    format!("{name} takes at most {max} positional argument(s)"),
                ))
            } else {
                Ok(())
            }
        };
        let mut inline_text: Option<String> = None;
        match t {
            ty::HEADING => {
                too_many(2)?;
                let lvl = pos
                    .first()
                    .map(s)
                    .ok_or_else(|| err(no, "heading needs a level"))?;
                n.fields.push(Field::int(f::LEVEL, parse_int(&lvl, no)?));
                inline_text = pos.get(1).map(s);
            }
            ty::PARAGRAPH | ty::TEXT | ty::QUOTE | ty::ITEM | ty::CELL | ty::BUTTON => {
                too_many(1)?;
                inline_text = pos.first().map(s);
            }
            ty::CODE => {
                too_many(1)?;
                let mut text = pos.first().map(|t| plain(&s(t))).unwrap_or_default();
                let raws: Vec<&str> = b
                    .kids
                    .iter()
                    .filter_map(|k| k.line.raw.as_deref())
                    .collect();
                if raws.len() != b.kids.len() {
                    return Err(err(no, "code takes only `| text` lines under it"));
                }
                if !raws.is_empty() {
                    if !text.is_empty() {
                        return Err(err(no, "code: a string or `|` lines, not both"));
                    }
                    text = raws.join("\n");
                }
                n.fields.push(Field::str(f::TEXT, text));
            }
            ty::LIST => {
                too_many(1)?;
                if let Some(w) = pos.first().map(s) {
                    if w != "ordered" {
                        return Err(err(no, "list takes `ordered` or nothing"));
                    }
                    n.fields.push(Field::int(f::ORDERED, 1));
                }
            }
            ty::IMAGE => {
                too_many(1)?;
                if let Some(src) = pos.first().map(|t| plain(&s(t))) {
                    if src.starts_with('/') {
                        n.fields.push(Field::str(f::SRC, src));
                    } else {
                        n.fields.push(Field::bytes(f::HASH, self.hash(&src, no)?));
                    }
                }
            }
            ty::VIDEO | ty::AUDIO => {
                too_many(1)?;
                if let Some(src) = pos.first().map(|t| plain(&s(t))) {
                    n.fields.push(Field::str(f::SRC, src));
                }
            }
            ty::LINK => {
                too_many(2)?;
                let href = pos
                    .first()
                    .map(|t| plain(&s(t)))
                    .ok_or_else(|| err(no, "link needs an href"))?;
                n.fields.push(Field::str(f::HREF, href));
                inline_text = pos.get(1).map(s);
            }
            ty::FIELD => {
                too_many(1)?;
                if let Some(k) = pos.first().map(s) {
                    n.fields.push(Field::int(
                        f::KIND,
                        enum_index(FIELD_KINDS, &k, "field kind", no)?,
                    ));
                }
            }
            ty::OPTION => {
                too_many(2)?;
                let v = pos
                    .first()
                    .map(|t| plain(&s(t)))
                    .ok_or_else(|| err(no, "option needs a value"))?;
                n.fields.push(Field::str(f::VALUE, v));
                if let Some(l) = pos.get(1) {
                    n.fields.push(Field::str(f::LABEL, plain(&s(l))));
                }
            }
            ty::EMBED => {
                too_many(1)?;
                if let Some(nm) = pos.first() {
                    n.fields.push(Field::str(f::NAME, plain(&s(nm))));
                }
            }
            ty::SECTION => {
                too_many(1)?;
                if let Some(r) = pos.first().map(s) {
                    n.fields
                        .push(Field::int(f::ROLE, enum_index(ROLES, &r, "role", no)?));
                }
            }
            ty::STACK => {
                too_many(1)?;
                if let Some(d) = pos.first().map(s) {
                    n.fields.extend(prop("direction", &d, no)?.expect("listed"));
                }
            }
            _ => too_many(0)?,
        }
        self.attrs(&mut n, rest, no)?;
        let inline = inline_text.map(|raw| markup(&raw, no)).transpose()?;
        if t == ty::TEXT {
            if !b.kids.is_empty() || !n.fields.is_empty() {
                return Err(err(no, "text takes only a string"));
            }
            return Ok(inline.unwrap_or_default());
        }
        if let Some(inl) = inline {
            match t {
                // Blocks that hold blocks get the string as a paragraph.
                ty::QUOTE | ty::ITEM | ty::CELL => {
                    let mut para = Node::new(ty::PARAGRAPH);
                    para.children = inl;
                    n.children.push(para);
                }
                _ => n.children.extend(inl),
            }
        }
        if t != ty::CODE {
            n.children.extend(self.children(&b.kids, t)?);
        }
        let _ = parent;
        Ok(vec![n])
    }

    fn style(&mut self, b: &Block) -> Result<Style, SyntaxError> {
        let no = b.line.no;
        let [_, Tok::Word(name)] = b.line.toks.as_slice() else {
            return Err(err(no, "style <name>"));
        };
        let mut props = Vec::new();
        let mut variants = Vec::new();
        for k in &b.kids {
            match k.line.toks.as_slice() {
                [Tok::Word(w), Tok::Word(bp)] if w == "when" => {
                    let bp = enum_index(BREAKPOINTS, bp, "breakpoint", k.line.no)?;
                    let mut v = Vec::new();
                    for kk in &k.kids {
                        v.extend(self.prop_line(kk)?);
                    }
                    variants.push((bp, v));
                }
                _ => props.extend(self.prop_line(k)?),
            }
        }
        Ok(Style {
            name: name.clone(),
            props,
            variants,
        })
    }

    fn prop_line(&mut self, b: &Block) -> Result<Vec<Field>, SyntaxError> {
        let no = b.line.no;
        if !b.kids.is_empty() {
            return Err(err(no, "a style property has no children"));
        }
        match b.line.toks.as_slice() {
            [Tok::Word(k), Tok::Word(v)] => prop(k, v, no)?,
            [Tok::Word(k), Tok::Quoted(v)] => prop(k, &plain(v), no)?,
            _ => return Err(err(no, "style property: <name> <value>")),
        }
        .ok_or_else(|| err(no, "unknown style property"))
    }
}

fn page(top: &Block, res: &mut dyn Resolve) -> Result<Page, SyntaxError> {
    let mut cx = Ctx { res };
    let no = top.line.no;
    let mut fields = Vec::new();
    match &top.line.toks[1..] {
        [] => {}
        [Tok::Quoted(t)] => fields.push(Field::str(f::TITLE, plain(t))),
        _ => return Err(err(no, "page [\"title\"]")),
    }
    let mut styles = Vec::new();
    let mut root = Node::new(ty::SECTION);
    for b in &top.kids {
        let lno = b.line.no;
        match b.line.toks.as_slice() {
            [Tok::Word(w), Tok::Quoted(name)] if w == "theme" => {
                let h = cx.res.theme(&plain(name)).map_err(|e| err(lno, e))?;
                fields.push(Field::bytes(f::HASH, h));
            }
            [Tok::Word(w), Tok::Quoted(l)] if w == "lang" => {
                fields.push(Field::str(f::LANG, plain(l)))
            }
            // `module "app.wasm"` (a file, by hash) or `module "<64 hex digits>"`.
            [Tok::Word(w), Tok::Quoted(m)] if w == "module" => {
                let m = plain(m);
                let h = match crate::parse_hex::<32>(&m) {
                    Some(h) => h,
                    None => cx.res.file(&m).map_err(|e| err(lno, e))?,
                };
                fields.push(Field::bytes(f::MODULE, h));
            }
            // `capability draw store`
            [Tok::Word(w), caps @ ..] if w == "capability" && !caps.is_empty() => {
                for c in caps {
                    let Tok::Word(c) = c else {
                        return Err(err(lno, "capability NAME..."));
                    };
                    fields.push(Field::str(f::CAPABILITY, c.clone()));
                }
            }
            [Tok::Word(w), ..] if w == "style" => styles.push(cx.style(b)?),
            _ => root.children.extend(cx.node(b, ty::SECTION)?),
        }
    }
    Ok(Page {
        fields,
        styles,
        root,
    })
}

fn theme(top: &Block) -> Result<Theme, SyntaxError> {
    let no = top.line.no;
    let mut fields = Vec::new();
    match &top.line.toks[1..] {
        [Tok::Quoted(t)] => fields.push(Field::str(f::NAME, plain(t))),
        _ => return Err(err(no, "theme \"name\"")),
    }
    let mut tokens = Vec::new();
    for b in &top.kids {
        let no = b.line.no;
        let toks = &b.line.toks;
        let word = |t: &Tok| match t {
            Tok::Word(w) | Tok::Quoted(w) => Some(plain(w)),
            Tok::Pair(..) => None,
        };
        let Some(Tok::Word(kind)) = toks.first() else {
            return Err(err(no, "expected a token kind or `breakpoints`"));
        };
        if kind == "breakpoints" {
            for t in &toks[1..] {
                match t {
                    Tok::Pair(k, v, _) if k == "narrow" => {
                        fields.push(Field::int(f::NARROW, parse_int(v, no)?))
                    }
                    Tok::Pair(k, v, _) if k == "medium" => {
                        fields.push(Field::int(f::MEDIUM, parse_int(v, no)?))
                    }
                    _ => return Err(err(no, "breakpoints narrow=<px> medium=<px>")),
                }
            }
            continue;
        }
        let k = enum_index(TOKEN_KINDS, kind, "token kind", no)?;
        let name = toks
            .get(1)
            .and_then(word)
            .ok_or_else(|| err(no, "token needs a name"))?;
        let val = toks
            .get(2)
            .and_then(word)
            .ok_or_else(|| err(no, "token needs a value"))?;
        let mut tf = Vec::new();
        match TOKEN_KINDS[k as usize] {
            "color" => {
                let light = match parse_color(&val, no)? {
                    Value::Int(c) => c,
                    _ => return Err(err(no, "color tokens are #rrggbb[aa]")),
                };
                tf.push(Field::int(f::LIGHT, light));
                let mut dark = light;
                for t in &toks[3..] {
                    match t {
                        Tok::Pair(kk, v, _) if kk == "dark" => match parse_color(v, no)? {
                            Value::Int(c) => dark = c,
                            _ => return Err(err(no, "dark= is #rrggbb[aa]")),
                        },
                        _ => return Err(err(no, "color <name> <light> [dark=<color>]")),
                    }
                }
                tf.push(Field::int(f::DARK, dark));
            }
            "font" => tf.push(Field::str(f::FAMILY, val)),
            _ => tf.push(Field::int(f::PX, parse_int(&val, no)?)),
        }
        if TOKEN_KINDS[k as usize] != "color" && toks.len() > 3 {
            return Err(err(no, "too many arguments"));
        }
        tokens.push(Token {
            kind: k,
            name,
            fields: tf,
        });
    }
    Ok(Theme { fields, tokens })
}

/// Compiles a `.rwt` source (a page or a theme).
pub fn compile(src: &str, res: &mut dyn Resolve) -> Result<Doc, SyntaxError> {
    let blocks = group(lines(src)?)?;
    let [top] = blocks.as_slice() else {
        let no = blocks.get(1).map_or(1, |b| b.line.no);
        return Err(err(
            no,
            "a file has exactly one top-level `page` or `theme` line",
        ));
    };
    let mut doc = match top.line.toks.first() {
        Some(Tok::Word(w)) if w == "page" => Doc::Page(page(top, res)?),
        Some(Tok::Word(w)) if w == "theme" => Doc::Theme(theme(top)?),
        _ => return Err(err(top.line.no, "a file starts with `page` or `theme`")),
    };
    doc.normalize();
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake;
    impl Resolve for Fake {
        fn file(&mut self, path: &str) -> Result<[u8; 32], String> {
            Ok([path.len() as u8; 32])
        }
        fn theme(&mut self, _: &str) -> Result<[u8; 32], String> {
            Ok([9; 32])
        }
    }

    fn texts(ns: &[Node]) -> Vec<(String, u64)> {
        ns.iter()
            .filter(|n| n.ty == ty::TEXT)
            .map(|n| {
                (
                    n.str(f::TEXT).unwrap().to_string(),
                    n.int(f::MARKS).unwrap_or(0),
                )
            })
            .collect()
    }

    #[test]
    fn inline_markup() {
        let ns = markup(r"a *b* **c** `*d*` ~~e~~ \*f", 1).unwrap();
        assert_eq!(
            texts(&ns),
            [
                ("a ".into(), 0),
                ("b".into(), marks::EMPHASIS),
                (" ".into(), 0),
                ("c".into(), marks::STRONG),
                (" ".into(), 0),
                ("*d*".into(), marks::CODE),
                (" ".into(), 0),
                ("e".into(), marks::STRIKE),
                (" *f".into(), 0),
            ]
        );
        let ns = markup(r"see [the **docs**](/d)\nnow", 1).unwrap();
        assert_eq!(ns[1].ty, ty::LINK);
        assert_eq!(ns[1].str(f::HREF), Some("/d"));
        assert_eq!(
            texts(&ns[1].children),
            [("the ".into(), 0), ("docs".into(), marks::STRONG)]
        );
        assert_eq!(ns[2].ty, ty::BREAK);
        for bad in ["*a", "`a", "[a](b", "[a]b", "[a **b](c)"] {
            assert!(markup(bad, 1).is_err(), "{bad}");
        }
    }

    #[test]
    fn page_compiles() {
        let src = r#"
# comment
page "Cams"
  theme "home"
  lang "en"
  style card
    padding m
    columns "1fr 200"
    background #102030
    when narrow
      padding 4
  heading 1 "Cameras"
  grid columns="1fr 1fr" gap=m id=g
    stack horizontal style=card,wide
      image "a.jpg" alt="Front"
      link "/cam/a" "**A**" site=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
  code lang="rust"
    | fn main() {}
    |   x
  list ordered
    item "one"
  form action="/s"
    field toggle name=alerts label="Motion alerts" checked
    button "Save" kind=submit
"#;
        let Doc::Page(pg) = compile(src, &mut Fake).unwrap() else {
            panic!()
        };
        assert_eq!(pg.fields[2], Field::str(f::TITLE, "Cams"));
        assert_eq!(pg.fields[0], Field::bytes(f::HASH, [9u8; 32]));
        let st = &pg.styles[0];
        assert_eq!(st.props[0], Field::str(p::PADDING, "m"));
        assert_eq!(st.props[1], Field::int(p::COLUMNS, (1 << 2) | p::UNIT_FR));
        assert_eq!(st.props[2], Field::int(p::COLUMNS, (200 << 2) | p::UNIT_PX));
        assert_eq!(st.props[3], Field::int(p::BACKGROUND, 0x102030ff));
        assert_eq!(st.variants, vec![(0, vec![Field::int(p::PADDING, 4)])]);
        let kids = &pg.root.children;
        let role = match compile("page\n  section header", &mut NoFiles) {
            Ok(Doc::Page(p)) => p.root.children[0].int(f::ROLE),
            _ => None,
        };
        assert_eq!(role, Some(3));
        assert_eq!(kids[0].ty, ty::HEADING);
        let grid = &kids[1];
        assert_eq!(grid.id(), Some("g"));
        let stack = &grid.children[0];
        assert_eq!(stack.int(p::DIRECTION), Some(1));
        assert_eq!(stack.fields.iter().filter(|x| x.id == f::STYLE).count(), 2);
        assert_eq!(
            stack.children[0].field(f::HASH),
            Some(&Value::Bytes(vec![5; 32]))
        );
        assert_eq!(
            stack.children[1].field(f::SITE),
            Some(&Value::Bytes(vec![0; 32]))
        );
        assert_eq!(kids[2].str(f::TEXT), Some("fn main() {}\n  x"));
        assert_eq!(kids[3].children[0].children[0].ty, ty::PARAGRAPH);
        let field = &kids[4].children[0];
        assert_eq!(field.int(f::KIND), Some(3));
        assert_eq!(field.int(f::CHECKED), Some(1));
        assert!(
            super::super::page::validate(&pg).is_empty(),
            "{:?}",
            super::super::page::validate(&pg)
        );
        let d = Doc::Page(pg);
        assert_eq!(Doc::decode(&d.encode()).unwrap(), d);
    }

    #[test]
    fn theme_compiles() {
        let src = "theme \"home\"\n  breakpoints narrow=600 medium=1024\n  color text #111111 dark=#eeeeee\n  space m 12\n  font body \"Inter, sans-serif\"\n";
        let Doc::Theme(t) = compile(src, &mut NoFiles).unwrap() else {
            panic!()
        };
        assert_eq!(t.fields[1], Field::int(f::NARROW, 600));
        assert_eq!(
            t.tokens[0].fields,
            vec![
                Field::int(f::LIGHT, 0x111111ff),
                Field::int(f::DARK, 0xeeeeeeff)
            ]
        );
        assert_eq!(t.tokens[1].fields, vec![Field::int(f::PX, 12)]);
        assert_eq!(
            t.tokens[2].fields,
            vec![Field::str(f::FAMILY, "Inter, sans-serif")]
        );
    }

    #[test]
    fn errors_have_lines() {
        let cases = [
            (
                "page\n heading 1 \"x\"",
                2,
                "indentation must be a multiple of two spaces",
            ),
            ("page\n  heading 1 \"x", 2, "unclosed string"),
            ("page\n  blink", 2, "unknown node type \"blink\""),
            ("page\n  stack gap=m\n      p \"x\"", 3, "indented too far"),
            (
                "page\n  stack direction=diagonal",
                2,
                "direction \"diagonal\": one of vertical, horizontal",
            ),
            (
                "page\n  image \"a.png\" alt=x",
                2,
                "no files available (a.png)",
            ),
            (
                "page\npage",
                2,
                "a file has exactly one top-level `page` or `theme` line",
            ),
            (
                "page\n  p \"a\" \"b\"",
                2,
                "paragraph takes at most 1 positional argument(s)",
            ),
        ];
        for (src, line, what) in cases {
            let e = compile(src, &mut NoFiles).unwrap_err();
            assert_eq!((e.line, e.what.as_str()), (line, what), "{src:?}");
        }
    }
}
