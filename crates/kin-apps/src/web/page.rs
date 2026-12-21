//! RWP documents: pages, themes and patches. Model, encoder,
//! decoder, validation and patch application.
//!
//! The model is generic on purpose: a node is a type ID, fields and children, so a decoder
//! keeps node types and fields it doesn't know (a newer page still shows). The meanings of the
//! IDs are the constants in [`ty`], [`f`] and [`p`]; [`validate`] checks a page against them.

use super::wire::{
    DecodeError, Field, Reader, StringTable, Strings, Value, intern_fields, put_fields, put_varint,
    read_fields,
};

/// `RWP\0`.
pub const MAGIC: [u8; 4] = *b"RWP\0";
/// The format version this code writes and reads.
pub const VERSION: u64 = 0;

/// Node types.
pub mod ty {
    /// Section of a document.
    pub const SECTION: u64 = 1;
    /// Stack of child elements.
    pub const STACK: u64 = 2;
    /// Grid of rows and columns.
    pub const GRID: u64 = 3;
    /// Heading with a level.
    pub const HEADING: u64 = 4;
    /// Paragraph of inline content.
    pub const PARAGRAPH: u64 = 5;
    /// Quoted block.
    pub const QUOTE: u64 = 6;
    /// Formatted code block.
    pub const CODE: u64 = 7;
    /// Ordered or unordered list.
    pub const LIST: u64 = 8;
    /// Entry in a list.
    pub const ITEM: u64 = 9;
    /// Table of rows.
    pub const TABLE: u64 = 10;
    /// Row of table cells.
    pub const ROW: u64 = 11;
    /// Cell within a row.
    pub const CELL: u64 = 12;
    /// Divider between blocks.
    pub const SEPARATOR: u64 = 13;
    /// Image resource.
    pub const IMAGE: u64 = 14;
    /// Video player.
    pub const VIDEO: u64 = 15;
    /// Audio player.
    pub const AUDIO: u64 = 16;
    /// Form containing controls.
    pub const FORM: u64 = 17;
    /// Input control.
    pub const FIELD: u64 = 18;
    /// Selectable field option.
    pub const OPTION: u64 = 19;
    /// Button control.
    pub const BUTTON: u64 = 20;
    /// Named content slot.
    pub const SLOT: u64 = 21;
    /// Drawing surface.
    pub const CANVAS: u64 = 22;
    /// Embedded content.
    pub const EMBED: u64 = 23;
    /// Inline text run.
    pub const TEXT: u64 = 32;
    /// Inline hyperlink.
    pub const LINK: u64 = 33;
    /// Explicit line break.
    pub const BREAK: u64 = 34;

    /// Name used by the text syntax and dumps.
    pub fn name(t: u64) -> Option<&'static str> {
        NAMES.iter().find(|n| n.1 == t).map(|n| n.0)
    }

    /// Looks up a node type by its markup name.
    pub fn by_name(s: &str) -> Option<u64> {
        NAMES.iter().find(|n| n.0 == s).map(|n| n.1)
    }

    /// Checks whether a type belongs in inline content.
    pub fn is_inline(t: u64) -> bool {
        matches!(t, TEXT | LINK | BREAK)
    }

    pub(crate) const NAMES: &[(&str, u64)] = &[
        ("section", SECTION),
        ("stack", STACK),
        ("grid", GRID),
        ("heading", HEADING),
        ("paragraph", PARAGRAPH),
        ("quote", QUOTE),
        ("code", CODE),
        ("list", LIST),
        ("item", ITEM),
        ("table", TABLE),
        ("row", ROW),
        ("cell", CELL),
        ("separator", SEPARATOR),
        ("image", IMAGE),
        ("video", VIDEO),
        ("audio", AUDIO),
        ("form", FORM),
        ("field", FIELD),
        ("option", OPTION),
        ("button", BUTTON),
        ("slot", SLOT),
        ("canvas", CANVAS),
        ("embed", EMBED),
        ("text", TEXT),
        ("link", LINK),
        ("break", BREAK),
    ];
}

/// Content fields, IDs 1–63.
pub mod f {
    /// Identifier used to target a node.
    pub const ID: u64 = 1;
    /// Name of the applied style.
    pub const STYLE: u64 = 2;
    /// Text content.
    pub const TEXT: u64 = 3;
    /// Heading rank.
    pub const LEVEL: u64 = 4;
    /// Whether list items are numbered.
    pub const ORDERED: u64 = 5;
    /// Link destination.
    pub const HREF: u64 = 6;
    /// Referenced site identifier.
    pub const SITE: u64 = 7;
    /// Content digest.
    pub const HASH: u64 = 8;
    /// Resource location.
    pub const SRC: u64 = 9;
    /// Alternative text.
    pub const ALT: u64 = 10;
    /// Intrinsic media width.
    pub const NATURAL_WIDTH: u64 = 11;
    /// Intrinsic media height.
    pub const NATURAL_HEIGHT: u64 = 12;
    /// Language identifier.
    pub const LANG: u64 = 13;
    /// Inline formatting bits.
    pub const MARKS: u64 = 14;
    /// Control or content subtype.
    pub const KIND: u64 = 15;
    /// Name of a control or token.
    pub const NAME: u64 = 16;
    /// Visible control label.
    pub const LABEL: u64 = 17;
    /// Control value.
    pub const VALUE: u64 = 18;
    /// Prompt shown for empty input.
    pub const PLACEHOLDER: u64 = 19;
    /// Form submission target.
    pub const ACTION: u64 = 20;
    /// Semantic role.
    pub const ROLE: u64 = 21;
    /// Whether a table cell is a header.
    pub const HEADER: u64 = 22;
    /// Number of columns occupied.
    pub const COLSPAN: u64 = 23;
    /// Number of rows occupied.
    pub const ROWSPAN: u64 = 24;
    /// Document title.
    pub const TITLE: u64 = 25;
    /// Whether interaction is disabled.
    pub const DISABLED: u64 = 26;
    /// Whether a toggle is selected.
    pub const CHECKED: u64 = 27;
    /// Whether input is mandatory.
    pub const REQUIRED: u64 = 28;
    /// Video preview image.
    pub const POSTER: u64 = 29;
    /// Color for light mode.
    pub const LIGHT: u64 = 30;
    /// Color for dark mode.
    pub const DARK: u64 = 31;
    /// Size token in pixels.
    pub const PX: u64 = 32;
    /// Font family token.
    pub const FAMILY: u64 = 33;
    /// Narrow layout breakpoint.
    pub const NARROW: u64 = 34;
    /// Medium layout breakpoint.
    pub const MEDIUM: u64 = 35;
    /// Content width.
    pub const WIDTH: u64 = 36;
    /// Content height.
    pub const HEIGHT: u64 = 37;
    /// Media caption.
    pub const CAPTION: u64 = 38;
    /// Page field: the hash of the page's WebAssembly module.
    pub const MODULE: u64 = 39;
    /// Page field, repeatable: a capability the module asks for (`session`, `store`, `draw`…).
    pub const CAPABILITY: u64 = 40;

    pub(crate) const NAMES: &[(&str, u64, u64)] = &[
        // (name, id, wire)
        ("id", ID, 2),
        ("style", STYLE, 2),
        ("text", TEXT, 2),
        ("level", LEVEL, 0),
        ("ordered", ORDERED, 0),
        ("href", HREF, 2),
        ("site", SITE, 1),
        ("hash", HASH, 1),
        ("src", SRC, 2),
        ("alt", ALT, 2),
        ("natural-width", NATURAL_WIDTH, 0),
        ("natural-height", NATURAL_HEIGHT, 0),
        ("lang", LANG, 2),
        ("marks", MARKS, 0),
        ("kind", KIND, 0),
        ("name", NAME, 2),
        ("label", LABEL, 2),
        ("value", VALUE, 2),
        ("placeholder", PLACEHOLDER, 2),
        ("action", ACTION, 2),
        ("role", ROLE, 0),
        ("header", HEADER, 0),
        ("colspan", COLSPAN, 0),
        ("rowspan", ROWSPAN, 0),
        ("title", TITLE, 2),
        ("disabled", DISABLED, 0),
        ("checked", CHECKED, 0),
        ("required", REQUIRED, 0),
        ("poster", POSTER, 1),
        ("light", LIGHT, 0),
        ("dark", DARK, 0),
        ("px", PX, 0),
        ("family", FAMILY, 2),
        ("narrow", NARROW, 0),
        ("medium", MEDIUM, 0),
        ("width", WIDTH, 0),
        ("height", HEIGHT, 0),
        ("caption", CAPTION, 2),
    ];
}

/// Style properties, IDs 64–127. Allowed in style entries and directly on nodes.
pub mod p {
    /// Stack layout axis.
    pub const DIRECTION: u64 = 64;
    /// Spacing between children.
    pub const GAP: u64 = 65;
    /// Padding on all sides.
    pub const PADDING: u64 = 66;
    /// Padding along the block axis.
    pub const PADDING_BLOCK: u64 = 67;
    /// Padding along the inline axis.
    pub const PADDING_INLINE: u64 = 68;
    /// Cross-axis alignment.
    pub const ALIGN: u64 = 69;
    /// Main-axis distribution.
    pub const JUSTIFY: u64 = 70;
    /// Whether children wrap onto new lines.
    pub const WRAP: u64 = 71;
    /// Grid column definition.
    pub const COLUMNS: u64 = 72;
    /// Grid row definition.
    pub const ROWS: u64 = 73;
    /// Preferred element width.
    pub const WIDTH: u64 = 74;
    /// Preferred element height.
    pub const HEIGHT: u64 = 75;
    /// Lower bound on width.
    pub const MIN_WIDTH: u64 = 76;
    /// Upper bound on width.
    pub const MAX_WIDTH: u64 = 77;
    /// Share of remaining space.
    pub const GROW: u64 = 78;
    /// Background fill.
    pub const BACKGROUND: u64 = 79;
    /// Foreground color.
    pub const COLOR: u64 = 80;
    /// Border thickness.
    pub const BORDER_WIDTH: u64 = 81;
    /// Border color.
    pub const BORDER_COLOR: u64 = 82;
    /// Corner radius.
    pub const RADIUS: u64 = 83;
    /// Font selection.
    pub const FONT: u64 = 84;
    /// Text size.
    pub const SIZE: u64 = 85;
    /// Font weight.
    pub const WEIGHT: u64 = 86;
    /// Horizontal alignment of text.
    pub const TEXT_ALIGN: u64 = 87;
    /// Grid track span.
    pub const SPAN: u64 = 88;
    /// Element opacity.
    pub const OPACITY: u64 = 89;
    /// Lower bound on height.
    pub const MIN_HEIGHT: u64 = 90;
    /// Upper bound on height.
    pub const MAX_HEIGHT: u64 = 91;

    /// How a property's value is written.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Kind {
        /// An enumeration (`int`), named by the listed words in the text syntax.
        Enum(&'static [&'static str]),
        /// A plain integer.
        Int,
        /// `int` logical pixels or `str` space token.
        Space,
        /// `int` 0xRRGGBBAA or `str` color token.
        Color,
        /// `int` pixels or `str` radius token.
        Radius,
        /// `int` pixels or `str` type-size token.
        TypeSize,
        /// `str` font token.
        Font,
        /// `int` size: `n << 2 | unit`. Repeatable for tracks.
        Size,
    }

    pub(crate) const NAMES: &[(&str, u64, Kind)] = &[
        (
            "direction",
            DIRECTION,
            Kind::Enum(&["vertical", "horizontal"]),
        ),
        ("gap", GAP, Kind::Space),
        ("padding", PADDING, Kind::Space),
        ("padding-block", PADDING_BLOCK, Kind::Space),
        ("padding-inline", PADDING_INLINE, Kind::Space),
        (
            "align",
            ALIGN,
            Kind::Enum(&["start", "center", "end", "stretch"]),
        ),
        (
            "justify",
            JUSTIFY,
            Kind::Enum(&["start", "center", "end", "between"]),
        ),
        ("wrap", WRAP, Kind::Enum(&["no", "yes"])),
        ("columns", COLUMNS, Kind::Size),
        ("rows", ROWS, Kind::Size),
        ("width", WIDTH, Kind::Size),
        ("height", HEIGHT, Kind::Size),
        ("min-width", MIN_WIDTH, Kind::Size),
        ("max-width", MAX_WIDTH, Kind::Size),
        ("min-height", MIN_HEIGHT, Kind::Size),
        ("max-height", MAX_HEIGHT, Kind::Size),
        ("grow", GROW, Kind::Int),
        ("background", BACKGROUND, Kind::Color),
        ("color", COLOR, Kind::Color),
        ("border-width", BORDER_WIDTH, Kind::Int),
        ("border-color", BORDER_COLOR, Kind::Color),
        ("radius", RADIUS, Kind::Radius),
        ("font", FONT, Kind::Font),
        ("size", SIZE, Kind::TypeSize),
        ("weight", WEIGHT, Kind::Int),
        (
            "text-align",
            TEXT_ALIGN,
            Kind::Enum(&["start", "center", "end"]),
        ),
        ("span", SPAN, Kind::Int),
        ("opacity", OPACITY, Kind::Int),
    ];

    /// Returns the value type expected for a property.
    pub fn kind(id: u64) -> Option<Kind> {
        NAMES.iter().find(|n| n.1 == id).map(|n| n.2)
    }

    /// Size units (low 2 bits of a size).
    pub const UNIT_AUTO: u64 = 0;
    /// Size measured in pixels.
    pub const UNIT_PX: u64 = 1;
    /// Fraction of available space.
    pub const UNIT_FR: u64 = 2;
    /// Percentage size.
    pub const UNIT_PERCENT: u64 = 3;
}

/// Text marks (bits of [`f::MARKS`]).
pub mod marks {
    /// Emphasized text.
    pub const EMPHASIS: u64 = 1;
    /// Strong emphasis.
    pub const STRONG: u64 = 2;
    /// Inline code.
    pub const CODE: u64 = 4;
    /// Struck-through text.
    pub const STRIKE: u64 = 8;
}

/// Field kinds of a `field` node ([`f::KIND`]).
pub const FIELD_KINDS: &[&str] = &[
    "text",
    "number",
    "choice",
    "toggle",
    "date",
    "file",
    "password",
    "multiline",
];
/// Roles of a `section` ([`f::ROLE`]).
pub const ROLES: &[&str] = &[
    "none", "main", "nav", "header", "footer", "aside", "article",
];
/// Kinds of a `button` ([`f::KIND`]).
pub const BUTTON_KINDS: &[&str] = &["submit", "action"];
/// Breakpoints of a style variant.
pub const BREAKPOINTS: &[&str] = &["narrow", "medium", "wide"];
/// Token kinds of a theme.
pub const TOKEN_KINDS: &[&str] = &["color", "space", "type", "radius", "font"];

/// Decoder limits. [`Limits::DEFAULT`] is what browsers must accept at least.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Maximum encoded document size in bytes.
    pub document: usize,
    /// Maximum number of string table entries.
    pub strings: usize,
    /// Byte limit for string data.
    pub string_bytes: usize,
    /// Maximum number of nodes.
    pub nodes: usize,
    /// Maximum nesting depth.
    pub depth: usize,
    /// Limit on decoded fields.
    pub fields: usize,
    /// Maximum number of styles.
    pub styles: usize,
}

impl Limits {
    /// Minimum decoding limits a browser must support.
    pub const DEFAULT: Limits = Limits {
        document: 8 << 20,
        strings: 1 << 16,
        string_bytes: 1 << 20,
        nodes: 100_000,
        depth: 64,
        fields: 64,
        styles: 4096,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Limits::DEFAULT
    }
}

/// A node of the tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    /// Node type from [`ty`].
    pub ty: u64,
    /// Attributes attached to the node.
    pub fields: Vec<Field>,
    /// Child nodes in document order.
    pub children: Vec<Node>,
}

impl Node {
    /// Creates an empty node of the given type.
    pub fn new(ty: u64) -> Node {
        Node {
            ty,
            fields: Vec::new(),
            children: Vec::new(),
        }
    }

    /// Adds a field and returns the updated node.
    pub fn with(mut self, f: Field) -> Node {
        self.fields.push(f);
        self
    }

    /// Appends a child and returns the parent.
    pub fn child(mut self, n: Node) -> Node {
        self.children.push(n);
        self
    }

    /// The first field with this ID.
    pub fn field(&self, id: u64) -> Option<&Value> {
        self.fields.iter().find(|f| f.id == id).map(|f| &f.value)
    }

    /// Reads a text field by number.
    pub fn str(&self, id: u64) -> Option<&str> {
        match self.field(id)? {
            Value::Str(s) => Some(s),
            _ => None,
        }
    }

    /// Reads an integer field by number.
    pub fn int(&self, id: u64) -> Option<u64> {
        match self.field(id)? {
            Value::Int(v) => Some(*v),
            _ => None,
        }
    }

    /// Returns the node identifier if present.
    pub fn id(&self) -> Option<&str> {
        self.str(f::ID)
    }

    /// Number of nodes in this subtree.
    pub fn count(&self) -> usize {
        1 + self.children.iter().map(Node::count).sum::<usize>()
    }

    fn find_mut<'a>(&'a mut self, id: &str) -> Option<&'a mut Node> {
        if self.id() == Some(id) {
            return Some(self);
        }
        self.children.iter_mut().find_map(|c| c.find_mut(id))
    }

    /// The parent of the node with `id` and that node's index in it.
    fn parent_of_mut<'a>(&'a mut self, id: &str) -> Option<(&'a mut Node, usize)> {
        if let Some(i) = self.children.iter().position(|c| c.id() == Some(id)) {
            return Some((self, i));
        }
        self.children.iter_mut().find_map(|c| c.parent_of_mut(id))
    }
}

/// A named style: properties, and overrides per breakpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Style {
    /// Name used to select the style.
    pub name: String,
    /// Base properties before breakpoint overrides.
    pub props: Vec<Field>,
    /// (breakpoint index into [`BREAKPOINTS`], properties).
    pub variants: Vec<(u64, Vec<Field>)>,
}

/// A page (document kind 0).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Page {
    /// Page-level fields: [`f::TITLE`], [`f::LANG`], [`f::HASH`] (the theme).
    pub fields: Vec<Field>,
    /// Named styles available to this page.
    pub styles: Vec<Style>,
    /// Top node of the page tree.
    pub root: Node,
}

/// A design token of a theme.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Token {
    /// Index into [`TOKEN_KINDS`].
    pub kind: u64,
    /// Name used to refer to this design token.
    pub name: String,
    /// [`f::LIGHT`]/[`f::DARK`] for colors, [`f::PX`] for sizes, [`f::FAMILY`] for fonts.
    pub fields: Vec<Field>,
}

/// A theme (document kind 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Theme {
    /// [`f::NAME`], and the breakpoints [`f::NARROW`], [`f::MEDIUM`] (widths in px below which
    /// they apply).
    pub fields: Vec<Field>,
    /// Named design values supplied by the theme.
    pub tokens: Vec<Token>,
}

/// One patch operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Op {
    /// Replace the identified node with a subtree.
    Replace(String, Node),
    /// Insert a sibling before the identified node.
    InsertBefore(String, Node),
    /// Insert a sibling after the identified node.
    InsertAfter(String, Node),
    /// Add a final child to the identified node.
    Append(String, Node),
    /// Delete the identified subtree.
    Remove(String),
    /// Replaces every field with one of these IDs, then adds these.
    Set(String, Vec<Field>),
    /// Adds or replaces a style by name.
    Style(Style),
}

/// A patch (document kind 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Patch {
    /// Changes to apply in order.
    pub ops: Vec<Op>,
}

/// Any RWP document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Doc {
    /// A complete page tree.
    Page(Page),
    /// A collection of theme tokens.
    Theme(Theme),
    /// An update to an existing page.
    Patch(Patch),
}

const KIND_PAGE: u64 = 0;
const KIND_THEME: u64 = 1;
const KIND_PATCH: u64 = 2;

// ---------------------------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------------------------

fn intern_node(st: &mut StringTable, n: &Node) {
    intern_fields(st, &n.fields);
    for c in &n.children {
        intern_node(st, c);
    }
}

fn put_node(out: &mut Vec<u8>, st: &mut StringTable, n: &Node) {
    put_varint(out, n.ty);
    put_fields(out, st, &n.fields);
    put_varint(out, n.children.len() as u64);
    for c in &n.children {
        put_node(out, st, c);
    }
}

fn intern_style(st: &mut StringTable, s: &Style) {
    st.intern(&s.name);
    intern_fields(st, &s.props);
    for (_, v) in &s.variants {
        intern_fields(st, v);
    }
}

fn put_style(out: &mut Vec<u8>, st: &mut StringTable, s: &Style) {
    put_varint(out, st.intern(&s.name));
    put_fields(out, st, &s.props);
    put_varint(out, s.variants.len() as u64);
    for (bp, v) in &s.variants {
        put_varint(out, *bp);
        put_fields(out, st, v);
    }
}

fn norm_fields(v: &mut [Field]) {
    v.sort_by_key(|f| f.id);
}

fn norm_node(n: &mut Node) {
    norm_fields(&mut n.fields);
    n.children.iter_mut().for_each(norm_node);
}

fn norm_style(s: &mut Style) {
    norm_fields(&mut s.props);
    s.variants.iter_mut().for_each(|v| norm_fields(&mut v.1));
}

impl Doc {
    /// Puts fields in canonical order (by ID, repeated fields keeping their order), which is
    /// what [`Doc::decode`] returns: `decode(encode(d)) == d` holds for normalized documents.
    pub fn normalize(&mut self) {
        match self {
            Doc::Page(pg) => {
                norm_fields(&mut pg.fields);
                pg.styles.iter_mut().for_each(norm_style);
                norm_node(&mut pg.root);
            }
            Doc::Theme(t) => {
                norm_fields(&mut t.fields);
                t.tokens.iter_mut().for_each(|t| norm_fields(&mut t.fields));
            }
            Doc::Patch(p) => {
                for op in &mut p.ops {
                    match op {
                        Op::Replace(_, n)
                        | Op::InsertBefore(_, n)
                        | Op::InsertAfter(_, n)
                        | Op::Append(_, n) => norm_node(n),
                        Op::Remove(_) => {}
                        Op::Set(_, fs) => norm_fields(fs),
                        Op::Style(s) => norm_style(s),
                    }
                }
            }
        }
    }

    /// The canonical encoding: the same document always gives the same bytes (and hash).
    pub fn encode(&self) -> Vec<u8> {
        // Pass 1 fixes the string table in order of first use; pass 2 writes the body.
        let mut st = StringTable::default();
        match self {
            Doc::Page(pg) => {
                intern_fields(&mut st, &pg.fields);
                for s in &pg.styles {
                    intern_style(&mut st, s);
                }
                intern_node(&mut st, &pg.root);
            }
            Doc::Theme(t) => {
                intern_fields(&mut st, &t.fields);
                for tok in &t.tokens {
                    st.intern(&tok.name);
                    intern_fields(&mut st, &tok.fields);
                }
            }
            Doc::Patch(p) => {
                for op in &p.ops {
                    match op {
                        Op::Replace(t, n)
                        | Op::InsertBefore(t, n)
                        | Op::InsertAfter(t, n)
                        | Op::Append(t, n) => {
                            st.intern(t);
                            intern_node(&mut st, n);
                        }
                        Op::Remove(t) => {
                            st.intern(t);
                        }
                        Op::Set(t, fs) => {
                            st.intern(t);
                            intern_fields(&mut st, fs);
                        }
                        Op::Style(s) => intern_style(&mut st, s),
                    }
                }
            }
        }
        let mut body = Vec::new();
        match self {
            Doc::Page(pg) => {
                put_fields(&mut body, &mut st, &pg.fields);
                put_varint(&mut body, pg.styles.len() as u64);
                for s in &pg.styles {
                    put_style(&mut body, &mut st, s);
                }
                put_node(&mut body, &mut st, &pg.root);
            }
            Doc::Theme(t) => {
                put_fields(&mut body, &mut st, &t.fields);
                put_varint(&mut body, t.tokens.len() as u64);
                for tok in &t.tokens {
                    put_varint(&mut body, tok.kind);
                    put_varint(&mut body, st.intern(&tok.name));
                    put_fields(&mut body, &mut st, &tok.fields);
                }
            }
            Doc::Patch(p) => {
                put_varint(&mut body, p.ops.len() as u64);
                for op in &p.ops {
                    let (code, target) = match op {
                        Op::Replace(t, _) => (0, Some(t)),
                        Op::InsertBefore(t, _) => (1, Some(t)),
                        Op::InsertAfter(t, _) => (2, Some(t)),
                        Op::Append(t, _) => (3, Some(t)),
                        Op::Remove(t) => (4, Some(t)),
                        Op::Set(t, _) => (5, Some(t)),
                        Op::Style(_) => (6, None),
                    };
                    put_varint(&mut body, code);
                    if let Some(t) = target {
                        put_varint(&mut body, st.intern(t));
                    }
                    match op {
                        Op::Replace(_, n)
                        | Op::InsertBefore(_, n)
                        | Op::InsertAfter(_, n)
                        | Op::Append(_, n) => put_node(&mut body, &mut st, n),
                        Op::Remove(_) => {}
                        Op::Set(_, fs) => put_fields(&mut body, &mut st, fs),
                        Op::Style(s) => put_style(&mut body, &mut st, s),
                    }
                }
            }
        }
        let mut out = MAGIC.to_vec();
        put_varint(&mut out, VERSION);
        put_varint(
            &mut out,
            match self {
                Doc::Page(_) => KIND_PAGE,
                Doc::Theme(_) => KIND_THEME,
                Doc::Patch(_) => KIND_PATCH,
            },
        );
        st.write(&mut out);
        out.extend_from_slice(&body);
        out
    }

    /// Reads a document using the default limits.
    pub fn decode(buf: &[u8]) -> Result<Doc, DecodeError> {
        Doc::decode_with(buf, &Limits::DEFAULT)
    }

    /// Reads a document subject to the supplied resource limits.
    pub fn decode_with(buf: &[u8], lim: &Limits) -> Result<Doc, DecodeError> {
        let mut r = Reader::new(buf);
        if buf.len() > lim.document {
            return Err(r.err("document too large"));
        }
        if r.take(4).ok() != Some(&MAGIC[..]) {
            return Err(DecodeError {
                at: 0,
                what: "not an RWP document",
            });
        }
        if r.varint()? != VERSION {
            return Err(r.err("unsupported version"));
        }
        let kind = r.varint()?;
        let strings = Strings::read(&mut r, lim)?;
        let mut d = Dec {
            strings,
            lim,
            nodes: 0,
        };
        let doc = match kind {
            KIND_PAGE => {
                let fields = read_fields(&mut r, &d.strings, lim)?;
                let n = r.count(lim.styles, "too many styles")?;
                let mut styles = Vec::with_capacity(n);
                for _ in 0..n {
                    styles.push(d.style(&mut r)?);
                }
                let root = d.node(&mut r, 0)?;
                Doc::Page(Page {
                    fields,
                    styles,
                    root,
                })
            }
            KIND_THEME => {
                let fields = read_fields(&mut r, &d.strings, lim)?;
                let n = r.count(lim.styles, "too many tokens")?;
                let mut tokens = Vec::with_capacity(n);
                for _ in 0..n {
                    let kind = r.varint()?;
                    let i = r.varint()?;
                    let name = d.strings.get(&r, i)?.to_string();
                    let fields = read_fields(&mut r, &d.strings, lim)?;
                    tokens.push(Token { kind, name, fields });
                }
                Doc::Theme(Theme { fields, tokens })
            }
            KIND_PATCH => {
                let n = r.count(lim.nodes, "too many operations")?;
                let mut ops = Vec::with_capacity(n.min(4096));
                for _ in 0..n {
                    let at = r.pos;
                    let code = r.varint()?;
                    let target = |r: &mut Reader<'_>, d: &Dec<'_>| -> Result<String, DecodeError> {
                        let i = r.varint()?;
                        Ok(d.strings.get(r, i)?.to_string())
                    };
                    ops.push(match code {
                        0 => Op::Replace(target(&mut r, &d)?, d.node(&mut r, 0)?),
                        1 => Op::InsertBefore(target(&mut r, &d)?, d.node(&mut r, 0)?),
                        2 => Op::InsertAfter(target(&mut r, &d)?, d.node(&mut r, 0)?),
                        3 => Op::Append(target(&mut r, &d)?, d.node(&mut r, 0)?),
                        4 => Op::Remove(target(&mut r, &d)?),
                        5 => Op::Set(target(&mut r, &d)?, read_fields(&mut r, &d.strings, lim)?),
                        6 => Op::Style(d.style(&mut r)?),
                        _ => {
                            return Err(DecodeError {
                                at,
                                what: "unknown patch operation",
                            });
                        }
                    });
                }
                Doc::Patch(Patch { ops })
            }
            _ => return Err(r.err("unknown document kind")),
        };
        if !r.is_empty() {
            return Err(r.err("trailing bytes"));
        }
        Ok(doc)
    }
}

struct Dec<'l> {
    strings: Strings,
    lim: &'l Limits,
    nodes: usize,
}

impl Dec<'_> {
    fn node(&mut self, r: &mut Reader<'_>, depth: usize) -> Result<Node, DecodeError> {
        if depth >= self.lim.depth {
            return Err(r.err("tree too deep"));
        }
        self.nodes += 1;
        if self.nodes > self.lim.nodes {
            return Err(r.err("too many nodes"));
        }
        let ty = r.varint()?;
        let fields = read_fields(r, &self.strings, self.lim)?;
        let n = r.count(self.lim.nodes, "too many children")?;
        let mut children = Vec::with_capacity(n.min(1024));
        for _ in 0..n {
            children.push(self.node(r, depth + 1)?);
        }
        Ok(Node {
            ty,
            fields,
            children,
        })
    }

    fn style(&self, r: &mut Reader<'_>) -> Result<Style, DecodeError> {
        let i = r.varint()?;
        let name = self.strings.get(r, i)?.to_string();
        let props = read_fields(r, &self.strings, self.lim)?;
        let n = r.count(BREAKPOINTS.len(), "too many style variants")?;
        let mut variants = Vec::with_capacity(n);
        for _ in 0..n {
            let bp = r.varint()?;
            variants.push((bp, read_fields(r, &self.strings, self.lim)?));
        }
        Ok(Style {
            name,
            props,
            variants,
        })
    }
}

// ---------------------------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------------------------

/// A page that decodes but breaks a rule of the spec.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    /// Child indexes from the root to the offending node.
    pub path: Vec<usize>,
    /// Reason the document failed validation.
    pub what: String,
}

impl core::fmt::Display for Invalid {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "node {:?}: {}", self.path, self.what)
    }
}

fn wire_of(id: u64) -> Option<u64> {
    if let Some(k) = p::kind(id) {
        return Some(match k {
            p::Kind::Enum(_) | p::Kind::Int | p::Kind::Size => 0,
            p::Kind::Font => 2,
            // Literal or token.
            _ => 3,
        });
    }
    f::NAMES.iter().find(|n| n.1 == id).map(|n| n.2)
}

fn check_fields(fields: &[Field], path: &[usize], out: &mut Vec<Invalid>) {
    for fl in fields {
        let ok = match wire_of(fl.id) {
            None => true,
            Some(3) => matches!(fl.value, Value::Int(_) | Value::Str(_)),
            Some(w) => fl.value.wire() == w,
        };
        if !ok {
            out.push(Invalid {
                path: path.to_vec(),
                what: format!("field {} has the wrong wire type", fl.id),
            });
        }
        if let (Some(p::Kind::Enum(names)), Value::Int(v)) = (p::kind(fl.id), &fl.value)
            && *v as usize >= names.len()
        {
            out.push(Invalid {
                path: path.to_vec(),
                what: format!("property {} value {v} out of range", fl.id),
            });
        }
        if matches!(fl.id, f::SITE | f::HASH | f::POSTER | f::MODULE)
            && matches!(&fl.value, Value::Bytes(b) if b.len() != 32)
        {
            out.push(Invalid {
                path: path.to_vec(),
                what: format!("field {} must be 32 bytes", fl.id),
            });
        }
    }
}

fn check_node(n: &Node, path: &mut Vec<usize>, ids: &mut Vec<String>, out: &mut Vec<Invalid>) {
    let bad = |out: &mut Vec<Invalid>, path: &[usize], what: String| {
        out.push(Invalid {
            path: path.to_vec(),
            what,
        })
    };
    check_fields(&n.fields, path, out);
    if let Some(id) = n.id() {
        if ids.iter().any(|x| x == id) {
            bad(out, path, format!("duplicate id {id:?}"));
        }
        ids.push(id.to_string());
    }
    let known = ty::name(n.ty).is_some();
    // Which children a node takes: inline content, blocks, a specific type, or nothing.
    enum Kids {
        Inline,
        Blocks,
        Only(u64),
        None,
    }
    let kids = match n.ty {
        ty::HEADING | ty::PARAGRAPH | ty::LINK | ty::BUTTON => Kids::Inline,
        ty::LIST => Kids::Only(ty::ITEM),
        ty::TABLE => Kids::Only(ty::ROW),
        ty::ROW => Kids::Only(ty::CELL),
        ty::FIELD => Kids::Only(ty::OPTION),
        ty::TEXT
        | ty::BREAK
        | ty::CODE
        | ty::SEPARATOR
        | ty::IMAGE
        | ty::VIDEO
        | ty::AUDIO
        | ty::OPTION
        | ty::CANVAS
        | ty::EMBED => Kids::None,
        _ => Kids::Blocks,
    };
    for (i, c) in n.children.iter().enumerate() {
        path.push(i);
        let inline = ty::is_inline(c.ty);
        let fits = !known
            || !ty::name(c.ty).is_some()
            || match kids {
                Kids::Inline => inline,
                // A run of text directly in a block is an anonymous paragraph.
                Kids::Blocks => true,
                Kids::Only(t) => c.ty == t,
                Kids::None => false,
            };
        if !fits {
            bad(
                out,
                path,
                format!(
                    "{} cannot contain {}",
                    ty::name(n.ty).unwrap_or("?"),
                    ty::name(c.ty).unwrap_or("?")
                ),
            );
        }
        if n.ty == ty::LINK && c.ty == ty::LINK {
            bad(out, path, "links cannot nest".into());
        }
        check_node(c, path, ids, out);
        path.pop();
    }
    let range = |id: u64, max: usize| n.int(id).is_some_and(|v| v as usize >= max);
    if range(f::ROLE, ROLES.len())
        || range(f::MARKS, 16)
        || (n.ty == ty::FIELD && range(f::KIND, FIELD_KINDS.len()))
        || (n.ty == ty::BUTTON && range(f::KIND, BUTTON_KINDS.len()))
    {
        bad(out, path, "enumeration value out of range".into());
    }
    match n.ty {
        ty::HEADING if !matches!(n.int(f::LEVEL), Some(1..=6)) => {
            bad(out, path, "heading needs level 1-6".into())
        }
        ty::TEXT if n.str(f::TEXT).is_none() => bad(out, path, "text needs text".into()),
        ty::LINK if n.str(f::HREF).is_none() => bad(out, path, "link needs href".into()),
        ty::IMAGE if n.field(f::HASH).is_none() && n.str(f::SRC).is_none() => {
            bad(out, path, "image needs hash or src".into())
        }
        ty::IMAGE if n.str(f::ALT).is_none() => bad(out, path, "image needs alt text".into()),
        ty::VIDEO | ty::AUDIO if n.str(f::SRC).is_none() => {
            bad(out, path, "media needs src".into())
        }
        ty::FIELD if n.str(f::NAME).is_none() => bad(out, path, "field needs a name".into()),
        ty::FORM if n.str(f::ACTION).is_none() => bad(out, path, "form needs an action".into()),
        ty::SLOT if n.id().is_none() => bad(out, path, "slot needs an id".into()),
        _ => {}
    }
}

/// Checks a page against the spec's rules. Unknown node types and fields are allowed.
pub fn validate(page: &Page) -> Vec<Invalid> {
    let mut out = Vec::new();
    check_fields(&page.fields, &[], &mut out);
    let mut names: Vec<&str> = Vec::new();
    for s in &page.styles {
        if names.contains(&s.name.as_str()) {
            out.push(Invalid {
                path: vec![],
                what: format!("duplicate style {:?}", s.name),
            });
        }
        names.push(&s.name);
        if s.variants.iter().any(|v| v.0 as usize >= BREAKPOINTS.len()) {
            out.push(Invalid {
                path: vec![],
                what: format!("style {:?}: unknown breakpoint", s.name),
            });
        }
        let all = s.props.iter().chain(s.variants.iter().flat_map(|v| &v.1));
        if let Some(fl) = all.clone().find(|fl| !(64..128).contains(&fl.id)) {
            out.push(Invalid {
                path: vec![],
                what: format!(
                    "style {:?}: field {} is not a style property",
                    s.name, fl.id
                ),
            });
        }
        check_fields(&all.cloned().collect::<Vec<_>>(), &[], &mut out);
    }
    let mut ids = Vec::new();
    check_node(&page.root, &mut Vec::new(), &mut ids, &mut out);
    out
}

// ---------------------------------------------------------------------------------------------
// Patches
// ---------------------------------------------------------------------------------------------

/// Why a patch operation could not be applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchError {
    /// Index of the failed operation; the ones before it were applied.
    pub op: usize,
    /// Reason the patch could not be applied.
    pub what: &'static str,
}

impl core::fmt::Display for PatchError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "operation {}: {}", self.op, self.what)
    }
}

impl Page {
    /// Applies `patch` in order. Stops at the first operation whose target isn't found.
    pub fn apply(&mut self, patch: &Patch) -> Result<(), PatchError> {
        for (i, op) in patch.ops.iter().enumerate() {
            let err = |what| PatchError { op: i, what };
            match op {
                Op::Replace(t, n) => {
                    if self.root.id() == Some(t) {
                        self.root = n.clone();
                        continue;
                    }
                    let (p, j) = self.root.parent_of_mut(t).ok_or(err("no such id"))?;
                    p.children[j] = n.clone();
                }
                Op::InsertBefore(t, n) | Op::InsertAfter(t, n) => {
                    let (p, j) = self
                        .root
                        .parent_of_mut(t)
                        .ok_or(err("no such id (or it is the root)"))?;
                    let at = if matches!(op, Op::InsertBefore(..)) {
                        j
                    } else {
                        j + 1
                    };
                    p.children.insert(at, n.clone());
                }
                Op::Append(t, n) => {
                    self.root
                        .find_mut(t)
                        .ok_or(err("no such id"))?
                        .children
                        .push(n.clone());
                }
                Op::Remove(t) => {
                    let (p, j) = self
                        .root
                        .parent_of_mut(t)
                        .ok_or(err("no such id (or it is the root)"))?;
                    p.children.remove(j);
                }
                Op::Set(t, fs) => {
                    let n = self.root.find_mut(t).ok_or(err("no such id"))?;
                    n.fields.retain(|x| !fs.iter().any(|y| y.id == x.id));
                    n.fields.extend(fs.iter().cloned());
                }
                Op::Style(s) => match self.styles.iter_mut().find(|x| x.name == s.name) {
                    Some(x) => *x = s.clone(),
                    None => self.styles.push(s.clone()),
                },
            }
        }
        Ok(())
    }
}

/// An indented dump of a tree, for `kin web show` and debugging.
pub fn dump(n: &Node, depth: usize, out: &mut String) {
    use core::fmt::Write as _;
    let _ = write!(
        out,
        "{:w$}{}",
        "",
        ty::name(n.ty).map_or_else(|| format!("type{}", n.ty), str::to_string),
        w = depth * 2
    );
    for fl in &n.fields {
        let name = f::NAMES
            .iter()
            .find(|x| x.1 == fl.id)
            .map(|x| x.0)
            .or_else(|| p::NAMES.iter().find(|x| x.1 == fl.id).map(|x| x.0));
        let name = name.map_or_else(|| format!("f{}", fl.id), str::to_string);
        let _ = match &fl.value {
            Value::Int(v) => write!(out, " {name}={v}"),
            Value::Str(s) => write!(out, " {name}={s:?}"),
            Value::Bytes(b) => write!(out, " {name}={}", crate::to_hex(b)),
        };
    }
    out.push('\n');
    for c in &n.children {
        dump(c, depth + 1, out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Page {
        Page {
            fields: vec![Field::str(f::TITLE, "Hi"), Field::bytes(f::HASH, [7u8; 32])],
            styles: vec![Style {
                name: "card".into(),
                props: vec![Field::str(p::PADDING, "m"), Field::int(p::RADIUS, 8)],
                variants: vec![(0, vec![Field::int(p::PADDING, 4)])],
            }],
            root: Node::new(ty::SECTION)
                .with(Field::int(f::ROLE, 1))
                .child(
                    Node::new(ty::HEADING)
                        .with(Field::int(f::LEVEL, 1))
                        .child(Node::new(ty::TEXT).with(Field::str(f::TEXT, "Hi"))),
                )
                .child(Node::new(ty::SLOT).with(Field::str(f::ID, "clock"))),
        }
    }

    #[test]
    fn round_trip_and_canonical() {
        let mut d = Doc::Page(sample());
        d.normalize();
        let b = d.encode();
        assert_eq!(&b[..4], b"RWP\0");
        assert_eq!(Doc::decode(&b).unwrap(), d);
        // "Hi" appears twice but is stored once.
        assert_eq!(b.windows(2).filter(|w| w == b"Hi").count(), 1);
        // Field order in the model doesn't change the bytes.
        let mut pg = sample();
        pg.fields.reverse();
        assert_eq!(Doc::Page(pg).encode(), b);
        assert!(validate(&sample()).is_empty());
    }

    #[test]
    fn unknown_types_and_fields_survive() {
        let mut pg = sample();
        pg.root
            .children
            .push(Node::new(99).with(Field::int(60, 5)).child(
                Node::new(ty::PARAGRAPH).child(Node::new(ty::TEXT).with(Field::str(f::TEXT, "x"))),
            ));
        let mut d = Doc::Page(pg);
        d.normalize();
        assert_eq!(Doc::decode(&d.encode()).unwrap(), d);
        let Doc::Page(pg) = d else { unreachable!() };
        assert!(validate(&pg).is_empty());
    }

    #[test]
    fn rejects_bad_documents() {
        let b = Doc::Page(sample()).encode();
        assert_eq!(
            Doc::decode(b"HTML").unwrap_err().what,
            "not an RWP document"
        );
        for cut in 4..b.len() {
            assert!(Doc::decode(&b[..cut]).is_err(), "cut at {cut}");
        }
        let mut extra = b.clone();
        extra.push(0);
        assert_eq!(Doc::decode(&extra).unwrap_err().what, "trailing bytes");
        // Depth limit.
        let mut n = Node::new(ty::SECTION);
        for _ in 0..70 {
            n = Node::new(ty::SECTION).child(n);
        }
        let deep = Doc::Page(Page {
            fields: vec![],
            styles: vec![],
            root: n,
        })
        .encode();
        assert_eq!(Doc::decode(&deep).unwrap_err().what, "tree too deep");
    }

    #[test]
    fn validation() {
        let mut pg = sample();
        pg.root
            .children
            .push(Node::new(ty::HEADING).with(Field::int(f::LEVEL, 9)));
        pg.root
            .children
            .push(Node::new(ty::LIST).child(Node::new(ty::PARAGRAPH)));
        pg.root
            .children
            .push(Node::new(ty::SLOT).with(Field::str(f::ID, "clock")));
        pg.root
            .children
            .push(Node::new(ty::STACK).with(Field::int(p::DIRECTION, 7)));
        pg.root
            .children
            .push(Node::new(ty::IMAGE).with(Field::str(f::SRC, "/a")));
        pg.root.children.push(
            Node::new(ty::FIELD)
                .with(Field::str(f::NAME, "x"))
                .with(Field::int(f::KIND, 8)),
        );
        let errs: Vec<String> = validate(&pg).into_iter().map(|e| e.what).collect();
        assert_eq!(
            errs,
            [
                "heading needs level 1-6",
                "list cannot contain paragraph",
                "duplicate id \"clock\"",
                "property 64 value 7 out of range",
                "image needs alt text",
                "enumeration value out of range",
            ]
        );
    }

    #[test]
    fn patches() {
        let mut pg = sample();
        let patch = Patch {
            ops: vec![
                Op::Append(
                    "clock".into(),
                    Node::new(ty::TEXT)
                        .with(Field::str(f::ID, "t"))
                        .with(Field::str(f::TEXT, "12:00")),
                ),
                Op::Set("t".into(), vec![Field::str(f::TEXT, "12:01")]),
                Op::InsertBefore(
                    "clock".into(),
                    Node::new(ty::SEPARATOR).with(Field::str(f::ID, "sep")),
                ),
                Op::Remove("sep".into()),
                Op::Style(Style {
                    name: "card".into(),
                    props: vec![],
                    variants: vec![],
                }),
            ],
        };
        let d = Doc::Patch(patch.clone());
        assert_eq!(Doc::decode(&d.encode()).unwrap(), d);
        pg.apply(&patch).unwrap();
        let clock = &pg.root.children[1];
        assert_eq!(clock.children[0].str(f::TEXT), Some("12:01"));
        assert_eq!(pg.root.children.len(), 2);
        assert!(pg.styles[0].props.is_empty());
        let e = pg
            .apply(&Patch {
                ops: vec![Op::Remove("nope".into())],
            })
            .unwrap_err();
        assert_eq!(e.op, 0);
    }
}
