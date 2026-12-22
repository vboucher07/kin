//! The graph's test vectors (`docs/spec/graph-vectors.txt`, graph.md §3): canonical forms,
//! type hashes and value encodings, made here from fixed schemas and values. `check.py`
//! recomputes them from the spec's text. After a deliberate change, regenerate the file with
//! `KIN_SPEC_VECTORS=write cargo test -p kin-apps --test graph_vectors`.

use kin_apps::types::Schema;
use kin_apps::types::value::Value;
use kin_crypto::ed25519::SigningKey;
use kin_net::graph::catalog::{
    self, Catalog, CatalogWriter, Delivery, Reliability, Service, Topic,
};
use kin_net::graph::{control, sealed, service, time};

const FILE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../docs/spec/graph-vectors.txt"
);

/// The schemas of graph.md §3.1, and one with every kind of field.
const SCHEMA: &str = "\
type arm.JointState
  stamp: time
  name: string<32>
  position: f32
  velocity: f32
  effort: f32

type test.Scan
  const MODE_FAST: u8 = 2
  ok: bool
  id: i16
  ranges: f32[<4]
  raw: bytes<8>
  origin: test.Point[2]

type test.Point
  x: f64
  y: f64
";

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn generate() -> Vec<(String, String)> {
    let s = Schema::parse(SCHEMA).unwrap();
    let mut v = Vec::new();
    for name in ["arm.JointState", "test.Scan"] {
        v.push((
            format!("type.{name}.canonical"),
            hex(s.canonical(name).unwrap().as_bytes()),
        ));
        v.push((
            format!("type.{name}.hash"),
            hex(&s.type_hash(name).unwrap()),
        ));
    }
    let joint = Value::Struct(vec![
        ("stamp".into(), Value::Time(1_765_400_000_000_000_000)),
        ("name".into(), Value::Str("joint3".into())),
        ("position".into(), Value::F32(1.5)),
        ("velocity".into(), Value::F32(-0.25)),
        ("effort".into(), Value::F32(0.0)),
    ]);
    let pt = |x, y| {
        Value::Struct(vec![
            ("x".into(), Value::F64(x)),
            ("y".into(), Value::F64(y)),
        ])
    };
    let scan = Value::Struct(vec![
        ("ok".into(), Value::Bool(true)),
        ("id".into(), Value::Int(-300)),
        (
            "ranges".into(),
            Value::List(vec![Value::F32(1.0), Value::F32(2.5)]),
        ),
        ("raw".into(), Value::Bytes(vec![0xde, 0xad])),
        (
            "origin".into(),
            Value::List(vec![pt(0.5, -1.0), pt(2.0, 0.0)]),
        ),
    ]);
    for (name, value) in [("arm.JointState", &joint), ("test.Scan", &scan)] {
        let bytes = s.encode(name, value).unwrap();
        assert_eq!(&s.decode(name, &bytes).unwrap(), value);
        v.push((format!("value.{name}"), hex(&bytes)));
    }

    // A catalog (§4): one topic with an offer, one service, one schema.
    let joint_hash = s.type_hash("arm.JointState").unwrap();
    let mut buf = [0u8; 512];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name: "arm/joint3/state",
        topic_id: 1,
        type_hash: joint_hash,
        offer: Delivery {
            reliability: Some(Reliability::Latest),
            rate: Some(100),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap()
    .service(&Service {
        name: "arm/home",
        service_id: 2,
        request_type: joint_hash,
        reply_type: joint_hash,
    })
    .unwrap()
    .schema(&s.canonical("arm.JointState").unwrap())
    .unwrap();
    let cat = w.finish().unwrap().to_vec();
    let hash = Catalog::parse(&cat).unwrap().hash();
    v.push(("catalog.example".into(), hex(&cat)));
    v.push(("catalog.example.hash".into(), hex(&hash)));
    v.push((
        "catalog.example.app_data".into(),
        hex(&catalog::app_data(&hash)),
    ));
    let mut ctl = [0u8; 64];
    let n = control::catalog_changed(&mut ctl, &hash).unwrap();
    v.push(("control.catalog_changed".into(), hex(&ctl[..n])));
    // The local path (§9.1): a node's socket and a session's ticket.
    let mut ctl = [0u8; 96];
    let n = control::local(&mut ctl, Some((b"/run/kin-graph/a1.sock", &[0x5a; 32]))).unwrap();
    v.push(("control.local".into(), hex(&ctl[..n])));
    // A subscription that presents a grant (§12), and the refusal of one the grant doesn't cover.
    let mut ctl = [0u8; 64];
    let n = control::subscribe(&mut ctl, 300, &Delivery::default(), Some(b"tk"), None, 0).unwrap();
    v.push(("control.subscribe_grant".into(), hex(&ctl[..n])));
    let n = control::refused(&mut ctl, 300, control::reason::NOT_ALLOWED).unwrap();
    v.push(("control.refused_not_allowed".into(), hex(&ctl[..n])));

    // A service call and an action goal (§10).
    let mut req = [0u8; 64];
    let n = service::request_head(&mut req, 300, Some(b"tk")).unwrap();
    req[n..n + 3].copy_from_slice(b"abc");
    v.push(("service.request".into(), hex(&req[..n + 3])));
    let n = service::failed(&mut req, "stalled").unwrap();
    v.push(("service.reply_failed".into(), hex(&req[..n])));
    let mut goal = vec![service::status::OK];
    goal.extend_from_slice(&service::goal_reply(true, 0x0102_0304_0506_0708));
    v.push(("service.goal_reply".into(), hex(&goal)));
    // Site time (§11).
    v.push((
        "time.reply".into(),
        hex(&time::reply(1_766_000_000_123_456_789, 2_500)),
    ));
    v.push(("time.request_type".into(), hex(&time::REQUEST_TYPE)));
    v.push(("time.reply_type".into(), hex(&time::REPLY_TYPE)));

    // A sealed value (§8.2) of the joint topic, unsigned and signed, with fixed keys.
    let node = [0x11u8; 16];
    let head = sealed::Head {
        topic_id: 1,
        epoch: 2,
        seq: 300,
    };
    let key = [0x22u8; 32];
    let value = s.encode("arm.JointState", &joint).unwrap();
    let mut buf = [0u8; 256];
    for (name, signer) in [
        ("sealed.example", None),
        (
            "sealed.example.signed",
            Some(SigningKey::from_seed(&[0x33; 32])),
        ),
    ] {
        let n = sealed::seal(
            &mut buf,
            &head,
            &node,
            &joint_hash,
            &key,
            1_765_400_000_000_000_000,
            &value,
            signer.as_ref(),
        )
        .unwrap();
        v.push((name.into(), hex(&buf[..n])));
    }
    // The topic's group address on broadcast links (§8.3), and a group value carrying the
    // sealed value.
    let group = sealed::group(&node, head.topic_id);
    v.push(("group.example".into(), hex(&group)));
    let n = sealed::seal(
        &mut buf,
        &head,
        &node,
        &joint_hash,
        &key,
        1_765_400_000_000_000_000,
        &value,
        None,
    )
    .unwrap();
    let mut pkt = [0u8; 300];
    let m = kin_net::node::write_group(&mut pkt, &group, &buf[..n]).unwrap();
    v.push(("group.example.packet".into(), hex(&pkt[..m])));
    v
}

#[test]
fn graph_vectors_match_the_implementation() {
    let got = generate();
    let text: String = got.iter().map(|(k, x)| format!("{k} = {x}\n")).collect();
    let head = "# Kin graph test vectors (docs/spec/graph.md §3, §4, §6, §8.2, §8.3).\n\
                # Generated by crates/kin-apps/tests/graph_vectors.rs; hex, one `name = value` a line.\n";
    if std::env::var("KIN_SPEC_VECTORS").as_deref() == Ok("write") {
        std::fs::write(FILE, format!("{head}{text}")).unwrap();
        return;
    }
    // A Windows checkout may have CRLF line endings.
    let file = std::fs::read_to_string(FILE)
        .expect("docs/spec/graph-vectors.txt")
        .replace("\r\n", "\n");
    assert_eq!(
        file,
        format!("{head}{text}"),
        "graph-vectors.txt differs: regenerate it"
    );
}
