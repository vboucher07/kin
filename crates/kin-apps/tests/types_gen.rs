//! Code generated from a schema (`tests/types/test.kin` → `tests/types/test_gen.rs`): it is
//! what the generator writes today, it compiles, and it encodes exactly as the schema-driven
//! encoder (`Schema::encode`) does. After a change to the generator, regenerate it with
//! `KIN_TYPES_GEN=write cargo test -p kin-apps --test types_gen`.

use kin_apps::types::Schema;
use kin_apps::types::value::Value;
use kin_net::graph::codec::{Field, Message, Seq};

mod generated {
    include!("types/test_gen.rs");
}
use generated::{arm, geo};

const SCHEMA: &str = include_str!("types/test.kin");
const GEN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/types/test_gen.rs");

fn schema() -> Schema {
    Schema::parse(SCHEMA).unwrap()
}

#[test]
fn generated_code_is_current() {
    let code = kin_apps::types::rust::generate(&schema());
    if std::env::var("KIN_TYPES_GEN").as_deref() == Ok("write") {
        std::fs::write(GEN, &code).unwrap();
    }
    assert_eq!(
        // A Windows checkout may have CRLF line endings.
        std::fs::read_to_string(GEN).unwrap().replace("\r\n", "\n"),
        code,
        "regenerate test_gen.rs"
    );
}

#[test]
fn generated_matches_schema_encoder() {
    let s = schema();
    assert_eq!(
        arm::JointState::TYPE_HASH,
        s.type_hash("arm.JointState").unwrap()
    );
    assert_eq!(
        arm::JointState::MAX_LEN as u64,
        s.max_len("arm.JointState").unwrap()
    );
    assert_eq!(arm::JointState::MODE_IDLE, 0);
    const { assert!(arm::JointState::ENABLED) };

    let hist = [1.5f32, -2.0];
    let tags = [arm::Tag {
        key: "k".into(),
        value: -7,
    }];
    let mut flags = [false; 40];
    flags[39] = true;
    let v = arm::JointState {
        stamp: 1_700_000_000_000_000_000,
        name: "j3".into(),
        position: 0.25,
        history: Seq::Slice(&hist),
        pose: geo::Pose {
            xyz: [1.0, 2.0, 3.0],
            yaw: 0.5,
        },
        r#type: 9,
        flags,
        blob: b"\x00\xff".as_slice().into(),
        tags: Seq::Slice(&tags),
    };
    let mut buf = [0u8; arm::JointState::MAX_LEN];
    let n = v.encode(&mut buf).unwrap();
    let bytes = &buf[..n];

    // The schema-driven decoder reads the same value…
    let decoded = s.decode("arm.JointState", bytes).unwrap();
    let Value::Struct(fields) = &decoded else {
        panic!()
    };
    assert_eq!(fields[1], ("name".into(), Value::Str("j3".into())));
    assert_eq!(fields[5], ("type".into(), Value::Int(9)));
    // …and encodes it back to the same bytes.
    assert_eq!(s.encode("arm.JointState", &decoded).unwrap(), bytes);

    // The generated decoder reads it back without copying.
    let back = arm::JointState::decode(bytes).unwrap();
    assert_eq!(back, v);
    assert_eq!(back.history.iter().collect::<Vec<_>>(), hist);
    assert_eq!(&*back.tags.iter().next().unwrap().key, "k");
    assert!(arm::JointState::decode(&bytes[..n - 1]).is_err());
    assert_eq!(arm::JointState::default().flags, [false; 40]);
}

/// The site time types' hashes in `kin_net::graph::time` are those of its schema text.
#[test]
fn site_time_type_hashes() {
    use kin_net::graph::time;
    let s = Schema::parse(time::SCHEMA).unwrap();
    assert_eq!(s.type_hash("kin.TimeRequest"), Some(time::REQUEST_TYPE));
    assert_eq!(s.type_hash("kin.Time"), Some(time::REPLY_TYPE));
}
