//! Framing checks against the independently reproduced signed examples.
use kin_net::wire::capability::{Link, MAX_LEN, MAX_LINKS, decode, encode};

fn vector(name: &str) -> Vec<u8> {
    let hex = include_str!("../../../docs/spec/capability-vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix(name))
        .unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn signed_examples_round_trip() {
    for (name, count) in [
        ("cap.root = ", 1),
        ("cap.delegated = ", 2),
        ("cap.broader = ", 2),
    ] {
        // The last vector is syntactically valid. Only authorization can reject its scope.
        let mut bytes = vector(name);
        let mut slots = [Link::EMPTY; MAX_LINKS];
        let links = decode(&bytes, &mut slots).unwrap();
        assert_eq!(links.len(), count);
        assert_eq!(links[0].resource, b"graph:arm/**");
        assert_eq!(links[0].expires, 2_000_000_000);
        assert_eq!(links[0].actions, 3);
        if count == 2 {
            assert_eq!(links[0].holder, links[1].issuer);
        }
        let mut out = [0; MAX_LEN];
        let n = links[0].encode_body(&mut out).unwrap();
        assert_eq!(&out[..n], &bytes[6..6 + n]);
        assert!(encode(links, &mut out[..bytes.len() - 1]).is_err());
        let n = encode(links, &mut out).unwrap();
        assert_eq!(&out[..n], bytes);
        assert!(decode(&bytes, &mut slots[..count - 1]).is_err());
        for len in 0..bytes.len() {
            assert!(decode(&bytes[..len], &mut slots).is_err());
        }
        bytes.push(0);
        assert!(decode(&bytes, &mut [Link::EMPTY; MAX_LINKS]).is_err());
    }
}

#[test]
fn resource_syntax_and_bounds() {
    let mut out = [0; MAX_LEN + 1];
    for (resource, actions, valid) in [
        ("graph:arm/*", 1, true),
        ("graph:*/x", 1, false),
        ("graph:arm//x", 1, false),
        ("graph:a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/*", 2, false),
        ("graph:arm", 0, false),
        ("graph:arm", 0x10, false),
        ("forward:cam", 0x30, true),
        ("forward:cam/path", 0x10, false),
        ("mailbox:0123456789abcdef0123456789abcdef", 0x40, true),
        ("mailbox:0123456789ABCDEF0123456789abcdef", 0x40, false),
    ] {
        let link = Link {
            resource: resource.as_bytes(),
            actions,
            ..Link::EMPTY
        };
        assert_eq!(encode(&[link], &mut out).is_ok(), valid, "{resource}");
    }
    let mut link = Link {
        resource: b"graph:a",
        actions: 1,
        ..Link::EMPTY
    };
    assert!(encode(&[], &mut out).is_err());
    assert!(encode(&[link; MAX_LINKS + 1], &mut out).is_err());
    assert!(decode(&out, &mut [Link::EMPTY; MAX_LINKS]).is_err());
    link.depth = 4;
    assert!(encode(&[link], &mut out).is_err());
    link.depth = 0;
    let n = encode(&[link; MAX_LINKS], &mut out).unwrap();
    for i in [0, 4, 5, 102, 111, 112, 113] {
        let mut bad = out;
        bad[i] = 0xff;
        assert!(decode(&bad[..n], &mut [Link::EMPTY; MAX_LINKS]).is_err());
    }
}

#[test]
fn token_limit_includes_header_and_signatures() {
    // Four links leave 334 bytes for resource names.
    let path = format!(
        "graph:{}/{}/{}",
        "a".repeat(30),
        "b".repeat(30),
        "c".repeat(16)
    );
    let mut links = [Link {
        actions: 1,
        resource: path.as_bytes(),
        ..Link::EMPTY
    }; MAX_LINKS];
    let mut out = [0; MAX_LEN + 1];
    links[3].resource = &path.as_bytes()[..82];
    assert_eq!(encode(&links, &mut out), Ok(MAX_LEN));
    let mut slots = [Link::EMPTY; MAX_LINKS];
    assert_eq!(decode(&out[..MAX_LEN], &mut slots).unwrap(), links);
    links[3].resource = &path.as_bytes()[..83];
    assert!(encode(&links, &mut out).is_err());
    assert!(decode(&out, &mut [Link::EMPTY; MAX_LINKS]).is_err());
}

use kin_net::capability::{Grant, Policy, home_time, inspect, issue, revocations};
use kin_net::identity::{Identity, NameHash};

#[test]
fn signed_delegation_and_policy() {
    let root = Identity::from_seed(&[1; 32]);
    let delegate = Identity::from_seed(&[2; 32]);
    let caller = Identity::from_seed(&[3; 32]);
    let audience = core::array::from_fn(|i| i as u8);
    let parent = Grant {
        holder: &delegate.public_key().0,
        resource: b"graph:arm/**",
        actions: 3,
        depth: 1,
        expires: 2_000_000_000,
        serial: &[0x11; 16],
    };
    let mut buf = [0; MAX_LEN];
    let n = issue(&root, &audience, parent, None, &mut buf).unwrap();
    let token = &buf[..n];
    assert_eq!(token, vector("cap.root = "));
    let child = Grant {
        holder: &caller.public_key().0,
        resource: b"graph:arm/joint",
        actions: 2,
        depth: 0,
        expires: 1_900_000_000,
        serial: &[0x22; 16],
    };
    let mut out = [0; MAX_LEN];
    for denied in [
        Grant {
            resource: b"graph:arm2/joint",
            ..child
        },
        Grant {
            expires: 0,
            ..child
        },
        Grant {
            expires: 2_000_000_001,
            ..child
        },
        Grant { depth: 1, ..child },
        Grant {
            actions: 4,
            ..child
        },
    ] {
        assert!(issue(&delegate, &audience, denied, Some(token), &mut out).is_err());
    }
    assert!(issue(&caller, &audience, child, Some(token), &mut out).is_err());
    let n = issue(&delegate, &audience, child, Some(token), &mut out).unwrap();
    let chain = &mut out[..n];
    assert_eq!(chain, vector("cap.delegated = "));
    let policy = Policy {
        issuer: &root.public_key().0,
        audience: &audience,
        resource: parent.resource,
        actions: 3,
    };
    let peer = caller.public_key().x25519().unwrap();
    let now = Some(child.expires - 1);
    let allow = |_: &[u8; 32], _: &[u8; 16]| true;
    assert_eq!(
        policy.authorize(chain, &peer, child.resource, 2, now, allow),
        Ok(child.expires)
    );
    for time in [None, Some(child.expires)] {
        assert!(
            policy
                .authorize(chain, &peer, child.resource, 2, time, allow)
                .is_err()
        );
    }
    for p in [
        Policy {
            issuer: &[0; 32],
            ..policy
        },
        Policy {
            audience: &[0; 16],
            ..policy
        },
        Policy {
            actions: 2,
            ..policy
        },
    ] {
        assert!(
            p.authorize(chain, &peer, child.resource, 2, now, allow)
                .is_err()
        );
    }
    assert!(
        policy
            .authorize(chain, &[0; 32], child.resource, 2, now, allow)
            .is_err()
    );
    assert!(
        policy
            .authorize(chain, &peer, child.resource, 1, now, allow)
            .is_err()
    );
    assert!(
        policy
            .authorize(chain, &peer, child.resource, 2, now, |_, s| s
                != parent.serial)
            .is_err()
    );
    assert!(inspect(&vector("cap.broader = "), &mut [Link::EMPTY; MAX_LINKS]).is_err());
    chain[n - 1] ^= 1;
    assert!(inspect(chain, &mut [Link::EMPTY; MAX_LINKS]).is_err());
}

#[test]
fn snapshots_and_home_clock() {
    let root = Identity::from_seed(&[1; 32]);
    let mut out = [0; 256];
    let signed = revocations::sign(&root, 1, &[[0x11; 16]], &mut out).unwrap();
    assert_eq!(signed, vector("cap.revoked = "));
    let mut scratch = [0; 256];
    let list = revocations::verify(signed, &mut scratch).unwrap();
    assert!(list.contains(&[0x11; 16]));
    assert!(!list.accepts(&list));
    let mut bad = signed.to_vec();
    bad[42] ^= 1;
    assert!(revocations::verify(&bad, &mut scratch).is_err());
    let n = kin_net::announce::build_announce(
        &root,
        &NameHash::of("kin.clock"),
        9,
        &1500u64.to_le_bytes(),
        &mut out,
    )
    .unwrap();
    let a = &out[..n];
    assert_eq!(home_time(a, &root.public_key(), 8, 500), Some((9, 2)));
    assert_eq!(home_time(a, &root.public_key(), 9, 500), None);
    assert_eq!(
        home_time(a, &Identity::from_seed(&[2; 32]).public_key(), 8, 500),
        None
    );
}
