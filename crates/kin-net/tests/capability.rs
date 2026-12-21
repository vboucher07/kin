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
