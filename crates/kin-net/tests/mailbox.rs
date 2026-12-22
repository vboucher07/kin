use kin_net::{identity::Identity, mailbox::*, rng::Rng};
struct Vector;
impl Rng for Vector {
    fn fill_bytes(&mut self, b: &mut [u8]) {
        b.fill(0x33)
    }
}
fn vector(name: &str) -> Vec<u8> {
    let value = include_str!("../../../docs/spec/mailbox-vectors.txt")
        .lines()
        .find_map(|s| s.strip_prefix(name))
        .unwrap();
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn vectors_and_authentication() {
    let alice = Identity::from_seed(&[0x11; 32]);
    let bob = Identity::from_seed(&[0x22; 32]);
    let mut out = [0; MAX_BOX];
    let n = seal(
        &alice,
        &bob.public_key(),
        2_000_000_000,
        b"wake",
        &mut Vector,
        &mut out,
    )
    .unwrap();
    let bytes = &mut out[..n];
    assert_eq!(bytes, vector("mail.box = "));
    assert_eq!(
        request(2, &bob.public_key().0).as_slice(),
        vector("mail.pickup = ")
    );
    assert_eq!(request(3, &digest(bytes)).as_slice(), vector("mail.ack = "));
    assert!(open(&alice, None, bytes).is_err());
    assert!(open(&bob, Some(2_000_000_000), bytes).is_err());
    for i in [0, 4, 20, 52, 60, 92, n - 1] {
        let mut bad = bytes.to_vec();
        bad[i] ^= 1;
        assert!(open(&bob, None, &mut bad).is_err());
    }
    let (sender, body) = open(&bob, Some(1_999_999_999), bytes).unwrap();
    assert_eq!(sender, alice.public_key());
    assert_eq!(body, b"wake");
}
#[test]
fn bounds() {
    let id = Identity::from_seed(&[7; 32]);
    let mut out = [0; MAX_BOX];
    for len in [0, MAX_BODY + 1] {
        assert!(
            seal(
                &id,
                &id.public_key(),
                100,
                &vec![0; len],
                &mut Vector,
                &mut out
            )
            .is_err()
        );
    }
    assert_eq!(
        seal(
            &id,
            &id.public_key(),
            100,
            &[42; MAX_BODY],
            &mut Vector,
            &mut out
        ),
        Ok(MAX_BOX)
    );
    let mut req = vec![1, 0, 4];
    req.extend([0; 1024]);
    req.extend(out);
    assert!(matches!(decode(&req), Ok(Request::Deposit(..))));
    req.push(0);
    assert!(decode(&req).is_err());
    assert!(decode(&[2; 32]).is_err());
    assert!(decode(&[3; 34]).is_err());
    assert_eq!(open(&id, None, &mut out).unwrap().1, &[42; MAX_BODY]);
}

#[test]
fn wake_accept_retry_and_drain() {
    let bob = Identity::from_seed(&[0x22; 32]);
    let mut pickup = Pickup::default();
    let frame = || {
        let mut v = vec![4];
        v.extend(vector("mail.box = "));
        v
    };
    let get = pickup.start(&bob);
    assert!(pickup.reply(&bob, &mut frame(), |_, _| false).is_err());
    assert_eq!(get, pickup.start(&bob));
    let ack = pickup
        .reply(&bob, &mut frame(), |_, mail| mail.unwrap().1 == b"wake")
        .unwrap()
        .unwrap();
    assert_eq!(ack.as_slice(), vector("mail.ack = "));
    assert_eq!(pickup.reply(&bob, &mut [0], |_, _| panic!()), Ok(Some(get)));
    assert_eq!(pickup.reply(&bob, &mut [5], |_, _| panic!()), Ok(None));
}
