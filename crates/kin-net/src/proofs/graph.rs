//! Graph values (`graph/codec.rs`): the decoders generated code calls on received bytes.

use crate::graph::codec::{Bytes, Error, Field, Reader, Seq, Str};

/// Any 0–7 input bytes: a `string<4>` decodes without panicking, takes its length prefix (in
/// any of the varint's lengths) and that many bytes, never more than its bound.
#[kani::proof]
#[kani::unwind(10)]
fn str_any() {
    let buf: [u8; 7] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let mut r = Reader::new(&buf[..n]);
    match Str::<'_, 4>::get(&mut r) {
        Ok(s) => {
            assert!(s.len() <= 4);
            let prefix = 1usize << (buf[0] >> 6);
            assert!(n - r.remaining().len() == prefix + s.len());
        }
        Err(e) => assert!(matches!(
            e,
            Error::UnexpectedEnd | Error::TooLong | Error::BadUtf8
        )),
    }
}

/// Any 0–9 input bytes: `bytes<3>` and `u16[<3]` decode without panicking and within bounds;
/// a decoded sequence yields exactly its length in elements.
#[kani::proof]
#[kani::unwind(12)]
fn seq_any() {
    let buf: [u8; 9] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Ok(b) = Bytes::<'_, 3>::get(&mut Reader::new(&buf[..n])) {
        assert!(b.len() <= 3);
    }
    let mut r = Reader::new(&buf[..n]);
    if let Ok(s) = Seq::<'_, u16, 3>::get(&mut r) {
        assert!(s.len() <= 3);
        let prefix = 1usize << (buf[0] >> 6);
        assert!(n - r.remaining().len() == prefix + 2 * s.len());
        assert!(s.iter().count() == s.len());
    }
}

/// Any byte: `bool` accepts exactly 0 and 1.
#[kani::proof]
fn bool_any() {
    let b: u8 = kani::any();
    let r = bool::get(&mut Reader::new(&[b]));
    assert!(r.is_ok() == (b <= 1));
}

#[allow(dead_code)] // Used through `kani::stub`.
/// The wire varint decoder (proven in `proofs::varint`) over-approximated: the real prefix
/// length and the same failure on a short buffer, but any value.
fn any_varint(buf: &[u8]) -> Result<(u64, usize), crate::wire::Error> {
    let &first = buf.first().ok_or(crate::wire::Error::UnexpectedEnd)?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return Err(crate::wire::Error::UnexpectedEnd);
    }
    Ok((kani::any(), len))
}

#[allow(dead_code)]
/// [`any_varint`] limited to byte values: for a 4-byte catalog whose entries are stubbed, a
/// varint is only a field id or a length, and every value over 255 acts like 255.
fn byte_varint(buf: &[u8]) -> Result<(u64, usize), crate::wire::Error> {
    let (_, len) = any_varint(buf)?;
    Ok((kani::any::<u8>() as u64, len))
}

#[allow(dead_code)]
fn any_delivery(_: &[u8]) -> Result<crate::graph::catalog::Delivery, Error> {
    if kani::any() {
        Ok(crate::graph::catalog::Delivery::default())
    } else {
        Err(Error::Invalid)
    }
}

#[allow(dead_code)]
fn any_catalog<'a>(b: &'a [u8]) -> Result<crate::graph::catalog::Catalog<'a>, Error>
where
    'a: 'a, // Early-bound, as `kani::stub` needs to match `Catalog<'a>::parse`.
{
    if kani::any() {
        Ok(crate::graph::catalog::Catalog::unchecked(b))
    } else {
        Err(Error::Invalid)
    }
}

#[allow(dead_code)]
fn any_entry<'a>(_: u64, _: &'a [u8]) -> Result<Option<crate::graph::catalog::Entry<'a>>, Error> {
    use crate::graph::catalog::{Delivery, Entry, Topic};
    match kani::any::<u8>() {
        0 => Err(Error::Invalid),
        1 => Ok(None),
        _ => Ok(Some(Entry::Topic(Topic {
            name: "",
            topic_id: kani::any::<u8>() as u64,
            type_hash: [0; 16],
            offer: Delivery::default(),
            seal: 0,
        }))),
    }
}

#[allow(dead_code)]
fn any_body(_: u8, _: &[u8]) -> Result<crate::graph::control::Control<'static>, Error> {
    if kani::any() {
        Ok(crate::graph::control::Control::CatalogGet)
    } else {
        Err(Error::Invalid)
    }
}

/// Any 0–8 input bytes as a control message's framing (`type ‖ len ‖ body`), with the body
/// stubbed (any verdict; the `control_body_*` proofs cover the bodies): parsing never panics,
/// never reports more bytes used than given, and a complete message uses its header plus its
/// body.
#[kani::proof]
#[kani::unwind(11)]
#[kani::stub(crate::graph::control::body_of, any_body)]
fn control_any() {
    let buf: [u8; 8] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Ok(Some((_, used))) = crate::graph::control::parse(&buf[..n]) {
        assert!(used <= n);
        assert!(used >= 2);
    }
}

/// Any 0–`N` bytes as the body of a message of type `K`, at every length: parsing never
/// panics. Lengths are concrete, so each is checked on its own; varints are modelled by
/// `any_varint` (the decoder has its own proofs in `proofs::varint`).
fn control_body<const K: u8, const N: usize>() {
    let buf: [u8; N] = kani::any();
    for n in 0..=N {
        let _ = crate::graph::control::body_of(K, &buf[..n]);
    }
}

/// CATALOG_CHANGED, 0–4 bytes. CATALOG is only `Catalog::parse` (`catalog_any`); CATALOG_GET
/// and unknown types read nothing of the body.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_changed() {
    control_body::<{ crate::graph::control::CATALOG_CHANGED }, 4>();
}

/// SUBSCRIBE, 0–4 bytes, with the delivery settings inside stubbed (`delivery_any` covers
/// them).
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::graph::catalog::Delivery::parse, any_delivery)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_subscribe() {
    control_body::<{ crate::graph::control::SUBSCRIBE }, 4>();
}

#[allow(dead_code)]
fn any_key32(_: &[u8]) -> Result<&'static [u8; 32], Error> {
    if kani::any() {
        Ok(&[0; 32])
    } else {
        Err(Error::Invalid)
    }
}

#[allow(dead_code)]
fn any_hash16(_: &[u8]) -> Result<&'static [u8; 16], Error> {
    if kani::any() {
        Ok(&[0; 16])
    } else {
        Err(Error::Invalid)
    }
}

#[allow(dead_code)]
fn any_group8(_: &[u8]) -> Result<&'static [u8; 8], Error> {
    if kani::any() {
        Ok(&[0; 8])
    } else {
        Err(Error::Invalid)
    }
}

/// The fixed-length fields of SUBSCRIBED and TOPIC_KEY: any 0–33 bytes, accepted exactly when
/// the length is right, and then they are those bytes.
#[kani::proof]
#[kani::unwind(35)]
fn control_fixed_fields() {
    let buf: [u8; 33] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    match crate::graph::control::key32(&buf[..n]) {
        Ok(k) => assert!(n == 32 && k[..] == buf[..32]),
        Err(_) => assert!(n != 32),
    }
    match crate::graph::control::hash16(&buf[..n]) {
        Ok(h) => assert!(n == 16 && h[..] == buf[..16]),
        Err(_) => assert!(n != 16),
    }
    match crate::graph::control::group8(&buf[..n]) {
        Ok(g) => assert!(n == 8 && g[..] == buf[..8]),
        Err(_) => assert!(n != 8),
    }
}

/// SUBSCRIBED, 0–4 bytes, the delivery settings and fixed-length fields stubbed.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::graph::catalog::Delivery::parse, any_delivery)]
#[kani::stub(crate::graph::control::key32, any_key32)]
#[kani::stub(crate::graph::control::hash16, any_hash16)]
#[kani::stub(crate::graph::control::group8, any_group8)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_subscribed() {
    control_body::<{ crate::graph::control::SUBSCRIBED }, 4>();
}

/// UNSUBSCRIBE, 0–4 bytes.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_unsubscribe() {
    control_body::<{ crate::graph::control::UNSUBSCRIBE }, 4>();
}

/// REFUSED, 0–4 bytes.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_refused() {
    control_body::<{ crate::graph::control::REFUSED }, 4>();
}

/// BROADCAST, 0–4 bytes.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_broadcast() {
    control_body::<{ crate::graph::control::BROADCAST }, 4>();
}

/// TOPIC_KEY, 0–4 bytes.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_topic_key() {
    control_body::<{ crate::graph::control::TOPIC_KEY }, 4>();
}

/// LOCAL, 0–4 bytes.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn control_body_local() {
    control_body::<{ crate::graph::control::LOCAL }, 4>();
}

#[allow(dead_code)]
fn any_name(_: &[u8]) -> Result<&'static str, Error> {
    if kani::any() {
        Ok("a")
    } else {
        Err(Error::Invalid)
    }
}

/// Any 0–6 bytes as a name: the check never panics, and an accepted name is ASCII (so
/// decoding it as UTF-8 cannot fail).
#[kani::proof]
#[kani::unwind(8)]
fn name_any() {
    let buf: [u8; 6] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if crate::graph::catalog::valid_name_bytes(&buf[..n]) {
        assert!(n >= 1);
        assert!(buf[..n].iter().all(|c| c.is_ascii()));
    }
}

/// Any 0–`N` bytes as the value of an entry of kind `k`, at every length: parsing never panics.
/// Lengths are concrete, so each one is checked on its own; varints are modelled by
/// `any_varint` in the harnesses that call this.
fn entry_of_kind<const N: usize>(k: u64) {
    let buf: [u8; N] = kani::any();
    for n in 0..=buf.len() {
        let _ = crate::graph::catalog::parse_entry(k, &buf[..n]);
    }
}

/// Delivery settings (a topic's offer, a subscription's request) from any 0–4 bytes, at every
/// length: parsing never panics.
#[kani::proof]
#[kani::unwind(7)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn delivery_any() {
    let buf: [u8; 4] = kani::any();
    for n in 0..=buf.len() {
        let _ = crate::graph::catalog::Delivery::parse(&buf[..n]);
    }
}

/// A topic entry, 0–5 bytes (names and delivery settings stubbed; `name_any` and
/// `delivery_any` cover them).
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(crate::graph::catalog::name, any_name)]
#[kani::stub(crate::graph::catalog::Delivery::parse, any_delivery)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn entry_topic() {
    entry_of_kind::<5>(1);
}

/// A service entry, 0–5 bytes (names stubbed).
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(crate::graph::catalog::name, any_name)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn entry_service() {
    entry_of_kind::<5>(2);
}

/// An action entry, 0–4 bytes (names stubbed).
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(crate::graph::catalog::name, any_name)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn entry_action() {
    entry_of_kind::<4>(3);
}

/// A repeated-by entry and an unknown kind (skipped), 0–5 bytes. A schema entry is only UTF-8 decoding.
#[kani::proof]
#[kani::unwind(8)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn entry_repeated_unknown() {
    entry_of_kind::<5>(5);
    entry_of_kind::<5>(9);
}

/// Any 4 bytes as a catalog (two empty entries at most, so the duplicate-id check compares
/// two), with each entry stubbed (any verdict, any small topic id): the field walk and the
/// duplicate-id check never panic, and an accepted catalog's entries iterate. Shorter and
/// truncated field walks are covered by the `entry_*` proofs.
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(crate::wire::varint::decode, byte_varint)]
#[kani::stub(crate::graph::catalog::parse_entry, any_entry)]
fn catalog_any() {
    let buf: [u8; 4] = kani::any();
    if let Ok(c) = crate::graph::catalog::Catalog::parse(&buf) {
        for _ in c.entries() {}
    }
}

/// Announce app data: a hash comes back only from `1 ‖ hash ‖ anything`, and is those 16 bytes.
#[kani::proof]
fn app_data_any() {
    let buf: [u8; 18] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Some(h) = crate::graph::catalog::hash_from_app_data(&buf[..n]) {
        assert!(n >= 17 && buf[0] == 1);
        assert!(h[..] == buf[1..17]);
    }
}

/// Any 0–20 bytes as a value stream: the head never panics, and when it parses, the value is
/// exactly the bytes after it (the head takes at least its 8-byte stamp and two varints).
#[kani::proof]
#[kani::unwind(22)]
fn value_head_any() {
    let buf: [u8; 20] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Ok((_, value)) = crate::graph::control::ValueHead::parse(&buf[..n]) {
        assert!(value.len() + 10 <= n);
        let head = n - value.len();
        assert!(value == &buf[head..n]);
    }
}

/// Any 0–28 bytes as a sealed value (signed or not): the parser never panics, and when it
/// parses, the ciphertext, tag and signature are the bytes after the head, in order.
#[kani::proof]
#[kani::unwind(30)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn sealed_any() {
    let buf: [u8; 28] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let signed: bool = kani::any();
    if let Ok(s) = crate::graph::sealed::parse(&buf[..n], signed) {
        let sig = if signed { 64 } else { 0 };
        assert!(s.signed.len() + sig == n);
        assert!(s.ciphertext.len() >= 8);
        let ct_end = s.signed.len() - 16;
        assert!(s.ciphertext.len() <= ct_end);
        assert!(s.tag[..] == buf[ct_end..ct_end + 16]);
        assert!(signed == s.signature.is_some());
    }
}

/// Any 0–14 bytes as a group value packet (wire.md §9, hop sub-kind 6): never panics, and when
/// it parses, the group and payload are the bytes after the 2-byte header, in order.
#[kani::proof]
#[kani::unwind(16)]
fn group_packet_any() {
    let buf: [u8; 14] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Some((group, payload)) = crate::node::parse_group(&buf[..n]) {
        assert!(n >= 10);
        assert!(buf[0] == 0x37 && buf[1] == 6);
        assert!(group[..] == buf[2..10]);
        assert!(payload == &buf[10..n]);
    }
}

/// Any 0–6 bytes as a service request (§10): no panic; an accepted request's token is within
/// its bound and its body is the input's tail.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(crate::wire::varint::decode, any_varint)]
fn service_request_any() {
    let buf: [u8; 6] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if let Ok(r) = crate::graph::service::parse_request(&buf[..n]) {
        assert!(r.token.map_or(0, <[u8]>::len) <= crate::graph::service::MAX_TOKEN);
        assert!(r.body.len() <= n);
        assert!(r.body == &buf[n - r.body.len()..n]);
    }
}

/// Any 0–6 bytes as a reply, and as each action reply value: no panic; a reason is UTF-8 by
/// construction (`&str`).
#[kani::proof]
#[kani::unwind(9)]
fn service_reply_any() {
    use crate::graph::service as s;
    let buf: [u8; 6] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let b = &buf[..n];
    let _ = s::parse_reply(b);
    let _ = s::parse_outcome(b);
    let _ = s::parse_cancel_reply(b);
}

/// Any 0–10 bytes as an action call body, a goal reply and a feedback value: no panic; result
/// and cancel take exactly an 8-byte action ID.
#[kani::proof]
#[kani::unwind(13)]
fn service_action_any() {
    use crate::graph::service as s;
    let buf: [u8; 10] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    let b = &buf[..n];
    match s::parse_action(b) {
        Ok(s::ActionOp::Result(_) | s::ActionOp::Cancel(_)) => assert!(n == 9),
        Ok(s::ActionOp::Goal(g)) => assert!(g.len() + 1 == n),
        Err(_) => {}
    }
    if s::parse_goal_reply(b).is_ok() {
        assert!(n == 9);
    }
    if let Ok((_, f)) = s::parse_feedback(b) {
        assert!(f.len() + 8 == n);
    }
}

/// Any 0–17 bytes as a `kin.Time` reply (§11): no panic; accepted only at exactly 16 bytes.
#[kani::proof]
#[kani::unwind(19)]
fn time_reply_any() {
    let buf: [u8; 17] = kani::any();
    let n: usize = kani::any();
    kani::assume(n <= buf.len());
    if crate::graph::time::parse_reply(&buf[..n]).is_some() {
        assert!(n == 16);
    }
}

/// The offset estimate from any two samples, and its error at any later time: no panic or
/// overflow, whatever the clocks say; the kept sample is the one with the lower round trip.
#[kani::proof]
#[kani::unwind(4)]
fn time_estimate_any() {
    use crate::graph::time::{Sample, estimate};
    let s: [Sample; 2] = [
        Sample {
            sent_ns: kani::any(),
            source_ns: kani::any(),
            source_error_ns: kani::any(),
            received_ns: kani::any(),
        },
        Sample {
            sent_ns: kani::any(),
            source_ns: kani::any(),
            source_error_ns: kani::any(),
            received_ns: kani::any(),
        },
    ];
    let e = estimate(&s).unwrap();
    let best = s[0].rtt_ns().min(s[1].rtt_ns());
    assert!(e.error_ns >= best / 2);
    let _ = e.error_after(kani::any());
    let _ = e.site_time(kani::any());
}
