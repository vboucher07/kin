//! A `SUBSCRIBE` and a call that carry a grant (`docs/spec/graph.md` §12), sent on a session of
//! their own. Nodes don't check grants yet, so they must serve both as if the grant were absent.

use std::io::{Read, Write};
use std::time::Duration;

use kin_net::graph::catalog::Delivery;
use kin_net::graph::control::{self, Control};
use kin_net::graph::service::{self, Reply};
use kin_net::identity::Address;
use kin_std::endpoint::Endpoint;

const T: Duration = Duration::from_secs(10);
const GRANT: &[u8] = b"a grant this node doesn't check";

/// Subscribes to `topic_id` and calls `service_id` with `request`, both with a grant; returns
/// the call's reply value. Panics unless the subscription is granted and the call answered.
pub fn subscribe_and_call(
    ep: &Endpoint,
    addr: &Address,
    topic_id: u64,
    service_id: u64,
    request: &[u8],
) -> Vec<u8> {
    let conn = ep.connect(addr, T).unwrap();
    let mut ctl = conn.open_stream_timeout(T).unwrap();
    ctl.set_read_timeout(Some(T)).unwrap();
    let mut buf = [0u8; 128];
    let n = control::subscribe(
        &mut buf,
        topic_id,
        &Delivery::default(),
        Some(GRANT),
        None,
        0,
    )
    .unwrap();
    ctl.write_all(&buf[..n]).unwrap();
    let mut got = Vec::new();
    loop {
        let k = ctl.read(&mut buf).unwrap();
        assert!(k > 0, "the control stream ended");
        got.extend_from_slice(&buf[..k]);
        match control::parse(&got).unwrap() {
            Some((Control::Subscribed(m), _)) => {
                assert_eq!(m.topic_id, topic_id);
                break;
            }
            Some((other, _)) => panic!("{other:?}"),
            None => {}
        }
    }

    let mut s = conn.open_stream_timeout(T).unwrap();
    s.set_read_timeout(Some(T)).unwrap();
    let n = service::request_head(&mut buf, service_id, Some(GRANT)).unwrap();
    s.write_all(&buf[..n]).unwrap();
    s.write_all(request).unwrap();
    s.finish().unwrap();
    let mut reply = Vec::new();
    s.read_to_end(&mut reply).unwrap();
    match service::parse_reply(&reply).unwrap() {
        Reply::Ok(v) => v.to_vec(),
        other => panic!("{other:?}"),
    }
}
