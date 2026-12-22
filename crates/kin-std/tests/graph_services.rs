//! Services and actions (`docs/spec/graph.md` §10).

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use kin_net::graph::catalog::{Action, CatalogWriter, Delivery, Reliability, Service, Topic};
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{ActionOutcome, CallError, Failure, GraphClient, GraphNode, action_feedback};

#[path = "common/grant.rs"]
mod grant;

const T: Duration = Duration::from_secs(10);
const ECHO: u64 = 1;
const FAIL: u64 = 2;
const MOVE: u64 = 3;
const FEEDBACK: u64 = 10;

fn bind(seed: u8, peers: Vec<SocketAddr>) -> Endpoint {
    let mut cfg = EndpointConfig::new([seed; 32]);
    cfg.port = 0;
    cfg.peers = peers;
    cfg.driver = {
        let mut c = DriverOptions::default();
        c.threads = 1;
        c.broadcast = false;
        c
    };
    Endpoint::bind(cfg).unwrap()
}

fn catalog() -> Vec<u8> {
    let mut buf = [0u8; 1024];
    let mut w = CatalogWriter::new(&mut buf);
    for (name, id) in [("echo", ECHO), ("fail", FAIL)] {
        w.service(&Service {
            name,
            service_id: id,
            request_type: [1; 16],
            reply_type: [1; 16],
        })
        .unwrap();
    }
    w.action(&Action {
        name: "arm/move",
        service_id: MOVE,
        goal_type: [2; 16],
        result_type: [3; 16],
        feedback_topic_id: FEEDBACK,
    })
    .unwrap();
    w.topic(&Topic {
        name: "arm/move/feedback",
        topic_id: FEEDBACK,
        type_hash: [4; 16],
        offer: Delivery {
            reliability: Some(Reliability::Every),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap();
    w.finish().unwrap().to_vec()
}

fn serve(seed: u8) -> (GraphNode, GraphClient, Endpoint, Endpoint) {
    let client = bind(seed, Vec::new());
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, client.local_addr().port()));
    let server = bind(seed + 1, vec![lo]);
    let node = GraphNode::new(&server, catalog()).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    client.wait_announce(&node.address(), T).unwrap();
    let c = GraphClient::connect_network(&client, &node.address(), T).unwrap();
    (node, c, client, server)
}

#[test]
fn services_answer_calls() {
    let (node, c, _cl, _se) = serve(60);
    node.serve_service(ECHO, |r| {
        if r == b"bad" {
            return Err(Failure::BadRequest);
        }
        Ok(r.iter().rev().copied().collect())
    })
    .unwrap();
    node.serve_service(FAIL, |_| Err("motor stalled".into()))
        .unwrap();
    // Not in the catalog, or not a service.
    assert!(node.serve_service(99, |_| Ok(Vec::new())).is_err());
    assert!(node.serve_service(MOVE, |_| Ok(Vec::new())).is_err());

    assert_eq!(c.call(ECHO, b"abc", T).unwrap(), b"cba");
    assert_eq!(c.call(ECHO, b"", T).unwrap(), b"");
    let big = vec![7u8; 1 << 20];
    assert_eq!(c.call(ECHO, &big, T).unwrap(), big);
    assert!(matches!(
        c.call(ECHO, b"bad", T),
        Err(CallError::BadRequest)
    ));
    assert!(matches!(c.call(FAIL, b"x", T), Err(CallError::Failed(r)) if r == "motor stalled"));
    assert!(matches!(c.call(42, b"x", T), Err(CallError::Unknown)));
    // An action in the catalog with no handler yet is unknown too.
    assert!(matches!(
        c.send_goal(MOVE, b"g", T),
        Err(CallError::Unknown)
    ));
}

/// Calls run at once, each on its own stream: a slow one doesn't hold up the others.
#[test]
fn calls_run_concurrently() {
    let (node, c, _cl, _se) = serve(62);
    node.serve_service(ECHO, |r| {
        if r == b"slow" {
            thread::sleep(Duration::from_secs(2));
        }
        Ok(r.to_vec())
    })
    .unwrap();
    let c = Arc::new(c);
    let slow = {
        let c = c.clone();
        thread::spawn(move || c.call(ECHO, b"slow", T).unwrap())
    };
    thread::sleep(Duration::from_millis(100));
    let start = Instant::now();
    for i in 0..20u8 {
        assert_eq!(c.call(ECHO, &[i], T).unwrap(), [i]);
    }
    assert!(
        start.elapsed() < Duration::from_secs(1),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(slow.join().unwrap(), b"slow");
}

/// Calls work from a session that never used its control stream.
#[test]
fn calls_without_topics() {
    let (node, c, _cl, _se) = serve(64);
    node.serve_service(ECHO, |r| Ok(r.to_vec())).unwrap();
    assert_eq!(c.call(ECHO, b"only calls", T).unwrap(), b"only calls");
}

#[test]
fn actions_run_report_and_finish() {
    let (node, mut c, _cl, _se) = serve(66);
    let started = Arc::new(AtomicUsize::new(0));
    let s2 = started.clone();
    node.serve_action(
        MOVE,
        |goal| goal != b"refuse",
        move |goal, task| {
            s2.fetch_add(1, Ordering::SeqCst);
            if goal == b"fail" {
                return Err("joint limit".into());
            }
            for step in 0..5u8 {
                if task.is_canceled() {
                    return Ok(vec![step]);
                }
                task.feedback(&[step]).unwrap();
                thread::sleep(Duration::from_millis(if goal == b"long" {
                    200
                } else {
                    20
                }));
            }
            Ok(goal.to_vec())
        },
    )
    .unwrap();
    c.subscribe(FEEDBACK, &Delivery::default(), T).unwrap();

    // A goal runs, reports and succeeds.
    let id = c.send_goal(MOVE, b"go", T).unwrap().expect("refused");
    let mut steps = Vec::new();
    while steps.len() < 5 {
        let v = c.recv(T).unwrap().expect("no feedback");
        let (fid, f) = action_feedback(&v).unwrap();
        assert_eq!(fid, id);
        steps.push(f[0]);
    }
    assert_eq!(steps, [0, 1, 2, 3, 4]);
    assert_eq!(
        c.action_result(MOVE, id, T).unwrap(),
        ActionOutcome::Succeeded(b"go".to_vec())
    );
    // The outcome is kept: asking again works.
    assert_eq!(
        c.action_result(MOVE, id, T).unwrap(),
        ActionOutcome::Succeeded(b"go".to_vec())
    );

    // Refused, aborted, canceled.
    assert_eq!(c.send_goal(MOVE, b"refuse", T).unwrap(), None);
    let id = c.send_goal(MOVE, b"fail", T).unwrap().unwrap();
    assert_eq!(
        c.action_result(MOVE, id, T).unwrap(),
        ActionOutcome::Aborted("joint limit".into())
    );
    let id = c.send_goal(MOVE, b"long", T).unwrap().unwrap();
    thread::sleep(Duration::from_millis(300));
    assert!(c.cancel_action(MOVE, id, T).unwrap());
    match c.action_result(MOVE, id, T).unwrap() {
        ActionOutcome::Canceled(v) => assert!(v[0] < 5),
        o => panic!("{o:?}"),
    }
    assert!(!c.cancel_action(MOVE, id, T).unwrap(), "already finished");
    assert!(matches!(
        c.action_result(MOVE, 12345, T),
        Err(CallError::BadRequest)
    ));
    assert_eq!(started.load(Ordering::SeqCst), 3);
}

#[test]
fn a_grant_is_ignored_until_nodes_check_them() {
    let (node, _c, cl, _se) = serve(68);
    node.serve_service(ECHO, |r| Ok(r.iter().rev().copied().collect()))
        .unwrap();
    let reply = grant::subscribe_and_call(&cl, &node.address(), FEEDBACK, ECHO, b"abc");
    assert_eq!(reply, b"cba");
}
