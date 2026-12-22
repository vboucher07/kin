//! The bridge between a ROS 2 program and Kin graph nodes, in one process: ROS (DDS) on the
//! machine's network, with a ROS domain of the test's own, and Kin over loopback.
//!
//! The ROS side uses typed messages, as generated code would; the bridge learns the same
//! types at run time from `tests/ros`. All four directions:
//! - a ROS topic read by a Kin subscriber (`topic to-kin`);
//! - a Kin node's topic read by a ROS subscriber, between types of different names
//!   (`topic to-ros`: `board.Temperature` and `std_msgs/Float32`);
//! - a ROS service called from Kin (`service to-kin`);
//! - a Kin node's service called from ROS (`service to-ros`).
//!
//! DDS finds its peers by multicast, so this runs natively on Linux only (not under QEMU,
//! and not on the macOS, Windows and FreeBSD runners, whose networks may not carry it).
#![cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::types::Schema;
use kin_apps::types::value::Value;
use kin_net::graph::catalog::{
    Catalog, CatalogWriter, Delivery, Entry, Reliability, Service, Topic,
};
use kin_ros2::bridge::Bridge;
use kin_ros2::config::Config;
use kin_std::driver::DriverOptions;
use kin_std::endpoint::{Endpoint, EndpointConfig};
use kin_std::graph::{GraphClient, GraphNode};
use ros2_client::{
    Context, ContextOptions, Message, MessageTypeName, Name, NodeName, NodeOptions, QosProfile,
    ServiceMapping, ServiceTypeName,
    qos::{History, WhenFull},
};
use serde::{Deserialize, Serialize};

const T: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StringMsg {
    data: String,
}
impl Message for StringMsg {}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Float32 {
    data: f32,
}
impl Message for Float32 {}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AddRequest {
    a: i64,
    b: i64,
}
impl Message for AddRequest {}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AddResponse {
    sum: i64,
}
impl Message for AddResponse {}

const KIN_TYPES: &str = "type board.Temperature
  celsius: f32

type calc.AddRequest
  x: i64
  y: i64

type calc.AddReply
  total: i64
";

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

fn lo(ep: &Endpoint) -> SocketAddr {
    SocketAddr::from((Ipv4Addr::LOCALHOST, ep.local_addr().port()))
}

/// A Kin node publishing `board/temperature` and serving `calc/add`.
fn kin_node(ep: &Endpoint, schema: &Schema) -> GraphNode {
    let h = |t: &str| schema.type_hash(t).unwrap();
    let mut buf = vec![0u8; 4096];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name: "board/temperature",
        topic_id: 0,
        type_hash: h("board.Temperature"),
        offer: Delivery {
            reliability: Some(Reliability::Latest),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap()
    .service(&Service {
        name: "calc/add",
        service_id: 1,
        request_type: h("calc.AddRequest"),
        reply_type: h("calc.AddReply"),
    })
    .unwrap()
    .schema(KIN_TYPES)
    .unwrap();
    let cat = w.finish().unwrap().to_vec();
    let node = GraphNode::new(ep, cat).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    let s = schema.clone();
    node.serve_service(1, move |req| {
        let Value::Struct(f) = s
            .decode("calc.AddRequest", req)
            .map_err(|e| e.to_string())?
        else {
            unreachable!()
        };
        let (Value::Int(x), Value::Int(y)) = (&f[0].1, &f[1].1) else {
            unreachable!()
        };
        let r = Value::Struct(vec![("total".into(), Value::Int(x + y))]);
        Ok(s.encode("calc.AddReply", &r).unwrap())
    })
    .unwrap();
    let p = node.publisher(0).unwrap();
    let s = schema.clone();
    thread::spawn(move || {
        let v = Value::Struct(vec![("celsius".into(), Value::F32(21.5))]);
        let b = s.encode("board.Temperature", &v).unwrap();
        loop {
            let _ = p.publish(&b);
            thread::sleep(Duration::from_millis(20));
        }
    });
    node
}

fn until<R>(what: &str, mut f: impl FnMut() -> Option<R>) -> R {
    let end = Instant::now() + T;
    loop {
        if let Some(r) = f() {
            return r;
        }
        assert!(Instant::now() < end, "timed out: {what}");
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ros_and_kin_both_ways() {
    // A ROS domain of this test's own, so parallel runs and other ROS programs don't meet.
    let domain = 100 + (std::process::id() % 100) as u16;

    // Kin: a node with a topic and a service; the bridge's endpoint; a client.
    let schema = Schema::parse(KIN_TYPES).unwrap();
    let bridge_ep = bind(3, Vec::new());
    let kin_ep = bind(2, vec![lo(&bridge_ep)]);
    let kin = kin_node(&kin_ep, &schema);

    // ROS: a program with a publisher, a server, a subscriber and a client.
    let ctx = Context::with_options(ContextOptions::new().domain_id(domain)).unwrap();
    let mut ros = ctx
        .new_node(
            NodeName::new("/", "test_program").unwrap(),
            NodeOptions::new(),
        )
        .unwrap();
    let reliable = QosProfile::subscription_default()
        .reliability_reliable(WhenFull::Wait(Duration::from_millis(100)))
        .history(History::KeepLast { depth: 10 });
    let chatter = ros
        .create_topic(
            &Name::parse("/chatter").unwrap(),
            MessageTypeName::new("std_msgs", "String"),
            &reliable,
        )
        .unwrap();
    let talker = ros.create_publisher::<StringMsg>(&chatter, None).unwrap();
    let temp = ros
        .create_topic(
            &Name::parse("/board/temperature").unwrap(),
            MessageTypeName::new("std_msgs", "Float32"),
            &reliable,
        )
        .unwrap();
    let temps = ros.create_subscription::<Float32>(&temp, None).unwrap();
    let sty = ServiceTypeName::new("example_interfaces", "AddTwoInts");
    let server = ros
        .create_server::<AddRequest, AddResponse>(
            ServiceMapping::Enhanced,
            &Name::parse("/add_two_ints").unwrap(),
            &sty,
            reliable.clone(),
            reliable.clone(),
        )
        .unwrap();
    let client = ros
        .create_client::<AddRequest, AddResponse>(
            ServiceMapping::Enhanced,
            &Name::parse("/calc/add").unwrap(),
            &sty,
            reliable.clone(),
            reliable.clone(),
        )
        .unwrap();
    thread::spawn(move || {
        loop {
            while let Ok(Some((id, r))) = server.receive_request() {
                let _ = server.send_response(id, AddResponse { sum: r.a + r.b });
            }
            thread::sleep(Duration::from_millis(5));
        }
    });

    // The bridge.
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/ros");
    let k = kin.address();
    let cfg = Config::parse(&format!(
        "ros-types {}\nros-domain {domain}\n\
         topic to-kin /chatter std_msgs/msg/String\n\
         topic to-ros {k}/board/temperature /board/temperature std_msgs/msg/Float32\n\
         service to-kin /add_two_ints example_interfaces/srv/AddTwoInts name=add\n\
         service to-ros {k}/calc/add /calc/add example_interfaces/srv/AddTwoInts\n",
        dir.display()
    ))
    .unwrap();
    let bridge = Bridge::start(&cfg, &bridge_ep).unwrap();

    // ROS topic -> Kin subscriber.
    let b = bridge.graph.address();
    let client_ep = bind(1, vec![lo(&bridge_ep)]);
    client_ep.wait_announce(&b, T).unwrap();
    let mut c = GraphClient::connect(&client_ep, &b, T).unwrap();
    let cat = c.catalog(T).unwrap();
    let cat = Catalog::parse(&cat).unwrap();
    let bschema = Schema::parse_all(cat.entries().filter_map(|e| match e {
        Entry::Schema(t) => Some(t),
        _ => None,
    }))
    .unwrap();
    let t = cat.topic("chatter").unwrap();
    assert_eq!(
        Some(t.type_hash),
        bschema.type_hash("std_msgs.String"),
        "the topic's type is the imported ROS type"
    );
    c.subscribe(t.topic_id, &Delivery::default(), T).unwrap();
    let mut n = 0;
    let got = until("a ROS message on Kin", || {
        n += 1;
        let _ = talker.publish(StringMsg {
            data: format!("hello {n}"),
        });
        let v = c.recv(Duration::from_millis(50)).unwrap()?;
        Some(bschema.decode("std_msgs.String", &v.data).unwrap())
    });
    let Value::Struct(f) = got else { panic!() };
    assert!(
        matches!(&f[0].1, Value::Str(s) if s.starts_with("hello ")),
        "{f:?}"
    );

    // Kin -> ROS service.
    let add = cat
        .entries()
        .find_map(|e| match e {
            Entry::Service(s) if s.name == "add" => Some(s.service_id),
            _ => None,
        })
        .unwrap();
    let req = bschema
        .encode(
            "example_interfaces.AddTwoIntsRequest",
            &Value::Struct(vec![
                ("a".into(), Value::Int(2)),
                ("b".into(), Value::Int(40)),
            ]),
        )
        .unwrap();
    let reply = c.call(add, &req, T).unwrap();
    assert_eq!(
        bschema
            .decode("example_interfaces.AddTwoIntsResponse", &reply)
            .unwrap(),
        Value::Struct(vec![("sum".into(), Value::Int(42))])
    );

    // Kin topic -> ROS subscriber.
    let t = until("a Kin value on ROS", || temps.take().ok().flatten());
    assert_eq!(t.0.data, 21.5);

    // ROS client -> Kin service.
    let mut sent = None;
    let sum = until("a Kin service answering ROS", || {
        if sent.is_none_or(|at: Instant| at.elapsed() > Duration::from_secs(1)) {
            let _ = client.send_request(AddRequest { a: 5, b: 7 });
            sent = Some(Instant::now());
        }
        client.receive_response().ok().flatten().map(|(_, r)| r.sum)
    });
    assert_eq!(sum, 12);
}

// Kin caller -> bridge A -> ROS action -> bridge B -> Kin action server.
#[test]
fn actions_round_trip() {
    use kin_net::graph::catalog::Action;
    use kin_std::graph::{ActionOutcome, action_feedback};
    let domain = 10 + std::process::id() % 80;
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/ros");
    let schema = Schema::parse("type test.Count\n  n: i64\n").unwrap();
    let hash = schema.type_hash("test.Count").unwrap();
    let mut buf = [0; 1024];
    let mut w = CatalogWriter::new(&mut buf);
    w.topic(&Topic {
        name: "count/feedback",
        topic_id: 1,
        type_hash: hash,
        offer: Delivery {
            reliability: Some(Reliability::Every),
            ..Delivery::default()
        },
        seal: 0,
    })
    .unwrap()
    .action(&Action {
        name: "count",
        service_id: 0,
        goal_type: hash,
        result_type: hash,
        feedback_topic_id: 1,
    })
    .unwrap()
    .schema(&schema.bundle())
    .unwrap();
    let b = bind(10, vec![]);
    let ep = bind(11, vec![lo(&b)]);
    let node = GraphNode::new(&ep, w.finish().unwrap().to_vec()).unwrap();
    let serving = node.clone();
    thread::spawn(move || serving.run());
    let count = |n| {
        schema
            .encode(
                "test.Count",
                &Value::Struct(vec![("n".into(), Value::Int(n))]),
            )
            .unwrap()
    };
    let slow = count(2);
    let abort = count(3);
    let reject = count(0);
    node.serve_action(
        0,
        move |g| g != reject,
        move |g, task| {
            if g == abort {
                return Err(kin_std::graph::Failure::Failed("stopped".into()));
            }
            task.feedback(g).unwrap();
            let end = Instant::now()
                + if g == slow {
                    T
                } else {
                    Duration::from_millis(150)
                };
            while Instant::now() < end && !task.is_canceled() {
                thread::sleep(Duration::from_millis(10));
            }
            Ok(g.to_vec())
        },
    )
    .unwrap();
    let config = |name: &str, dirspec: &str| {
        Config::parse(&format!("ros-domain {domain}\nros-types {}\nros-node {name}\naction {dirspec} /count demo/action/Count",dir.display())).unwrap()
    };
    let _server = Bridge::start(
        &config("serve_count", &format!("to-ros {}/count", node.address())),
        &b,
    )
    .unwrap();
    let a = bind(12, vec![]);
    let bridge = Bridge::start(&config("call_count", "to-kin"), &a).unwrap();
    let addr = bridge.graph.address();
    let caller = bind(13, vec![lo(&a)]);
    caller.wait_announce(&addr, T).unwrap();
    let mut c = GraphClient::connect(&caller, &addr, T).unwrap();
    let catalog = c.catalog(T).unwrap();
    let cat = Catalog::parse(&catalog).unwrap();
    let topic = cat.topic("count/feedback").unwrap();
    c.subscribe(topic.topic_id, &Delivery::default(), T)
        .unwrap();
    let id = until("action discovery", || c.send_goal(0, &count(1), T).unwrap());
    let v = c.recv(T).unwrap().unwrap();
    assert_eq!(action_feedback(&v), Some((id, count(1).as_slice())));
    assert_eq!(
        c.action_result(0, id, T).unwrap(),
        ActionOutcome::Succeeded(count(1))
    );
    assert_eq!(c.send_goal(0, &count(0), T).unwrap(), None);
    let id = c.send_goal(0, &count(2), T).unwrap().unwrap();
    assert_eq!(c.send_goal(0, &count(1), T).unwrap(), None);
    assert!(c.cancel_action(0, id, T).unwrap());
    assert_eq!(
        c.action_result(0, id, T).unwrap(),
        ActionOutcome::Canceled(count(2))
    );
    let id = c.send_goal(0, &count(3), T).unwrap().unwrap();
    assert!(matches!(
        c.action_result(0, id, T).unwrap(),
        ActionOutcome::Aborted(_)
    ));
}
