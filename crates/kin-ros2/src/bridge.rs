//! The running bridge: one ROS 2 node, one Kin graph node, and workers for its
//! configured topics, services and actions.

mod actions;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use kin_apps::types::Schema;
use kin_apps::types::value::Value;
use kin_net::graph::catalog::{
    Catalog, CatalogWriter, Delivery, Entry, Reliability, Service, Topic,
};
use kin_net::identity::Address;
use kin_std::endpoint::Endpoint;
use kin_std::graph::{CallError, Failure, GraphClient, GraphNode};
use ros2_client::{
    Context, ContextOptions, MessageTypeName, Name, Node, NodeName, NodeOptions, QosProfile,
    ServiceTypeName,
    qos::{Durability, History, WhenFull},
};
use rustdds::mio1::{Events, Interest, Poll, Token};

use crate::cdr::{Dyn, DynSeed, expecting};
use crate::config::{Config, Dir, ServiceCfg, TopicCfg};
use crate::rostypes::{RosName, RosTypes};
use crate::shape::{self, Side};

/// How long a call waits: for the ROS service to appear, and for its answer.
pub const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the bridge waits for a Kin node's announce or answer before trying again.
const KIN_TIMEOUT: Duration = Duration::from_secs(30);

/// A started bridge. It runs until dropped (its threads stop with the process).
#[allow(missing_debug_implementations)]
pub struct Bridge {
    pub graph: GraphNode,
    _ros: Arc<Node>,
}

fn err(e: impl std::fmt::Debug) -> String {
    format!("{e:?}")
}

fn ros_name(s: &str) -> Result<Name, String> {
    Name::parse(s).map_err(|e| format!("{s}: {e:?}"))
}

fn qos(t: &TopicCfg) -> QosProfile {
    let q = if t.latest {
        QosProfile::subscription_default()
            .reliability_best_effort()
            .history(History::KeepLast { depth: 1 })
    } else {
        QosProfile::subscription_default()
            .reliability_reliable(WhenFull::Wait(Duration::from_millis(100)))
            .history(History::KeepLast { depth: 10 })
    };
    q.durability(Durability::Volatile)
        .deadline(t.deadline)
        .lifespan(t.lifespan)
}

fn delivery(t: &TopicCfg) -> Delivery {
    Delivery {
        reliability: Some(if t.latest {
            Reliability::Latest
        } else {
            Reliability::Every
        }),
        deadline_ms: t.deadline.map(|d| d.as_millis() as u64),
        lifespan_ms: t.lifespan.map(|d| d.as_millis() as u64),
        history: t.history.map(u64::from),
        ..Delivery::default()
    }
}

impl Bridge {
    /// Reads the ROS types, joins ROS (DDS) and starts the graph node on `ep`, then a thread
    /// for each topic, service and action of `cfg`.
    pub fn start(cfg: &Config, ep: &Endpoint) -> Result<Bridge, String> {
        let mut names: Vec<RosName> = cfg.topics.iter().map(|t| t.ty.clone()).collect();
        names.extend(cfg.actions.iter().map(|s| s.ty.clone()));
        names.extend(cfg.services.iter().map(|s| s.ty.clone()));
        let schema = RosTypes {
            dirs: cfg.ros_types.clone(),
            bounds: cfg.bounds,
        }
        .import(&names)?;

        let domain = cfg.domain.unwrap_or_else(|| {
            std::env::var("ROS_DOMAIN_ID")
                .ok()
                .and_then(|d| d.parse().ok())
                .unwrap_or(0)
        });
        let ctx = Context::with_options(ContextOptions::new().domain_id(domain)).map_err(err)?;
        let mut node = ctx
            .new_node(
                NodeName::new("/", &cfg.node).map_err(err)?,
                NodeOptions::new(),
            )
            .map_err(err)?;

        // The graph node's catalog: what crosses to Kin.
        let catalog = catalog(cfg, &schema)?;
        let graph = GraphNode::new(ep, catalog).map_err(err)?;
        let serving = graph.clone();
        thread::spawn(move || serving.run());

        let mut id = 0u64;
        let mut waits = Vec::new();
        for t in &cfg.topics {
            let topic = node
                .create_topic(
                    &ros_name(&t.ros)?,
                    MessageTypeName::new(&t.ty.package, &t.ty.name),
                    &qos(t),
                )
                .map_err(err)?;
            match &t.dir {
                Dir::ToKin { name } => {
                    let sub = node
                        .create_subscription::<Dyn>(&topic, Some(qos(t)))
                        .map_err(err)?;
                    let publisher = graph.publisher(id).map_err(err)?;
                    let (schema, ty, name) = (schema.clone(), t.ty.kin(), name.clone());
                    thread::spawn(move || to_kin_topic(sub, publisher, &schema, &ty, &name));
                    id += 1;
                }
                Dir::ToRos { node: kin, name } => {
                    let publ = node
                        .create_publisher::<Dyn>(&topic, Some(qos(t)))
                        .map_err(err)?;
                    // Ask for latest only if configured, else take what the node offers.
                    let mut request = delivery(t);
                    if !t.latest {
                        request.reliability = None;
                    }
                    let job = ToRosTopic {
                        ep: ep.clone(),
                        node: *kin,
                        name: name.clone(),
                        request,
                        schema: schema.clone(),
                        ty: t.ty.kin(),
                    };
                    thread::spawn(move || job.run(publ));
                }
            }
        }
        for s in &cfg.services {
            let sty = ServiceTypeName::new(&s.ty.package, &s.ty.name);
            let qos = QosProfile::subscription_default()
                .reliability_reliable(WhenFull::Wait(Duration::from_millis(100)));
            match &s.dir {
                Dir::ToKin { .. } => {
                    let client = node
                        .create_client::<Dyn, Dyn>(
                            cfg.mapping,
                            &ros_name(&s.ros)?,
                            &sty,
                            qos.clone(),
                            qos,
                        )
                        .map_err(err)?;
                    let ready = Arc::new(AtomicBool::new(false));
                    let call = RosCall::new(client, ready.clone(), &schema, s)?;
                    waits.push((call.clone(), ready));
                    graph
                        .serve_service(id, move |req| call.call(req))
                        .map_err(err)?;
                    id += 1;
                }
                Dir::ToRos { node: kin, name } => {
                    let server = node
                        .create_server::<Dyn, Dyn>(
                            cfg.mapping,
                            &ros_name(&s.ros)?,
                            &sty,
                            qos.clone(),
                            qos,
                        )
                        .map_err(err)?;
                    let job = ToRosService {
                        ep: ep.clone(),
                        node: *kin,
                        name: name.clone(),
                        schema: schema.clone(),
                        types: s.ty.kin_service(),
                    };
                    thread::spawn(move || job.run(server));
                }
            }
        }

        let actions = actions::start(cfg, &mut node, &graph, ep, &schema, id)?;
        // The spinner delivers discovery events: wait_for_service needs them.
        let spinner = node.spinner().map_err(err)?;
        thread::spawn(move || futures::executor::block_on(spinner.spin()));
        let node = Arc::new(node);
        for action in actions {
            let node = node.clone();
            thread::spawn(move || futures::executor::block_on(action.discover(&node)));
        }
        for (call, ready) in waits {
            let node = node.clone();
            thread::spawn(move || {
                futures::executor::block_on(call.wait(&node));
                ready.store(true, Ordering::Release);
            });
        }
        Ok(Bridge { graph, _ros: node })
    }
}

/// Assign IDs in the same order as Bridge::start. Each action also has a feedback topic.
fn catalog(cfg: &Config, schema: &Schema) -> Result<Vec<u8>, String> {
    let hash = |ty: &str| schema.type_hash(ty).ok_or_else(|| format!("no type {ty}"));
    let mut texts = Vec::new();
    let mut size = 256;
    let mut id = 0u64;
    let mut topics = Vec::new();
    for t in &cfg.topics {
        if let Dir::ToKin { name } = &t.dir {
            let ty = t.ty.kin();
            topics.push((name.as_str(), id, hash(&ty)?, delivery(t)));
            texts.push(schema.canonical(&ty).ok_or("canonical")?);
            size += 64 + name.len();
            id += 1;
        }
    }
    let mut services = Vec::new();
    for s in &cfg.services {
        if let Dir::ToKin { name } = &s.dir {
            let (req, resp) = s.ty.kin_service();
            services.push((name.as_str(), id, hash(&req)?, hash(&resp)?));
            texts.push(schema.canonical(&req).ok_or("canonical")?);
            texts.push(schema.canonical(&resp).ok_or("canonical")?);
            size += 64 + name.len();
            id += 1;
        }
    }
    let mut actions = Vec::new();
    for a in &cfg.actions {
        if let Dir::ToKin { name } = &a.dir {
            let types = a.ty.kin_action();
            for t in &types {
                texts.push(schema.canonical(t).ok_or("canonical")?);
            }
            actions.push((name, id, types));
            size += 160 + 2 * name.len();
            id += 2;
        }
    }
    texts.sort();
    texts.dedup();
    size += texts.iter().map(|t| t.len() + 8).sum::<usize>();
    let mut buf = vec![0u8; size];
    let mut w = CatalogWriter::new(&mut buf);
    for (name, topic_id, type_hash, offer) in topics {
        w.topic(&Topic {
            name,
            topic_id,
            type_hash,
            offer,
            seal: 0,
        })
        .map_err(err)?;
    }
    for (name, service_id, request_type, reply_type) in services {
        w.service(&Service {
            name,
            service_id,
            request_type,
            reply_type,
        })
        .map_err(err)?;
    }
    for (name, service_id, [goal, result, feedback]) in actions {
        let feedback_topic_id = service_id + 1;
        w.topic(&Topic {
            name: &format!("{name}/feedback"),
            topic_id: feedback_topic_id,
            type_hash: hash(&feedback)?,
            offer: Delivery {
                reliability: Some(Reliability::Every),
                ..Delivery::default()
            },
            seal: 0,
        })
        .map_err(err)?;
        w.action(&kin_net::graph::catalog::Action {
            name,
            service_id,
            goal_type: hash(&goal)?,
            result_type: hash(&result)?,
            feedback_topic_id,
        })
        .map_err(err)?;
    }
    for t in &texts {
        w.schema(t).map_err(err)?;
    }
    Ok(w.finish().map_err(err)?.to_vec())
}

/// ROS values of `ty` to the graph node's topic.
fn to_kin_topic(
    mut sub: ros2_client::Subscription<Dyn>,
    publisher: kin_std::graph::Publisher,
    schema: &Arc<Schema>,
    ty: &str,
    name: &str,
) {
    let mut poll = match Poll::new() {
        Ok(p) => p,
        Err(e) => return eprintln!("kin-ros2: {name}: {e}"),
    };
    if let Err(e) = poll
        .registry()
        .register(&mut sub, Token(0), Interest::READABLE)
    {
        return eprintln!("kin-ros2: {name}: {e}");
    }
    let mut events = Events::with_capacity(4);
    let seed = DynSeed {
        schema: schema.clone(),
        ty: ty.to_string(),
    };
    loop {
        if poll
            .poll(&mut events, Some(Duration::from_secs(1)))
            .is_err()
        {
            continue;
        }
        loop {
            match sub.take_seed(seed.clone()) {
                Ok(Some((d, _))) => match schema.encode(ty, &d.value) {
                    Ok(b) => {
                        let _ = publisher.publish(&b);
                    }
                    Err(e) => eprintln!("kin-ros2: {name}: a value doesn't fit {ty}: {e}"),
                },
                Ok(None) => break,
                Err(e) => {
                    eprintln!("kin-ros2: {name}: {e:?}");
                    break;
                }
            }
        }
    }
}

/// A Kin catalog's types: its schemas, and each type's name and schema by hash.
struct KinTypes {
    schemas: Vec<Schema>,
}

impl KinTypes {
    fn new(c: &Catalog<'_>) -> KinTypes {
        let schemas = c
            .entries()
            .filter_map(|e| match e {
                Entry::Schema(text) => Schema::parse(text).ok(),
                _ => None,
            })
            .collect();
        KinTypes { schemas }
    }

    fn find(&self, h: &[u8; 16]) -> Option<(&Schema, String)> {
        self.schemas.iter().find_map(|s| {
            s.types
                .keys()
                .find(|n| s.type_hash(n).as_ref() == Some(h))
                .map(|n| (s, n.clone()))
        })
    }
}

/// Connects to a Kin node and reads its catalog.
fn connect(ep: &Endpoint, node: &Address) -> Result<(GraphClient, Vec<u8>), String> {
    ep.wait_announce(node, KIN_TIMEOUT).map_err(err)?;
    let mut c = GraphClient::connect(ep, node, KIN_TIMEOUT).map_err(err)?;
    let cat = c.catalog(KIN_TIMEOUT).map_err(err)?;
    Ok((c, cat))
}

/// A Kin node's topic, published on ROS.
struct ToRosTopic {
    ep: Endpoint,
    node: Address,
    name: String,
    request: Delivery,
    schema: Arc<Schema>,
    ty: String,
}

impl ToRosTopic {
    fn run(self, publ: ros2_client::Publisher<Dyn>) {
        loop {
            match self.session(&publ) {
                Ok(()) => {}
                // A mismatch in types won't change by trying again.
                Err(Stop(e)) if e.starts_with("types:") => {
                    return eprintln!("kin-ros2: {}/{}: {e}", self.node, self.name);
                }
                Err(Stop(e)) => {
                    eprintln!("kin-ros2: {}/{}: {e}; again in 5 s", self.node, self.name);
                    thread::sleep(Duration::from_secs(5));
                }
            }
        }
    }

    fn session(&self, publ: &ros2_client::Publisher<Dyn>) -> Result<(), Stop> {
        let (mut c, cat) = connect(&self.ep, &self.node).map_err(Stop)?;
        let cat = Catalog::parse(&cat).map_err(|e| Stop(err(e)))?;
        let t = cat
            .topic(&self.name)
            .ok_or_else(|| Stop(format!("the node has no topic {}", self.name)))?;
        let kin = KinTypes::new(&cat);
        let (kschema, kty) = kin
            .find(&t.type_hash)
            .ok_or_else(|| Stop("types: the node's catalog has no schema for the topic".into()))?;
        let from = Side {
            schema: kschema,
            ty: &kty,
        };
        let to = Side {
            schema: &self.schema,
            ty: &self.ty,
        };
        shape::check(from, to).map_err(|e| Stop(format!("types: {kty} and {}: {e}", self.ty)))?;
        c.subscribe(t.topic_id, &self.request, KIN_TIMEOUT)
            .map_err(|e| Stop(err(e)))?;
        eprintln!(
            "kin-ros2: {}/{} ({kty}) -> ROS ({})",
            self.node, self.name, self.ty
        );
        loop {
            let Some(v) = c.recv(KIN_TIMEOUT).map_err(|e| Stop(err(e)))? else {
                continue;
            };
            if v.topic_id != t.topic_id {
                continue;
            }
            let value = kschema
                .decode(&kty, &v.data)
                .map_err(err)
                .and_then(|x| shape::convert(&x, from, to));
            match value {
                Ok(value) => {
                    let _ = publ.publish(Dyn {
                        schema: self.schema.clone(),
                        ty: self.ty.clone(),
                        value,
                    });
                }
                Err(e) => eprintln!("kin-ros2: {}: a value doesn't convert: {e}", self.name),
            }
        }
    }
}

/// An error that ends a session with a Kin node.
struct Stop(String);

/// A ROS service, called for Kin.
#[derive(Clone)]
struct RosCall {
    client: Arc<ros2_client::Client<Dyn, Dyn>>,
    /// Woken when an answer arrives; held for a call, so calls go one at a time.
    poll: Arc<Mutex<Poll>>,
    ready: Arc<AtomicBool>,
    schema: Arc<Schema>,
    req: String,
    resp: String,
    ros: String,
}

impl RosCall {
    fn new(
        mut client: ros2_client::Client<Dyn, Dyn>,
        ready: Arc<AtomicBool>,
        schema: &Arc<Schema>,
        s: &ServiceCfg,
    ) -> Result<RosCall, String> {
        let poll = Poll::new().map_err(err)?;
        poll.registry()
            .register(&mut client, Token(0), Interest::READABLE)
            .map_err(err)?;
        let (req, resp) = s.ty.kin_service();
        Ok(RosCall {
            client: Arc::new(client),
            poll: Arc::new(Mutex::new(poll)),
            ready,
            schema: schema.clone(),
            req,
            resp,
            ros: s.ros.clone(),
        })
    }

    async fn wait(&self, node: &Node) {
        self.client.wait_for_service(node).await;
    }

    fn call(&self, req: &[u8]) -> Result<Vec<u8>, Failure> {
        let deadline = Instant::now() + CALL_TIMEOUT;
        while !self.ready.load(Ordering::Acquire) {
            if Instant::now() > deadline {
                return Err(Failure::Failed(format!(
                    "ROS service {} isn't there",
                    self.ros
                )));
            }
            thread::sleep(Duration::from_millis(10));
        }
        let value = self
            .schema
            .decode(&self.req, req)
            .map_err(|_| Failure::BadRequest)?;
        let mut poll = self.poll.lock().unwrap_or_else(|e| e.into_inner());
        let client = &self.client;
        let id = client
            .send_request(Dyn {
                schema: self.schema.clone(),
                ty: self.req.clone(),
                value,
            })
            .map_err(|e| Failure::Failed(err(e)))?;
        let mut events = Events::with_capacity(4);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Failure::Failed(format!(
                    "ROS service {} didn't answer",
                    self.ros
                )));
            }
            let _ = poll.poll(&mut events, Some(left));
            loop {
                let r = expecting(&self.schema, &self.resp, || client.receive_response());
                match r {
                    // An answer to an earlier call that timed out: skip it.
                    Ok(Some((rid, _))) if rid != id => {}
                    Ok(Some((_, d))) => {
                        return self
                            .schema
                            .encode(&self.resp, &d.value)
                            .map_err(|e| Failure::Failed(e.to_string()));
                    }
                    Ok(None) => break,
                    Err(e) => return Err(Failure::Failed(err(e))),
                }
            }
        }
    }
}

/// A Kin node's service, served on ROS.
struct ToRosService {
    ep: Endpoint,
    node: Address,
    name: String,
    schema: Arc<Schema>,
    /// The ROS request and reply types, as Kin types.
    types: (String, String),
}

/// A Kin service found in a node's catalog, with its types matched to the ROS ones.
struct KinService {
    client: GraphClient,
    id: u64,
    kin: KinTypes,
    req: String,
    resp: String,
}

impl ToRosService {
    fn run(self, mut server: ros2_client::Server<Dyn, Dyn>) {
        let tag = format!("{}/{}", self.node, self.name);
        let Ok(mut poll) = Poll::new() else { return };
        if poll
            .registry()
            .register(&mut server, Token(0), Interest::READABLE)
            .is_err()
        {
            return;
        }
        let mut events = Events::with_capacity(4);
        let mut kin: Option<KinService> = None;
        loop {
            let _ = poll.poll(&mut events, Some(Duration::from_secs(1)));
            loop {
                let r = expecting(&self.schema, &self.types.0, || server.receive_request());
                let (rid, d) = match r {
                    Ok(Some(x)) => x,
                    Ok(None) => break,
                    Err(e) => {
                        eprintln!("kin-ros2: {tag}: {e:?}");
                        break;
                    }
                };
                if kin.is_none() {
                    match self.find() {
                        Ok(k) => kin = Some(k),
                        Err(e) => {
                            // ROS services have no error reply: the caller times out.
                            eprintln!("kin-ros2: {tag}: {e}");
                            continue;
                        }
                    }
                }
                let Some(k) = kin.as_mut() else { continue };
                match self.call(k, &d.value) {
                    Ok(value) => {
                        let _ = server.send_response(
                            rid,
                            Dyn {
                                schema: self.schema.clone(),
                                ty: self.types.1.clone(),
                                value,
                            },
                        );
                    }
                    Err(e) => {
                        eprintln!("kin-ros2: {tag}: {e}");
                        if e.starts_with("session:") {
                            kin = None;
                        }
                    }
                }
            }
        }
    }

    fn find(&self) -> Result<KinService, String> {
        let (client, cat) = connect(&self.ep, &self.node)?;
        let c = Catalog::parse(&cat).map_err(err)?;
        let s = c
            .entries()
            .find_map(|e| match e {
                Entry::Service(s) if s.name == self.name => Some(s),
                _ => None,
            })
            .ok_or_else(|| format!("the node has no service {}", self.name))?;
        let kin = KinTypes::new(&c);
        let name = |h: &[u8; 16]| {
            kin.find(h)
                .map(|(_, n)| n)
                .ok_or_else(|| "the node's catalog has no schema for the service".to_string())
        };
        let (req, resp) = (name(&s.request_type)?, name(&s.reply_type)?);
        let id = s.service_id;
        let ks = KinService {
            client,
            id,
            req,
            resp,
            kin,
        };
        for (k, r) in [(&ks.req, &self.types.0), (&ks.resp, &self.types.1)] {
            let (schema, _) = ks.kin.find(&ks.kin.hash_of(k)).ok_or("schema")?;
            shape::check(
                Side { schema, ty: k },
                Side {
                    schema: &self.schema,
                    ty: r,
                },
            )
            .map_err(|e| format!("{k} and {r}: {e}"))?;
        }
        Ok(ks)
    }

    fn call(&self, k: &mut KinService, req: &Value) -> Result<Value, String> {
        let side = |kt: &KinTypes, ty: &str| -> Result<(Schema, String), String> {
            let (s, n) = kt.find(&kt.hash_of(ty)).ok_or("schema")?;
            Ok((s.clone(), n))
        };
        let (ks, kreq) = side(&k.kin, &k.req)?;
        let (kr, kresp) = side(&k.kin, &k.resp)?;
        let v = shape::convert(
            req,
            Side {
                schema: &self.schema,
                ty: &self.types.0,
            },
            Side {
                schema: &ks,
                ty: &kreq,
            },
        )?;
        let b = ks.encode(&kreq, &v).map_err(|e| e.to_string())?;
        let reply = k.client.call(k.id, &b, CALL_TIMEOUT).map_err(|e| match e {
            CallError::Io(e) => format!("session: {e}"),
            e => format!("{e:?}"),
        })?;
        let r = kr.decode(&kresp, &reply).map_err(err)?;
        shape::convert(
            &r,
            Side {
                schema: &kr,
                ty: &kresp,
            },
            Side {
                schema: &self.schema,
                ty: &self.types.1,
            },
        )
    }
}

impl KinTypes {
    fn hash_of(&self, ty: &str) -> [u8; 16] {
        self.schemas
            .iter()
            .find_map(|s| s.type_hash(ty))
            .unwrap_or([0; 16])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ros2_client::qos::Reliability as RosReliability;

    #[test]
    fn maps_delivery_in_both_directions() {
        let cfg = Config::parse(
            "ros-types share\n\
            topic to-kin /a p/msg/A latest deadline=50 lifespan=200 history=3\n\
            topic to-ros 0123456789abcdef0123456789abcdef/b /b p/msg/B deadline=20 lifespan=100",
        )
        .unwrap();
        let [a, b] = cfg.topics.as_slice() else {
            panic!()
        };
        assert_eq!(delivery(a).reliability, Some(Reliability::Latest));
        assert_eq!(delivery(a).history, Some(3));
        assert_eq!(qos(a).reliability, RosReliability::BestEffort);
        assert_eq!(qos(a).history, History::KeepLast { depth: 1 });
        assert_eq!(delivery(b).reliability, Some(Reliability::Every));
        assert!(matches!(
            qos(b).reliability,
            RosReliability::Reliable { .. }
        ));
        for (t, deadline, lifespan) in [(a, 50, 200), (b, 20, 100)] {
            assert_eq!(delivery(t).deadline_ms, Some(deadline));
            assert_eq!(delivery(t).lifespan_ms, Some(lifespan));
            assert_eq!(qos(t).deadline, Some(Duration::from_millis(deadline)));
            assert_eq!(qos(t).lifespan, Some(Duration::from_millis(lifespan)));
        }
    }
}
