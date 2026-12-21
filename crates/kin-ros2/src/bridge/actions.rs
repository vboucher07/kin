//! One active goal per configured action. ros2-client's receive methods discard
//! responses for other goal IDs, so overlapping goals must be rejected.
use super::*;
use kin_std::graph::{ActionOutcome, ActionTask, action_feedback};
use ros2_client::{
    ActionTypeName, RmwRequestId,
    action::{
        ActionClient, ActionClientQosPolicies, ActionServer, ActionServerQosPolicies,
        CancelGoalResponse, GetResultResponse, GoalId, GoalInfo, GoalStatusEnum as Status,
        SendGoalResponse,
    },
    action_msgs::{CancelGoalResponseEnum as CancelCode, GoalStatus, GoalStatusArray},
    builtin_interfaces::Time,
};
use std::sync::mpsc;

type Client = ActionClient<Dyn, Dyn, Dyn>;
type Server = ActionServer<Dyn, Dyn, Dyn>;
const TICK: Duration = Duration::from_millis(10);
const LIMIT: Duration = Duration::from_secs(3600);

pub(super) fn start(
    cfg: &Config,
    node: &mut Node,
    graph: &GraphNode,
    ep: &Endpoint,
    schema: &Arc<Schema>,
    mut id: u64,
) -> Result<Vec<Arc<RosAction>>, String> {
    let mut clients = Vec::new();
    for a in &cfg.actions {
        let name = ros_name(&a.ros)?;
        let ty = ActionTypeName::new(&a.ty.package, &a.ty.name);
        let q = QosProfile::subscription_default()
            .reliability_reliable(WhenFull::Wait(Duration::from_millis(100)))
            .history(History::KeepLast { depth: 10 });
        let status = q
            .clone()
            .durability(Durability::TransientLocal)
            .history(History::KeepLast { depth: 1 });
        let [goal, result, feedback] = a.ty.kin_action();
        let types = Types {
            schema: schema.clone(),
            goal,
            result,
            feedback,
        };
        match &a.dir {
            Dir::ToKin { .. } => {
                let client = node
                    .create_action_client(
                        cfg.mapping,
                        &name,
                        &ty,
                        ActionClientQosPolicies {
                            goal_service: q.clone(),
                            result_service: q.clone(),
                            cancel_service: q.clone(),
                            feedback_subscription: q,
                            status_subscription: status,
                        },
                    )
                    .map_err(err)?;
                let job = Arc::new(RosAction {
                    client,
                    types,
                    ready: AtomicBool::new(false),
                    active: Mutex::new(None),
                });
                clients.push(job.clone());
                let accept = job.clone();
                graph
                    .serve_action(
                        id,
                        move |bytes| {
                            accept.accept(bytes).unwrap_or_else(|e| {
                                eprintln!("kin-ros2: {e}");
                                false
                            })
                        },
                        move |_, task| job.run(task).map_err(Failure::Failed),
                    )
                    .map_err(err)?;
                id += 2;
            }
            Dir::ToRos {
                node: addr,
                name: kin,
            } => {
                let server = node
                    .create_action_server(
                        cfg.mapping,
                        &name,
                        &ty,
                        ActionServerQosPolicies {
                            goal_service: q.clone(),
                            result_service: q.clone(),
                            cancel_service: q.clone(),
                            feedback_publisher: q,
                            status_publisher: status,
                        },
                    )
                    .map_err(err)?;
                let job = KinAction {
                    ep: ep.clone(),
                    node: *addr,
                    name: kin.clone(),
                    types,
                };
                thread::spawn(move || job.serve(server));
            }
        }
    }
    Ok(clients)
}

struct Types {
    schema: Arc<Schema>,
    goal: String,
    result: String,
    feedback: String,
}
impl Types {
    fn message(&self, ty: &str, value: Value) -> Dyn {
        Dyn {
            schema: self.schema.clone(),
            ty: ty.into(),
            value,
        }
    }
    fn side<'a>(&'a self, ty: &'a str) -> Side<'a> {
        Side {
            schema: &self.schema,
            ty,
        }
    }
}

pub(super) struct RosAction {
    ready: AtomicBool,
    client: Client,
    types: Types,
    active: Mutex<Option<GoalId>>,
}
impl RosAction {
    pub(super) async fn discover(&self, node: &Node) {
        futures::join!(
            self.client.goal_client().wait_for_service(node),
            self.client.result_client().wait_for_service(node),
            self.client.cancel_client().wait_for_service(node)
        );
        self.ready.store(true, Ordering::Release);
    }

    fn accept(&self, bytes: &[u8]) -> Result<bool, String> {
        let Ok(mut active) = self.active.try_lock() else {
            return Ok(false);
        };
        if active.is_some() {
            return Ok(false);
        }
        let t = &self.types;
        let value = t.schema.decode(&t.goal, bytes).map_err(err)?;
        let deadline = Instant::now() + CALL_TIMEOUT;
        while !self.ready.load(Ordering::Acquire) {
            if Instant::now() >= deadline {
                return Err("ROS action unavailable".into());
            }
            thread::sleep(TICK);
        }
        let (request, goal) = self
            .client
            .send_goal(t.message(&t.goal, value))
            .map_err(err)?;
        while Instant::now() < deadline {
            if let Some(reply) = self.client.receive_goal_response(request).map_err(err)? {
                if reply.accepted {
                    *active = Some(goal);
                }
                return Ok(reply.accepted);
            }
            thread::sleep(TICK);
        }
        let _ = self.client.cancel_goal(goal);
        Err("ROS goal acceptance timed out".into())
    }
    fn run(&self, task: &ActionTask) -> Result<Vec<u8>, String> {
        let mut active = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let goal = active.take().ok_or("missing accepted goal")?;
        let result = self.wait(goal, task);
        if result.is_err() {
            let _ = self.client.cancel_goal(goal);
        }
        result
    }
    fn wait(&self, goal: GoalId, task: &ActionTask) -> Result<Vec<u8>, String> {
        let t = &self.types;
        let request = self.client.request_result(goal).map_err(err)?;
        let mut cancel = None;
        let mut deadline = Instant::now() + LIMIT;
        while Instant::now() < deadline {
            if task.is_canceled() && cancel.is_none() {
                cancel = Some(self.client.cancel_goal(goal).map_err(err)?);
                deadline = Instant::now() + CALL_TIMEOUT;
            }
            if let Some(id) = cancel {
                let _ = self.client.receive_cancel_response(id);
            }
            while let Some(msg) = expecting(&t.schema, &t.feedback, || {
                self.client.receive_feedback(goal)
            })
            .map_err(err)?
            {
                let bytes = t.schema.encode(&t.feedback, &msg.value).map_err(err)?;
                task.feedback(&bytes).map_err(err)?;
            }
            if let Some((status, result)) =
                expecting(&t.schema, &t.result, || self.client.receive_result(request))
                    .map_err(err)?
            {
                if status == Status::Succeeded || (status == Status::Canceled && task.is_canceled())
                {
                    return t.schema.encode(&t.result, &result.value).map_err(err);
                }
                return Err(format!("ROS action ended with {status:?}"));
            }
            thread::sleep(TICK);
        }
        Err("ROS action result timed out".into())
    }
}

struct KinAction {
    ep: Endpoint,
    node: Address,
    name: String,
    types: Types,
}
enum Event {
    Accepted,
    Feedback(Dyn),
    Done(Status, Dyn),
    Error(String),
}
struct Running {
    info: GoalInfo,
    request: Option<RmwRequestId>,
    events: mpsc::Receiver<Event>,
    cancel: mpsc::SyncSender<()>,
    waiting: Vec<RmwRequestId>,
}

fn status(server: &Server, info: &GoalInfo, status: Status) {
    let _ = server.send_goal_statuses(GoalStatusArray {
        status_list: vec![GoalStatus {
            goal_info: info.clone(),
            status,
        }],
    });
}

// CancelGoalRequest exposes no getter in ros2-client 0.12. Its sole field is GoalInfo.
fn matches_cancel(request: &ros2_client::action::CancelGoalRequest, goal: &GoalInfo) -> bool {
    use byteorder::LittleEndian as Le;
    let Ok(bytes) = cdr_encoding::to_vec::<_, Le>(request) else {
        return false;
    };
    let Ok((r, _)) = cdr_encoding::from_bytes::<GoalInfo, Le>(&bytes) else {
        return false;
    };
    r.goal_id == goal.goal_id
        || (r.goal_id == GoalId::ZERO && r.stamp == Time::ZERO)
        || (r.stamp != Time::ZERO && goal.stamp <= r.stamp)
}

impl KinAction {
    fn serve(self, server: Server) {
        let job = Arc::new(self);
        let t = &job.types;
        let zero = t.message(
            &t.result,
            t.schema.zero(&t.result).expect("imported result"),
        );
        let mut active: Option<Running> = None;
        let mut last: Option<(GoalId, GetResultResponse<Dyn>)> = None;
        loop {
            if let Ok(Some((id, g))) = expecting(&t.schema, &t.goal, || server.receive_goal()) {
                if active.is_some() || last.as_ref().is_some_and(|(goal, _)| *goal == g.goal_id) {
                    let _ = server.send_goal_response(
                        id,
                        SendGoalResponse {
                            accepted: false,
                            stamp: Time::ZERO,
                        },
                    );
                } else {
                    let (tx, events) = mpsc::sync_channel(32);
                    let (cancel, rx) = mpsc::sync_channel(1);
                    let worker = job.clone();
                    thread::spawn(move || {
                        if let Err(e) = worker.execute(g.goal, &tx, rx) {
                            let _ = tx.send(Event::Error(e));
                        }
                    });
                    active = Some(Running {
                        info: GoalInfo {
                            goal_id: g.goal_id,
                            stamp: Time::ZERO,
                        },
                        request: Some(id),
                        events,
                        cancel,
                        waiting: vec![],
                    });
                }
            }
            if let Ok(Some((id, r))) = server.receive_result_request() {
                if let Some(a) = active
                    .as_mut()
                    .filter(|a| a.info.goal_id == r.goal_id && a.waiting.len() < 32)
                {
                    a.waiting.push(id);
                } else {
                    let reply = last
                        .as_ref()
                        .filter(|(goal, _)| *goal == r.goal_id)
                        .map(|(_, r)| r.clone())
                        .unwrap_or_else(|| GetResultResponse {
                            status: Status::Unknown,
                            result: zero.clone(),
                        });
                    let _ = server.send_result(id, reply);
                }
            }
            if let Ok(Some((id, r))) = server.receive_cancel_request() {
                let mut goals_canceling = vec![];
                if let Some(a) = &active
                    && a.request.is_none()
                    && matches_cancel(&r, &a.info)
                    && a.cancel.try_send(()).is_ok()
                {
                    status(&server, &a.info, Status::Canceling);
                    goals_canceling.push(a.info.clone());
                }
                let return_code = if goals_canceling.is_empty() {
                    CancelCode::Rejected
                } else {
                    CancelCode::None
                };
                let _ = server.send_cancel_response(
                    id,
                    CancelGoalResponse {
                        return_code,
                        goals_canceling,
                    },
                );
            }
            if let Some(a) = &mut active {
                for event in a.events.try_iter().take(32) {
                    let accepted = matches!(event, Event::Accepted);
                    if let Some(id) = a.request.take() {
                        a.info.stamp = Time::now();
                        let _ = server.send_goal_response(
                            id,
                            SendGoalResponse {
                                accepted,
                                stamp: a.info.stamp,
                            },
                        );
                        if !accepted {
                            if let Event::Error(e) = event {
                                eprintln!("kin-ros2: {e}");
                            }
                            active = None;
                            break;
                        }
                    }
                    let (end, result) = match event {
                        Event::Accepted => {
                            status(&server, &a.info, Status::Executing);
                            continue;
                        }
                        Event::Feedback(v) => {
                            let _ = server.send_feedback(a.info.goal_id, v);
                            continue;
                        }
                        Event::Done(s, v) => (s, v),
                        Event::Error(e) => {
                            eprintln!("kin-ros2: {e}");
                            (Status::Aborted, zero.clone())
                        }
                    };
                    status(&server, &a.info, end);
                    let reply = GetResultResponse {
                        status: end,
                        result,
                    };
                    for id in a.waiting.drain(..) {
                        let _ = server.send_result(id, reply.clone());
                    }
                    last = Some((a.info.goal_id, reply));
                    active = None;
                    break;
                }
            }
            thread::sleep(TICK);
        }
    }

    fn execute(
        &self,
        goal: Dyn,
        tx: &mpsc::SyncSender<Event>,
        cancel: mpsc::Receiver<()>,
    ) -> Result<(), String> {
        let (mut c, bytes) = connect(&self.ep, &self.node)?;
        let cat = Catalog::parse(&bytes).map_err(err)?;
        let a = cat
            .entries()
            .find_map(|e| match e {
                Entry::Action(a) if a.name == self.name => Some(a),
                _ => None,
            })
            .ok_or("no such Kin action")?;
        let fb = cat
            .topics()
            .find(|t| t.topic_id == a.feedback_topic_id)
            .ok_or("missing feedback topic")?;
        let kin = KinTypes::new(&cat);
        let t = &self.types;
        let lookup = |hash: &[u8; 16], ty: &str| {
            let (schema, name) = kin.find(hash).ok_or("missing Kin action schema")?;
            shape::check(Side { schema, ty: &name }, t.side(ty))?;
            Ok::<_, String>((schema, name))
        };
        let (gs, gn) = lookup(&a.goal_type, &t.goal)?;
        let (rs, rn) = lookup(&a.result_type, &t.result)?;
        let (fs, fnm) = lookup(&fb.type_hash, &t.feedback)?;
        let value = shape::convert(
            &goal.value,
            t.side(&t.goal),
            Side {
                schema: gs,
                ty: &gn,
            },
        )?;
        let bytes = gs.encode(&gn, &value).map_err(err)?;
        c.subscribe(fb.topic_id, &Delivery::default(), CALL_TIMEOUT)
            .map_err(err)?;
        // A blocking result call must not prevent feedback or cancellation.
        let result_client =
            GraphClient::connect(&self.ep, &self.node, CALL_TIMEOUT).map_err(err)?;
        let service = a.service_id;
        let id = c
            .send_goal(service, &bytes, CALL_TIMEOUT)
            .map_err(err)?
            .ok_or("Kin goal refused")?;
        tx.send(Event::Accepted).map_err(err)?;
        let result = thread::spawn(move || result_client.action_result(service, id, LIMIT));
        loop {
            if cancel.try_recv().is_ok() {
                c.cancel_action(service, id, CALL_TIMEOUT).map_err(err)?;
            }
            if let Some(v) = c.recv(TICK).map_err(err)?
                && let Some((key, data)) = action_feedback(&v)
                && key == id
            {
                let value = fs.decode(&fnm, data).map_err(err)?;
                let value = shape::convert(
                    &value,
                    Side {
                        schema: fs,
                        ty: &fnm,
                    },
                    t.side(&t.feedback),
                )?;
                tx.send(Event::Feedback(t.message(&t.feedback, value)))
                    .map_err(err)?;
            }
            if result.is_finished() {
                break;
            }
        }
        let (end, bytes) = match result
            .join()
            .map_err(|_| "Kin result worker stopped")?
            .map_err(err)?
        {
            ActionOutcome::Succeeded(v) => (Status::Succeeded, v),
            ActionOutcome::Canceled(v) => (Status::Canceled, v),
            ActionOutcome::Aborted(e) => return Err(e),
        };
        let value = if end == Status::Canceled && bytes.is_empty() {
            t.schema.zero(&t.result).map_err(err)?
        } else {
            let v = rs.decode(&rn, &bytes).map_err(err)?;
            shape::convert(
                &v,
                Side {
                    schema: rs,
                    ty: &rn,
                },
                t.side(&t.result),
            )?
        };
        tx.send(Event::Done(end, t.message(&t.result, value)))
            .map_err(err)
    }
}
