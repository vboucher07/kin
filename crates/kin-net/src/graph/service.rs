//! Service calls and actions (`docs/spec/graph.md` §10): the bytes of a call's request and
//! reply, each on its own bidirectional stream to the node's `kin.graph` destination. No
//! allocation: requests and replies are read in place, and writers fill a caller's buffer.
//!
//! ```text
//! request   service_id varint | token_len varint | token | body       (the stream's FIN ends it)
//!           body of a service: the request value
//!           body of an action: op u8 | goal value          (op 0, goal)
//!                              op u8 | action_id u64 LE    (op 1 result, op 2 cancel)
//! reply     status u8 | body
//!           status 0 ok: the reply value; for an action:
//!                    goal    accepted u8 (0 or 1) | action_id u64 LE
//!                    result  outcome u8 | the result value, or (aborted) a UTF-8 reason
//!                    cancel  running u8 (1: told to stop; 0: no such running action)
//!           status 1 unknown service, 2 not allowed, 3 bad request: empty
//!           status 4 failed: a UTF-8 reason
//! feedback  action_id u64 LE | feedback value                (on the action's feedback topic)
//! ```

use super::codec::{Error, Reader, Writer};

/// A reply's status.
pub mod status {
    /// The call succeeded and a reply follows.
    pub const OK: u8 = 0;
    /// No such service (or action) at this node.
    pub const UNKNOWN: u8 = 1;
    /// The token doesn't allow the call (§12).
    pub const NOT_ALLOWED: u8 = 2;
    /// The request couldn't be decoded, or names an unknown action.
    pub const BAD_REQUEST: u8 = 3;
    /// The call failed; a UTF-8 reason follows.
    pub const FAILED: u8 = 4;
}

/// What a call to an action does.
pub mod op {
    /// Submit a new goal.
    pub const GOAL: u8 = 0;
    /// Fetch the outcome of an existing goal.
    pub const RESULT: u8 = 1;
    /// Ask a running action to stop.
    pub const CANCEL: u8 = 2;
}

/// How an action ended.
pub mod outcome {
    /// The action returned a result.
    pub const SUCCEEDED: u8 = 0;
    /// The action honored a cancellation.
    pub const CANCELED: u8 = 1;
    /// Ended with an error; a UTF-8 reason follows.
    pub const ABORTED: u8 = 2;
}

/// The longest token a request carries.
pub const MAX_TOKEN: usize = 1024;

/// A request, read in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// Catalog identifier of the requested service or action.
    pub service_id: u64,
    /// Optional capability token supplied by the caller.
    pub token: Option<&'a [u8]>,
    /// The request value, or for an action [`parse_action`]'s input.
    pub body: &'a [u8],
}

/// Writes a request's head (`service_id`, `token`); the body follows it. Returns the length.
pub fn request_head(buf: &mut [u8], service_id: u64, token: Option<&[u8]>) -> Result<usize, Error> {
    let token = token.unwrap_or(&[]);
    if token.len() > MAX_TOKEN {
        return Err(Error::Invalid);
    }
    let mut w = Writer::new(buf);
    w.varint(service_id)?;
    w.varint(token.len() as u64)?;
    w.bytes(token)?;
    Ok(w.len())
}

/// Reads a whole request.
pub fn parse_request(b: &[u8]) -> Result<Request<'_>, Error> {
    let mut r = Reader::new(b);
    let service_id = r.varint()?;
    let n = r.len(MAX_TOKEN)?;
    let token = r.take(n)?;
    Ok(Request {
        service_id,
        token: (n > 0).then_some(token),
        body: r.remaining(),
    })
}

/// What a call to an action asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionOp<'a> {
    /// Start a task with this goal.
    Goal(&'a [u8]),
    /// Wait for the task's result.
    Result(u64),
    /// Stop the task.
    Cancel(u64),
}

/// Reads the body of a call to an action.
pub fn parse_action(body: &[u8]) -> Result<ActionOp<'_>, Error> {
    let (&op, rest) = body.split_first().ok_or(Error::UnexpectedEnd)?;
    let id = || -> Result<u64, Error> {
        let b: [u8; 8] = rest.try_into().map_err(|_| Error::Invalid)?;
        Ok(u64::from_le_bytes(b))
    };
    match op {
        op::GOAL => Ok(ActionOp::Goal(rest)),
        op::RESULT => Ok(ActionOp::Result(id()?)),
        op::CANCEL => Ok(ActionOp::Cancel(id()?)),
        _ => Err(Error::Invalid),
    }
}

/// The body of a result or cancel call (`op` 1 or 2).
pub fn action_call(op: u8, action_id: u64) -> [u8; 9] {
    let mut b = [0u8; 9];
    b[0] = op;
    b[1..].copy_from_slice(&action_id.to_le_bytes());
    b
}

/// A reply, read in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reply<'a> {
    /// Encoded reply from a successful call.
    Ok(&'a [u8]),
    /// The node has no such service.
    Unknown,
    /// The caller lacks permission.
    NotAllowed,
    /// The request could not be decoded.
    BadRequest,
    /// The handler failed with this explanation.
    Failed(&'a str),
}

/// Reads a whole reply.
pub fn parse_reply(b: &[u8]) -> Result<Reply<'_>, Error> {
    let (&st, rest) = b.split_first().ok_or(Error::UnexpectedEnd)?;
    let empty = |r| {
        if rest.is_empty() {
            Ok(r)
        } else {
            Err(Error::Invalid)
        }
    };
    match st {
        status::OK => Ok(Reply::Ok(rest)),
        status::UNKNOWN => empty(Reply::Unknown),
        status::NOT_ALLOWED => empty(Reply::NotAllowed),
        status::BAD_REQUEST => empty(Reply::BadRequest),
        status::FAILED => Ok(Reply::Failed(
            core::str::from_utf8(rest).map_err(|_| Error::Invalid)?,
        )),
        _ => Err(Error::Invalid),
    }
}

/// Writes a reply with status `FAILED` and `reason` (cut to fit `buf`, at a character
/// boundary). Returns the length.
pub fn failed(buf: &mut [u8], reason: &str) -> Result<usize, Error> {
    let (&mut ref mut first, rest) = buf.split_first_mut().ok_or(Error::BufferTooSmall)?;
    *first = status::FAILED;
    let mut n = reason.len().min(rest.len());
    while !reason.is_char_boundary(n) {
        n -= 1;
    }
    rest[..n].copy_from_slice(&reason.as_bytes()[..n]);
    Ok(1 + n)
}

/// A goal's reply value: whether it was accepted, and its action ID.
pub fn goal_reply(accepted: bool, action_id: u64) -> [u8; 9] {
    let mut b = [0u8; 9];
    b[0] = u8::from(accepted);
    b[1..].copy_from_slice(&action_id.to_le_bytes());
    b
}

/// Reads a goal's reply value: the action ID, or `None` if the goal was refused.
pub fn parse_goal_reply(b: &[u8]) -> Result<Option<u64>, Error> {
    let b: &[u8; 9] = b.try_into().map_err(|_| Error::Invalid)?;
    let id = u64::from_le_bytes(b[1..].try_into().map_err(|_| Error::Invalid)?);
    match b[0] {
        0 => Ok(None),
        1 => Ok(Some(id)),
        _ => Err(Error::Invalid),
    }
}

/// How an action ended, read in place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome<'a> {
    /// The action completed with this result.
    Succeeded(&'a [u8]),
    /// The action was canceled with this final value.
    Canceled(&'a [u8]),
    /// The action stopped with this explanation.
    Aborted(&'a str),
}

/// Reads a result call's reply value.
pub fn parse_outcome(b: &[u8]) -> Result<Outcome<'_>, Error> {
    let (&o, rest) = b.split_first().ok_or(Error::UnexpectedEnd)?;
    match o {
        outcome::SUCCEEDED => Ok(Outcome::Succeeded(rest)),
        outcome::CANCELED => Ok(Outcome::Canceled(rest)),
        outcome::ABORTED => Ok(Outcome::Aborted(
            core::str::from_utf8(rest).map_err(|_| Error::Invalid)?,
        )),
        _ => Err(Error::Invalid),
    }
}

/// Reads a cancel call's reply value: whether a running action was told to stop.
pub fn parse_cancel_reply(b: &[u8]) -> Result<bool, Error> {
    match b {
        [0] => Ok(false),
        [1] => Ok(true),
        _ => Err(Error::Invalid),
    }
}

/// Reads a feedback value: the action ID and the feedback.
pub fn parse_feedback(b: &[u8]) -> Result<(u64, &[u8]), Error> {
    if b.len() < 8 {
        return Err(Error::UnexpectedEnd);
    }
    let (id, rest) = b.split_at(8);
    Ok((
        u64::from_le_bytes(id.try_into().map_err(|_| Error::Invalid)?),
        rest,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_replies() {
        let mut buf = [0u8; 64];
        let n = request_head(&mut buf, 300, None).unwrap();
        buf[n..n + 3].copy_from_slice(b"abc");
        assert_eq!(
            parse_request(&buf[..n + 3]),
            Ok(Request {
                service_id: 300,
                token: None,
                body: b"abc"
            })
        );
        let n = request_head(&mut buf, 1, Some(b"tok")).unwrap();
        let r = parse_request(&buf[..n]).unwrap();
        assert_eq!((r.token, r.body), (Some(&b"tok"[..]), &b""[..]));
        assert_eq!(
            request_head(&mut buf, 1, Some(&[0; MAX_TOKEN + 1])),
            Err(Error::Invalid)
        );

        assert_eq!(parse_reply(&[0, 7]), Ok(Reply::Ok(&[7])));
        assert_eq!(parse_reply(&[1]), Ok(Reply::Unknown));
        assert_eq!(parse_reply(&[1, 0]), Err(Error::Invalid));
        assert_eq!(parse_reply(&[5]), Err(Error::Invalid));
        assert_eq!(parse_reply(&[]), Err(Error::UnexpectedEnd));
        let n = failed(&mut buf[..4], "héllo").unwrap();
        // "hé" is 3 bytes: "h", then "é" (2 bytes) fits, "l" doesn't.
        assert_eq!(parse_reply(&buf[..n]), Ok(Reply::Failed("hé")));
    }

    #[test]
    fn actions() {
        assert_eq!(parse_action(&[0, 1, 2]), Ok(ActionOp::Goal(&[1, 2])));
        assert_eq!(
            parse_action(&action_call(op::RESULT, 9)),
            Ok(ActionOp::Result(9))
        );
        assert_eq!(
            parse_action(&action_call(op::CANCEL, u64::MAX)),
            Ok(ActionOp::Cancel(u64::MAX))
        );
        assert_eq!(parse_action(&[1, 0]), Err(Error::Invalid));
        assert_eq!(parse_action(&[3]), Err(Error::Invalid));
        assert_eq!(parse_goal_reply(&goal_reply(true, 5)), Ok(Some(5)));
        assert_eq!(parse_goal_reply(&goal_reply(false, 0)), Ok(None));
        assert_eq!(parse_goal_reply(&[2; 9]), Err(Error::Invalid));
        assert_eq!(parse_outcome(&[0, 1]), Ok(Outcome::Succeeded(&[1])));
        assert_eq!(parse_outcome(&[2, b'x']), Ok(Outcome::Aborted("x")));
        assert_eq!(parse_outcome(&[2, 0xff]), Err(Error::Invalid));
        assert_eq!(parse_cancel_reply(&[1]), Ok(true));
        assert_eq!(parse_cancel_reply(&[1, 1]), Err(Error::Invalid));
        let mut f = 7u64.to_le_bytes().to_vec();
        f.push(42);
        assert_eq!(parse_feedback(&f), Ok((7, &[42][..])));
        assert_eq!(parse_feedback(&[1; 7]), Err(Error::UnexpectedEnd));
    }
}
