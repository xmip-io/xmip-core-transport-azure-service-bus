//! The far end: enough of Service Bus to answer one Location, and what a
//! test or the System Tests put on loopback.
//!
//! Not Service Bus. One session holds the messages of every queue it is
//! asked about in memory, admits every request through the [`Admit`] it is
//! handed — the Shared Access Signature's module behind the gates, where
//! the build links it — and answers the four calls with the shapes the
//! service answers them — 201 for a send, the locked message with its
//! `BrokerProperties` for a peek-lock and 204 where the queue is empty, 200
//! for a complete and for an unlock, the XML error with its subcode, the
//! mechanism's words where it refused. It checks no token itself
//! (`azure::signing::admitted`); until 2026-12-04 it verified one with
//! `azure::sas`. A peek-lock that finds nothing answers at once and
//! records the wait it was asked for rather than holding the connection; a
//! locked message stays on the queue until it is completed, as the service
//! keeps it, and is offered again once it is unlocked. The namespace an
//! origin names is the one the request's `Host` reaches.

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use transport::Taken;
use transport::admit::Admit;
use transport::error::Result;

use crate::ceiling;
use crate::client::chosen_id;
use crate::properties::{self, BROKER_PROPERTIES};
use azure::namespace::{self, subcode};
use http::server;
use net::http::{Request, Response};

/// What the client did, as [`Session::serve_one`] reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The client sent a message; here is the Stream, its origin the queue
    /// URL and the id it was given.
    Sent(Taken),
    /// The client peek-locked the head of `queue`, asking to wait `wait`
    /// seconds where there was none; `id` is the message it was handed.
    Locked {
        queue: String,
        id: Option<String>,
        wait: u8,
    },
    /// The client completed this message.
    Completed(String),
    /// The client unlocked this message, leaving it on the queue.
    Abandoned(String),
    /// The client was answered with this error subcode.
    Refused(String),
}

/// One message held, on its queue.
#[derive(Clone, Debug)]
struct Held {
    id: String,
    sequence: u64,
    body: Vec<u8>,
    lock: Option<String>,
}

pub struct Session {
    /// What admits each request; every request where it is handed none.
    admit: Option<Arc<dyn Admit>>,
    queues: BTreeMap<String, Vec<Held>>,
    next: u64,
    timeout: Option<Duration>,
}

/// What admits each request has nothing to show but that it is there.
impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("admitting", &self.admit.is_some())
            .field("queues", &self.queues.len())
            .field("next", &self.next)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Answer the requests `admit` admits, each by the mechanism its
    /// `Authorization` names; every request where it is handed none.
    #[must_use]
    pub fn new(admit: Option<Arc<dyn Admit>>) -> Self {
        Self {
            admit,
            queues: BTreeMap::new(),
            next: 1,
            timeout: None,
        }
    }

    /// Give up on a client that stops mid-request after `timeout`.
    #[must_use]
    pub const fn timing_out_after(mut self, timeout: Duration) -> Self {
        self.timeout = Some(timeout);
        self
    }

    /// Every message held now, keyed `queue#id`, locked or not.
    #[must_use]
    pub fn messages(&self) -> BTreeMap<String, Vec<u8>> {
        self.queues
            .iter()
            .flat_map(|(queue, held)| {
                held.iter()
                    .map(move |m| (format!("{queue}#{}", m.id), m.body.clone()))
            })
            .collect()
    }

    /// Accept one connection on `listener`, answer its one request, and say
    /// what it was.
    ///
    /// # Errors
    /// Where the connection could not be accepted, broke, or sent nothing.
    pub fn serve_one(&mut self, listener: &TcpListener) -> Result<Event> {
        server::serve_one_at_far_end(listener, self.timeout, |request| self.answer(request))
    }

    fn answer(&mut self, request: &Request) -> (Event, Response) {
        if let Some(admit) = &self.admit
            && let Err(failure) = azure::signing::admitted(admit.as_ref(), request)
        {
            return refused(401, &failure.message);
        }
        let path = request.path.trim_prefix('/');
        let Some((queue, rest)) = path.rsplit_once("/messages") else {
            return refused(404, "40400: Not a queue's messages");
        };
        let origin = origin(request, queue);
        match (request.method.as_str(), rest) {
            ("POST", "") => self.send(queue, &origin, request),
            ("POST", "/head") => self.peek_lock(queue, &origin, request),
            ("DELETE", "/head") => self.receive_and_delete(queue, &origin),
            ("DELETE", locked) => self.complete(queue, &origin, locked),
            ("PUT", locked) if locked != "/head" => self.unlock(queue, &origin, locked),
            _ => refused(405, "40500: Not one of the four calls"),
        }
    }

    fn send(&mut self, queue: &str, origin: &str, request: &Request) -> (Event, Response) {
        if request.body.len() > ceiling() {
            return refused(
                413,
                &format!("40000: A message is at most {} bytes", ceiling()),
            );
        }
        let properties = match properties::properties_of(request) {
            Ok(properties) => properties,
            Err(failure) => return refused(400, &format!("40000: {}", failure.message)),
        };
        let sequence = self.next;
        self.next = self.next.saturating_add(1);
        let id = chosen_id(&properties).unwrap_or_else(|| format!("{sequence:08x}-xmip"));
        let sent = Taken::new(format!("{origin}#{id}"), request.body.clone());
        let held = Held {
            id,
            sequence,
            body: request.body.clone(),
            lock: None,
        };
        // The queue's name is copied once, on its first message; the other
        // calls only look it up.
        match self.queues.get_mut(queue) {
            Some(messages) => messages.push(held),
            None => {
                self.queues.insert(queue.to_string(), vec![held]);
            }
        }
        (Event::Sent(sent), Response::new(201))
    }

    fn peek_lock(&mut self, queue: &str, origin: &str, request: &Request) -> (Event, Response) {
        let wait = request
            .query_value("timeout")
            .and_then(|w| w.parse().ok())
            .unwrap_or(0);
        let next = self.next;
        let unlocked = self
            .queues
            .get_mut(queue)
            .and_then(|held| held.iter_mut().find(|m| m.lock.is_none()));
        let Some(message) = unlocked else {
            return (locked(queue, None, wait), Response::new(204));
        };
        let lock = format!("lock-{next:08x}");
        self.next = next.saturating_add(1);
        let properties = json!({
            "MessageId": message.id,
            "LockToken": lock,
            "SequenceNumber": message.sequence,
            "DeliveryCount": 1,
        });
        let response = Response::new(201)
            .header(BROKER_PROPERTIES, &properties.to_string())
            .header("Content-Type", "application/octet-stream")
            .header(
                "Location",
                &format!("{origin}/messages/{}/{lock}", message.id),
            )
            .body(&message.body);
        message.lock = Some(lock);
        (locked(queue, Some(message.id.clone()), wait), response)
    }

    fn receive_and_delete(&mut self, queue: &str, origin: &str) -> (Event, Response) {
        let removed = self.queues.get_mut(queue).and_then(|held| {
            let at = held.iter().position(|m| m.lock.is_none())?;
            Some(held.remove(at))
        });
        let Some(message) = removed else {
            return (locked(queue, None, 0), Response::new(204));
        };
        let properties = json!({ "MessageId": message.id, "SequenceNumber": message.sequence });
        let response = Response {
            body: message.body,
            ..Response::new(200).header(BROKER_PROPERTIES, &properties.to_string())
        };
        (
            Event::Completed(format!("{origin}#{}", message.id)),
            response,
        )
    }

    fn complete(&mut self, queue: &str, origin: &str, locked: &str) -> (Event, Response) {
        let removed = self.queues.get_mut(queue).and_then(|held| {
            let at = under_lock(held, locked)?;
            Some(held.remove(at))
        });
        let Some(message) = removed else {
            return refused(404, "40400: No such message under that lock");
        };
        (
            Event::Completed(format!("{origin}#{}", message.id)),
            Response::new(200),
        )
    }

    /// Unlock: the message stays on the queue, offered to the next
    /// peek-lock, as the service abandons it.
    fn unlock(&mut self, queue: &str, origin: &str, locked: &str) -> (Event, Response) {
        let abandoned = self.queues.get_mut(queue).and_then(|held| {
            let at = under_lock(held, locked)?;
            held.get_mut(at)
        });
        let Some(message) = abandoned else {
            return refused(404, "40400: No such message under that lock");
        };
        message.lock = None;
        (
            Event::Abandoned(format!("{origin}#{}", message.id)),
            Response::new(200),
        )
    }
}

/// Where the message `/<id>/<lock>` names is held, locked under that lock.
fn under_lock(held: &[Held], locked: &str) -> Option<usize> {
    let (id, lock) = locked.strip_prefix('/')?.split_once('/')?;
    held.iter()
        .position(|m| m.id == id && m.lock.as_deref() == Some(lock))
}

/// The queue `queue` as an origin names it: the namespace the request's
/// `Host` reaches, then the queue's path.
fn origin(request: &Request, queue: &str) -> String {
    let host = request.header_value("host").unwrap_or_default();
    format!("http://{host}/{queue}")
}

fn locked(queue: &str, id: Option<String>, wait: u8) -> Event {
    Event::Locked {
        queue: queue.to_string(),
        id,
        wait,
    }
}

fn refused(status: u16, detail: &str) -> (Event, Response) {
    (
        Event::Refused(subcode(detail)),
        namespace::error(status, detail),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use azure::signing::SAS;
    use std::assert_matches;

    /// `method` on `path` as the stand-in signs it with `key`: the token is
    /// its mechanism's module's to test, the framing this crate's
    /// (ADR-0068).
    fn signed_with(method: &str, path: &str, key: &str) -> Request {
        Request::new(method, path)
            .header("Host", "ns.local")
            .header("Authorization", &format!("SharedAccessSignature {key}"))
    }

    fn signed(method: &str, path: &str) -> Request {
        signed_with(method, path, "secret")
    }

    #[test]
    fn a_session_answers_in_service_buss_shapes_and_refuses_a_bad_token() {
        let admit = http::fixture::admitting(SAS[0], "policy", "secret");
        let mut session = Session::new(Some(admit));
        let sent = signed("POST", "/orders/messages").body(b"a<b");
        let (event, response) = session.answer(&sent);
        assert_eq!(response.status, 201);
        assert_eq!(
            event,
            Event::Sent(Taken::new(
                "http://ns.local/orders#00000001-xmip",
                b"a<b".to_vec()
            ))
        );
        let chosen = signed("POST", "/orders/messages")
            .header(BROKER_PROPERTIES, r#"{"MessageId":"mine"}"#)
            .body(b"");
        let (event, _) = session.answer(&chosen);
        assert_eq!(
            event,
            Event::Sent(Taken::new("http://ns.local/orders#mine", Vec::new()))
        );
        let peek = signed("POST", "/orders/messages/head").query("timeout", "5");
        let (event, response) = session.answer(&peek);
        assert_eq!(response.status, 201);
        assert_eq!(response.body, b"a<b");
        let properties = properties::properties_in(&response).expect("properties");
        assert_eq!(properties["MessageId"], "00000001-xmip");
        assert_eq!(properties["SequenceNumber"], 1);
        let lock = properties["LockToken"]
            .as_str()
            .expect("a lock")
            .to_string();
        assert!(
            response
                .header_value("location")
                .expect("a location")
                .ends_with(&format!("/orders/messages/00000001-xmip/{lock}"))
        );
        assert_matches!(
            event,
            Event::Locked {
                wait: 5,
                id: Some(_),
                ..
            }
        );
        let (event, response) = session.answer(&signed("DELETE", "/orders/messages/head"));
        assert_eq!(
            response.status, 200,
            "receive and delete takes the unlocked one"
        );
        assert_eq!(
            event,
            Event::Completed("http://ns.local/orders#mine".to_string())
        );
        let (event, response) = session.answer(&peek);
        assert_eq!(response.status, 204, "locked, not offered again");
        assert_matches!(event, Event::Locked { id: None, .. });
        let complete = signed("DELETE", &format!("/orders/messages/00000001-xmip/{lock}"));
        let (event, response) = session.answer(&complete);
        assert_eq!(response.status, 200);
        assert_eq!(
            event,
            Event::Completed("http://ns.local/orders#00000001-xmip".to_string())
        );
        assert!(session.messages().is_empty());
        let (event, response) = session.answer(&complete);
        assert_eq!(
            (event, response.status),
            (Event::Refused("40400".to_string()), 404)
        );
        let (_, response) = session.answer(&signed("PUT", "/orders/messages/head"));
        assert_eq!(response.status, 405);
        let (_, response) = session.answer(&signed("GET", "/orders"));
        assert_eq!(response.status, 404);
        let over = signed("POST", "/orders/messages").body(&vec![0; ceiling() + 1]);
        let (event, response) = session.answer(&over);
        assert_eq!(
            (event, response.status),
            (Event::Refused("40000".to_string()), 413)
        );
        let wrong = signed_with("POST", "/orders/messages", "wrong");
        let (event, response) = session.answer(&wrong);
        assert_eq!(response.status, 401);
        assert_matches!(event, Event::Refused(why) if why.contains("policy's secret"));
        let unsigned = Request::new("POST", "/orders/messages").header("Host", "ns.local");
        let (_, response) = session.answer(&unsigned);
        assert_eq!(response.status, 401, "a request with no token");
        let (event, _) = Session::new(None).answer(&unsigned.body(b"e"));
        assert_matches!(
            event,
            Event::Sent(_),
            "a session handed nothing to admit by takes every request"
        );
    }
}
