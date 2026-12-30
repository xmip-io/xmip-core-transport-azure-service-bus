//! Xmip's side: the four calls a Location makes, each one request with a
//! Shared Access Signature over one connection to the namespace, which the
//! Azure crate's `azure::namespace::Namespace` sends and judges.
//!
//! A queue is a path under the namespace — `https://ns.servicebus.windows.
//! net/orders` at Azure, `http://127.0.0.1:port/orders` for a stand-in
//! — and its messages are four calls: `POST …/messages` sends one, `POST
//! …/messages/head` peeks the next and locks it, `DELETE …/messages/<id>/
//! <lock>` completes it, `PUT …/messages/<id>/<lock>` unlocks it. A
//! peek-lock waits up to `timeout` seconds for a message where there is
//! none, then answers 204: long polling, as the service calls it.
//!
//! Each request is signed by the identity the Location presents, its
//! presenter the Shared Access Signature's module
//! (xmip-core-identity-azure-sas, handed in by the build), through
//! `http::signed`: the token names the queue's URL, its scope, and lives as
//! long as that module says. Until 2026-12-04 the signer was `azure::sas`,
//! both sides. Until 2026-12-10 this client held the namespace's URL, the
//! signer and the connections itself, as azure-event-hubs's did.

use std::fmt::NumBuffer;

use serde_json::Value;
use transport::error::{Result, protocol_error};

use crate::MAX_WAIT;
use crate::properties::{self, property};
use azure::namespace::{Namespace, Service};
use net::http::Request;

/// Service Bus, as the signatures it carries and the failures it answers
/// name it.
pub const SERVICE: Service = Service {
    technology: "azure-service-bus",
    name: "Service Bus",
};

/// One message as it came off the queue, locked to this receiver.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locked {
    pub id: String,
    pub lock_token: String,
    pub sequence: u64,
    pub body: Vec<u8>,
    /// The answer's headers: its `BrokerProperties` and the message's own
    /// properties, which say who sent it where the sender says.
    pub headers: Vec<(String, String)>,
}

/// The four calls a Location makes to the queues under its namespace.
#[derive(Debug)]
pub struct Client {
    namespace: Namespace,
}

impl Client {
    /// Speak to the queues under `namespace`, which signs each request and
    /// judges its answer.
    #[must_use]
    pub const fn new(namespace: Namespace) -> Self {
        Self { namespace }
    }

    /// The namespace the queues are under.
    #[must_use]
    pub const fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// Send `bytes` as one message to `queue`, under `key` as its
    /// `MessageId` where there is one: a queue with duplicate detection on
    /// drops a message whose id it has seen within its window.
    ///
    /// # Errors
    /// Where the identity's presenter refused, or the namespace refused or
    /// could not be reached.
    pub fn send(&self, queue: &str, bytes: &[u8], key: Option<&str>) -> Result<()> {
        let mut request = Request::new("POST", format!("/{queue}/messages"))
            .header(codec::header::CONTENT_TYPE, codec::mime::OCTET_STREAM);
        if let Some(key) = key {
            let properties = serde_json::json!({ "MessageId": key });
            request = request.header(properties::BROKER_PROPERTIES, &properties.to_string());
        }
        self.namespace.call(queue, request.body(bytes)).map(|_| ())
    }

    /// The next message on `queue`, locked to this receiver until it is
    /// completed, waiting up to `wait` seconds for one where none is there;
    /// `None` where none came.
    ///
    /// # Errors
    /// Where the identity's presenter refused, or the namespace refused,
    /// could not be reached, or answered a message with no id or lock
    /// token.
    pub fn peek_lock(&self, queue: &str, wait: u8) -> Result<Option<Locked>> {
        let mut seconds = NumBuffer::new();
        let request = Request::new("POST", format!("/{queue}/messages/head"))
            .query("timeout", wait.min(MAX_WAIT).format_into(&mut seconds));
        let answer = self.namespace.call(queue, request)?;
        if answer.status == 204 {
            return Ok(None);
        }
        let properties = properties::properties_in(&answer)?;
        let named = |name: &str| {
            property(&properties, name)
                .map(str::to_string)
                .ok_or_else(|| protocol_error(format!("a locked message with no {name}")))
        };
        Ok(Some(Locked {
            id: named("MessageId")?,
            lock_token: named("LockToken")?,
            sequence: properties
                .get("SequenceNumber")
                .and_then(Value::as_u64)
                .unwrap_or(0),
            body: answer.body,
            headers: answer.headers,
        }))
    }

    /// Complete the message `id` on `queue`, held under `lock_token`: it is
    /// a Stream now, and leaves the queue.
    ///
    /// # Errors
    /// Where the lock has lapsed, or the namespace refused or could not be
    /// reached.
    pub fn complete(&self, queue: &str, id: &str, lock_token: &str) -> Result<()> {
        let request = Request::new("DELETE", format!("/{queue}/messages/{id}/{lock_token}"));
        self.namespace.call(queue, request).map(|_| ())
    }

    /// Unlock the message `id` on `queue`, held under `lock_token`: it
    /// stays on the queue and the next peek-lock is handed it again, as
    /// the service abandons a message.
    ///
    /// # Errors
    /// Where the lock has lapsed, or the namespace refused or could not be
    /// reached.
    pub fn abandon(&self, queue: &str, id: &str, lock_token: &str) -> Result<()> {
        let request = Request::new("PUT", format!("/{queue}/messages/{id}/{lock_token}"));
        self.namespace.call(queue, request).map(|_| ())
    }
}

/// The properties a send names, as the far end reads them: the message id
/// the sender chose, where it chose one.
#[must_use]
pub fn chosen_id(properties: &Value) -> Option<String> {
    property(properties, "MessageId").map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::{Event, Session};
    use azure::signing::SAS;
    use http::endpoint::Connections;
    use std::assert_matches;
    use std::sync::Arc;
    use std::time::Duration;
    use transport::secured::Kept;
    use transport::{Presenting, socket};

    /// The policy's key the Location's secret holds, presented by the
    /// capability's stand-in, never the mechanism's module (ADR-0068).
    fn presenting() -> (Presenting, String) {
        let key = Kept::drawn();
        let kept = Arc::new(Kept::default());
        kept.set("partner-x.bus", xcore::SecretKind::Password, &key);
        (kept.presenting_in("partner-x.bus", SAS), key)
    }

    /// A client of the namespace at `endpoint`, signing as `policy` by
    /// `presenting` where it is handed one.
    fn client_at(endpoint: &str, presenting: Option<Presenting>) -> Client {
        let namespace = Namespace::new(
            SERVICE,
            endpoint,
            "policy",
            presenting,
            (&Connections::new(), Some(Duration::from_secs(2))),
        )
        .expect("endpoint");
        Client::new(namespace)
    }

    #[test]
    fn the_three_calls_reach_a_session_and_come_back_shaped_as_service_bus_shapes_them() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let (presenting, key) = presenting();
        let admit = http::fixture::admitting(SAS[0], "policy", &key);
        let session = Session::new(Some(admit)).timing_out_after(Some(Duration::from_secs(2)));
        let far_end = http::fixture::serving(session, listener, 6, Session::serve_one);
        let client = client_at(&format!("http://{address}/"), Some(presenting));
        client.send("orders", b"UNA:+.? '", None).expect("sent");
        client
            .send("orders", &[0, 0xff, b'\n'], None)
            .expect("sent");
        let first = client
            .peek_lock("orders", 5)
            .expect("locked")
            .expect("a message");
        assert_eq!(first.body, b"UNA:+.? '");
        assert_eq!(first.sequence, 1);
        let second = client
            .peek_lock("orders", 0)
            .expect("locked")
            .expect("a message");
        assert_eq!(second.body, [0, 0xff, b'\n']);
        assert_matches!(client.peek_lock("orders", 0), Ok(None));
        client
            .complete("orders", &first.id, &first.lock_token)
            .expect("completed");
        let (session, events) = far_end.join().expect("thread");
        assert_eq!(session.messages().len(), 1, "one left locked");
        assert_matches!(
            &events[2],
            Event::Locked {
                id: Some(_),
                wait: 5,
                ..
            }
        );
        assert_matches!(
            &events[4],
            Event::Locked {
                id: None,
                wait: 0,
                ..
            }
        );
        assert_eq!(
            events[5],
            Event::Completed(format!("http://{address}/orders#{}", first.id))
        );
        assert_eq!(
            client.namespace().resource("orders"),
            format!("http://{address}/orders")
        );
    }

    #[test]
    fn a_lapsed_lock_and_a_missing_endpoint_are_each_refused_in_their_own_way() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let far_end = std::thread::spawn(move || {
            let mut session = Session::new(None);
            session.serve_one(&listener).expect("served")
        });
        let client = client_at(&format!("http://{address}"), None);
        let gone = client
            .complete("orders", "m-1", "no-such-lock")
            .expect_err("lapsed");
        assert!(gone.message.contains("404"), "{gone}");
        assert!(!gone.retryable);
        assert_eq!(
            far_end.join().expect("thread"),
            Event::Refused("40400".to_string())
        );
        let nobody = client_at("http://127.0.0.1:1", None);
        assert!(nobody.send("q", b"x", None).expect_err("nobody").retryable);
        assert_eq!(
            chosen_id(&serde_json::json!({"MessageId": "m"})),
            Some("m".to_string())
        );
    }
}
