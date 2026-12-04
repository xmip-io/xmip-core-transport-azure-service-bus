#![forbid(unsafe_code)]

//! Streams that arrive as messages on a Service Bus queue. One message is
//! one Stream, its id kept beside it.
//!
//! Service Bus is the queue of every organization that lives in Azure, and
//! its REST API is four calls on a queue under the namespace: send a
//! message, peek-lock the next one with long polling, complete it or unlock
//! it by its lock token. A Receive Location peek-locks and hands each body
//! on as a Stream, still locked; it completes the message once the runtime
//! accepts it after the whole receive cycle, completes it too where the
//! cycle refused it — the REST API has no dead-letter call — and unlocks it
//! where the cycle failed. A Send Location sends a Stream as one message. Both carry a
//! Shared Access Signature over plain HTTP/1.1 on a socket — `https://`
//! with the `tls` feature, which is the http technology's TLS (ADR-0033).
//!
//! ```text
//! properties.rs  the BrokerProperties header, both ways
//! client.rs      Xmip's side: send, peek-lock, complete, unlock
//! session.rs     the far end a test or the System Tests run on loopback
//! ```
//!
//! The endpoint and HTTP itself come from the http
//! technology; the namespace's error and judgment from the Azure crate,
//! the flat XML scan from the capability (ADR-0044). The signature and the
//! error lived here until 2026-09-14, imported sideways by
//! azure-event-hubs, and in the http technology until the owner's ruling
//! of 2026-09-22: what Azure speaks is the Azure crate's to share.
//!
//! The Shared Access Signature is the identity's presenter's: the Location
//! presents an identity, the build hands in the mechanism's module
//! (xmip-core-authenticate-azure-sas), and the client signs through
//! `http::signed`. The far end admits through what it is handed
//! ([`ServiceBusTransport::admitting`]), the same module behind the gates.
//! Until 2026-12-04 the signer was `azure::sas`, both sides.
//!
//! A message is bytes — the body as it is, 256 KiB at most on the
//! Standard tier every namespace starts at: [`ceiling`]. Nothing is
//! refused for its content, an empty body included.
//!
//! A queue is not an artifact anyone claims: a locked message is the
//! queue's own claim until it is completed, so [`Transport::claims`]
//! answers `None`. The origin URI is the queue URL with the message id as
//! its fragment. A send target is a queue name under this transport's
//! namespace, or empty for its own queue.
//!
//! The transport is its own far end (ADR-0051): [`Loopback`] stands the
//! session up at the endpoint's authority and takes the one send.
//!
//! **Built with its `declaration` feature alone** the crate is
//! [`declaration`] and [`MAX_WAIT`], which its `wait_seconds` is held to.

#[cfg(feature = "default")]
pub mod client;
#[cfg(feature = "declaration")]
pub mod declaration;
#[cfg(feature = "default")]
pub mod properties;
#[cfg(feature = "default")]
pub mod session;

#[cfg(feature = "default")]
use std::net::TcpListener;
#[cfg(feature = "default")]
use std::sync::Arc;
#[cfg(feature = "default")]
use std::time::Duration;

#[cfg(feature = "default")]
pub use client::{Client, Locked};
#[cfg(feature = "default")]
use http::endpoint::Connections;
#[cfg(feature = "default")]
use net::{Endpoint, ceiling};
#[cfg(feature = "default")]
pub use session::{Event, Session};
#[cfg(feature = "default")]
use transport::error::{Result, protocol_error};
#[cfg(feature = "default")]
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
#[cfg(feature = "default")]
use transport::{Acknowledgement, Arrived, Configured, Directions, Headers, Transport, Verdict};
#[cfg(feature = "default")]
use transport::{ArrivalIdentity, admit::Admit, listening::Listening, socket};
#[cfg(feature = "default")]
use xcore::settings::{Read, Settings};

/// The largest message a Standard namespace carries: 256 KiB.
#[cfg(feature = "default")]
#[must_use]
pub const fn ceiling() -> usize {
    256 * 1024
}

/// The most seconds one peek-lock waits for a message: what the service
/// allows a `timeout` to be, and what the declaration's `wait_seconds` is
/// held to, so built with it.
#[cfg(feature = "declaration")]
pub const MAX_WAIT: u8 = 230;

/// The most messages one receive hands back.
#[cfg(feature = "default")]
pub const MAX_MESSAGES: usize = 10;

/// What the loopback pair agrees on: one queue and one policy, the
/// requests unsigned as the pair is handed no identity.
#[cfg(feature = "default")]
const LOOPBACK_QUEUE: &str = "orders";
#[cfg(feature = "default")]
const LOOPBACK_POLICY: &str = "RootManageSharedAccessKey";

#[cfg(feature = "default")]
#[derive(Clone)]
pub struct ServiceBusTransport {
    endpoint: String,
    queue: String,
    policy: String,
    wait: u8,
    timeout: Option<Duration>,
    /// The connections kept to the service, shared by every client this
    /// makes.
    connections: Connections,
    /// The identity a Location presents, the key of the shared access
    /// policy `policy` names, which its presenter makes a Shared Access
    /// Signature with, read at each request (ADR-0019, amendment
    /// 2026-10-29; ADR-0015, amendment 2026-11-25); unsigned where it
    /// names none.
    presenting: Option<transport::Presenting>,
    /// What the far end admits a request by; every request where it is
    /// handed none.
    admit: Option<Arc<dyn Admit>>,
}

#[cfg(feature = "default")]
impl ServiceBusTransport {
    /// Speak to the namespace at `endpoint` — `https://<ns>.servicebus.
    /// windows.net` in the cloud, `http://host:port` for a stand-in —
    /// about `queue`.
    #[must_use]
    pub fn new(endpoint: impl Into<String>, queue: &str) -> Self {
        Self {
            endpoint: endpoint.into(),
            queue: queue.to_string(),
            policy: String::new(),
            wait: 0,
            timeout: None,
            connections: Connections::new(),
            presenting: None,
            admit: None,
        }
    }

    /// Sign as this shared access policy, its key the identity's.
    #[must_use]
    pub fn with_policy(mut self, policy: &str) -> Self {
        self.policy = policy.to_string();
        self
    }

    /// Admit each request the far end takes by `admit`, the mechanism's
    /// module behind the gates where the build links it.
    #[must_use]
    pub fn admitting(mut self, admit: Arc<dyn Admit>) -> Self {
        self.admit = Some(admit);
        self
    }

    /// Long-poll: wait up to `seconds` — [`MAX_WAIT`] at most — for a
    /// message where the queue is empty, rather than answering at once.
    #[must_use]
    pub const fn waiting(mut self, seconds: u8) -> Self {
        self.wait = if seconds > MAX_WAIT {
            MAX_WAIT
        } else {
            seconds
        };
        self
    }

    /// The client this transport speaks through, each request signed by
    /// the identity the Location presents; unsigned where it names none.
    ///
    /// # Errors
    /// Where the endpoint is not an HTTP URL.
    pub fn client(&self) -> Result<Client> {
        let client = Client::new(&self.endpoint, &self.policy, self.presenting.clone())?;
        let client = client.sharing(self.connections.clone());
        Ok(match self.timeout {
            Some(timeout) => client.timing_out_after(timeout),
            None => client,
        })
    }

    /// A far end that admits by what this transport is handed, for a test
    /// or the System Tests to run on loopback.
    #[must_use]
    pub fn session(&self) -> Session {
        let session = Session::new(self.admit.clone());
        match self.timeout {
            Some(timeout) => session.timing_out_after(timeout),
            None => session,
        }
    }

    /// The queue a target names, or this transport's own where it names
    /// none (`transport::destination::named`).
    fn resolve<'a>(&'a self, target: &'a str) -> &'a str {
        transport::destination::named(target).unwrap_or(&self.queue)
    }
}

#[cfg(feature = "default")]
impl Transport for ServiceBusTransport {
    fn name(&self) -> &'static str {
        "azure-service-bus"
    }

    fn directions(&self) -> Directions {
        Directions::BOTH
    }

    fn arrivals(&self) -> transport::Arrivals {
        transport::Arrivals::Unordered(
            "a message received stays peek-locked from the next receive until it is told",
        )
    }

    fn waiting(&self) -> transport::Waiting {
        if self.wait > 0 {
            transport::Waiting::Waits("a long poll waits up to wait_seconds for a message")
        } else {
            transport::Waiting::Polled("a receive with no wait_seconds returns at once")
        }
    }

    /// Up to [`MAX_MESSAGES`] messages, peek-locked one at a time, each
    /// whole and left locked: the receive completes nothing, and never
    /// receives and deletes. Its acknowledgement completes the message on
    /// [`Verdict::Accepted`], and on [`Verdict::Refused`] too: dead-lettering
    /// is a settlement of the AMQP protocol and the SDKs, and the REST API
    /// these four calls are has none, so a refused message is completed and
    /// not received again — the runtime audited the refusal and keeps the
    /// Stream. On [`Verdict::Failed`] it unlocks the message, so the next
    /// peek-lock is handed it again.
    fn receive_up_to(&self, most: usize) -> Result<Vec<Arrived>> {
        let client = Arc::new(self.client()?);
        let queue_url = client.resource(&self.queue);
        let mut arrived = Vec::new();
        while arrived.len() < MAX_MESSAGES.min(most) {
            let Some(locked) = client.peek_lock(&self.queue, self.wait)? else {
                break;
            };
            let origin = format!("{queue_url}#{}", locked.id);
            let (client, queue) = (Arc::clone(&client), self.queue.clone());
            let (id, lock) = (locked.id, locked.lock_token);
            let acknowledgement = Acknowledgement::deferred(move |verdict| match verdict {
                Verdict::Accepted | Verdict::Refused(_) => client.complete(&queue, &id, &lock),
                Verdict::Failed => client.abandon(&queue, &id, &lock),
            });
            arrived.push(
                Arrived::whole(origin, locked.body, acknowledgement)
                    .detected()
                    .with_headers(Headers::of("http").text(locked.headers)),
            );
        }
        Ok(arrived)
    }

    fn sending(&self) -> transport::Sending {
        transport::Sending::Gathered("one Service Bus message carries the whole body")
    }

    /// The key is the message's `MessageId`, in its `BrokerProperties`: a
    /// queue with duplicate detection on drops a message whose id it has
    /// seen within its detection window.
    fn send_from(&self, target: &str, outgoing: transport::Outgoing<'_>) -> Result<()> {
        let bytes: &[u8] = &outgoing.gather()?;
        self.send_under(target, bytes, outgoing.key())
    }
}

#[cfg(feature = "default")]
impl ServiceBusTransport {
    /// The one send: one message to the queue the target names.
    fn send_under(&self, target: &str, bytes: &[u8], key: Option<&str>) -> Result<()> {
        ceiling::within(bytes.len(), ceiling(), "one Service Bus message carries")?;
        self.client()?.send(self.resolve(target), bytes, key)
    }
}

#[cfg(feature = "default")]
impl Configured for ServiceBusTransport {
    const SETTINGS: &'static Settings = declaration::SETTINGS;
    const SCHEMES: &'static [&'static str] = declaration::SCHEMES;

    /// Service Bus takes a request's token in `Authorization`.
    const FRAMES: &'static [transport::Frame] = azure::signing::FRAMES;

    /// The Location's own secret is the policy's key, signing by Shared
    /// Access Signature.
    const OWN: &'static [transport::Form] = azure::signing::SAS;

    /// The queue setting: the address names only the namespace.
    fn own_target(_address: &str) -> &str {
        transport::destination::OWN
    }

    fn timeout_kept(&mut self) -> Option<&mut dyn transport::configured::TimeoutKept> {
        Some(&mut self.timeout)
    }

    fn configured(address: &str, settings: &Read) -> Result<Self> {
        // The policy's key is the Location's secret (`presenting`).
        let mut transport = Self::new(address, settings.text("queue"));
        if let Some(seconds) = settings.optional_integer("wait_seconds") {
            // The declaration holds it to MAX_WAIT; waiting caps it again.
            transport = transport.waiting(u8::try_from(seconds).unwrap_or(MAX_WAIT));
        }
        if let Some(policy) = settings.optional_text(azure::key_name::KEY_NAME) {
            transport.policy = policy.to_string();
        }
        Ok(transport)
    }

    /// The identity the Location presents, the key of the policy
    /// `key_name` names, read at each request: its sends, and its
    /// receive's peek-locks, completes and unlocks. A Location naming a secret and no
    /// `key_name` is refused (`azure::key_name::signing_as`).
    fn presenting(mut self, presenting: transport::Presenting) -> Result<Self> {
        self.presenting = Some(azure::key_name::signing_as(&self.policy, presenting)?);
        Ok(self)
    }

    /// The connections its clients share, an HTTP/2 one's frames in a span
    /// counted on `clock`, its node's (ADR-0068, amendment 2026-11-16).
    fn timed_by(mut self, clock: &std::sync::Arc<dyn xcore::Clock>) -> Self {
        self.connections = self.connections.timed_by(clock);
        self
    }
}

#[cfg(feature = "default")]
impl ServiceBusTransport {
    /// Both ends on this machine: an ephemeral local port, one policy, no
    /// identity and nothing to admit by, the loopback timeout.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("http://127.0.0.1:0", LOOPBACK_QUEUE)
            .with_policy(LOOPBACK_POLICY)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

#[cfg(feature = "default")]
impl Loopback for ServiceBusTransport {
    fn arrival_identity(&self) -> ArrivalIdentity {
        ArrivalIdentity::Unnamed("the queue delivers it: its properties say who sent it")
    }

    fn ceiling(&self) -> Option<usize> {
        Some(ceiling())
    }

    fn far_end(&self) -> Result<Box<dyn FarEnd>> {
        let mut session = self.session();
        Ok(Box::new(Listening::new(
            move |listener: &TcpListener| match session.serve_one(listener)? {
                Event::Sent(arrived) => Ok(arrived),
                Event::Refused(code) => Err(protocol_error(format!("the session refused: {code}"))),
                other => Err(protocol_error(format!("not a send: {other:?}"))),
            },
            socket::bind_tcp(&Endpoint::parse(&self.endpoint)?.address())?,
        )))
    }

    /// Send the payload as one message, from a fresh near end signing as
    /// this transport does, at the namespace on `address`.
    fn send_to(&self, address: &str, payload: &[u8]) -> Result<()> {
        let near = Self {
            endpoint: format!("http://{address}"),
            ..self.clone()
        };
        near.send("", payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use azure::signing::SAS;
    use std::assert_matches;
    use std::thread::JoinHandle;
    use transport::Taken;
    use transport::secured::Kept;
    use xcore::settings::Applies;

    fn node(endpoint: &str) -> ServiceBusTransport {
        ServiceBusTransport::new(endpoint, "orders")
            .with_policy("policy")
            .waiting(1)
            .timing_out_after(Duration::from_secs(2))
    }

    /// The policy's key `key`, presented by the capability's stand-in:
    /// what signs is its mechanism's module's (ADR-0068).
    fn presenting(key: &str) -> transport::Presenting {
        let kept = Arc::new(Kept::default());
        kept.set("partner-x.bus", xcore::SecretKind::Password, key);
        kept.presenting_in("partner-x.bus", SAS)
    }

    /// The far end's stand-in, admitting what is signed with `key`.
    fn admitting(key: &str) -> Arc<dyn Admit> {
        http::fixture::admitting(SAS[0], "policy", key)
    }

    #[test]
    fn a_send_location_sends_to_its_queue_and_a_target_naming_another_wins() {
        use xcore::settings::Given;
        let location = "azure-service-bus://trade.servicebus.windows.net";
        let given = [("queue".to_string(), Given::Text("orders".to_string()))];
        let sent = ServiceBusTransport::open(location, Applies::Send, &given).expect("built");
        assert_eq!(
            sent.resolve(ServiceBusTransport::own_target(location)),
            "orders"
        );
        assert_eq!(sent.resolve("invoices"), "invoices");
    }

    #[test]
    fn service_bus_declares_its_settings_and_reads_through_them() {
        use xcore::settings::Given;
        assert_eq!(
            ServiceBusTransport::SETTINGS.problems(),
            Vec::<String>::new()
        );
        let namespace = "https://trade.servicebus.windows.net";
        let given = [
            ("queue".to_string(), Given::Text("orders".to_string())),
            ("wait_seconds".to_string(), Given::Integer(60)),
            ("timeout".to_string(), Given::Text("90s".to_string())),
        ];
        let received =
            ServiceBusTransport::open(namespace, Applies::Receive, &given).expect("built");
        assert_eq!(
            (received.endpoint.as_str(), received.queue.as_str()),
            (namespace, "orders")
        );
        assert_eq!(received.wait, 60);
        assert_eq!(received.timeout, Some(Duration::from_secs(90)));
        assert!(
            received.presenting.is_none(),
            "the key is the Location's secret"
        );
        let Err(refused) = ServiceBusTransport::open(namespace, Applies::Send, &given[1..]) else {
            panic!("the queue is required, and a Send Location does not long-poll");
        };
        assert!(refused.message.contains("\"queue\""), "{refused}");
        assert!(refused.message.contains("\"wait_seconds\""), "{refused}");
    }

    fn serve(
        mut session: Session,
        listener: TcpListener,
        requests: usize,
    ) -> JoinHandle<(Session, Vec<Event>)> {
        std::thread::spawn(move || {
            let events = (0..requests)
                .map(|_| session.serve_one(&listener).expect("served"))
                .collect();
            (session, events)
        })
    }

    #[test]
    fn an_accepted_or_refused_message_is_completed_and_a_failed_one_is_received_again() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let near = node(&format!("http://{address}"))
            .admitting(admitting("secret"))
            .presenting(presenting("secret"))
            .expect("presents");
        // Three sends; three peek-locks and the one that finds nothing left
        // unlocked; a complete, an unlock and a complete; a peek-lock, the
        // empty one, a complete.
        let far_end = serve(near.session(), listener, 13);
        near.send("", b"UNA:+.? '").expect("its own queue");
        near.send("orders", &[0, 0xff, b'\r', b'\n'])
            .expect("a queue name");
        near.send("", b"C3").expect("its own queue");
        let mut arrived = near.receive().expect("received");
        assert_eq!(arrived.len(), 3);
        assert!(arrived.iter().all(Arrived::defers));
        let third = arrived.pop().expect("third");
        let third_origin = third.origin_uri.clone();
        let second = arrived.pop().expect("second");
        let first = arrived.pop().expect("first").taken().expect("completed");
        assert_eq!(first.bytes, b"UNA:+.? '");
        let queue_url = format!("http://{address}/orders");
        assert!(first.origin_uri.starts_with(&format!("{queue_url}#")));
        let failed_origin = second.origin_uri.clone();
        second.failed().expect("unlocked");
        third
            .refused(transport::Refusal::Unacceptable)
            .expect("completed");
        let again = near.receive().expect("received again");
        assert_eq!(again.len(), 1, "the failed one, and only it");
        let again = again.into_iter().next().expect("one").taken().expect("ok");
        assert_eq!(
            (again.origin_uri, again.bytes),
            (failed_origin.clone(), vec![0, 0xff, b'\r', b'\n'])
        );
        let (session, events) = far_end.join().expect("thread");
        assert!(session.messages().is_empty(), "all completed once answered");
        assert_eq!(
            events[0],
            Event::Sent(Taken::new(first.origin_uri.clone(), b"UNA:+.? '".to_vec()))
        );
        assert_matches!(
            &events[3],
            Event::Locked {
                id: Some(_),
                wait: 1,
                ..
            }
        );
        assert_matches!(&events[6], Event::Locked { id: None, .. });
        assert_eq!(events[7], Event::Completed(first.origin_uri));
        assert_eq!(events[8], Event::Abandoned(failed_origin.clone()));
        assert_eq!(events[9], Event::Completed(third_origin));
        assert_eq!(events[12], Event::Completed(failed_origin));
    }

    #[test]
    fn a_wrong_key_is_refused_with_service_buss_own_status_and_the_reason() {
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        let session = node("http://x").admitting(admitting("secret")).session();
        let far_end = serve(session, listener, 1);
        let failure = node(&format!("http://{address}"))
            .presenting(presenting("d3Jvbmc="))
            .expect("presents")
            .send("", b"x")
            .expect_err("refused");
        assert!(failure.message.contains("401"), "{failure}");
        assert!(!failure.retryable);
        let (_, events) = far_end.join().expect("thread");
        assert_matches!(&events[..], [Event::Refused(why)] if why.contains("policy's secret"));
    }

    #[test]
    fn a_location_sends_and_receives_with_the_key_of_the_policy_it_names_from_its_secret() {
        use xcore::settings::Given;
        let drawn = Kept::drawn();
        let (listener, address) = socket::bind_tcp("127.0.0.1:0").expect("bind");
        // A send; a peek-lock, the empty one after it; a complete.
        let session = node("http://x").admitting(admitting(&drawn)).session();
        let far_end = serve(session, listener, 4);
        let text = |name: &str, value: &str| (name.to_string(), Given::Text(value.to_string()));
        let endpoint = format!("http://{address}");
        let kept = Arc::new(Kept::default());
        let unnamed = [text("queue", "orders")];
        let refused = ServiceBusTransport::open(&endpoint, Applies::Send, &unnamed)
            .expect("built")
            .presenting(kept.presenting_in("partner-x.bus", SAS))
            .err()
            .expect("a secret with no policy is refused");
        assert!(
            !refused.retryable && refused.message.contains("\"key_name\""),
            "{refused}"
        );
        let given = [text("queue", "orders"), text("key_name", "policy")];
        let near = ServiceBusTransport::open(&endpoint, Applies::Receive, &given)
            .expect("built")
            .timing_out_after(Duration::from_secs(2))
            .presenting(kept.presenting_in("partner-x.bus", SAS))
            .expect("Service Bus presents the policy's key");
        let unset = near.send("", b"x").expect_err("not set yet");
        assert!(
            unset.retryable && unset.message.contains("is not set"),
            "{unset}"
        );
        kept.set("partner-x.bus", xcore::SecretKind::Password, &drawn);
        near.send("", b"signed").expect("signed with the secret");
        let mut arrived = near.receive().expect("peek-locked with the secret");
        let taken = arrived.remove(0).taken().expect("ok");
        assert_eq!(taken.bytes, b"signed");
        let (session, events) = far_end.join().expect("thread");
        assert!(session.messages().is_empty(), "completed with the secret");
        assert_eq!(events[3], Event::Completed(taken.origin_uri));
    }

    #[test]
    fn a_queue_is_not_claimed_and_an_unreachable_endpoint_is_retryable() {
        let near = node("http://127.0.0.1:1");
        assert!(near.claims().is_none());
        assert_eq!(near.name(), "azure-service-bus");
        assert!(near.directions().receives() && near.directions().sends());
        assert!(near.receive().expect_err("nothing listening").retryable);
        assert!(
            !node("ns.local")
                .send("", b"x")
                .expect_err("no scheme")
                .retryable
        );
        assert_eq!(node("http://x").waiting(255).wait, MAX_WAIT);
    }

    #[test]
    fn what_is_over_the_ceiling_is_refused_before_the_wire_with_the_reason() {
        let near = node("http://127.0.0.1:1");
        let over = vec![b'x'; ceiling() + 1];
        let failure = near.send("", &over).expect_err("over the ceiling");
        assert!(!failure.retryable);
        assert!(failure.message.contains("262144"), "{failure}");
    }

    #[test]
    fn a_message_rounds_through_the_loopback_session() {
        let loopback = ServiceBusTransport::loopback();
        let arrived = loopback.round(b"UNA:+.? '").expect("round");
        assert_eq!(arrived.bytes, b"UNA:+.? '");
        assert!(
            arrived.origin_uri.starts_with("http://127.0.0.1:"),
            "{}",
            arrived.origin_uri
        );
        assert!(
            arrived.origin_uri.contains("/orders#"),
            "{}",
            arrived.origin_uri
        );
        assert_eq!(loopback.name(), "azure-service-bus");
        assert_eq!(loopback.ceiling(), Some(ceiling()));
        assert!(loopback.refuses(&[0xff]).is_none());
    }

    /// The System Tests' edge payloads, written here so the crate does not
    /// depend on them, and one at the brim.
    fn edge_payloads() -> Vec<(&'static str, Vec<u8>)> {
        vec![
            ("empty", Vec::new()),
            ("one byte", vec![0x2a]),
            ("every byte", (0..=255).collect()),
            ("nul run", vec![0; 512]),
            ("high bytes", vec![0xff; 512]),
            ("crlf storm", b"\r\n".repeat(400)),
            ("the brim", vec![b'x'; ceiling()]),
        ]
    }

    #[test]
    fn the_loopback_returns_the_edge_payloads_whole_and_refuses_over_the_brim() {
        let loopback = ServiceBusTransport::loopback();
        for (name, payload) in edge_payloads() {
            assert!(loopback.refuses(&payload).is_none(), "{name}");
            let arrived = loopback.round(&payload).expect(name);
            assert_eq!(arrived.bytes, payload, "{name}");
        }
        let over = vec![b'x'; ceiling() + 1];
        let failure = loopback.round(&over).expect_err("over the brim");
        assert!(failure.message.starts_with("send failed:"), "{failure}");
        assert!(failure.message.contains("262144"), "{failure}");
    }
}
