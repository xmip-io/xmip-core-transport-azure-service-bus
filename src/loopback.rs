//! The transport as its own far end (ADR-0051): the session stands at the
//! endpoint's authority as the namespace and takes the one send.

use std::net::TcpListener;

use net::Endpoint;
use transport::error::{Result, protocol_error};
use transport::listening::Listening;
use transport::loopback::{FarEnd, LOOPBACK_TIMEOUT, Loopback};
use transport::{ArrivalIdentity, Configured, Transport, socket};

use crate::{Event, ServiceBusTransport, ceiling};

/// What the loopback pair agrees on: one queue, under the policy a
/// namespace is made with (`azure::key_name::ROOT_POLICY`), the requests
/// unsigned as the pair is handed no identity.
const LOOPBACK_QUEUE: &str = "orders";

impl ServiceBusTransport {
    /// Both ends on this machine: an ephemeral local port, one policy, no
    /// identity and nothing to admit by, the loopback timeout.
    #[must_use]
    pub fn loopback() -> Self {
        Self::new("http://127.0.0.1:0", LOOPBACK_QUEUE)
            .with_policy(azure::key_name::ROOT_POLICY)
            .timing_out_after(LOOPBACK_TIMEOUT)
    }
}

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
