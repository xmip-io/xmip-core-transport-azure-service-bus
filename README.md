# xmip-core-transport-azure-service-bus

Azure Service Bus queues over their Representational State Transfer (REST) interface: one message is one Stream, its `MessageId` beside it. A Receive Location peek-locks messages and completes each once the runtime has accepted it; a Send Location sends a Stream as one message. A technology of [xmip-core-transport](https://github.com/xmip-io/xmip-core-transport).

A Location's address is the namespace's URL behind the scheme, `azure-service-bus://https://<namespace>.servicebus.windows.net`, and its `queue` setting names the queue it receives from and sends to. A Send Location sends to the empty target (`Configured::own_target`, `transport::destination::OWN`), which `transport::destination::named` reads as that queue; a target naming another queue wins (ADR-0064, amendment 2026-11-10).

A message is bytes, gathered whole, 256 KiB at most (`ceiling`, the Standard tier's). A receive takes up to ten (`MAX_MESSAGES`), each peek-locked by `POST …/messages/head`, long-polling an empty queue for up to `wait_seconds`; its headers, `BrokerProperties` among them, travel beside it. A send is one `POST …/messages`.

The namespace each request goes to, signed for the queue's URL and its answer judged (`azure::namespace::Namespace`), comes from [xmip-core-transport-azure](https://github.com/xmip-io/xmip-core-transport-azure), shared by every Azure technology (ADR-0044, amendment 2026-09-24). HTTP and the kept connections (`http::endpoint::Connections`, HTTP/1.1) are [xmip-core-transport-http](https://github.com/xmip-io/xmip-core-transport-http)'s.

## Acknowledgement

A receive peek-locks each message and completes none; it never receives and deletes. Every message it hands on is whole and stays locked until the runtime gives its verdict after the whole receive cycle (runtime-model section 5):

- **Accepted** completes it (`DELETE …/messages/<id>/<lock>`).
- **Refused** completes it too. Dead-lettering is a settlement of the Advanced Message Queuing Protocol (AMQP) and of Azure's software development kits, and the REST interface has no dead-letter call, so a refused message is not received again; the runtime has audited the refusal and keeps the Stream from Message creation on (ADR-0013).
- **Failed** unlocks it (`PUT …/messages/<id>/<lock>`), so the next peek-lock is handed it again rather than after its lock lapses.

A crash before the verdict leaves the message to its lock's lapse: at least once, never a loss.

## The deduplication key

A keyed send (`Outgoing::key`) carries the Journey's identifier as the message's `MessageId`, in its `BrokerProperties` header, the same on every attempt on one Journey. A queue with duplicate detection on drops a message whose `MessageId` it has seen within its detection window; one without keeps both. An unkeyed send names no `MessageId`, and the namespace gives the message one of its own.

## Security

- **The wire.** On receive and on send, Xmip's Transport Layer Security (TLS) ([xmip-core-library-tls](https://github.com/xmip-io/xmip-core-library-tls), through the http technology's `tls` feature, which the service links) where the namespace's URL is `https://`; an `http://` URL, a stand-in's, is in the clear.
- **What it presents.** A Shared Access Signature in the `Authorization` header of every request, sends and a receive's peek-locks, completes and unlocks alike (`Configured::FRAMES`). It is made from the Location's own `secret`, the key of the shared access policy `key_name` names (`Configured::OWN`), or from its Party's identity (ADR-0019 clause 3).
  - [xmip-core-authenticate-azure-sas](https://github.com/xmip-io/xmip-core-authenticate-azure-sas), handed in by the build, makes the token through `http::signed`, naming the queue's URL; the crate holds no mechanism of its own (ADR-0068).
  - Each request reads the key again, so a changed key needs no restart (ADR-0019, amendment 2026-10-29; ADR-0015, amendment 2026-11-25).
  - A secret without a `key_name` refuses the Location as its node starts.
  - The test far end (`Session`) admits through the module's inward side it is handed (`ServiceBusTransport::admitting`), and takes every request where handed none, as the loopback pair is.
- **Not spoken yet.** Nothing open problem 278 lists for it.

## The declaration

`src/declaration.rs` declares the settings and the scheme `azure-service-bus`, which `Configured` reads; the crate builds with its `declaration` feature alone, as the capability's guide says: [The declaration](https://github.com/xmip-io/xmip-core-transport/blob/main/doc/adding-a-transport.md#the-declaration). `key_name` is the Azure crate's (`azure::key_name`), taken through that crate's `declaration` feature, and `wait_seconds` is held to the crate's `MAX_WAIT`, 230, built with the declaration.

| setting | side | default | what it sets |
| --- | --- | --- | --- |
| `key_name` | both | optional | the shared access policy a signature is made under |
| `queue` | both | required | the queue received from, and sent to by default |
| `wait_seconds` | receive | optional | seconds a receive long-polls an empty queue, 0 to 230 |
| `timeout` | both | optional | how long a silent namespace is waited on |

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
