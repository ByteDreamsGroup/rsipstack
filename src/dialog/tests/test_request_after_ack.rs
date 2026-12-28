//! A peer may send its next request right behind the ACK for the 2xx. Both
//! arrive in order, but the application drives the initial INVITE and each
//! later request from its own task, and may poll the later one first. Such a
//! request belongs to the confirmed dialog.
use super::test_dialog_states::create_invite_request;
use crate::dialog::{
    dialog::{Dialog, DialogState, DialogStateReceiver},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
};
use crate::sip::{Header, HeadersExt, Method, Request, Response, SipMessage, StatusCode};
use crate::transaction::{
    endpoint::{EndpointInnerRef, EndpointOption},
    transaction::Transaction,
    TransactionReceiver,
};
use crate::transport::{channel::ChannelConnection, SipAddr, SipConnection, TransportEvent};
use crate::EndpointBuilder;
use futures::FutureExt;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

/// A server endpoint whose peer controls the arrival order of every message
/// and whose test controls the order in which the handlers run.
pub(super) struct Uas {
    pub(super) endpoint: EndpointInnerRef,
    pub(super) layer: DialogLayer,
    incoming: TransactionReceiver,
    pub(super) conn: SipConnection,
    wire: UnboundedReceiver<TransportEvent>,
}

impl Uas {
    pub(super) async fn new() -> Self {
        Self::with_option(Default::default()).await
    }

    pub(super) async fn with_option(option: EndpointOption) -> Self {
        let endpoint = EndpointBuilder::new().with_option(option).build();
        let incoming = endpoint.incoming_transactions().unwrap();
        let (_, from_peer) = unbounded_channel();
        let (outgoing, wire) = unbounded_channel();
        let addr: SipAddr = "127.0.0.1:5060"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let conn: SipConnection =
            ChannelConnection::create_connection(from_peer, outgoing, addr, None)
                .await
                .unwrap()
                .into();
        endpoint.inner.transport_layer.add_transport(conn.clone());
        Self {
            layer: DialogLayer::new(endpoint.inner.clone()),
            endpoint: endpoint.inner,
            incoming,
            conn,
            wire,
        }
    }

    /// Deliver one request as the transport layer does, in arrival order.
    pub(super) async fn deliver(&self, method: Method, cseq: u32, branch: &str, tag: Option<&str>) {
        let mut request: Request = create_invite_request("alice", "bob", "after-ack");
        request.uri = "sip:bob@127.0.0.1:5060".try_into().unwrap();
        for header in [
            Header::Via(format!("SIP/2.0/TLS 127.0.0.1:5060;branch=z9hG4bK-{branch}").into()),
            Header::CSeq(format!("{cseq} {method}").into()),
            Header::Contact("<sip:alice@127.0.0.1:5060>".into()),
            Header::To(match tag {
                Some(tag) => format!("<sip:bob@example.com>;tag={tag}").into(),
                None => "<sip:bob@example.com>".into(),
            }),
        ] {
            request.headers.unique_push(header);
        }
        request.method = method;
        self.endpoint
            .on_received_message(request.into(), self.conn.clone(), self.conn.get_addr())
            .await
            .unwrap();
    }

    pub(super) fn next_transaction(&mut self) -> Transaction {
        self.incoming.try_recv().expect("a new server transaction")
    }

    /// Deliver the initial INVITE and create its dialog.
    pub(super) async fn invite(&mut self) -> (InviteDialog, Transaction, DialogStateReceiver) {
        self.deliver(Method::Invite, 1, "invite", None).await;
        let tx = self.next_transaction();
        let (sender, states) = unbounded_channel();
        let dialog = self
            .layer
            .get_or_create_server_invite(&tx, sender, None, None)
            .unwrap();
        (dialog, tx, states)
    }

    /// Deliver the ACK for the 200 and, right behind it, a second request.
    async fn ack_and_request(&mut self, method: Method) -> (Dialog, Transaction) {
        let tag = self.next_accepted_tag();
        self.deliver(Method::Ack, 1, "ack", Some(&tag)).await;
        self.deliver(method, 2, "second", Some(&tag)).await;
        let tx = self.next_transaction();
        (self.layer.match_dialog(&tx).expect("the INVITE dialog"), tx)
    }

    /// The To tag that the 200 to the initial INVITE gave the dialog.
    pub(super) fn next_accepted_tag(&mut self) -> String {
        let ok = self.next_final().expect("the 200 to the INVITE");
        ok.to_header().unwrap().tag().unwrap().unwrap().to_string()
    }

    pub(super) fn next_final(&mut self) -> Option<Response> {
        while let Ok(event) = self.wire.try_recv() {
            if let TransportEvent::Incoming(SipMessage::Response(response), _, _) = event {
                if response.status_code.code() >= 200 {
                    return Some(response);
                }
            }
        }
        None
    }

    pub(super) fn next_request(&mut self, method: Method) -> Request {
        while let Ok(event) = self.wire.try_recv() {
            if let TransportEvent::Incoming(SipMessage::Request(request), _, _) = event {
                if request.method == method {
                    return request;
                }
            }
        }
        panic!("no outgoing {method}");
    }
}

/// Every state notified so far, without waiting.
fn drain(states: &mut DialogStateReceiver) -> Vec<DialogState> {
    std::iter::from_fn(|| states.try_recv().ok()).collect()
}

#[tokio::test]
async fn request_behind_the_ack_meets_the_confirmed_dialog() {
    for method in [Method::Invite, Method::Refer] {
        let mut uas = Uas::new().await;
        let (dialog, mut first, mut states) = uas.invite().await;
        let mut handler = dialog.clone();
        let mut answering = Box::pin(handler.handle(&mut first));
        assert!(answering.as_mut().now_or_never().is_none());
        dialog.accept(None, Some(b"answer".to_vec())).unwrap();
        assert!(answering.as_mut().now_or_never().is_none());
        let (mut later, mut second) = uas.ack_and_request(method.clone()).await;

        // The later request's task runs before the one that takes the ACK.
        let mut serving = Box::pin(later.handle(&mut second));
        assert!(serving.as_mut().now_or_never().is_none());
        let refused = uas.next_final().map(|response| response.status_code);
        assert_eq!(refused, None, "{method}");
        // Confirmed is out, so only the peer's own INVITE holds back ours.
        let ours = dialog.prepare_reinvite(None, None);
        assert_eq!(ours.is_err(), method == Method::Invite, "{method}");
        drop(ours);
        assert!(matches!(answering.as_mut().now_or_never(), Some(Ok(()))));
        assert!(serving.as_mut().now_or_never().is_none());

        let events = drain(&mut states);
        let [.., DialogState::Confirmed(_, answer), DialogState::Updated(_, request, handle) | DialogState::Refer(_, request, handle)] =
            events.as_slice()
        else {
            panic!("{method}: the ACK confirms the dialog before the request: {events:?}");
        };
        assert_eq!(answer.cseq_header().unwrap().seq().unwrap(), 1);
        assert_eq!(request.method, method);
        assert!(dialog.state().is_confirmed());
        handle.reply(StatusCode::OK).await.unwrap();
        let _ = serving.as_mut().now_or_never();
        let response = uas.next_final().expect("the application's answer");
        assert_eq!(response.status_code, StatusCode::OK, "{method}");
        assert_eq!(response.cseq_header().unwrap().seq().unwrap(), 2);
    }
}

/// An application that receives on the INVITE's transaction itself runs no
/// handler that takes the ACK. The ACK has still arrived.
#[tokio::test]
async fn request_behind_the_ack_is_served_without_a_handler() {
    let mut uas = Uas::new().await;
    let (dialog, mut first, _states) = uas.invite().await;
    dialog.accept(None, Some(b"answer".to_vec())).unwrap();
    assert!(first.receive().now_or_never().is_none());
    let (mut later, mut second) = uas.ack_and_request(Method::Invite).await;
    assert!(later.handle(&mut second).now_or_never().is_none());
    assert!(dialog.state().is_confirmed());
    assert!(uas.next_final().is_none());
}

/// The initial ACK is lost. The application answers a re-INVITE on its own
/// transaction, and the ACK for that 200 does not confirm the dialog.
#[tokio::test]
async fn the_ack_of_a_reinvite_does_not_confirm_the_dialog() {
    let mut uas = Uas::new().await;
    let (dialog, mut first, _states) = uas.invite().await;
    let mut handler = dialog.clone();
    let mut answering = Box::pin(handler.handle(&mut first));
    assert!(answering.as_mut().now_or_never().is_none());
    dialog.accept(None, Some(b"answer".to_vec())).unwrap();
    assert!(answering.as_mut().now_or_never().is_none());
    let tag = uas.next_accepted_tag();
    uas.deliver(Method::Invite, 2, "second", Some(&tag)).await;
    let mut second = uas.next_transaction();
    second.reply(StatusCode::OK).await.unwrap();
    let route = (dialog.id(), 2);
    assert!(uas.endpoint.waiting_ack_cseq.contains_key(&route));
    uas.deliver(Method::Ack, 2, "second-ack", Some(&tag)).await;
    uas.deliver(Method::Invite, 3, "third", Some(&tag)).await;
    assert_eq!(uas.next_final().unwrap().status_code, StatusCode::OK);
    let mut third = uas.next_transaction();
    let mut later = dialog.clone();
    // The INVITE carried the offer, so nothing is owed (RFC 5407 §3.1.4).
    assert!(later.handle(&mut third).now_or_never().is_none());
    assert!(uas.next_final().is_none());
    assert!(dialog.state().waiting_ack());
}
