//! RFC 3261 §13.2.2.4: a 2xx to the INVITE with a new To tag establishes its
//! own dialog. The UAC keeps a single session (the first 2xx's): the
//! transaction ACKs the forked 2xx with its own tag and remote target, and
//! the dialog layer ends the extra branch with a BYE built from that
//! response's Contact. No dialog is registered for the branch and the
//! confirmed dialog's state is untouched.

use crate::dialog::dialog_layer::DialogLayer;
use crate::dialog::invitation::InviteOption;
use crate::dialog::DialogId;
use crate::sip::prelude::HeadersExt;
use crate::sip::{Method, Request, SipMessage, Uri};
use crate::transport::udp::UdpConnection;
use crate::transport::TransportLayer;
use crate::EndpointBuilder;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

/// Receive the next request of `method` at `peer`.
async fn next_request(
    peer: &UdpSocket,
    method: Method,
    what: &str,
) -> (Request, std::net::SocketAddr) {
    let mut buf = vec![0u8; 4096];
    loop {
        let (len, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("timeout waiting for the {what}"))
            .expect("peer socket error");
        let Ok(SipMessage::Request(req)) = SipMessage::try_from(&buf[..len]) else {
            continue;
        };
        if req.method == method {
            return (req, from);
        }
    }
}

/// Answer a request the way the peer UA would (top Via honored).
async fn reply_ok(
    peer: &UdpSocket,
    req: &Request,
    from: std::net::SocketAddr,
) -> crate::Result<()> {
    let ok = format!(
        "SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {}\r\nContent-Length: 0\r\n\r\n",
        req.via_header()?.value(),
        req.from_header()?.value(),
        req.to_header()?.value(),
        req.call_id_header()?.value(),
        req.cseq_header()?.value(),
    );
    peer.send_to(ok.as_bytes(), from).await?;
    Ok(())
}

/// RFC 3261 §13.2.2.4: a forked 2xx (To tag `tag-b`) is ACKed with its own
/// tag and remote target (the transaction's job, pinned here end to end) and
/// then ended with a BYE built from its Contact — without touching the
/// confirmed dialog or registering the forked branch.
#[tokio::test]
async fn test_forked_2xx_is_byed_without_touching_the_confirmed_dialog() -> crate::Result<()> {
    let token = CancellationToken::new();
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let tl = TransportLayer::new(token.child_token());
    let udp = UdpConnection::create_connection("127.0.0.1:0".parse()?, None, None).await?;
    let uac_addr = udp.get_addr().get_socketaddr()?;
    let contact = Uri::try_from(format!("sip:alice@{uac_addr}").as_str())?;
    tl.add_transport(udp.into());
    let endpoint = EndpointBuilder::new()
        .with_transport_layer(tl)
        .with_option(crate::transaction::endpoint::EndpointOption {
            t1: Duration::from_millis(10),
            t1x64: Duration::from_millis(640),
            ..Default::default()
        })
        .build();
    let inner = endpoint.inner.clone();
    tokio::spawn(async move { inner.serve().await });

    let layer = DialogLayer::new(endpoint.inner.clone());
    let (state_sender, mut states) = unbounded_channel();
    let invite = InviteOption {
        caller: Uri::try_from("sip:alice@example.com")?,
        callee: Uri::try_from(format!("sip:bob@{}", peer.local_addr()?).as_str())?,
        contact,
        ..Default::default()
    };
    // A second handle over the same layer state, for the assertions below
    // (DialogLayer is not Clone; the registry lives in the shared inner).
    let assert_layer = DialogLayer {
        endpoint: layer.endpoint.clone(),
        inner: layer.inner.clone(),
    };
    let do_invite = tokio::spawn(async move { layer.do_invite(invite, state_sender).await });

    // The INVITE arrives; branch A answers with tag-a.
    let mut buf = vec![0u8; 4096];
    let (len, from) = tokio::time::timeout(Duration::from_secs(3), peer.recv_from(&mut buf))
        .await
        .expect("timeout waiting for the INVITE")?;
    let invite_req = match SipMessage::try_from(&buf[..len])? {
        SipMessage::Request(req) if req.method == Method::Invite => req,
        other => panic!("expected the INVITE, got {other}"),
    };
    let ok_a = format!(
        "SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=tag-a\r\nCall-ID: {}\r\nCSeq: {}\r\nContact: <sip:bob-a@{}>\r\nContent-Length: 0\r\n\r\n",
        invite_req.via_header()?.value(),
        invite_req.from_header()?.value(),
        invite_req.to_header()?.value(),
        invite_req.call_id_header()?.value(),
        invite_req.cseq_header()?.value(),
        peer.local_addr()?,
    );
    peer.send_to(ok_a.as_bytes(), from).await?;

    let (dialog, _) = tokio::time::timeout(Duration::from_secs(3), do_invite)
        .await
        .expect("timeout waiting for do_invite")
        .expect("do_invite task panicked")?;
    assert!(dialog.inner.state.lock().is_confirmed());
    while states.try_recv().is_ok() {}

    let confirmed = dialog.id();
    assert_eq!(confirmed.remote_tag, "tag-a");

    // Branch B forks in: same Call-ID, new To tag, own Contact.
    let ok_b = format!(
        "SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=tag-b\r\nCall-ID: {}\r\nCSeq: {}\r\nContact: <sip:bob-b@{}>\r\nContent-Length: 0\r\n\r\n",
        invite_req.via_header()?.value(),
        invite_req.from_header()?.value(),
        invite_req.to_header()?.value(),
        invite_req.call_id_header()?.value(),
        invite_req.cseq_header()?.value(),
        peer.local_addr()?,
    );
    peer.send_to(ok_b.as_bytes(), uac_addr).await?;

    // The first ACK confirms branch A; the forked 2xx is then ACKed with
    // its own tag and Contact as R-URI.
    let (mut ack, _) = next_request(&peer, Method::Ack, "forked ACK").await;
    while !ack
        .to_header()
        .ok()
        .and_then(|to| to.tag().ok().flatten())
        .is_some_and(|tag| tag.value() == "tag-b")
    {
        (ack, _) = next_request(&peer, Method::Ack, "forked ACK").await;
    }
    let ack_to = ack.to_header()?.value().to_string();
    assert!(ack_to.contains(";tag=tag-b"), "ACK To: {ack_to}");
    assert!(
        ack.uri.to_string().contains("bob-b"),
        "ACK R-URI must be the forked Contact: {}",
        ack.uri
    );

    // The forked branch is then ended with a BYE from its own Contact.
    let (bye, from) = next_request(&peer, Method::Bye, "forked-branch BYE").await;
    let bye_to = bye.to_header()?.value().to_string();
    assert!(bye_to.contains(";tag=tag-b"), "BYE To: {bye_to}");
    assert!(
        bye.uri.to_string().contains("bob-b"),
        "BYE R-URI must be the forked Contact: {}",
        bye.uri
    );
    let cseq = bye.cseq_header()?.value().to_string();
    assert_eq!(cseq, "2 BYE", "BYE CSeq continues the forked dialog's");
    assert_eq!(
        bye.call_id_header()?.value(),
        invite_req.call_id_header()?.value()
    );
    // Keep branch B's BYE unanswered while another 2xx arrives.
    let ok_c = ok_b
        .replace("tag=tag-b", "tag=tag-c")
        .replace("bob-b", "bob-c");
    peer.send_to(ok_c.as_bytes(), uac_addr).await?;
    let (other_bye, other_from) = tokio::time::timeout(Duration::from_millis(250), async {
        loop {
            let (req, addr) = next_request(&peer, Method::Bye, "second fork BYE").await;
            if req.to_header()?.value().contains(";tag=tag-c") {
                return Ok::<_, crate::Error>((req, addr));
            }
        }
    })
    .await
    .expect("a pending fork BYE must not block cleanup of a later fork")?;
    reply_ok(&peer, &other_bye, other_from).await?;
    reply_ok(&peer, &bye, from).await?;

    // A retransmission of the forked 2xx (in flight before its ACK landed)
    // must not trigger a second BYE.
    peer.send_to(ok_b.as_bytes(), uac_addr).await?;
    let mut buf = vec![0u8; 4096];
    let quiet_until = tokio::time::Instant::now() + Duration::from_millis(400);
    loop {
        let remaining = quiet_until.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }
        match tokio::time::timeout(remaining, peer.recv_from(&mut buf)).await {
            Err(_) => break, // the quiet window elapsed: no duplicate BYE
            Ok(Err(e)) => return Err(e.into()),
            Ok(Ok((len, _))) => {
                if let Ok(SipMessage::Request(req)) = SipMessage::try_from(&buf[..len]) {
                    assert_ne!(
                        req.method,
                        Method::Bye,
                        "duplicate BYE for a retransmitted forked 2xx"
                    );
                }
            }
        }
    }

    // The confirmed dialog is untouched: no new state notifications, no
    // dialog registered for the forked branch, and the dialog still works.
    assert!(
        states.try_recv().is_err(),
        "the forked 2xx must not touch the confirmed dialog's state"
    );
    let forked_id = DialogId {
        call_id: confirmed.call_id.clone(),
        local_tag: confirmed.local_tag.clone(),
        remote_tag: "tag-b".to_string(),
    };
    assert!(
        assert_layer.get_dialog(&forked_id).is_none(),
        "the forked branch must not be registered as a dialog"
    );
    assert!(dialog.inner.state.lock().is_confirmed());

    // The confirmed dialog is still usable: a BYE ends it normally.
    let dialog2 = dialog.clone();
    let bye_task = tokio::spawn(async move { dialog2.bye().await });
    let (bye, _) = next_request(&peer, Method::Bye, "confirmed-dialog BYE").await;
    assert!(
        bye.to_header()?.value().to_string().contains(";tag=tag-a"),
        "the confirmed dialog's BYE keeps tag-a: {}",
        bye.to_header()?.value()
    );
    reply_ok(&peer, &bye, uac_addr).await?;
    tokio::time::timeout(Duration::from_secs(3), bye_task)
        .await
        .expect("timeout waiting for bye()")
        .expect("bye task panicked")?;
    assert!(dialog.inner.state.lock().is_terminated());
    token.cancel();
    Ok(())
}

use crate::dialog::{
    dialog::DialogStateReceiver, invitation::InviteAsyncResult, invite_dialog::InviteDialog,
};
use crate::sip::{Header, Response, StatusCode};
use crate::transport::{channel::ChannelConnection, SipConnection, TransportEvent};
use futures::FutureExt;
use std::sync::Arc;
use tokio::sync::mpsc;

/// Poll the INVITE to the next read or blocked write. No timer driver runs.
pub(super) struct Call {
    pub layer: Arc<DialogLayer>,
    pub dialog: InviteDialog,
    pub states: DialogStateReceiver,
    pub invite: Request,
    pub conn: SipConnection,
    pub pending: futures::future::BoxFuture<'static, InviteAsyncResult>,
    pub out: mpsc::Receiver<TransportEvent>,
}

impl Call {
    pub async fn new() -> crate::Result<Self> {
        let endpoint = EndpointBuilder::new().build();
        let (_, incoming) = unbounded_channel();
        let (outgoing, mut out) = mpsc::channel(1);
        let addr = "127.0.0.1:5060".parse::<std::net::SocketAddr>()?.into();
        let conn: SipConnection =
            ChannelConnection::create_connection_bounded(incoming, outgoing, addr, None)
                .await?
                .into();
        endpoint.inner.transport_layer.add_transport(conn.clone());
        endpoint.inner.transport_layer.add_connection(conn.clone());
        let layer = Arc::new(DialogLayer::new(endpoint.inner));
        let (sender, states) = unbounded_channel();
        let (dialog, future) = layer.do_invite_future(
            InviteOption {
                caller: "sip:alice@127.0.0.1".try_into()?,
                callee: "sip:bob@127.0.0.1:5060".try_into()?,
                contact: "sip:alice@127.0.0.1:5060".try_into()?,
                destination: Some(conn.get_addr().clone()),
                credential: Some(crate::dialog::authenticate::Credential {
                    username: "alice".into(),
                    password: "secret".into(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            sender,
        )?;
        let mut pending = future.boxed();
        assert!(pending.as_mut().now_or_never().is_none());
        let TransportEvent::Incoming(SipMessage::Request(invite), _, _) = out.try_recv().unwrap()
        else {
            panic!("INVITE")
        };
        Ok(Self {
            layer,
            dialog,
            states,
            invite,
            conn,
            pending,
            out,
        })
    }

    pub fn answer(&self, status: StatusCode, tag: &str) -> Response {
        let mut resp = self
            .layer
            .endpoint
            .make_response(&self.invite, status, None);
        resp.headers
            .unique_push(Header::To(format!("<sip:bob@127.0.0.1>{tag}").into()));
        resp.headers
            .unique_push(Header::Contact("<sip:answered@127.0.0.1:5060>".into()));
        resp
    }

    pub async fn deliver(&self, msg: impl Into<SipMessage>) {
        self.layer
            .endpoint
            .on_received_message(msg.into(), self.conn.clone(), self.conn.get_addr())
            .await
            .unwrap();
    }

    pub async fn provisional(&mut self, tag: &str) {
        self.deliver(self.answer(StatusCode::Ringing, tag)).await;
        assert!(self.pending.as_mut().now_or_never().is_none());
    }

    pub fn owns(&self, tag: &str) -> bool {
        let mut id = self.dialog.id();
        id.remote_tag = tag.into();
        self.layer.inner.match_request(&id).is_some()
    }

    pub async fn sent(&mut self, method: Method) -> Request {
        tokio::task::yield_now().await;
        let TransportEvent::Incoming(SipMessage::Request(req), _, _) = self.out.try_recv().unwrap()
        else {
            panic!("expected {method}")
        };
        assert_eq!(req.method, method);
        req
    }
}

#[tokio::test]
async fn peer_fork_answers() -> crate::Result<()> {
    for (first, second, cancel, missing) in [
        (";tag=t;tag=x", ";tag=u", false, false),
        (";tag=t;tag=x", ";tag=u", true, false),
        ("", ";tag=u", false, false),
        (";tag=t", "", false, false),
        (";tag=t", ";tag=t", false, true),
        ("", "", false, true),
    ] {
        let mut call = Call::new().await?;
        if cancel {
            call.dialog.cancel().await?;
        }
        let mut a = call.answer(StatusCode::OK, first);
        if missing {
            a.headers.retain(|h| !matches!(h, Header::Contact(_)));
        }
        call.deliver(a.clone()).await;
        let result = call
            .pending
            .as_mut()
            .now_or_never()
            .expect("final response");
        let error = missing || first.contains(";tag=x");
        assert_eq!(result.is_err(), error);
        if error {
            use crate::dialog::dialog::{DialogState, TerminatedReason};
            assert!(matches!(
                (cancel, call.dialog.state()),
                (
                    true,
                    DialogState::Terminated(_, TerminatedReason::UacCancel)
                ) | (
                    false,
                    DialogState::Terminated(_, TerminatedReason::UacOther(StatusCode::BadRequest))
                )
            ));
        }
        if !error {
            assert_eq!(
                call.dialog.id().remote_tag,
                first.trim_start_matches(";tag=")
            );
        }
        if !missing {
            call.sent(Method::Ack).await;
            if error {
                assert!(call
                    .sent(Method::Bye)
                    .await
                    .to_header()?
                    .value()
                    .ends_with(first));
            }
            call.deliver(a).await;
            call.sent(Method::Ack).await;
        } else {
            assert!(call.out.is_empty() && !call.owns(""));
        }
        let (sender, mut proxy) = unbounded_channel();
        let (_incoming, receiver) = unbounded_channel();
        let addr = crate::transport::SipAddr::try_from(&Uri::try_from("sip:127.0.0.1:5061")?)?;
        let conn = ChannelConnection::create_connection(receiver, sender, addr, None).await?;
        call.layer
            .endpoint
            .transport_layer
            .add_connection(conn.into());
        let mut b = call.answer(StatusCode::OK, second);
        b.headers
            .push(Header::RecordRoute("<sip:proxy@127.0.0.1:5061;lr>".into()));
        call.deliver(b.clone()).await;
        call.sent(Method::Ack).await;
        tokio::task::yield_now().await;
        let TransportEvent::Incoming(SipMessage::Request(bye), _, _) = proxy.try_recv().unwrap()
        else {
            panic!("expected BYE at the second proxy");
        };
        assert_eq!(bye.method, Method::Bye);
        assert_eq!(bye.to_header()?.value(), b.to_header()?.value());
        assert_eq!(
            bye.route_header().unwrap().value(),
            "<sip:proxy@127.0.0.1:5061;lr>"
        );
        call.deliver(b).await;
        call.sent(Method::Ack).await;
        tokio::task::yield_now().await;
        assert!(call.out.is_empty() && proxy.is_empty());
    }
    Ok(())
}

impl Call {
    pub async fn incoming(
        &self,
        method: Method,
        tag: &str,
        seq: u32,
    ) -> (
        crate::transaction::transaction::Transaction,
        mpsc::UnboundedReceiver<TransportEvent>,
    ) {
        use crate::transaction::{
            key::{TransactionKey, TransactionRole},
            transaction::Transaction,
        };
        let (conn, out) = super::test_target_refresh::channel().await;
        let mut req = self.invite.clone();
        req.headers
            .unique_push(Header::From(format!("<sip:bob@127.0.0.1>{tag}").into()));
        req.headers.unique_push(Header::To(
            self.invite.from_header().unwrap().value().into(),
        ));
        req.headers
            .unique_push(Header::CSeq(format!("{seq} {method}").into()));
        req.headers
            .unique_push(Header::Contact("<sip:ringing@127.0.0.1:5060>".into()));
        req.method = method;
        let key = TransactionKey::from_request(&req, TransactionRole::Server).unwrap();
        let mut tx = Transaction::new_server(key, req, self.layer.endpoint.clone(), Some(conn));
        let id = DialogId::try_from(&tx).unwrap();
        self.layer.inner.admit_invite_request(&id, seq, &mut tx);
        (tx, out)
    }

    pub async fn check_request(
        &mut self,
        method: Method,
        tag: &str,
        seq: u32,
        expected: StatusCode,
    ) {
        let (mut tx, mut out) = self.incoming(method, tag, seq).await;
        if let Some(mut dialog) = self.layer.match_dialog(&tx) {
            let mut handle = Box::pin(dialog.handle(&mut tx));
            if let Some(result) = handle.as_mut().now_or_never() {
                result.unwrap();
            } else {
                self.reply_event().await;
                handle.await.unwrap();
            }
        } else {
            tx.reply(StatusCode::CallTransactionDoesNotExist)
                .await
                .unwrap();
        }
        let TransportEvent::Incoming(SipMessage::Response(r), _, _) = out.try_recv().unwrap()
        else {
            panic!("response")
        };
        assert_eq!(r.status_code, expected);
    }

    pub async fn reply_event(&mut self) {
        use crate::dialog::dialog::DialogState;
        while let Ok(event) = self.states.try_recv() {
            if let DialogState::Updated(_, _, h)
            | DialogState::Notify(_, _, h)
            | DialogState::Options(_, _, h) = event
            {
                h.reply(StatusCode::OK).await.unwrap();
                return;
            }
        }
        panic!("missing application request");
    }

    pub async fn block(&self) {
        self.conn
            .send(self.invite.clone().into(), None)
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn peer_answer_after_early_bye() -> crate::Result<()> {
    let mut call = Call::new().await?;
    call.provisional(";tag=t").await;
    call.check_request(Method::Bye, ";tag=t", 1, StatusCode::OK)
        .await;
    call.deliver(call.answer(StatusCode::OK, "")).await;
    call.pending.as_mut().now_or_never().unwrap()?;
    assert!(!call.owns(""));
    call.sent(Method::Ack).await;
    let bye = call.sent(Method::Bye).await;
    assert!(bye.to_header()?.tag()?.is_none());
    Ok(())
}

#[tokio::test]
async fn peer_termination_publishes_the_registered_id() -> crate::Result<()> {
    use crate::dialog::dialog::{DialogState, TerminatedReason};
    let mut call = Call::new().await?;
    call.provisional(";tag=t").await;
    let stale = DialogState::Terminated(call.dialog.id(), TerminatedReason::UasBye);
    call.deliver(call.answer(StatusCode::OK, "")).await;
    call.pending.as_mut().now_or_never().unwrap()?;
    let registered = call.dialog.id();
    assert!(registered.remote_tag.is_empty());
    while call.states.try_recv().is_ok() {}
    call.dialog.inner.transition(stale);
    assert_eq!(call.dialog.state().id(), &registered);
    let event = call.states.try_recv().unwrap();
    assert_eq!(event.id(), &registered);
    assert!(call.layer.get_dialog(&registered).is_some());
    call.layer.remove_dialog(event.id());
    assert!(call.layer.get_dialog(&registered).is_none());
    Ok(())
}

#[tokio::test]
async fn peer_late_update_after_invite_retry() -> crate::Result<()> {
    let mut call = Call::new().await?;
    call.deliver(call.answer(StatusCode::SessionProgress, ";tag=t"))
        .await;
    assert!(call.pending.as_mut().now_or_never().is_none());
    let dialog = call.dialog.clone();
    let mut update = core::pin::pin!(dialog.update(None, None));
    assert!(update.as_mut().now_or_never().is_none());
    let request = call.sent(Method::Update).await;
    assert!(request.to_header()?.value().ends_with(";tag=t"));
    let mut challenge = call.answer(StatusCode::ProxyAuthenticationRequired, ";tag=proxy");
    challenge.headers.push(Header::ProxyAuthenticate(
        r#"Digest realm="example.com", nonce="nonce", algorithm=MD5"#.into(),
    ));
    call.deliver(challenge).await;
    assert!(call.pending.as_mut().now_or_never().is_none());
    call.sent(Method::Ack).await;
    assert!(call.pending.as_mut().now_or_never().is_none());
    call.invite = call.sent(Method::Invite).await;
    call.deliver(call.answer(StatusCode::OK, "")).await;
    call.pending.as_mut().now_or_never().unwrap()?;
    call.sent(Method::Ack).await;
    while call.states.try_recv().is_ok() {}
    let mut foreign =
        call.layer
            .endpoint
            .make_response(&request, StatusCode::SessionProgress, None);
    foreign
        .headers
        .unique_push(Header::To("<sip:bob@127.0.0.1>;tag=other".into()));
    call.deliver(foreign).await;
    assert!(update.as_mut().now_or_never().is_none());
    assert!(call.states.try_recv().is_err());
    let mut late = call
        .layer
        .endpoint
        .make_response(&request, StatusCode::OK, None);
    late.headers
        .unique_push(Header::Contact("<sip:early@127.0.0.1:5060>".into()));
    call.deliver(late).await;
    assert!(update.as_mut().now_or_never().unwrap()?.is_some());
    let mut bye = core::pin::pin!(dialog.bye());
    assert!(bye.as_mut().now_or_never().is_none());
    assert_eq!(call.sent(Method::Bye).await.uri.user(), Some("answered"));
    Ok(())
}

#[tokio::test]
async fn peer_fork_bye_retry_has_its_own_sequence() -> crate::Result<()> {
    for tag in [";tag=fork", ""] {
        let mut call = Call::new().await?;
        call.deliver(call.answer(StatusCode::OK, ";tag=kept")).await;
        call.pending.as_mut().now_or_never().unwrap()?;
        call.sent(Method::Ack).await;
        let dialog = call.dialog.clone();
        let mut update = core::pin::pin!(dialog.update(None, None));
        assert!(update.as_mut().now_or_never().is_none());
        let request = call.sent(Method::Update).await;
        let next = request.cseq_header()?.seq()? + 1;
        call.deliver(
            call.layer
                .endpoint
                .make_response(&request, StatusCode::OK, None),
        )
        .await;
        update.as_mut().now_or_never().unwrap()?;
        call.deliver(call.answer(StatusCode::OK, tag)).await;
        call.sent(Method::Ack).await;
        let bye = call.sent(Method::Bye).await;
        assert_eq!(bye.cseq_header()?.seq()?, next);
        assert_eq!(dialog.inner.get_local_seq(), next - 1);
        let mut challenge =
            call.layer
                .endpoint
                .make_response(&bye, StatusCode::ProxyAuthenticationRequired, None);
        challenge.headers.push(Header::ProxyAuthenticate(
            r#"Digest realm="example.com", nonce="nonce", algorithm=MD5"#.into(),
        ));
        call.deliver(challenge).await;
        assert_eq!(call.sent(Method::Bye).await.cseq_header()?.seq()?, next + 1);
        let mut kept = core::pin::pin!(dialog.bye());
        assert!(kept.as_mut().now_or_never().is_none());
        assert_eq!(call.sent(Method::Bye).await.cseq_header()?.seq()?, next);
    }
    Ok(())
}

#[tokio::test]
async fn peer_faulty_answers_differ_in_the_second_to() -> crate::Result<()> {
    let mut call = Call::new().await?;
    call.deliver(call.answer(StatusCode::OK, ";tag=kept")).await;
    call.pending.as_mut().now_or_never().unwrap()?;
    call.sent(Method::Ack).await;
    for tag in ["a", "b"] {
        let mut answer = call.answer(StatusCode::OK, ";tag=t");
        answer
            .headers
            .push(Header::To(format!("<sip:bob@127.0.0.1>;tag={tag}").into()));
        call.deliver(answer).await;
        call.sent(Method::Ack).await;
        call.sent(Method::Bye).await;
    }
    Ok(())
}
