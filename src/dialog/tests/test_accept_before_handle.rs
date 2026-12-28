//! An application may answer an INVITE (`accept()`) before it starts
//! `handle()` on the transaction. Once the 2xx is queued the UAS waits for
//! the ACK (RFC 3261 §13.3.1.4): `handle()` must not move the dialog from
//! `WaitAck` back to `Calling`.
#![allow(deprecated)]
use crate::dialog::{
    dialog::{Dialog, DialogState, DialogStateReceiver, TerminatedReason},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
    server_dialog::ServerInviteDialog,
};
use crate::sip::{prelude::HeadersExt, Method, SipMessage};
use crate::transaction::endpoint::EndpointOption;
use crate::transaction::transaction::Transaction;
use crate::transport::{udp::UdpConnection, TransportLayer};
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::unbounded_channel;
use tokio_util::sync::CancellationToken;

const CALL_ID: &str = "accept-before-handle-test";

/// A new server INVITE dialog and its transaction, with `handle()` not yet
/// started, plus the raw UAC socket that sent the INVITE.
pub(super) async fn incoming_invite(
    token: &CancellationToken,
) -> crate::Result<(InviteDialog, Transaction, DialogStateReceiver, UdpSocket)> {
    incoming_with_socket(token, None, EndpointOption::default()).await
}

async fn incoming_with_socket(
    token: &CancellationToken,
    socket: Option<Arc<dyn crate::platform::net::UdpSocket>>,
    option: EndpointOption,
) -> crate::Result<(InviteDialog, Transaction, DialogStateReceiver, UdpSocket)> {
    let (tx, peer) = incoming_request(token, socket, option, &Method::Invite).await?;
    let dialog_layer = DialogLayer::new(tx.endpoint_inner.clone());
    let (state_sender, states) = unbounded_channel();
    let dialog = dialog_layer.get_or_create_server_invite(&tx, state_sender, None, None)?;
    Ok((dialog, tx, states, peer))
}

async fn incoming_request(
    token: &CancellationToken,
    socket: Option<Arc<dyn crate::platform::net::UdpSocket>>,
    option: EndpointOption,
    method: &Method,
) -> crate::Result<(Transaction, UdpSocket)> {
    let transport_layer = TransportLayer::new(token.child_token());
    let udp = if let Some(socket) = socket {
        UdpConnection::from_socket(socket, None, Some(token.child_token())).await?
    } else {
        UdpConnection::create_connection(
            "127.0.0.1:0".parse().unwrap(),
            None,
            Some(token.child_token()),
        )
        .await?
    };
    let uas: SocketAddr = udp.get_addr().get_socketaddr()?;
    transport_layer.add_transport(udp.into());
    let endpoint = EndpointBuilder::new()
        .with_user_agent("rsipstack-test")
        .with_transport_layer(transport_layer)
        .with_cancel_token(token.child_token())
        .with_option(option)
        .build();
    let mut incoming = endpoint.incoming_transactions()?;
    let endpoint_inner = endpoint.inner.clone();
    tokio::spawn(async move {
        let _ = endpoint_inner.serve().await;
    });

    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = peer.local_addr()?;
    let request = format!(
        "{method} sip:bob@{uas} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {addr};branch=z9hG4bK-invite\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@{addr}>;tag=uac-tag\r\n\
         To: <sip:bob@{uas}>\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 1 {method}\r\n\
         Contact: <sip:alice@{addr}>\r\n\
         Content-Length: 0\r\n\r\n"
    );
    peer.send_to(request.as_bytes(), uas).await?;

    let tx = tokio::time::timeout(Duration::from_secs(2), incoming.recv())
        .await
        .expect("timeout waiting for the request")
        .unwrap();
    Ok((tx, peer))
}

/// Whether the UAC receives the 2xx to its INVITE within `wait`.
async fn receives_invite_2xx(peer: &UdpSocket, wait: Duration) -> bool {
    let mut buf = vec![0u8; 4096];
    let deadline = tokio::time::Instant::now() + wait;
    while let Ok(Ok((len, _))) = tokio::time::timeout_at(deadline, peer.recv_from(&mut buf)).await {
        let Ok(SipMessage::Response(resp)) =
            SipMessage::try_from(std::str::from_utf8(&buf[..len]).unwrap())
        else {
            continue;
        };
        if resp.status_code.code() == 200
            && resp.cseq_header().unwrap().method().unwrap() == Method::Invite
        {
            return true;
        }
    }
    false
}

/// Every state notified so far, without waiting.
fn drain(states: &mut DialogStateReceiver) -> Vec<DialogState> {
    let mut out = Vec::new();
    while let Ok(state) = states.try_recv() {
        out.push(state);
    }
    out
}

fn assert_never_back_to_calling(states: &[DialogState]) {
    let after_wait_ack = states
        .iter()
        .skip_while(|s| !matches!(s, DialogState::WaitAck(..)));
    for state in after_wait_ack {
        assert!(
            !matches!(state, DialogState::Calling(_)),
            "dialog went back to Calling after WaitAck: {states:?}"
        );
    }
}

#[tokio::test]
async fn test_invite_dialog_accept_before_handle_stays_wait_ack() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (dialog, mut tx, mut states, peer) = incoming_invite(&token).await?;

    dialog.accept(None, None)?;
    dialog.reject(None, None)?;
    let mut handler = dialog.clone();
    tokio::spawn(async move {
        let _ = handler.handle(&mut tx).await;
    });

    assert!(
        receives_invite_2xx(&peer, Duration::from_secs(1)).await,
        "handle() must send the queued 2xx"
    );
    assert!(
        matches!(dialog.state(), DialogState::WaitAck(..)),
        "dialog must wait for the ACK, got {}",
        dialog.state()
    );
    assert_never_back_to_calling(&drain(&mut states));

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn test_server_invite_dialog_accept_before_handle_stays_wait_ack() -> crate::Result<()> {
    let token = CancellationToken::new();
    let (dialog, mut tx, mut states, peer) = incoming_invite(&token).await?;
    let server = ServerInviteDialog::try_from(&Dialog::Invite(dialog))?;

    server.accept(None, None)?;
    server.reject(None, None)?;
    let mut handler = server.clone();
    tokio::spawn(async move {
        let _ = handler.handle(&mut tx).await;
    });

    assert!(
        receives_invite_2xx(&peer, Duration::from_secs(1)).await,
        "handle() must send the queued 2xx"
    );
    assert!(
        matches!(server.state(), DialogState::WaitAck(..)),
        "dialog must wait for the ACK, got {}",
        server.state()
    );
    assert!(
        server.inner.waiting_ack(),
        "waiting_ack() must hold until the ACK arrives"
    );
    assert_never_back_to_calling(&drain(&mut states));

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn lifecycle_uas_accept_is_not_reported_when_only_queued() -> crate::Result<()> {
    use super::super::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind};
    let token = CancellationToken::new();
    let (dialog, mut tx, _, peer) = incoming_invite(&token).await?;
    let (sender, mut facts) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    dialog.accept(None, None)?;
    assert!(facts.try_recv().is_err(), "queuing 200 is not sending it");
    let mut handler = dialog.clone();
    let task = tokio::spawn(async move { handler.handle(&mut tx).await });
    assert!(receives_invite_2xx(&peer, Duration::from_secs(1)).await);
    let event = tokio::time::timeout(Duration::from_secs(1), facts.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        event.kind,
        DialogLifecycleKind::InviteAccepted { .. }
    ));
    assert!(matches!(dialog.state(), DialogState::WaitAck(..)));
    assert_eq!(event.sequence, 1);
    token.cancel();
    task.abort();
    Ok(())
}

#[tokio::test]
async fn lifecycle_uas_failed_send_does_not_report_answer() -> crate::Result<()> {
    use super::super::lifecycle::dialog_lifecycle_channel;
    let token = CancellationToken::new();
    let (dialog, mut tx, _, _) = incoming_invite(&token).await?;
    let (sender, mut facts) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    tx.connection = None;
    let response = dialog
        .inner
        .make_response(&tx.original, crate::sip::StatusCode::OK, None, None);
    assert!(tx.respond(response).await.is_err());
    assert!(facts.try_recv().is_err());
    token.cancel();
    Ok(())
}

#[tokio::test]
async fn lifecycle_local_rejection_has_no_answer_fact() -> crate::Result<()> {
    use super::super::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind as K};
    let token = CancellationToken::new();
    let (dialog, _tx, _, _peer) = incoming_invite(&token).await?;
    let (sender, mut events) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    dialog.reject(None, None)?;
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::LocalTerminationRequested
    ));
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::DialogTerminated { .. }
    ));
    assert!(events.try_recv().is_err());
    dialog.reject(None, None)?;
    assert!(events.try_recv().is_err());

    let (dialog, tx, _, _peer) = incoming_invite(&token).await?;
    drop(tx);
    dialog.reject(None, None)?;
    assert!(matches!(
        dialog.state(),
        DialogState::Terminated(_, TerminatedReason::UasDecline)
    ));
    token.cancel();
    Ok(())
}

/// Holds the send of the `status` response to the INVITE until `release`.
struct DelayedSendCompletion {
    socket: UdpSocket,
    status: crate::sip::StatusCode,
    sent: CancellationToken,
    release: CancellationToken,
}

#[async_trait::async_trait]
impl crate::platform::net::UdpSocket for DelayedSendCompletion {
    async fn recv_from(&self, buf: &mut [u8]) -> crate::Result<(usize, SocketAddr)> {
        Ok(self.socket.recv_from(buf).await?)
    }
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> crate::Result<usize> {
        let len = self.socket.send_to(buf, addr).await?;
        if matches!(SipMessage::try_from(buf), Ok(SipMessage::Response(r))
            if r.status_code == self.status && r.cseq_header()?.method()? == Method::Invite)
        {
            self.sent.cancel();
            self.release.cancelled().await;
        }
        Ok(len)
    }
    fn local_addr(&self) -> crate::Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

#[tokio::test]
async fn lifecycle_uas_send_completion_after_bye_still_reports_answer() -> crate::Result<()> {
    use crate::dialog::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind as K};
    use crate::sip::{Request, StatusCode};
    use crate::transaction::key::{TransactionKey, TransactionRole};
    let stop = CancellationToken::new();
    let socket = Arc::new(DelayedSendCompletion {
        socket: UdpSocket::bind("127.0.0.1:0").await?,
        status: StatusCode::OK,
        sent: CancellationToken::new(),
        release: CancellationToken::new(),
    });
    let (dialog, mut tx, _states, peer) =
        incoming_with_socket(&stop, Some(socket.clone()), EndpointOption::default()).await?;
    let connection = tx.connection.clone();
    let (sender, mut events) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    dialog.accept(None, None)?;
    let mut handler = dialog.clone();
    let task = tokio::spawn(async move { handler.handle(&mut tx).await });
    assert!(receives_invite_2xx(&peer, Duration::from_secs(1)).await);
    tokio::time::timeout(Duration::from_secs(1), socket.sent.cancelled())
        .await
        .unwrap();
    let id = dialog.id();
    let bye = Request::try_from(format!("BYE sip:bob@{} SIP/2.0\r\nVia: SIP/2.0/UDP {};branch=z9hG4bK-bye\r\nFrom: <sip:alice@example.com>;tag={}\r\nTo: <sip:bob@example.com>;tag={}\r\nCall-ID: {}\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n",
        socket.socket.local_addr()?, peer.local_addr()?, id.remote_tag, id.local_tag, id.call_id).as_str())?;
    let mut tx = Transaction::new_server(
        TransactionKey::from_request(&bye, TransactionRole::Server)?,
        bye,
        dialog.inner.endpoint_inner.clone(),
        connection,
    );
    dialog.clone().handle(&mut tx).await?;
    let mut bytes = [0; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(1), peer.recv_from(&mut bytes))
        .await
        .unwrap()?;
    let SipMessage::Response(response) = SipMessage::try_from(&bytes[..len])? else {
        panic!("expected BYE response")
    };
    assert_eq!(response.status_code, StatusCode::OK);
    assert_eq!(response.cseq_header()?.method()?, Method::Bye);
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::RemoteByeReceived
    ));
    assert!(matches!(
        events.try_recv().unwrap().kind,
        K::DialogTerminated { .. }
    ));
    socket.release.cancel();
    let fact = tokio::time::timeout(Duration::from_secs(1), events.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(fact.kind, K::InviteAccepted { .. }));
    assert_eq!(fact.sequence, 3);
    assert!(dialog.state().is_terminated());
    stop.cancel();
    task.abort();
    Ok(())
}

/// Pause accept() exactly when the 200 wakes its transaction. While the
/// sender is parked, the transaction writes the 200 and the peer sends ACK.
struct HoldAtEnqueue {
    dialog: InviteDialog,
    queued: std::sync::Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
    ack_sent: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl std::task::Wake for HoldAtEnqueue {
    fn wake(self: Arc<Self>) {
        let queued = self.queued.lock().unwrap().take().unwrap();
        // A reader at the enqueue boundary must either block on the state
        // lock or already see WaitAck. Record this before letting the TU run.
        let serialized = self
            .dialog
            .inner
            .state
            .try_lock()
            .is_none_or(|s| s.waiting_ack());
        queued.send(serialized).unwrap();
        self.ack_sent
            .lock()
            .unwrap()
            .recv_timeout(Duration::from_secs(3))
            .unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waitack_fast_ack_at_200_enqueue_keeps_sdp() -> crate::Result<()> {
    use crate::sip::{Header, Response, StatusCode};
    use crate::transaction::transaction::TransactionEvent;
    use std::future::Future;
    use std::task::{Context, Waker};

    const ANSWER: &[u8] = b"v=0\r\no=uac 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n";
    let token = CancellationToken::new();
    let (dialog, mut tx, mut states, peer) = incoming_invite(&token).await?;
    dialog.ringing(None, None)?;
    let TransactionEvent::Respond(ringing) = tx.tu_receiver.try_recv().unwrap() else {
        panic!("expected 180");
    };
    tx.respond(ringing).await?;
    assert!(matches!(states.try_recv(), Ok(DialogState::Early(..))));

    let (queued, at_enqueue) = tokio::sync::oneshot::channel();
    let (sent, ack_sent) = std::sync::mpsc::sync_channel(1);
    let invite = tx.original.clone();
    let endpoint = tx.endpoint_inner.clone();
    let mut handler = dialog.clone();
    let mut handling = std::pin::pin!(handler.handle(&mut tx));
    let waker = Waker::from(Arc::new(HoldAtEnqueue {
        dialog: dialog.clone(),
        queued: std::sync::Mutex::new(Some(queued)),
        ack_sent: std::sync::Mutex::new(ack_sent),
    }));
    assert!(handling
        .as_mut()
        .poll(&mut Context::from_waker(&waker))
        .is_pending());
    let accepting = dialog.clone();
    let accept =
        tokio::task::spawn_blocking(move || accepting.accept(None, Some(b"offer".to_vec())));
    let serialized = tokio::time::timeout(Duration::from_secs(3), at_enqueue)
        .await
        .unwrap()
        .unwrap();
    let peer_task = tokio::spawn(async move {
        let mut buf = [0; 4096];
        loop {
            let (n, from) = tokio::time::timeout(Duration::from_secs(2), peer.recv_from(&mut buf))
                .await
                .unwrap()?;
            let response = Response::try_from(std::str::from_utf8(&buf[..n]).unwrap())?;
            if response.status_code == StatusCode::OK {
                let mut ack = endpoint.make_ack(&invite, &response)?;
                ack.body = ANSWER.to_vec();
                ack.headers
                    .unique_push(Header::ContentType("application/sdp".into()));
                ack.headers
                    .unique_push(Header::ContentLength((ANSWER.len() as u32).into()));
                peer.send_to(&ack.to_bytes(), from).await?;
                sent.send(()).unwrap();
                return Ok::<(), crate::Error>(());
            }
        }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        handling.await?;
        peer_task.await.unwrap()?;
        accept.await.unwrap()
    })
    .await
    .expect("the initial handler accepts the peer's immediate ACK")?;
    assert!(
        serialized,
        "the 200 was visible while the dialog was still Early"
    );
    assert!(states.try_recv().unwrap().waiting_ack());
    assert!(states.try_recv().unwrap().is_confirmed());
    assert!(states.try_recv().is_err());
    assert_eq!(dialog.last_remote_ack().unwrap().body, ANSWER);
    token.cancel();
    Ok(())
}

/// Fails the first `failures` responses with `code`, except those to CANCEL.
struct FailingFinal {
    socket: UdpSocket,
    code: crate::sip::StatusCode,
    failures: std::sync::atomic::AtomicUsize,
    failed: CancellationToken,
}

#[async_trait::async_trait]
impl crate::platform::net::UdpSocket for FailingFinal {
    async fn recv_from(&self, buf: &mut [u8]) -> crate::Result<(usize, SocketAddr)> {
        Ok(self.socket.recv_from(buf).await?)
    }
    async fn send_to(&self, buf: &[u8], addr: SocketAddr) -> crate::Result<usize> {
        use std::sync::atomic::Ordering::SeqCst;
        if matches!(SipMessage::try_from(buf), Ok(SipMessage::Response(r))
            if r.status_code == self.code && r.cseq_header()?.method()? != Method::Cancel)
            && self
                .failures
                .fetch_update(SeqCst, SeqCst, |n| n.checked_sub(1))
                .is_ok()
        {
            self.failed.cancel();
            return Err(crate::Error::Error("send failed".into()));
        }
        Ok(self.socket.send_to(buf, addr).await?)
    }
    fn local_addr(&self) -> crate::Result<SocketAddr> {
        Ok(self.socket.local_addr()?)
    }
}

/// When the peer of [`accept_with_failing_200`] sends a CANCEL.
#[derive(Clone, Copy, Debug)]
enum Cancel {
    Never,
    /// Before the application accepts: the 200 is queued behind it.
    BeforeAccept,
    /// Once the first send of the 200 has failed.
    AfterFailure,
}

/// Accepts a ringing INVITE while the first `failures` sends of the 200 fail,
/// until `handle()` returns. The peer ACKs a 200 and answers a BYE. Returns
/// what the peer received, the states notified and how often the lifecycle
/// reported the answer.
async fn accept_with_failing_200(
    failures: usize,
    cancel: Cancel,
) -> crate::Result<(Vec<String>, Vec<DialogState>, usize)> {
    use crate::dialog::lifecycle::{dialog_lifecycle_channel, DialogLifecycleKind};
    use crate::transaction::transaction::TransactionEvent;
    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    let failed = CancellationToken::new();
    let socket = FailingFinal {
        socket: UdpSocket::bind("127.0.0.1:0").await?,
        code: crate::sip::StatusCode::OK,
        failures: failures.into(),
        failed: failed.clone(),
    };
    let uas = socket.socket.local_addr()?;
    let option = EndpointOption {
        t1: Duration::from_millis(20),
        t1x64: Duration::from_millis(64 * 20),
        ..Default::default()
    };
    let (dialog, mut tx, mut states, peer) =
        incoming_with_socket(&token, Some(Arc::new(socket)), option).await?;
    let (sender, mut facts) = dialog_lifecycle_channel();
    dialog.inner.lifecycle.lock().sender = Some(sender);
    let addr = peer.local_addr()?;
    let request = |method: Method, branch: &str, to_tag: &str| {
        format!(
            "{method} sip:bob@{uas} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {addr};branch=z9hG4bK-{branch}\r\n\
             Max-Forwards: 70\r\n\
             From: <sip:alice@{addr}>;tag=uac-tag\r\n\
             To: <sip:bob@{uas}>{to_tag}\r\n\
             Call-ID: {CALL_ID}\r\n\
             CSeq: 1 {method}\r\n\
             Content-Length: 0\r\n\r\n"
        )
    };

    dialog.ringing(None, None)?;
    let TransactionEvent::Respond(ringing) = tx.tu_receiver.try_recv().unwrap() else {
        panic!("expected 180");
    };
    tx.respond(ringing).await?;
    if matches!(cancel, Cancel::BeforeAccept) {
        let cancel = request(Method::Cancel, "invite", "");
        peer.send_to(cancel.as_bytes(), uas).await?;
        let queued = tokio::time::timeout(Duration::from_secs(1), tx.tu_receiver.recv()).await;
        tx.tu_sender.send(queued.unwrap().unwrap())?;
    }
    dialog.accept(None, None)?;
    let mut handler = dialog.clone();
    let mut handling = tokio::spawn(async move { handler.handle(&mut tx).await });
    if matches!(cancel, Cancel::AfterFailure) {
        tokio::time::timeout(Duration::from_secs(1), failed.cancelled())
            .await
            .expect("the 200 must be tried");
        let cancel = request(Method::Cancel, "invite", "");
        peer.send_to(cancel.as_bytes(), uas).await?;
    }

    let mut wire = Vec::new();
    let mut buf = [0; 4096];
    let mut handled = false;
    let mut deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let len = tokio::select! {
            result = &mut handling, if !handled => {
                result.unwrap()?;
                handled = true;
                // What is still on its way to the peer.
                deadline = tokio::time::Instant::now() + Duration::from_millis(100);
                continue;
            }
            received = peer.recv_from(&mut buf) => received?.0,
            _ = tokio::time::sleep_until(deadline) => break,
        };
        match SipMessage::try_from(&buf[..len])? {
            SipMessage::Response(resp) => {
                let cseq = resp.cseq_header()?;
                wire.push(format!("{} {}", resp.status_code.code(), cseq.value()));
                if wire.last().unwrap() == "200 1 INVITE" {
                    let to_tag = format!(";tag={}", dialog.id().local_tag);
                    let ack = request(Method::Ack, "ack", &to_tag);
                    peer.send_to(ack.as_bytes(), uas).await?;
                }
            }
            SipMessage::Request(req) => {
                wire.push(req.method.to_string());
                let ok = dialog.inner.endpoint_inner.make_response(
                    &req,
                    crate::sip::StatusCode::OK,
                    None,
                );
                peer.send_to(ok.to_string().as_bytes(), uas).await?;
            }
        }
    }
    assert!(handled, "{cancel:?}: handle() must return: {wire:?}");
    let mut answers = 0;
    while let Ok(fact) = facts.try_recv() {
        if matches!(fact.kind, DialogLifecycleKind::InviteAccepted { .. }) {
            answers += 1;
        }
    }
    Ok((wire, drain(&mut states), answers))
}

/// The messages in `wire` that end with `suffix`.
fn only<'a>(wire: &'a [String], suffix: &str) -> Vec<&'a str> {
    let matching = wire.iter().map(String::as_str);
    matching.filter(|m| m.ends_with(suffix)).collect()
}

/// A 200 whose send fails leaves the INVITE accepted (RFC 6026 §7.1): it is
/// sent again, and a CANCEL has no effect on it.
#[tokio::test]
async fn failed_200_is_sent_again_and_confirms() -> crate::Result<()> {
    for (failures, cancel, cancel_answers) in [
        (1, Cancel::Never, &[][..]),
        (2, Cancel::Never, &[][..]),
        (1, Cancel::BeforeAccept, &["200 1 CANCEL"][..]),
        (1, Cancel::AfterFailure, &["200 1 CANCEL"][..]),
    ] {
        let (wire, states, answers) = accept_with_failing_200(failures, cancel).await?;
        let row = format!("{failures} {cancel:?}: {wire:?} {states:?}");
        let invites = only(&wire, " INVITE");
        assert!(invites.len() > 1, "{row}");
        assert_eq!(invites[0], "180 1 INVITE", "{row}");
        assert!(invites[1..].iter().all(|r| *r == "200 1 INVITE"), "{row}");
        assert_eq!(only(&wire, " CANCEL"), cancel_answers, "{row}");
        assert!(
            matches!(
                states.as_slice(),
                [
                    DialogState::Early(..),
                    DialogState::WaitAck(..),
                    DialogState::Confirmed(..)
                ]
            ),
            "{row}"
        );
        assert_eq!(answers, 1, "{row}");
    }
    Ok(())
}

/// A 200 that can never be sent gets no ACK: the dialog ends after 64*T1 with
/// a BYE, like any 2xx without an ACK (RFC 3261 §13.3.1.4).
#[tokio::test]
async fn unsendable_200_ends_the_dialog() -> crate::Result<()> {
    for (cancel, cancel_answers) in [
        (Cancel::Never, &[][..]),
        (Cancel::BeforeAccept, &["200 1 CANCEL"][..]),
        (Cancel::AfterFailure, &["200 1 CANCEL"][..]),
    ] {
        let (wire, states, answers) = accept_with_failing_200(usize::MAX, cancel).await?;
        let row = format!("{cancel:?}: {wire:?} {states:?}");
        assert_eq!(only(&wire, " INVITE"), ["180 1 INVITE"], "{row}");
        assert_eq!(only(&wire, " CANCEL"), cancel_answers, "{row}");
        assert!(!only(&wire, "BYE").is_empty(), "{row}");
        assert!(
            matches!(
                states.as_slice(),
                [
                    DialogState::Early(..),
                    DialogState::WaitAck(..),
                    DialogState::Terminated(_, TerminatedReason::Timeout)
                ]
            ),
            "{row}"
        );
        assert_eq!(answers, 0, "{row}");
    }
    Ok(())
}

/// A final response whose send fails still ends its transaction: a refusal is
/// sent again and waits for the ACK until Timer H (RFC 3261 §17.2.1), a
/// non-INVITE ends at once and answers a repeat that was already queued
/// (§17.2.2), and a refusal without a connection ends at once.
#[tokio::test]
async fn failed_final_ends_the_transaction() -> crate::Result<()> {
    use crate::transaction::transaction::TransactionEvent;
    let ok = crate::sip::StatusCode::OK;
    let decline = crate::sip::StatusCode::Decline;
    for (method, code, connected, repeated) in [
        (Method::Invite, decline.clone(), true, Some("603 1 INVITE")),
        (Method::Invite, decline, false, None),
        (Method::Subscribe, ok, true, Some("200 1 SUBSCRIBE")),
    ] {
        let row = format!("{method}, connected: {connected}");
        let token = CancellationToken::new();
        let _guard = token.clone().drop_guard();
        let failed = CancellationToken::new();
        let socket = FailingFinal {
            socket: UdpSocket::bind("127.0.0.1:0").await?,
            code,
            failures: 1.into(),
            failed: failed.clone(),
        };
        let option = EndpointOption {
            t1: Duration::from_millis(2),
            t1x64: Duration::from_millis(64 * 2),
            ..Default::default()
        };
        let (mut tx, peer) =
            incoming_request(&token, Some(Arc::new(socket)), option, &method).await?;
        if !connected {
            tx.connection = None;
        }
        let layer = DialogLayer::new(tx.endpoint_inner.clone());
        let (sender, _states) = unbounded_channel();
        tokio::time::timeout(Duration::from_secs(5), async {
            if method == Method::Invite {
                let mut dialog = layer.get_or_create_server_invite(&tx, sender, None, None)?;
                dialog.reject(None, None)?;
                dialog.handle(&mut tx).await
            } else {
                let dialog = layer.get_or_create_server_subscription(&tx, sender, None, None)?;
                dialog.accept(None, None)?;
                let repeat = tx.original.clone().into();
                let repeat = TransactionEvent::Received(repeat, tx.connection.clone());
                tx.tu_sender.send(repeat)?;
                assert!(tx.receive().await.is_none(), "{row}");
                Ok(())
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{row}: still waiting"))?;
        assert_eq!(failed.is_cancelled(), connected, "{row}");
        let wire = responses(&peer).await?;
        assert_eq!(!wire.is_empty(), repeated.is_some(), "{row}: {wire:?}");
        assert!(
            wire.iter().all(|r| Some(r.as_str()) == repeated),
            "{row}: {wire:?}"
        );
    }
    Ok(())
}

/// The responses `peer` receives until none arrives for 100 ms.
async fn responses(peer: &UdpSocket) -> crate::Result<Vec<String>> {
    let mut wire = Vec::new();
    let mut buf = [0; 4096];
    let wait = Duration::from_millis(100);
    while let Ok(received) = tokio::time::timeout(wait, peer.recv_from(&mut buf)).await {
        let SipMessage::Response(resp) = SipMessage::try_from(&buf[..received?.0])? else {
            panic!("expected a response");
        };
        let cseq = resp.cseq_header()?;
        wire.push(format!("{} {}", resp.status_code.code(), cseq.value()));
    }
    Ok(wire)
}

#[tokio::test]
async fn cancelled_invite_repeats_487_until_ack() -> crate::Result<()> {
    for shutdown in [false, true] {
        cancel_and_wait_for_487(shutdown).await?;
    }
    Ok(())
}

async fn cancel_and_wait_for_487(shutdown: bool) -> crate::Result<()> {
    use crate::transaction::{transaction::TransactionEvent, TransactionTimer};

    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    let option = EndpointOption {
        t1: Duration::from_secs(10),
        ..Default::default()
    };
    let (mut dialog, mut tx, _states, peer) = incoming_with_socket(&token, None, option).await?;
    let local = tx
        .connection
        .as_ref()
        .unwrap()
        .get_addr()
        .get_socketaddr()?;
    let endpoint = tx.endpoint_inner.clone();
    let invite = tx.original.clone();
    let cancel = endpoint.make_cancel(&invite)?;
    dialog.ringing(None, None)?;
    let handling = tokio::spawn(async move { dialog.handle(&mut tx).await });
    assert_eq!(responses(&peer).await?, ["180 1 INVITE"]);
    peer.send_to(&cancel.to_bytes(), local).await?;
    let mut buf = [0; 4096];
    let wait = Duration::from_secs(2);
    let len = tokio::time::timeout(wait, peer.recv(&mut buf))
        .await
        .unwrap()?;
    assert!(buf[..len].starts_with(b"SIP/2.0 200 "));
    let len = tokio::time::timeout(wait, peer.recv(&mut buf))
        .await
        .unwrap()?;
    let first = buf[..len].to_vec();
    assert!(first.starts_with(b"SIP/2.0 487 "));
    assert!(!handling.is_finished());
    if shutdown {
        peer.send_to(&invite.to_bytes(), local).await?;
        let len = tokio::time::timeout(wait, peer.recv(&mut buf))
            .await
            .expect("expected a 487 on the repeated INVITE before Timer G")?;
        assert_eq!(&buf[..len], first);
        assert!(!handling.is_finished());
        token.cancel();
        tokio::time::timeout(wait, handling)
            .await
            .expect("handler still waiting for ACK after shutdown")
            .unwrap()?;
        return Ok(());
    }
    let deadline = crate::platform::Instant::now() + endpoint.option.t1;
    let timer = endpoint
        .timers
        .poll(deadline)
        .into_iter()
        .find(|timer| matches!(timer, TransactionTimer::TimerG(..)))
        .expect("Timer G scheduled for the 487 at T1");
    endpoint
        .transactions
        .get(timer.key())
        .unwrap()
        .send(TransactionEvent::Timer(timer))?;
    let len = tokio::time::timeout(wait, peer.recv(&mut buf))
        .await
        .expect("expected a repeated 487 before ACK")?;
    assert_eq!(&buf[..len], first);
    assert!(!handling.is_finished());
    let response = crate::sip::Response::try_from(std::str::from_utf8(&first).unwrap())?;
    let ack = endpoint.make_ack(&invite, &response)?;
    peer.send_to(&ack.to_bytes(), local).await?;
    tokio::time::timeout(wait, handling)
        .await
        .unwrap()
        .unwrap()?;
    Ok(())
}

/// A CANCEL is decided before the INVITE is answered with 487 (RFC 3261 §9.2).
/// An application that responds while the 487 is being sent finds the dialog
/// terminated, and its response is not queued.
#[tokio::test]
async fn response_while_the_487_is_sent_finds_the_dialog_cancelled() -> crate::Result<()> {
    use crate::transaction::transaction::TransactionEvent;
    type Respond = fn(&InviteDialog) -> crate::Result<()>;
    let cases: [(&str, Respond); 3] = [
        ("accept", |dialog| dialog.accept(None, None)),
        ("ringing", |dialog| dialog.ringing(None, None)),
        ("reject", |dialog| dialog.reject(None, None)),
    ];
    for (case, respond) in cases {
        let token = CancellationToken::new();
        let _guard = token.clone().drop_guard();
        let socket = Arc::new(DelayedSendCompletion {
            socket: UdpSocket::bind("127.0.0.1:0").await?,
            status: crate::sip::StatusCode::RequestTerminated,
            sent: CancellationToken::new(),
            release: CancellationToken::new(),
        });
        let (dialog, mut tx, mut states, peer) =
            incoming_with_socket(&token, Some(socket.clone()), EndpointOption::default()).await?;
        let cancel = tx.endpoint_inner.make_cancel(&tx.original)?;
        let ack = tx.make_ack(&dialog.inner.make_response(
            &tx.original,
            crate::sip::StatusCode::RequestTerminated,
            None,
            None,
        ))?;
        dialog.ringing(None, None)?;
        let mut handler = dialog.clone();
        let handling = tokio::spawn(async move { handler.handle(&mut tx).await.map(|_| tx) });
        peer.send_to(&cancel.to_bytes(), socket.socket.local_addr()?)
            .await?;
        tokio::time::timeout(Duration::from_secs(1), socket.sent.cancelled())
            .await
            .expect("the INVITE must be answered with a 487");

        respond(&dialog)?;
        let state = dialog.state();
        assert!(
            matches!(
                state,
                DialogState::Terminated(_, TerminatedReason::UacCancel)
            ),
            "{case}: {state}"
        );
        peer.send_to(&ack.to_bytes(), socket.socket.local_addr()?)
            .await?;
        socket.release.cancel();
        let handled = tokio::time::timeout(Duration::from_secs(1), handling).await;
        let mut tx = handled.expect("handle() must return").unwrap()?;
        assert!(
            !matches!(tx.tu_receiver.try_recv(), Ok(TransactionEvent::Respond(_))),
            "{case}: a response was queued"
        );
        assert_eq!(
            responses(&peer).await?,
            ["180 1 INVITE", "200 1 CANCEL", "487 1 INVITE"],
            "{case}"
        );
        let states = drain(&mut states);
        assert!(
            matches!(
                states.as_slice(),
                [
                    DialogState::Early(..),
                    DialogState::Terminated(_, TerminatedReason::UacCancel)
                ]
            ),
            "{case}: {states:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn early_bye_answers_the_invite_before_cancel() -> crate::Result<()> {
    use crate::sip::{Request, StatusCode};
    use crate::transaction::key::{TransactionKey, TransactionRole};
    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    // The 487 is not repeated before its ACK, however slow the test runs.
    let option = EndpointOption {
        t1: Duration::from_secs(60),
        ..Default::default()
    };
    let (dialog, mut tx, _states, peer) = incoming_with_socket(&token, None, option).await?;
    let connection = tx.connection.clone();
    let uas = connection.as_ref().unwrap().get_addr().get_socketaddr()?;
    let cancel = tx.endpoint_inner.make_cancel(&tx.original)?;
    let ack = tx.make_ack(&dialog.inner.make_response(
        &tx.original,
        StatusCode::RequestTerminated,
        None,
        None,
    ))?;
    dialog.ringing(None, None)?;
    let mut handler = dialog.clone();
    let handling = tokio::spawn(async move { handler.handle(&mut tx).await });
    assert_eq!(responses(&peer).await?, ["180 1 INVITE"]);

    let id = dialog.id();
    let bye = format!(
        "BYE sip:bob@{uas} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {};branch=z9hG4bK-bye\r\n\
         From: <sip:alice@example.com>;tag={}\r\n\
         To: <sip:bob@example.com>;tag={}\r\n\
         Call-ID: {}\r\n\
         CSeq: 2 BYE\r\n\
         Content-Length: 0\r\n\r\n",
        peer.local_addr()?,
        id.remote_tag,
        id.local_tag,
        id.call_id
    );
    let bye = Request::try_from(bye.as_str())?;
    let mut tx = Transaction::new_server(
        TransactionKey::from_request(&bye, TransactionRole::Server)?,
        bye,
        dialog.inner.endpoint_inner.clone(),
        connection,
    );
    dialog.clone().handle(&mut tx).await?;
    let mut answers = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while answers.len() < 2 && tokio::time::Instant::now() < deadline {
        answers.extend(responses(&peer).await?);
    }
    answers.sort();
    assert_eq!(answers, ["200 2 BYE", "487 1 INVITE"]);

    peer.send_to(&cancel.to_bytes(), uas).await?;
    assert_eq!(responses(&peer).await?, ["200 1 CANCEL"]);
    peer.send_to(&ack.to_bytes(), uas).await?;
    let handled = tokio::time::timeout(Duration::from_secs(1), handling).await;
    handled.expect("handle() must return").unwrap()?;
    let state = dialog.state();
    assert!(
        matches!(state, DialogState::Terminated(_, TerminatedReason::UacBye)),
        "{state}"
    );
    let (request, _) = dialog.remote_termination_request().unwrap();
    assert_eq!(request.method, Method::Bye);

    // The application may already have dropped the INVITE transaction.
    let mut uas = super::test_request_after_ack::Uas::new().await;
    let (mut dialog, invite, _states) = uas.invite().await;
    dialog.ringing(None, None)?;
    drop(invite);
    uas.deliver(Method::Bye, 2, "bye", Some(&dialog.id().local_tag))
        .await;
    let mut bye = uas.next_transaction();
    dialog.handle(&mut bye).await?;
    let response = uas.next_final().expect("BYE response");
    assert_eq!(response.cseq_header()?.method()?, Method::Bye);
    assert_eq!(response.status_code, StatusCode::OK);
    Ok(())
}
