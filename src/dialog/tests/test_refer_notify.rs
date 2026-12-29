//! RFC 3515 regression: after an in-dialog REFER is answered (usually 202),
//! the dialog must stay `Confirmed` — the implicit subscription's
//! NOTIFYs are in-dialog requests that need the confirmed dialog. Leaving
//! the dialog in the `Refer` state starved the referrer of every NOTIFY.
use crate::dialog::{
    client_dialog::ClientInviteDialog,
    dialog::{Dialog, DialogInner, DialogState, DialogStateReceiver},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
    server_dialog::ServerInviteDialog,
    DialogId,
};
use crate::sip::{
    headers::subscription_state::{ReferSubscriptionState, SubscriptionTerminationReason},
    prelude::{HasHeaders, HeadersExt},
    Header, Method, Response, SipMessage, StatusCode, Uri,
};
use crate::transaction::endpoint::EndpointOption;
use crate::transaction::key::TransactionRole;
use crate::transport::udp::UdpConnection;
use crate::transport::TransportLayer;
use crate::EndpointBuilder;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};
use tokio_util::sync::CancellationToken;

const CALL_ID: &str = "refer-notify-test";
const FROM_TAG: &str = "referrer-tag";

struct Harness {
    states: DialogStateReceiver,
    dialogs: UnboundedReceiver<InviteDialog>,
    peer: UdpSocket,
    uas: SocketAddr,
}

async fn setup(token: &CancellationToken) -> crate::Result<Harness> {
    setup_with_udp(token, false).await
}

async fn setup_with_udp(token: &CancellationToken, symmetric_udp: bool) -> crate::Result<Harness> {
    let transport_layer = TransportLayer::new(token.child_token());
    let udp = UdpConnection::create_connection(
        "127.0.0.1:0".parse().unwrap(),
        None,
        Some(token.child_token()),
    )
    .await?;
    let uas: SocketAddr = udp.get_addr().get_socketaddr()?;
    transport_layer.add_transport(udp.into());
    let endpoint = EndpointBuilder::new()
        .with_user_agent("rsipstack-test")
        .with_transport_layer(transport_layer)
        .with_cancel_token(token.child_token())
        .with_option(EndpointOption {
            symmetric_udp,
            t1: Duration::from_millis(20),
            t1x64: Duration::from_millis(64 * 20),
            ..Default::default()
        })
        .build();
    let dialog_layer = Arc::new(DialogLayer::new(endpoint.inner.clone()));
    let mut incoming = endpoint.incoming_transactions()?;
    let endpoint_inner = endpoint.inner.clone();
    tokio::spawn(async move {
        let _ = endpoint_inner.serve().await;
    });

    let (state_sender, states) = unbounded_channel();
    let (dialog_sender, dialogs) = unbounded_channel();
    tokio::spawn(async move {
        while let Some(mut tx) = incoming.recv().await {
            let has_to_tag = tx.original.to_header().unwrap().tag().unwrap().is_some();
            let dialog = if has_to_tag {
                dialog_layer.match_dialog(&tx)
            } else if tx.original.method == Method::Invite {
                let dialog = dialog_layer
                    .get_or_create_server_invite(&tx, state_sender.clone(), None, None)
                    .expect("server dialog");
                dialog_sender.send(dialog.clone()).unwrap();
                Some(Dialog::Invite(dialog))
            } else {
                None
            };
            if let Some(mut dialog) = dialog {
                tokio::spawn(async move {
                    let _ = dialog.handle(&mut tx).await;
                });
            }
        }
    });

    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    Ok(Harness {
        states,
        dialogs,
        peer,
        uas,
    })
}

async fn recv_message(
    socket: &UdpSocket,
    buf: &mut [u8],
    wait: Duration,
) -> Option<(String, SocketAddr)> {
    let Ok(Ok((len, src))) = tokio::time::timeout(wait, socket.recv_from(buf)).await else {
        return None;
    };
    Some((String::from_utf8_lossy(&buf[..len]).to_string(), src))
}

/// Send an INVITE from the peer, accept it and ACK the 200. Returns the
/// confirmed dialog, its local tag and the 200 that confirmed it.
async fn establish_confirmed_dialog(
    harness: &mut Harness,
    call_id: &str,
) -> crate::Result<(InviteDialog, String, Response)> {
    let peer_addr = harness.peer.local_addr()?;
    let invite = format!(
        "INVITE sip:bob@{} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {peer_addr};branch=z9hG4bK-{call_id}-inv\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag={FROM_TAG}\r\n\
         To: <sip:bob@example.com>\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 INVITE\r\n\
         Contact: <sip:alice@{peer_addr}>\r\n\
         Content-Length: 0\r\n\r\n",
        harness.uas,
    );
    harness.peer.send_to(invite.as_bytes(), harness.uas).await?;

    let dialog = tokio::time::timeout(Duration::from_secs(2), harness.dialogs.recv())
        .await
        .expect("timeout waiting for the server dialog")
        .unwrap();
    dialog.accept(None, None)?;

    // First 200 OK, remember its To tag.
    let mut buf = vec![0u8; 4096];
    let to_tag = loop {
        let (text, _) = recv_message(&harness.peer, &mut buf, Duration::from_secs(2))
            .await
            .expect("timeout waiting for the first 200");
        if let Ok(SipMessage::Response(resp)) = SipMessage::try_from(text.as_str()) {
            if resp.status_code.code() == 200 {
                break resp
                    .to_header()?
                    .tag()?
                    .expect("the 200 must carry the local tag")
                    .value()
                    .to_string();
            }
        }
    };
    // Confirm the dialog.
    let ack = format!(
        "ACK sip:alice@{peer_addr} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {peer_addr};branch=z9hG4bK-{call_id}-ack\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag={FROM_TAG}\r\n\
         To: <sip:bob@example.com>;tag={to_tag}\r\n\
         Call-ID: {call_id}\r\n\
         CSeq: 1 ACK\r\n\
         Content-Length: 0\r\n\r\n",
    );
    harness.peer.send_to(ack.as_bytes(), harness.uas).await?;

    let invite_response = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let DialogState::Confirmed(_, response) = harness.states.recv().await.unwrap() {
                break response;
            }
        }
    })
    .await
    .expect("the initial INVITE ACK confirms the call");

    Ok((dialog, to_tag, invite_response))
}

/// Receive the next NOTIFY on the peer socket and answer it with 200 so the
/// transaction completes.
async fn recv_notify_and_reply(peer: &UdpSocket) -> crate::Result<String> {
    let mut buf = vec![0u8; 4096];
    loop {
        let (text, src) = recv_message(peer, &mut buf, Duration::from_secs(2))
            .await
            .expect("timeout waiting for the NOTIFY");
        if text.starts_with("NOTIFY") {
            let header = |name: &str| {
                text.lines()
                    .find(|l| l.starts_with(name))
                    .unwrap()
                    .strip_prefix(&format!("{name} "))
                    .unwrap()
                    .to_string()
            };
            let resp = format!(
                "SIP/2.0 200 OK\r\nVia: {}\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: {}\r\nContent-Length: 0\r\n\r\n",
                header("Via:"),
                header("From:"),
                header("To:"),
                header("Call-ID:"),
                header("CSeq:"),
            );
            peer.send_to(resp.as_bytes(), src).await?;
            return Ok(text);
        }
    }
}

/// Answer the NOTIFY the peer receives from `notify`, then check it against
/// the expected `Event`, `Subscription-State` and exact sipfrag body.
async fn expect_notify(
    peer: &UdpSocket,
    notify: tokio::task::JoinHandle<crate::Result<Option<Response>>>,
    expected_event: &str,
    expected_sub_state: &str,
    expected_body: &[u8],
) -> crate::Result<()> {
    let text = recv_notify_and_reply(peer).await?;
    let raw = text.as_bytes();
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("the NOTIFY must have a header/body separator");
    assert_eq!(&raw[sep + 4..], expected_body);

    let SipMessage::Request(req) = SipMessage::try_from(raw).expect("the NOTIFY must parse") else {
        panic!("expected a request");
    };
    assert_eq!(req.method, Method::Notify);
    let mut event = None;
    let mut sub_state = None;
    let mut content_type = None;
    let mut content_length = None;
    for h in req.headers().iter() {
        match h {
            Header::Event(v) => event = Some(v.value().to_string()),
            Header::SubscriptionState(v) => sub_state = Some(v.value().to_string()),
            Header::ContentType(v) => content_type = Some(v.value().to_string()),
            Header::ContentLength(v) => content_length = Some(v.value().to_string()),
            _ => {}
        }
    }
    assert_eq!(event.as_deref(), Some(expected_event));
    assert_eq!(sub_state.as_deref(), Some(expected_sub_state));
    assert_eq!(content_type.as_deref(), Some("message/sipfrag"));
    assert_eq!(content_length, Some(expected_body.len().to_string()));

    let received = tokio::time::timeout(Duration::from_secs(2), notify)
        .await
        .expect("NOTIFY transaction completes")
        .unwrap()?
        .unwrap();
    assert_eq!(received.status_code, StatusCode::OK);
    Ok(())
}

/// A 202 to REFER preserves the original confirmation and the implicit
/// subscription can send its 100 Trying NOTIFY.
#[tokio::test]
async fn test_refer_preserves_invite_confirmation_and_notify_works() -> crate::Result<()> {
    let token = CancellationToken::new();
    let mut harness = setup(&token).await?;
    let (dialog, to_tag, invite_response) =
        establish_confirmed_dialog(&mut harness, CALL_ID).await?;
    let peer_addr = harness.peer.local_addr()?;

    // In-dialog REFER transferring the call elsewhere.
    let refer = format!(
        "REFER sip:bob@{} SIP/2.0\r\n\
         Via: SIP/2.0/UDP {peer_addr};branch=z9hG4bK-rn-refer\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:alice@example.com>;tag={FROM_TAG}\r\n\
         To: <sip:bob@example.com>;tag={to_tag}\r\n\
         Call-ID: {CALL_ID}\r\n\
         CSeq: 2 REFER\r\n\
         Refer-To: <sip:agent@example.com>\r\n\
         Contact: <sip:alice@{peer_addr}>\r\n\
         Content-Length: 0\r\n\r\n",
        harness.uas,
    );
    harness.peer.send_to(refer.as_bytes(), harness.uas).await?;

    // The application answers the REFER with 202 (as an RFC 3515 referee).
    let DialogState::Refer(_, _, handle) =
        tokio::time::timeout(Duration::from_secs(2), harness.states.recv())
            .await
            .expect("REFER event")
            .unwrap()
    else {
        panic!("expected REFER");
    };
    handle
        .reply(StatusCode::Other(202, "Accepted".into()))
        .await?;

    // The referrer sees the 202 ...
    let mut buf = vec![0u8; 4096];
    let saw_202 = loop {
        let (text, _) = recv_message(&harness.peer, &mut buf, Duration::from_secs(2))
            .await
            .expect("timeout waiting for the 202");
        if text.starts_with("SIP/2.0 202") {
            break true;
        }
    };
    assert!(saw_202);

    assert!(matches!(dialog.state(), DialogState::Confirmed(_, r) if r == invite_response));

    // The referrer answers the NOTIFY while its transaction is still live.
    let notifier = dialog.clone();
    let notify =
        tokio::spawn(async move { notifier.notify_refer(StatusCode::Trying, "active").await });
    expect_notify(
        &harness.peer,
        notify,
        "refer",
        "active",
        b"SIP/2.0 100 Trying\r\n",
    )
    .await?;
    assert!(
        harness.states.try_recv().is_err(),
        "REFER published another confirmation"
    );

    token.cancel();
    Ok(())
}

#[test]
fn test_refer_subscription_state_display() {
    assert_eq!(
        ReferSubscriptionState::Active { expires: 60 }.to_string(),
        "active;expires=60"
    );
    for (reason, expected) in [
        (SubscriptionTerminationReason::Deactivated, "deactivated"),
        (SubscriptionTerminationReason::Probation, "probation"),
        (SubscriptionTerminationReason::Rejected, "rejected"),
        (SubscriptionTerminationReason::Timeout, "timeout"),
        (SubscriptionTerminationReason::GiveUp, "giveup"),
        (SubscriptionTerminationReason::NoResource, "noresource"),
        (SubscriptionTerminationReason::Invariant, "invariant"),
    ] {
        assert_eq!(reason.as_str(), expected);
        assert_eq!(
            ReferSubscriptionState::Terminated(reason).to_string(),
            format!("terminated;reason={expected}")
        );
    }
}

/// The NOTIFY body is one sipfrag status line with its reason phrase and
/// CRLF, and `notify_refer_with_id` names the REFER in the `Event` header.
#[tokio::test]
async fn test_notify_refer_wire_format_and_event_id() -> crate::Result<()> {
    let token = CancellationToken::new();
    let mut harness = setup(&token).await?;
    let (dialog, _, _) = establish_confirmed_dialog(&mut harness, "refer-wire-test").await?;

    let notifier = dialog.clone();
    let notify = tokio::spawn(async move {
        notifier
            .notify_refer_with_id(
                2,
                StatusCode::Trying,
                ReferSubscriptionState::Active { expires: 60 },
            )
            .await
    });
    expect_notify(
        &harness.peer,
        notify,
        "refer;id=2",
        "active;expires=60",
        b"SIP/2.0 100 Trying\r\n",
    )
    .await?;

    let notifier = dialog.clone();
    let notify = tokio::spawn(async move {
        notifier
            .notify_refer_with_id(
                7,
                StatusCode::OK,
                ReferSubscriptionState::Terminated(SubscriptionTerminationReason::NoResource),
            )
            .await
    });
    expect_notify(
        &harness.peer,
        notify,
        "refer;id=7",
        "terminated;reason=noresource",
        b"SIP/2.0 200 OK\r\n",
    )
    .await?;

    // The deprecated wrapper's `notify_refer` writes the same status line,
    // with the space of a two-word reason phrase.
    let server_dialog = ServerInviteDialog::try_from(dialog.clone()).unwrap();
    let notify = tokio::spawn(async move {
        server_dialog
            .notify_refer(StatusCode::BusyHere, "terminated;reason=noresource")
            .await
    });
    expect_notify(
        &harness.peer,
        notify,
        "refer",
        "terminated;reason=noresource",
        b"SIP/2.0 486 Busy Here\r\n",
    )
    .await?;

    token.cancel();
    Ok(())
}

#[tokio::test]
async fn test_notify_refer_unconfirmed_dialog_returns_none() -> crate::Result<()> {
    use super::test_dialog_states::{create_invite_request, create_test_endpoint};

    let endpoint = create_test_endpoint().await?;
    let (state_sender, _) = unbounded_channel();
    let (tu_sender, _) = unbounded_channel();
    let id = DialogId {
        call_id: "unconfirmed-refer-notify".into(),
        local_tag: "local".into(),
        remote_tag: "remote".into(),
    };
    let invite = create_invite_request("local", "remote", "unconfirmed-refer-notify");
    let inner = Arc::new(DialogInner::new(
        TransactionRole::Client,
        id,
        invite,
        endpoint.inner.clone(),
        state_sender,
        None,
        Some(Uri::try_from("sip:alice@example.com:5060")?),
        tu_sender,
    )?);

    let client_dialog = ClientInviteDialog {
        inner: inner.clone(),
    };
    assert!(client_dialog
        .notify_refer(StatusCode::Trying, "active")
        .await?
        .is_none());

    let invite_dialog = InviteDialog { inner };
    assert!(invite_dialog
        .notify_refer_with_id(
            2,
            StatusCode::OK,
            ReferSubscriptionState::Terminated(SubscriptionTerminationReason::NoResource),
        )
        .await?
        .is_none());

    Ok(())
}

#[tokio::test]
async fn test_notify_after_dialog_set_connection() -> crate::Result<()> {
    let token = CancellationToken::new();
    let _guard = token.clone().drop_guard();
    let mut harness = setup_with_udp(&token, true).await?;
    let (invite, _, _) = establish_confirmed_dialog(&mut harness, CALL_ID).await?;
    let subscription = invite.as_subscription();
    let moved = UdpSocket::bind("127.0.0.1:0").await?;
    let connection =
        super::test_cancel_2xx_race::peer_connection(&moved, &invite.initial_request()).await?;
    subscription.set_connection(connection);
    let Dialog::ServerSubscription(dialog) = subscription else {
        panic!("expected a server subscription");
    };
    let (response, notify) =
        tokio::try_join!(dialog.notify(None, None), recv_notify_and_reply(&moved))?;
    assert_eq!(response.unwrap().status_code, StatusCode::OK);
    assert!(notify.starts_with(&format!(
        "NOTIFY sip:alice@{} SIP/2.0",
        harness.peer.local_addr()?
    )));
    Ok(())
}
