use super::test_dialog_states::create_invite_request;
use crate::dialog::{
    dialog::{Dialog, DialogInner, DialogState, InviteAck, TerminatedReason, TransactionHandle},
    dialog_layer::DialogLayer,
    invite_dialog::InviteDialog,
    reinvite::ReinviteOptions,
    subscription::ClientSubscriptionDialog,
    DialogId,
};
use crate::sip::{Header, HeadersExt, Method, Request, SipMessage, StatusCode};
use crate::transaction::{
    endpoint::EndpointInnerRef,
    key::{TransactionKey, TransactionRole},
    transaction::{Transaction, TransactionEvent},
    TransactionState, TransactionTimer,
};
use crate::transport::{channel::ChannelConnection, SipAddr, SipConnection, TransportEvent};
use crate::EndpointBuilder;
use futures::FutureExt;
use std::sync::{atomic::Ordering, Arc, Barrier};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

struct Fixture {
    dialog: InviteDialog,
    states: UnboundedReceiver<DialogState>,
    conn: SipConnection,
    wire: UnboundedReceiver<TransportEvent>,
}

impl Fixture {
    async fn new(role: TransactionRole) -> Self {
        let endpoint = EndpointBuilder::new().build();
        let (_, incoming) = unbounded_channel();
        let (outgoing, wire) = unbounded_channel();
        let addr: SipAddr = "127.0.0.1:5060"
            .parse::<std::net::SocketAddr>()
            .unwrap()
            .into();
        let conn: SipConnection =
            ChannelConnection::create_connection(incoming, outgoing, addr, None)
                .await
                .unwrap()
                .into();
        endpoint.inner.transport_layer.add_transport(conn.clone());
        let (dialog, states) = Self::new_dialog(role, endpoint.inner, &conn);
        Self {
            dialog,
            states,
            conn,
            wire,
        }
    }

    fn new_dialog(
        role: TransactionRole,
        endpoint: EndpointInnerRef,
        conn: &SipConnection,
    ) -> (InviteDialog, UnboundedReceiver<DialogState>) {
        let (sender, states) = unbounded_channel();
        let (tu, _) = unbounded_channel();
        let id = DialogId {
            call_id: "overlap".into(),
            local_tag: if role == TransactionRole::Server {
                "bob"
            } else {
                "alice"
            }
            .into(),
            remote_tag: if role == TransactionRole::Server {
                "alice"
            } else {
                "bob"
            }
            .into(),
        };
        let inner = Arc::new(
            DialogInner::new(
                role,
                id.clone(),
                request(Method::Invite, 1),
                endpoint,
                sender,
                None,
                Some("sip:bob@127.0.0.1:5060".try_into().unwrap()),
                tu,
            )
            .unwrap(),
        );
        inner.set_remote_target("sip:peer@127.0.0.1:5060".try_into().unwrap(), None);
        inner.set_server_connection(Some(conn.clone()));
        *inner.state.lock() = DialogState::Confirmed(id, Default::default());
        (InviteDialog::from_inner(inner), states)
    }

    fn transaction(&self, method: Method, cseq: u32) -> Transaction {
        let mut req = request(method, cseq);
        if self.dialog.role() == TransactionRole::Client {
            req.headers
                .unique_push(Header::From("<sip:bob@example.com>;tag=bob".into()));
            req.headers
                .unique_push(Header::To("<sip:alice@example.com>;tag=alice".into()));
        }
        Transaction::new_server(
            TransactionKey::from_request(&req, TransactionRole::Server).unwrap(),
            req,
            self.dialog.inner.endpoint_inner.clone(),
            Some(self.conn.clone()),
        )
    }

    fn update_handle(&mut self) -> TransactionHandle {
        loop {
            match self.states.try_recv().unwrap() {
                DialogState::Updated(_, _, handle) => return handle,
                DialogState::Confirmed(_, _) => (),
                state => panic!("unexpected state: {state}"),
            }
        }
    }

    fn next_request(&mut self, method: Method) -> Request {
        while let Ok(event) = self.wire.try_recv() {
            if let TransportEvent::Incoming(SipMessage::Request(req), _, _) = event {
                if req.method == method {
                    return req;
                }
            }
        }
        panic!("no outgoing {method}");
    }

    fn respond(&self, req: &Request, status: StatusCode, headers: Vec<Header>) {
        let mut response = self
            .dialog
            .inner
            .endpoint_inner
            .make_response(req, status, None);
        for header in headers {
            response.headers.unique_push(header);
        }
        let key = TransactionKey::from_request(req, TransactionRole::Client).unwrap();
        self.dialog
            .inner
            .endpoint_inner
            .transactions
            .get(&key)
            .unwrap()
            .send(TransactionEvent::Received(
                response.into(),
                Some(self.conn.clone()),
            ))
            .unwrap();
    }

    fn assert_local_blocked(&self) {
        assert!(matches!(
            self.dialog.reinvite(None, None).now_or_never(),
            Some(Err(crate::Error::DialogError(
                _,
                _,
                StatusCode::RequestPending
            )))
        ));
    }

    fn assert_local_can_start(&mut self) {
        // Polling sends the INVITE; dropping this owned request future also
        // drops its transaction. This helper must leave no active reservation.
        assert!(self.dialog.reinvite(None, None).now_or_never().is_none());
        self.next_request(Method::Invite);
    }
}

fn assert_pending<T: core::fmt::Debug>(result: crate::Result<T>) {
    assert!(
        matches!(
            result,
            Err(crate::Error::DialogError(_, _, StatusCode::RequestPending))
        ),
        "{result:?}"
    );
}

fn request(method: Method, cseq: u32) -> Request {
    let mut req = create_invite_request("alice", "bob", "overlap");
    req.uri = "sip:bob@127.0.0.1:5060".try_into().unwrap();
    req.headers
        .unique_push(Header::Contact("<sip:peer@127.0.0.1:5060>".into()));
    req.headers.unique_push(Header::Via(
        format!("SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-{cseq}-{method}").into(),
    ));
    req.headers
        .unique_push(Header::CSeq(format!("{cseq} {method}").into()));
    req.method = method;
    req
}

#[tokio::test]
async fn glare_backoff_uses_call_id_owner_window_and_ten_ms_units() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        let f = Fixture::new(role).await;
        for _ in 0..256 {
            let delay = f.dialog.glare_backoff().as_millis();
            match role {
                TransactionRole::Client => assert!((2100..=4000).contains(&delay)),
                TransactionRole::Server => assert!((0..=2000).contains(&delay)),
            }
            assert_eq!(delay % 10, 0, "RFC 3261 section 14.1 uses 10 ms units");
        }
    }
}

#[tokio::test]
async fn second_incoming_invite_is_rejected_before_application_dispatch() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        let mut f = Fixture::new(role).await;
        let mut first = f.transaction(Method::Invite, 10);
        let mut dialog = f.dialog.clone();
        let mut handling = Box::pin(dialog.handle(&mut first));
        assert!(handling.as_mut().now_or_never().is_none());
        let _handle = f.update_handle();
        let mut second = f.transaction(Method::Invite, 11);
        let outcome = f.dialog.clone().handle(&mut second).now_or_never();
        assert!(
            matches!(outcome, Some(Ok(()))),
            "overlap reached application instead of being rejected"
        );
        let response = second.last_response.as_ref().unwrap();
        assert_eq!(response.status_code, StatusCode::ServerInternalError);
        let retry = response
            .headers
            .iter()
            .find_map(|header| match header {
                Header::RetryAfter(value) => Some(value.value().parse::<u32>().unwrap()),
                _ => None,
            })
            .expect("500 must carry Retry-After");
        assert!(retry <= 10);
        assert!(f.states.try_recv().is_err());
    }
}

#[tokio::test]
async fn outgoing_invite_blocks_both_outgoing_entry_points_and_incoming_glare() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        let mut f = Fixture::new(role).await;
        let dialog = f.dialog.clone();
        let mut first = Box::pin(dialog.reinvite(None, None));
        assert!(first.as_mut().now_or_never().is_none());
        assert!(f.wire.try_recv().is_ok(), "first INVITE was not sent");
        for generic in [false, true] {
            let result = if generic {
                f.dialog.request(Method::Invite, None, None).now_or_never()
            } else {
                f.dialog.reinvite(None, None).now_or_never()
            };
            assert!(matches!(
                result,
                Some(Err(crate::Error::DialogError(
                    _,
                    _,
                    StatusCode::RequestPending
                )))
            ));
        }
        let mut incoming = f.transaction(Method::Invite, 10);
        f.dialog
            .clone()
            .handle(&mut incoming)
            .now_or_never()
            .unwrap()
            .unwrap();
        assert_eq!(
            incoming.last_response.as_ref().unwrap().status_code,
            StatusCode::RequestPending
        );
        assert!(f.states.try_recv().is_err());
    }
}

#[tokio::test]
async fn cancelling_handler_future_keeps_reservation_until_transaction_drop() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let mut tx = f.transaction(Method::Invite, 10);
    // now_or_never drops only the borrowing future, not tx.
    assert!(f.dialog.clone().handle(&mut tx).now_or_never().is_none());
    let _handle = f.update_handle();
    f.assert_local_blocked();
    drop(tx);
    f.assert_local_can_start();
    f.assert_local_can_start(); // old cleanup cannot clear a later reservation
}

#[tokio::test]
async fn cancelling_owned_outgoing_future_releases_its_transaction() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let dialog = f.dialog.clone();
    let mut sending = Box::pin(dialog.reinvite(None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    f.next_request(Method::Invite);
    f.assert_local_blocked();
    drop(sending);
    f.assert_local_can_start();
}

#[tokio::test]
async fn server_final_response_allows_remote_retry_but_local_waits_for_ack() {
    for status in [StatusCode::OK, StatusCode::NotAcceptableHere] {
        let mut f = Fixture::new(TransactionRole::Server).await;
        let mut first = f.transaction(Method::Invite, 10);
        let first_events = first.tu_sender.clone();
        let mut dialog = f.dialog.clone();
        let mut handling = Box::pin(dialog.handle(&mut first));
        assert!(handling.as_mut().now_or_never().is_none());
        let handle = f.update_handle();
        handle.reply(status.clone()).await.unwrap();
        assert!(handling.as_mut().now_or_never().is_none());
        f.assert_local_blocked();

        // §14.2 only forbids a second incoming INVITE before the final
        // response. A previous final awaiting its ACK must not reject it.
        let mut second = f.transaction(Method::Invite, 11);
        assert!(f
            .dialog
            .clone()
            .handle(&mut second)
            .now_or_never()
            .is_none());
        let _second_handle = f.update_handle();
        drop(second);
        f.assert_local_blocked();

        first_events
            .send(TransactionEvent::Received(
                request(Method::Ack, 9).into(),
                None,
            ))
            .unwrap();
        assert!(handling.as_mut().now_or_never().is_none());
        f.assert_local_blocked(); // delayed ACK for another CSeq does not release
        first_events
            .send(TransactionEvent::Received(
                request(Method::Ack, 10).into(),
                None,
            ))
            .unwrap();
        assert!(matches!(handling.as_mut().now_or_never(), Some(Ok(()))));
        drop(handling);
        assert!(matches!(
            first.state,
            TransactionState::Confirmed | TransactionState::Terminated
        ));
        f.assert_local_can_start();
        drop(first); // cleanup after the reservation was already released
        f.assert_local_can_start();
    }
}

/// RFC 3261 §12.2.1.1: the CSeq numbers of the requests in a dialog are
/// contiguous, so a re-INVITE that cannot be sent must not take one.
#[tokio::test]
async fn prepared_reinvite_takes_no_cseq_while_the_peers_invite_is_open() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    assert!(f.dialog.info(None, None).now_or_never().is_none());
    let sent = f.next_request(Method::Info).cseq_header().unwrap().seq();
    let sent = sent.unwrap();
    let mut first = f.transaction(Method::Invite, 10);
    let events = first.tu_sender.clone();
    let mut dialog = f.dialog.clone();
    let mut handling = Box::pin(dialog.handle(&mut first));
    assert!(handling.as_mut().now_or_never().is_none());
    f.update_handle().reply(StatusCode::OK).await.unwrap();
    assert!(handling.as_mut().now_or_never().is_none());

    assert_pending(f.dialog.prepare_reinvite(None, None));
    assert_eq!(f.dialog.inner.get_local_seq(), sent);

    let ack = request(Method::Ack, 10).into();
    events.send(TransactionEvent::Received(ack, None)).unwrap();
    assert!(matches!(handling.as_mut().now_or_never(), Some(Ok(()))));
    let prepared = f.dialog.prepare_reinvite(None, Some(b"offer".to_vec()));
    let prepared = prepared.unwrap();
    assert_eq!(prepared.cseq_header().unwrap().seq().unwrap(), sent + 1);

    // A peer's INVITE can still cross the prepared one before it is sent.
    let mut crossing = f.transaction(Method::Invite, 11);
    let mut dialog = f.dialog.clone();
    assert!(dialog.handle(&mut crossing).now_or_never().is_none());
    let options = ReinviteOptions::default();
    assert_pending(f.dialog.send_reinvite(prepared, options).await);
    assert_eq!(f.dialog.inner.get_local_seq(), sent);
}

/// The endpoint takes the initial ACK and a re-INVITE behind it in order, but
/// their handlers can run in either order. Here the re-INVITE's runs first.
#[tokio::test]
async fn reinvite_right_behind_the_initial_ack_is_accepted() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let id = f.dialog.id();
    let endpoint = f.dialog.inner.endpoint_inner.clone();
    let layer = DialogLayer::new(endpoint.clone());
    let registered = Dialog::Invite(f.dialog.clone());
    layer.inner.dialogs.insert(id.clone(), registered);
    *f.dialog.inner.state.lock() = DialogState::WaitAck(id, Default::default());

    let mut initial = f.transaction(Method::Invite, 1);
    *initial.initial_dialog.lock() = Some(Arc::downgrade(&f.dialog.inner));
    initial.reply(StatusCode::OK).await.unwrap();
    let mut dialog = f.dialog.clone();
    let mut handling_initial = Box::pin(dialog.handle(&mut initial));
    assert!(handling_initial.as_mut().now_or_never().is_none());

    let ack = request(Method::Ack, 1);
    endpoint
        .on_received_message(ack.clone().into(), f.conn.clone(), f.conn.get_addr())
        .await
        .unwrap();
    let mut reinvite = f.transaction(Method::Invite, 2);
    let mut dialog = f.dialog.clone();
    let mut handling = Box::pin(dialog.handle(&mut reinvite));
    assert!(
        handling.as_mut().now_or_never().is_none(),
        "re-INVITE was refused"
    );

    // The application sees the ACK's answer, one Confirmed, then the re-INVITE.
    assert_eq!(f.dialog.last_remote_ack().unwrap().body, ack.body);
    let confirmed = f.states.try_recv();
    assert!(matches!(confirmed, Ok(DialogState::Confirmed(..))));
    let updated = f.states.try_recv();
    assert!(matches!(updated, Ok(DialogState::Updated(..))));
    let initial_done = handling_initial.as_mut().now_or_never();
    assert!(matches!(initial_done, Some(Ok(()))));
    assert!(f.states.try_recv().is_err());
}

#[tokio::test]
async fn terminated_dialog_delivers_no_mid_dialog_events_and_answers_late_bye() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        let mut f = Fixture::new(role).await;
        let id = f.dialog.id();
        *f.dialog.inner.state.lock() = DialogState::Terminated(id, TerminatedReason::UacBye);

        for (seq, method) in (2..).zip([
            Method::Invite,
            Method::Update,
            Method::Info,
            Method::Options,
            Method::Refer,
            Method::Message,
        ]) {
            let mut tx = f.transaction(method.clone(), seq);
            f.dialog.clone().handle(&mut tx).await.unwrap();
            let TransportEvent::Incoming(SipMessage::Response(resp), _, _) =
                f.wire.try_recv().unwrap()
            else {
                panic!("expected a response to {method} on {role:?}");
            };
            assert_eq!(resp.status_code, StatusCode::CallTransactionDoesNotExist);
            assert!(f.states.try_recv().is_err());
        }

        let mut bye = f.transaction(Method::Bye, 20);
        f.dialog.clone().handle(&mut bye).await.unwrap();
        let TransportEvent::Incoming(SipMessage::Response(resp), _, _) = f.wire.try_recv().unwrap()
        else {
            panic!("expected 200 OK for late BYE on {role:?}");
        };
        assert_eq!(resp.status_code, StatusCode::OK);
        assert!(f.dialog.remote_termination_request().is_none());
        assert!(f.states.try_recv().is_err());
    }
}

#[tokio::test]
#[allow(deprecated)]
async fn legacy_client_dialog_handles_early_requests_without_confirming() {
    use crate::dialog::client_dialog::ClientInviteDialog;

    for method in [Method::Update, Method::Info, Method::Options] {
        let mut f = Fixture::new(TransactionRole::Client).await;
        *f.dialog.inner.state.lock() = DialogState::Early(f.dialog.id(), Default::default());
        let mut legacy = ClientInviteDialog::try_from(f.dialog.clone()).unwrap();
        let mut tx = f.transaction(method.clone(), 2);
        let handler = async { legacy.handle(&mut tx).await.unwrap() };
        let application = async {
            let handle = match f.states.recv().await.unwrap() {
                DialogState::Updated(_, _, h)
                | DialogState::Info(_, _, h)
                | DialogState::Options(_, _, h) => h,
                other => panic!("expected {method} event, got {other}"),
            };
            handle.reply(StatusCode::OK).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            tokio::join!(handler, application);
        })
        .await
        .unwrap();
        assert!(matches!(legacy.state(), DialogState::Early(..)));
        assert!(f.states.try_recv().is_err());
        let TransportEvent::Incoming(SipMessage::Response(resp), _, _) = f.wire.try_recv().unwrap()
        else {
            panic!("expected response to {method}");
        };
        assert_eq!(resp.status_code, StatusCode::OK);
    }
}

#[tokio::test]
async fn server_ack_timeout_releases_reservation() {
    for status in [StatusCode::OK, StatusCode::NotAcceptableHere] {
        let mut f = Fixture::new(TransactionRole::Server).await;
        let mut tx = f.transaction(Method::Invite, 10);
        assert!(f.dialog.clone().handle(&mut tx).now_or_never().is_none());
        let _handle = f.update_handle();
        tx.reply(status.clone()).await.unwrap();
        f.assert_local_blocked();
        let timer = if status == StatusCode::OK {
            TransactionTimer::TimerL(tx.key.clone())
        } else {
            TransactionTimer::TimerD(tx.key.clone())
        };
        tx.tu_sender.send(TransactionEvent::Timer(timer)).unwrap();
        assert!(matches!(tx.receive().now_or_never(), Some(None)));
        assert_eq!(tx.state, TransactionState::Terminated);
        f.assert_local_can_start();
    }
}

#[tokio::test]
async fn client_final_response_or_timeout_allows_next_invite() {
    for status in [
        StatusCode::OK,
        StatusCode::NotAcceptableHere,
        StatusCode::RequestPending,
        StatusCode::RequestTimeout,
    ] {
        let mut f = Fixture::new(TransactionRole::Client).await;
        let dialog = f.dialog.clone();
        let mut sending = Box::pin(dialog.reinvite(None, None));
        assert!(sending.as_mut().now_or_never().is_none());
        let req = f.next_request(Method::Invite);
        f.assert_local_blocked();
        if status == StatusCode::RequestTimeout {
            let key = TransactionKey::from_request(&req, TransactionRole::Client).unwrap();
            f.dialog
                .inner
                .endpoint_inner
                .transactions
                .get(&key)
                .unwrap()
                .send(TransactionEvent::Timer(TransactionTimer::TimerB(key)))
                .unwrap();
        } else {
            f.respond(
                &req,
                status.clone(),
                vec![Header::Contact("<sip:peer@127.0.0.1:5060>".into())],
            );
        }
        let response = sending.as_mut().now_or_never().unwrap().unwrap().unwrap();
        assert_eq!(response.status_code, status);
        f.assert_local_can_start();
    }
}

#[tokio::test]
async fn auth_retry_reserves_its_new_invite_transaction() {
    use crate::dialog::authenticate::Credential;
    for status in [
        StatusCode::Unauthorized,
        StatusCode::ProxyAuthenticationRequired,
    ] {
        let mut f = Fixture::new(TransactionRole::Client).await;
        Arc::get_mut(&mut f.dialog.inner).unwrap().credential = Some(Credential {
            username: "alice".into(),
            password: "secret".into(),
            ..Default::default()
        });
        let dialog = f.dialog.clone();
        let mut sending = Box::pin(dialog.reinvite(None, None));
        assert!(sending.as_mut().now_or_never().is_none());
        let req = f.next_request(Method::Invite);
        let value = "Digest realm=\"test\", nonce=\"challenge\", algorithm=MD5";
        let challenge = if status == StatusCode::Unauthorized {
            Header::WwwAuthenticate(value.into())
        } else {
            Header::ProxyAuthenticate(value.into())
        };
        f.respond(&req, status, vec![challenge]);
        assert!(sending.as_mut().now_or_never().is_none());
        let retry = f.next_request(Method::Invite);
        assert!(
            retry.cseq_header().unwrap().seq().unwrap() > req.cseq_header().unwrap().seq().unwrap()
        );
        f.assert_local_blocked();
        f.respond(
            &retry,
            StatusCode::OK,
            vec![Header::Contact("<sip:peer@127.0.0.1:5060>".into())],
        );
        assert!(matches!(sending.as_mut().now_or_never(), Some(Ok(Some(_)))));
        f.assert_local_can_start();
    }
}

/// The retry continues our INVITE. One of the peer that has arrived meanwhile
/// and that no task serves yet does not prevent it, and is glare afterwards.
#[tokio::test]
async fn auth_retry_goes_out_beside_an_invite_that_no_task_serves() {
    use crate::dialog::authenticate::Credential;
    let mut f = Fixture::new(TransactionRole::Client).await;
    Arc::get_mut(&mut f.dialog.inner).unwrap().credential = Some(Credential {
        username: "alice".into(),
        password: "secret".into(),
        ..Default::default()
    });
    let dialog = f.dialog.clone();
    let mut sending = Box::pin(dialog.reinvite(None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    let req = f.next_request(Method::Invite);
    let value = "Digest realm=\"test\", nonce=\"challenge\", algorithm=MD5";
    let challenge = Header::WwwAuthenticate(value.into());
    f.respond(&req, StatusCode::Unauthorized, vec![challenge]);
    let mut incoming = f.transaction(Method::Invite, 10);
    incoming.reserve_arrived_invite(&f.dialog.inner.invite_usage);
    let sent = sending.as_mut().now_or_never();
    assert!(sent.is_none(), "{sent:?}");
    f.next_request(Method::Invite);

    let mut dialog = f.dialog.clone();
    let refused = dialog.handle(&mut incoming).now_or_never();
    assert!(matches!(refused, Some(Ok(()))));
    let response = incoming.last_response.as_ref().unwrap();
    assert_eq!(response.status_code, StatusCode::RequestPending);
}

#[tokio::test]
async fn non_invite_requests_and_bye_remain_available_while_invite_pending() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let dialog = f.dialog.clone();
    let mut sending = Box::pin(dialog.reinvite(None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    let invite = f.next_request(Method::Invite);
    for method in [Method::Info, Method::Update, Method::Options] {
        let mut request = Box::pin(dialog.request(method.clone(), None, None));
        assert!(request.as_mut().now_or_never().is_none());
        let wire_request = f.next_request(method);
        f.respond(&wire_request, StatusCode::OK, vec![]);
        assert!(matches!(request.as_mut().now_or_never(), Some(Ok(Some(_)))));
        f.assert_local_blocked();
    }
    let mut bye = Box::pin(dialog.bye());
    assert!(bye.as_mut().now_or_never().is_none());
    let wire_bye = f.next_request(Method::Bye);
    f.respond(&wire_bye, StatusCode::OK, vec![]);
    bye.await.unwrap();
    assert!(dialog.inner.is_terminated());
    f.respond(&invite, StatusCode::NotAcceptableHere, vec![]);
    // BYE already terminated the dialog and aborted the in-flight re-INVITE
    // via `TransactionEvent::Terminate`, releasing the invite reservation.
    assert!(matches!(sending.as_mut().now_or_never(), Some(Ok(None))));
    assert!(dialog.inner.is_terminated());
    assert!(matches!(
        dialog.reinvite(None, None).now_or_never(),
        Some(Ok(None))
    ));
}

#[tokio::test]
async fn bye_ends_pending_and_later_requests() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        for method in [Method::Update, Method::Invite] {
            let mut f = Fixture::new(role).await;
            let mut pending = f.transaction(method, 2);
            let mut handler = f.dialog.clone();
            let mut serving = Box::pin(handler.handle(&mut pending));
            assert!(serving.as_mut().now_or_never().is_none());
            let handle = f.update_handle();
            let mut bye = f.transaction(Method::Bye, 3);
            f.dialog.handle(&mut bye).await.unwrap();
            drop(handle);
            let _ = serving.now_or_never();
            assert_eq!(
                pending.last_response.as_ref().unwrap().status_code,
                StatusCode::RequestTerminated
            );

            let mut info = f.transaction(Method::Info, 4);
            f.dialog.handle(&mut info).await.unwrap();
            assert_eq!(
                info.last_response.as_ref().unwrap().status_code,
                StatusCode::RequestTerminated
            );

            assert!(matches!(
                f.states.try_recv(),
                Ok(DialogState::Terminated(..))
            ));
            for (method, seq) in [(Method::Notify, 5), (Method::Subscribe, 6)] {
                let mut tx = f.transaction(method.clone(), seq);
                let mut serving = Box::pin(f.dialog.handle(&mut tx));
                assert!(serving.as_mut().now_or_never().is_none());
                let handle = match f.states.try_recv().unwrap() {
                    DialogState::Notify(_, _, handle) if method == Method::Notify => handle,
                    DialogState::Updated(_, _, handle) if method == Method::Subscribe => handle,
                    state => panic!("unexpected {state} for {method}"),
                };
                handle.reply(StatusCode::OK).await.unwrap();
                serving.await.unwrap();
                assert_eq!(
                    tx.last_response.as_ref().unwrap().status_code,
                    StatusCode::OK
                );
                assert!(f.dialog.state().is_terminated());
            }
        }
    }
}

#[tokio::test]
async fn simultaneous_clones_start_only_one_outgoing_invite() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let barrier = std::sync::Barrier::new(8);
    let runtime = tokio::runtime::Handle::current();
    let winners = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..8)
            .map(|_| {
                let dialog = &f.dialog;
                let barrier = &barrier;
                let runtime = &runtime;
                scope.spawn(move || {
                    let _entered = runtime.enter();
                    let mut sending = Box::pin(dialog.reinvite(None, None));
                    barrier.wait();
                    let outcome = sending.as_mut().now_or_never();
                    barrier.wait(); // retain the winning transaction until all attempted
                    match outcome {
                        None => 1,
                        Some(Err(crate::Error::DialogError(_, _, StatusCode::RequestPending))) => 0,
                        other => panic!("unexpected result: {other:?}"),
                    }
                })
            })
            .collect();
        workers
            .into_iter()
            .map(|w| w.join().unwrap())
            .sum::<usize>()
    });
    assert_eq!(winners, 1);
    f.next_request(Method::Invite);
    assert!(
        f.wire.try_recv().is_err(),
        "more than one INVITE reached the wire"
    );
    f.assert_local_can_start();
}

#[tokio::test]
async fn client_accepted_retransmission_window_does_not_block_next_invite() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let req = request(Method::Invite, 10);
    let mut tx = Transaction::new_client(
        TransactionKey::from_request(&req, TransactionRole::Client).unwrap(),
        req.clone(),
        f.dialog.inner.endpoint_inner.clone(),
        Some(f.conn.clone()),
    );
    f.dialog.inner.reserve_invite(&tx).unwrap();
    tx.send().await.unwrap();
    f.next_request(Method::Invite);
    f.assert_local_blocked();
    f.respond(
        &req,
        StatusCode::OK,
        vec![Header::Contact("<sip:peer@127.0.0.1:5060>".into())],
    );
    assert!(matches!(
        tx.receive().now_or_never(),
        Some(Some(SipMessage::Response(_)))
    ));
    assert_eq!(tx.state, TransactionState::Accepted);
    f.assert_local_can_start();
    // Retransmitted 2xx and eventual cleanup of the old transaction must not
    // clear the next transaction's independently acquired reservation.
    let dialog = f.dialog.clone();
    let mut next = Box::pin(dialog.reinvite(None, None));
    assert!(next.as_mut().now_or_never().is_none());
    f.respond(
        &req,
        StatusCode::OK,
        vec![Header::Contact("<sip:peer@127.0.0.1:5060>".into())],
    );
    assert!(matches!(tx.receive().now_or_never(), Some(Some(_))));
    drop(tx);
    f.assert_local_blocked();
}

#[tokio::test]
async fn dialog_token_is_cancelled_when_terminated_is_published() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    struct CheckToken(crate::platform::CancellationToken);
    impl std::task::Wake for CheckToken {
        fn wake(self: Arc<Self>) {
            assert!(self.0.is_cancelled());
        }
    }
    let token = f.dialog.cancel_token().clone();
    assert!(!token.is_cancelled());
    let waker = std::task::Waker::from(Arc::new(CheckToken(token.clone())));
    let mut cx = std::task::Context::from_waker(&waker);
    assert!(f.states.poll_recv(&mut cx).is_pending());
    let mut bye = f.transaction(Method::Bye, 2);
    f.dialog.handle(&mut bye).await.unwrap();
    assert!(matches!(
        f.states.try_recv(),
        Ok(DialogState::Terminated(..))
    ));
    assert!(token.is_cancelled());
}

#[tokio::test]
async fn dropping_bye_before_or_after_the_write_still_ends_the_dialog() {
    for before_write in [true, false] {
        let mut f = Fixture::new(TransactionRole::Client).await;
        let (_, incoming) = unbounded_channel();
        let (outgoing, mut wire) = tokio::sync::mpsc::channel(1);
        let permit = if before_write {
            Some(outgoing.reserve().await.unwrap())
        } else {
            None
        };
        let conn = ChannelConnection::create_connection_bounded(
            incoming,
            outgoing.clone(),
            f.conn.get_addr().clone(),
            None,
        )
        .await
        .unwrap();
        f.dialog.inner.set_server_connection(Some(conn.into()));

        let before = f.dialog.inner.get_local_seq();
        assert!(f.dialog.bye().now_or_never().is_none());
        assert_eq!(f.dialog.inner.get_local_seq(), before + 1);
        assert_eq!(wire.is_empty(), before_write);
        drop(permit);
        let TransportEvent::Incoming(SipMessage::Request(bye), _, _) = wire.recv().await.unwrap()
        else {
            panic!("expected BYE");
        };
        assert_eq!(bye.method, Method::Bye);
        f.dialog.bye().await.unwrap();
        f.respond(&bye, StatusCode::OK, vec![]);
        assert!(matches!(
            f.states.recv().await,
            Some(DialogState::Terminated(_, TerminatedReason::UacBye))
        ));
        assert!(wire.is_empty());
        assert_eq!(f.dialog.inner.get_local_seq(), before + 1);
    }
}

#[tokio::test]
async fn bye_through_request_returns_481_and_ends_the_dialog() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        let mut f = Fixture::new(role).await;
        let dialog = f.dialog.clone();
        let mut sending = std::pin::pin!(dialog.request(Method::Bye, None, None));
        assert!(sending.as_mut().now_or_never().is_none());
        let bye = f.next_request(Method::Bye);
        assert!(dialog.inner.is_confirmed());
        f.respond(&bye, StatusCode::CallTransactionDoesNotExist, vec![]);
        let response = sending.await.unwrap().unwrap();
        assert_eq!(
            response.status_code,
            StatusCode::CallTransactionDoesNotExist
        );
        assert!(matches!(
            (role, dialog.state()),
            (
                TransactionRole::Client,
                DialogState::Terminated(_, TerminatedReason::UacBye)
            ) | (
                TransactionRole::Server,
                DialogState::Terminated(_, TerminatedReason::UasBye)
            )
        ));
    }
}

#[tokio::test]
async fn bye_writes_after_shutdown_when_the_send_queue_is_free() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    f.dialog.inner.endpoint_inner.cancel_token.cancel();
    assert!(f.dialog.bye().await.is_err());
    f.next_request(Method::Bye);
    assert!(f.wire.try_recv().is_err());
}

#[tokio::test]
async fn shutdown_ends_a_bye_waiting_in_the_send_queue() {
    let f = Fixture::new(TransactionRole::Client).await;
    let (outgoing, wire) = tokio::sync::mpsc::channel(1);
    let _permit = outgoing.reserve().await.unwrap();
    let conn = ChannelConnection::create_connection_bounded(
        unbounded_channel().1,
        outgoing.clone(),
        f.conn.get_addr().clone(),
        None,
    )
    .await
    .unwrap();
    let dialog = f.dialog;
    dialog.inner.set_server_connection(Some(conn.into()));
    let mut update = std::pin::pin!(dialog.update(None, None));
    assert!(update.as_mut().now_or_never().is_none());
    let mut bye = std::pin::pin!(dialog.bye());
    assert!(bye.as_mut().now_or_never().is_none());
    dialog.inner.endpoint_inner.cancel_token.cancel();
    let result = tokio::time::timeout(std::time::Duration::from_secs(1), bye).await;
    assert!(matches!(result, Ok(Err(_))), "{result:?}");
    assert!(matches!(
        dialog.state(),
        DialogState::Terminated(_, TerminatedReason::UacBye)
    ));
    assert!(matches!(
        update.now_or_never(),
        Some(Err(crate::Error::Error(message))) if message == "endpoint shut down during request"
    ));
    assert!(wire.is_empty());
}

#[tokio::test]
async fn queued_bye_through_request_is_skipped_after_the_peers_bye() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let dialog = f.dialog.clone();
    let before = dialog.inner.get_local_seq();
    let queue = dialog.inner.outgoing.lock().await;
    let mut sending = std::pin::pin!(dialog.request(Method::Bye, None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    let mut bye = f.transaction(Method::Bye, 2);
    f.dialog.handle(&mut bye).await.unwrap();
    assert!(matches!(
        f.wire.try_recv(),
        Ok(TransportEvent::Incoming(SipMessage::Response(_), _, _))
    ));
    drop(queue);
    tokio::select! {
        result = &mut sending => assert!(matches!(result, Ok(None))),
        event = f.wire.recv() => panic!("unexpected outgoing BYE: {event:?}"),
    }
    assert_eq!(dialog.inner.get_local_seq(), before);
    assert!(f.wire.try_recv().is_err());
}

#[tokio::test]
async fn simultaneous_byes_send_one_request() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let dialog = f.dialog.clone();
    let queue = dialog.inner.outgoing.lock().await;
    let mut first = Box::pin(dialog.bye());
    assert!(first.as_mut().now_or_never().is_none());
    let mut second = Box::pin(dialog.bye());
    assert!(second.as_mut().now_or_never().is_none());
    drop(queue);
    second.await.unwrap();
    let bye = f.next_request(Method::Bye);
    assert_eq!(
        dialog.inner.get_local_seq(),
        bye.cseq_header().unwrap().seq().unwrap()
    );
    assert!(f.wire.try_recv().is_err());
    assert!(f.states.try_recv().is_err());
    f.respond(&bye, StatusCode::OK, vec![]);
    first.await.unwrap();
    assert!(matches!(
        f.states.try_recv(),
        Ok(DialogState::Terminated(_, TerminatedReason::UacBye))
    ));
}

#[tokio::test]
async fn timer_l_does_not_send_a_second_bye() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let dialog = f.dialog.clone();
    let mut update = Box::pin(dialog.update(None, None));
    assert!(update.as_mut().now_or_never().is_none());
    f.next_request(Method::Update);
    let mut sending = Box::pin(dialog.bye());
    assert!(sending.as_mut().now_or_never().is_none());
    let bye = f.next_request(Method::Bye);
    let mut expired = f.transaction(Method::Invite, 2);
    expired.state = TransactionState::Terminated;
    assert!(dialog
        .inner
        .end_session_without_ack(&expired, true)
        .now_or_never()
        .is_some());
    assert!(f.wire.try_recv().is_err());
    assert!(f.states.try_recv().is_err());
    assert!(update.as_mut().now_or_never().is_none());
    f.respond(&bye, StatusCode::OK, vec![]);
    sending.await.unwrap();
    assert!(matches!(update.now_or_never(), Some(Ok(None))));
    assert!(matches!(
        f.states.try_recv(),
        Ok(DialogState::Terminated(_, TerminatedReason::UasBye))
    ));
}

#[tokio::test]
async fn queued_ok_fails_when_487_answers_the_reinvite() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let (outgoing, mut wire) = tokio::sync::mpsc::channel(1);
    let permit = outgoing.clone().reserve_owned().await.unwrap();
    let addr = f.conn.get_addr().clone();
    f.conn =
        ChannelConnection::create_connection_bounded(unbounded_channel().1, outgoing, addr, None)
            .await
            .unwrap()
            .into();
    let mut invite = f.transaction(Method::Invite, 2);
    let mut dialog = f.dialog.clone();
    let mut handling = std::pin::pin!(dialog.handle(&mut invite));
    assert!(handling.as_mut().now_or_never().is_none());
    let handle = f.update_handle();
    handle.reply(StatusCode::RequestTerminated).await.unwrap();
    let mut ok = Box::pin(handle.reply_and_wait(StatusCode::OK));
    assert!(ok.as_mut().now_or_never().is_none());
    assert!(handling.as_mut().now_or_never().is_none());
    assert!(handle.is_closed());
    assert!(
        matches!(ok.now_or_never(), Some(Err(crate::Error::Error(message))) if message == "the response was dropped")
    );

    drop(permit);
    let _ = handling.as_mut().now_or_never();
    let Ok(TransportEvent::Incoming(SipMessage::Response(response), _, _)) = wire.try_recv() else {
        panic!("expected re-INVITE response");
    };
    assert_eq!(response.status_code, StatusCode::RequestTerminated);
}

#[tokio::test]
async fn respond_and_wait_reports_a_failed_final_write() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let mut invite = f.transaction(Method::Invite, 2);
    let mut dialog = f.dialog.clone();
    let mut handling = std::pin::pin!(dialog.handle(&mut invite));
    assert!(handling.as_mut().now_or_never().is_none());
    let handle = f.update_handle();
    drop(f.wire);
    let (sent, handled) = tokio::join!(
        handle.respond_and_wait(StatusCode::OK, None, None),
        handling
    );
    assert!(handled.is_err());
    assert!(
        matches!(sent, Err(crate::Error::Error(message)) if message == "the response was dropped")
    );
}

#[tokio::test]
async fn superseded_reinvite_leaves_the_next_cseq_available() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let before = f.dialog.inner.get_local_seq();
    let options = ReinviteOptions::default();
    let request = f
        .dialog
        .prepare_reinvite(None, Some(b"offer".to_vec()))
        .unwrap();
    let inner = f.dialog.inner.clone();
    let queue = inner.outgoing.lock().await;
    let superseded = options.superseded.clone();
    let mut sending = std::pin::pin!(inner.do_reinvite(request, options));
    assert!(sending.as_mut().now_or_never().is_none());
    f.assert_local_blocked();
    superseded.cancel();
    drop(queue);
    tokio::select! {
        result = &mut sending => assert!(matches!(result, Err(crate::Error::Error(message)) if message == "re-INVITE was superseded")),
        event = f.wire.recv() => panic!("unexpected request: {event:?}"),
    }
    assert!(f.wire.try_recv().is_err());
    assert_eq!(f.dialog.inner.get_local_seq(), before);

    let dialog = f.dialog.clone();
    let mut next = Box::pin(dialog.reinvite(None, Some(b"new offer".to_vec())));
    assert!(next.as_mut().now_or_never().is_none());
    let invite = f.next_request(Method::Invite);
    assert_eq!(invite.cseq_header().unwrap().seq().unwrap(), before + 1);
    f.respond(&invite, StatusCode::OK, vec![]);
    assert_eq!(next.await.unwrap().unwrap().status_code, StatusCode::OK);
}

/// RFC 3261 §15.1.1: the session is over once our BYE is handed to its
/// transaction, although the dialog is confirmed until the BYE is answered.
#[tokio::test]
async fn no_invite_is_sent_behind_our_unanswered_bye() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let prepared = f.dialog.prepare_reinvite(None, Some(b"offer".to_vec()));
    let dialog = f.dialog.clone();
    let mut bye = Box::pin(dialog.bye());
    assert!(bye.as_mut().now_or_never().is_none());
    let sent = f.next_request(Method::Bye).cseq_header().unwrap().seq();
    assert!(f.dialog.inner.is_confirmed());

    let options = ReinviteOptions::default();
    let sending = f.dialog.send_reinvite(prepared.unwrap(), options);
    let refused = tokio::time::timeout(std::time::Duration::from_secs(1), sending).await;
    assert!(matches!(refused, Ok(Err(_))), "{refused:?}");
    let refused = f.dialog.reinvite(None, None).now_or_never();
    assert!(matches!(refused, Some(Ok(None))), "{refused:?}");
    assert!(f.wire.try_recv().is_err());
    assert_eq!(f.dialog.inner.get_local_seq(), sent.unwrap());

    let prepared = f.dialog.prepare_reinvite(None, Some(b"offer".to_vec()));
    let options = ReinviteOptions::default();
    let sending = f.dialog.send_reinvite(prepared.unwrap(), options);
    let refused = tokio::time::timeout(std::time::Duration::from_secs(1), sending).await;
    assert!(matches!(refused, Ok(Err(_))), "{refused:?}");
    assert!(f.wire.try_recv().is_err());

    // A request that crossed our BYE does not reach the application.
    let mut crossing = f.transaction(Method::Invite, 2);
    f.dialog.handle(&mut crossing).await.unwrap();
    assert_eq!(
        crossing.last_response.as_ref().unwrap().status_code,
        StatusCode::CallTransactionDoesNotExist
    );
    assert!(f.states.try_recv().is_err());

    // A server dialog can send its BYE before the ACK for its 200 has come.
    let mut f = Fixture::new(TransactionRole::Server).await;
    let waiting = DialogState::WaitAck(f.dialog.id(), Default::default());
    *f.dialog.inner.state.lock() = waiting;
    let dialog = f.dialog.clone();
    let mut bye = Box::pin(dialog.bye());
    assert!(bye.as_mut().now_or_never().is_none());
    f.next_request(Method::Bye);
    let mut crossing = f.transaction(Method::Update, 2);
    f.dialog.handle(&mut crossing).await.unwrap();
    assert_eq!(
        crossing.last_response.as_ref().unwrap().status_code,
        StatusCode::CallTransactionDoesNotExist
    );
    assert!(f.states.try_recv().is_err());
}

/// Only our BYE or the end of the dialog stops an INVITE. A subscription can
/// send one before it is confirmed.
#[tokio::test]
async fn invite_of_an_unconfirmed_subscription_is_sent() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let calling = DialogState::Calling(f.dialog.id());
    *f.dialog.inner.state.lock() = calling;
    let subscription = ClientSubscriptionDialog {
        inner: f.dialog.inner.clone(),
    };
    let mut sending = Box::pin(subscription.request(Method::Invite, None, None));
    let refused = sending.as_mut().now_or_never();
    assert!(refused.is_none(), "{refused:?}");
    f.next_request(Method::Invite);
}

#[tokio::test]
async fn invite_that_waits_behind_our_bye_is_not_sent() {
    for (method, prepared) in [
        (Method::Invite, false),
        (Method::Invite, true),
        (Method::Update, false),
        (Method::Info, false),
        (Method::Options, false),
        (Method::Refer, false),
        (Method::Message, false),
    ] {
        let mut f = Fixture::new(TransactionRole::Client).await;
        let request = f.dialog.prepare_reinvite(None, Some(b"offer".to_vec()));
        let inner = f.dialog.inner.clone();
        let queue = inner.outgoing.lock().await;
        let dialog = f.dialog.clone();
        let mut bye = Box::pin(dialog.bye());
        assert!(bye.as_mut().now_or_never().is_none());
        let options = ReinviteOptions::default();
        let mut sending = if prepared {
            inner.do_reinvite(request.unwrap(), options).boxed()
        } else {
            dialog.request(method, None, None).boxed()
        };
        assert!(sending.as_mut().now_or_never().is_none());
        drop(queue);

        let Some(TransportEvent::Incoming(SipMessage::Request(bye), _, _)) = f.wire.recv().await
        else {
            panic!("expected BYE");
        };
        assert_eq!(bye.method, Method::Bye);
        let sent = bye.cseq_header().unwrap().seq();
        let refused = sending.as_mut().now_or_never();
        assert!(
            matches!(refused, Some(Ok(None) | Err(crate::Error::Error(_)))),
            "{refused:?}"
        );
        assert!(f.wire.try_recv().is_err());
        assert_eq!(inner.get_local_seq(), sent.unwrap());
    }
}

/// The retry after a challenge is a new request too (RFC 5407 §2).
#[tokio::test]
async fn challenged_update_is_not_repeated_behind_our_bye() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    Arc::get_mut(&mut f.dialog.inner).unwrap().credential =
        Some(crate::dialog::authenticate::Credential {
            username: "alice".into(),
            password: "secret".into(),
            ..Default::default()
        });
    let dialog = f.dialog.clone();
    let mut update = Box::pin(dialog.update(None, None));
    assert!(update.as_mut().now_or_never().is_none());
    let request = f.next_request(Method::Update);
    let mut bye = Box::pin(dialog.bye());
    assert!(bye.as_mut().now_or_never().is_none());
    f.next_request(Method::Bye);

    let challenge = "Digest realm=\"test\", nonce=\"challenge\", algorithm=MD5";
    f.respond(
        &request,
        StatusCode::Unauthorized,
        vec![Header::WwwAuthenticate(challenge.into())],
    );
    let Some(Ok(Some(response))) = update.as_mut().now_or_never() else {
        panic!("the challenge is the result");
    };
    assert_eq!(response.status_code, StatusCode::Unauthorized);
    assert!(f.wire.try_recv().is_err());
}

/// The subscription view shares the state of the call. Ending an unanswered
/// call through it answers the INVITE as well.
#[tokio::test]
async fn unsubscribing_an_unanswered_call_answers_its_invite() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let (sender, mut invite) = unbounded_channel();
    Arc::get_mut(&mut f.dialog.inner).unwrap().tu_sender = sender;
    let early = DialogState::Early(f.dialog.id(), Default::default());
    *f.dialog.inner.state.lock() = early;
    let Dialog::ServerSubscription(subscription) = f.dialog.as_subscription() else {
        panic!("a server dialog has a server subscription");
    };
    subscription.unsubscribe().await.unwrap();
    let Ok(TransactionEvent::Respond(response)) = invite.try_recv() else {
        panic!("the INVITE gets a final response");
    };
    assert_eq!(response.status_code, StatusCode::RequestTerminated);
    assert!(f.dialog.state().is_terminated());
}

#[tokio::test]
async fn invite_that_waits_while_the_peer_ends_the_dialog_is_not_sent() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let inner = f.dialog.inner.clone();
    let queue = inner.outgoing.lock().await;
    let dialog = f.dialog.clone();
    let mut sending = Box::pin(dialog.reinvite(None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    let ended = DialogState::Terminated(dialog.id(), TerminatedReason::UasBye);
    inner.transition(ended);
    drop(queue);
    let before = inner.get_local_seq();
    assert!(matches!(sending.as_mut().now_or_never(), Some(Ok(None))));
    assert!(f.wire.try_recv().is_err());
    assert_eq!(inner.get_local_seq(), before);
}

/// `bye()` waits for our ACK first, and a BYE can fail before it has a
/// transaction. The session goes on without a BYE.
#[tokio::test]
async fn bye_that_is_not_sent_stops_no_invite() {
    let mut f = Fixture::new(TransactionRole::Client).await;
    let ack = InviteAck::new();
    ack.done.cancel();
    f.dialog.inner.initial_ack.lock().replace(ack);
    let interrupted = f.dialog.bye().now_or_never();
    assert!(matches!(interrupted, Some(Err(_))), "{interrupted:?}");
    f.assert_local_can_start();

    let transport = &f.dialog.inner.endpoint_inner.transport_layer;
    transport.del_transport(f.conn.get_addr());
    let failed = f.dialog.request(Method::Bye, None, None).now_or_never();
    assert!(matches!(failed, Some(Err(_))), "{failed:?}");
    transport.add_transport(f.conn.clone());
    f.assert_local_can_start();
}

/// Sending a state event wakes its receiver inside transition_locked. Probe the
/// id there so a lock inversion fails synchronously, without hanging a worker.
struct CheckReinviteId(Arc<DialogInner>);

impl std::task::Wake for CheckReinviteId {
    fn wake(self: Arc<Self>) {
        assert!(
            self.0.id.try_lock().is_some(),
            "re-INVITE took the state lock while holding the dialog id"
        );
    }
}

#[tokio::test]
async fn reinvite_releases_id_for_updated_and_confirmed() {
    let mut f = Fixture::new(TransactionRole::Server).await;
    let mut tx = f.transaction(Method::Invite, 10);
    let events = tx.tu_sender.clone();
    let mut dialog = f.dialog.clone();
    let mut handling = Box::pin(dialog.handle(&mut tx));
    let waker = std::task::Waker::from(Arc::new(CheckReinviteId(f.dialog.inner.clone())));
    let mut cx = std::task::Context::from_waker(&waker);

    assert!(f.states.poll_recv(&mut cx).is_pending());
    assert!(handling.as_mut().now_or_never().is_none());
    let handle = f.update_handle();
    handle.reply(StatusCode::OK).await.unwrap();
    assert!(handling.as_mut().now_or_never().is_none());

    assert!(f.states.poll_recv(&mut cx).is_pending());
    events
        .send(TransactionEvent::Received(
            request(Method::Ack, 10).into(),
            None,
        ))
        .unwrap();
    handling.await.unwrap();
    assert!(matches!(
        f.states.try_recv(),
        Ok(DialogState::Confirmed(..))
    ));
}

/// Keep the test's timer runnable even if both blocking mutexes deadlock.
fn dialog_worker(
    operation: impl std::future::Future<Output = crate::Result<()>> + Send + 'static,
) -> tokio::sync::oneshot::Receiver<crate::Result<()>> {
    let runtime = tokio::runtime::Handle::current();
    let (done, result) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let _ = done.send(runtime.block_on(operation));
    });
    result
}

async fn race_reinvite_with_bye(local: bool) {
    use crate::dialog::dialog::TerminatedReason;
    use std::time::{Duration, Instant};

    let mut f = Fixture::new(TransactionRole::Server).await;
    let mut invite = f.transaction(Method::Invite, 10);
    let events = invite.tu_sender.clone();
    let mut dialog = f.dialog.clone();
    let mut reinvite = Box::pin(async move { dialog.handle(&mut invite).await });
    assert!(reinvite.as_mut().now_or_never().is_none());
    let handle = f.update_handle();
    handle.reply(StatusCode::OK).await.unwrap();
    assert!(reinvite.as_mut().now_or_never().is_none());
    let Ok(TransportEvent::Incoming(SipMessage::Response(ok), _, _)) = f.wire.try_recv() else {
        panic!("expected re-INVITE response");
    };
    assert_eq!(ok.status_code, StatusCode::OK);

    let reinvite = dialog_worker(reinvite);
    let mut dialog = f.dialog.clone();
    let mut incoming = f.transaction(Method::Bye, 11);
    let bye = {
        // Pause BYE at lifecycle recording while it owns state. The matching
        // ACK now drives the re-INVITE's transition back to Confirmed.
        let _gate = f.dialog.inner.lifecycle.lock();
        let bye = dialog_worker(async move {
            if local {
                dialog.bye().await
            } else {
                dialog.handle(&mut incoming).await?;
                assert_eq!(
                    incoming.last_response.as_ref().unwrap().status_code,
                    StatusCode::OK
                );
                Ok(())
            }
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while !f.dialog.inner.state.is_locked() {
            assert!(
                Instant::now() < deadline,
                "BYE did not reach the state lock"
            );
            std::thread::yield_now();
        }
        events
            .send(TransactionEvent::Received(
                request(Method::Ack, 10).into(),
                None,
            ))
            .unwrap();
        while f.dialog.inner.remote_ack.lock().is_none() {
            assert!(
                Instant::now() < deadline,
                "re-INVITE did not receive its ACK"
            );
            std::thread::yield_now();
        }
        bye
    };
    if local {
        let Some(TransportEvent::Incoming(SipMessage::Request(bye), _, _)) = f.wire.recv().await
        else {
            panic!("expected outgoing BYE");
        };
        assert_eq!(bye.method, Method::Bye);
        f.respond(&bye, StatusCode::OK, Vec::new());
    }
    bye.await.unwrap().unwrap();
    reinvite.await.unwrap().unwrap();
    assert!(matches!(
        (local, f.dialog.state()),
        (true, DialogState::Terminated(_, TerminatedReason::UasBye))
            | (false, DialogState::Terminated(_, TerminatedReason::UacBye))
    ));
}

#[tokio::test]
async fn reinvite_completes_with_received_bye() {
    tokio::time::timeout(
        std::time::Duration::from_secs(4),
        race_reinvite_with_bye(false),
    )
    .await
    .expect("re-INVITE and received BYE deadlocked");
}

#[tokio::test]
async fn reinvite_completes_with_local_bye() {
    tokio::time::timeout(
        std::time::Duration::from_secs(4),
        race_reinvite_with_bye(true),
    )
    .await
    .expect("re-INVITE and local BYE deadlocked");
}

#[tokio::test]
async fn early_update_preserves_invite_lifecycle_and_refreshes_target() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        for with_sdp in [false, true] {
            for final_status in [StatusCode::OK, StatusCode::NotAcceptableHere] {
                let mut fixture = Fixture::new(role).await;
                let id = fixture.dialog.id();
                *fixture.dialog.inner.state.lock() =
                    DialogState::Early(id.clone(), Default::default());
                let mut tx = fixture.transaction(Method::Update, 2);
                tx.original
                    .headers
                    .unique_push(Header::Contact("<sip:new@127.0.0.1:5090>".into()));
                tx.original.body = if with_sdp {
                    b"v=0\r\ns=changed media\r\n".to_vec()
                } else {
                    vec![]
                };
                let mut dialog = fixture.dialog.clone();
                let handler = async {
                    dialog.handle(&mut tx).await.unwrap();
                };
                let application = async {
                    let DialogState::Updated(event_id, request, handle) =
                        fixture.states.recv().await.unwrap()
                    else {
                        panic!("expected UPDATE before INVITE acceptance");
                    };
                    assert_eq!(event_id, id);
                    assert_eq!(!request.body.is_empty(), with_sdp);
                    assert!(matches!(fixture.dialog.state(), DialogState::Early(..)));
                    handle
                        .respond(
                            final_status.clone(),
                            None,
                            with_sdp.then(|| b"answer".to_vec()),
                        )
                        .await
                        .unwrap();
                };
                tokio::time::timeout(std::time::Duration::from_secs(2), async {
                    tokio::join!(handler, application);
                })
                .await
                .expect("early UPDATE must receive a response");
                assert!(matches!(fixture.dialog.state(), DialogState::Early(..)));
                assert!(
                    fixture.states.try_recv().is_err(),
                    "UPDATE must not emit Confirmed"
                );
                let TransportEvent::Incoming(SipMessage::Response(response), _, _) =
                    fixture.wire.try_recv().unwrap()
                else {
                    panic!("expected UPDATE response");
                };
                assert_eq!(response.status_code, final_status);
                assert_eq!(
                    response.cseq_header().unwrap().method().unwrap(),
                    Method::Update
                );
                if final_status == StatusCode::OK {
                    assert_eq!(
                        fixture.dialog.snapshot().remote_uri.to_string(),
                        "sip:new@127.0.0.1:5090"
                    );
                } else {
                    assert_eq!(
                        fixture.dialog.snapshot().remote_uri.to_string(),
                        "sip:peer@127.0.0.1:5060"
                    );
                }
            }
        }
    }
}

#[tokio::test]
async fn early_requests_get_a_response_in_both_roles() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        for method in [
            Method::Info,
            Method::Options,
            Method::Refer,
            Method::Message,
            Method::Notify,
        ] {
            let mut fixture = Fixture::new(role).await;
            *fixture.dialog.inner.state.lock() =
                DialogState::Early(fixture.dialog.id(), Default::default());
            let mut tx = fixture.transaction(method.clone(), 2);
            let mut dialog = fixture.dialog.clone();
            let handler = async { dialog.handle(&mut tx).await.unwrap() };
            let application = async {
                let (request, handle) = match fixture.states.recv().await.unwrap() {
                    DialogState::Info(_, request, handle)
                    | DialogState::Options(_, request, handle)
                    | DialogState::Refer(_, request, handle)
                    | DialogState::Message(_, request, handle)
                    | DialogState::Notify(_, request, handle) => (request, handle),
                    state => panic!("expected {method}, got {state}"),
                };
                assert_eq!(request.method, method);
                handle.reply(StatusCode::OK).await.unwrap();
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::join!(handler, application);
            })
            .await
            .unwrap_or_else(|_| panic!("{method} got no response"));
            assert!(matches!(fixture.dialog.state(), DialogState::Early(..)));
            let TransportEvent::Incoming(SipMessage::Response(response), _, _) =
                fixture.wire.try_recv().unwrap()
            else {
                panic!("expected a {method} response");
            };
            assert_eq!(response.status_code, StatusCode::OK);
        }
    }
}

#[tokio::test]
async fn early_update_response_does_not_overwrite_racing_invite_state() {
    for confirmed in [false, true] {
        let mut fixture = Fixture::new(TransactionRole::Client).await;
        let id = fixture.dialog.id();
        *fixture.dialog.inner.state.lock() = DialogState::Early(id.clone(), Default::default());
        let mut tx = fixture.transaction(Method::Update, 2);
        let mut dialog = fixture.dialog.clone();
        let application = async {
            let DialogState::Updated(_, _, handle) = fixture.states.recv().await.unwrap() else {
                panic!("expected UPDATE");
            };
            let next = if confirmed {
                DialogState::Confirmed(id, Default::default())
            } else {
                DialogState::Terminated(id, crate::dialog::dialog::TerminatedReason::UacCancel)
            };
            fixture.dialog.inner.transition(next);
            handle.reply(StatusCode::OK).await.unwrap();
        };
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            let (result, ()) = tokio::join!(dialog.handle(&mut tx), application);
            result.unwrap();
        })
        .await
        .unwrap();
        assert_eq!(fixture.dialog.state().is_confirmed(), confirmed);
        assert_eq!(fixture.dialog.state().is_terminated(), !confirmed);
        fixture.states.try_recv().unwrap();
        assert!(fixture.states.try_recv().is_err());
    }
}

#[tokio::test]
async fn early_update_can_be_sent_without_confirming_dialog() {
    for role in [TransactionRole::Client, TransactionRole::Server] {
        let mut fixture = Fixture::new(role).await;
        *fixture.dialog.inner.state.lock() =
            DialogState::Early(fixture.dialog.id(), Default::default());
        let dialog = fixture.dialog.clone();
        let mut update = Box::pin(dialog.update(None, Some(b"offer".to_vec())));
        assert!(update.as_mut().now_or_never().is_none());
        let request = fixture.next_request(Method::Update);
        assert_eq!(request.body, b"offer");
        fixture.respond(&request, StatusCode::OK, vec![]);
        let response = tokio::time::timeout(std::time::Duration::from_secs(2), update)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(response.status_code, StatusCode::OK);
        assert!(matches!(dialog.state(), DialogState::Early(..)));
        assert!(fixture.states.try_recv().is_err());
    }
}

/// A provisional response to an UPDATE is notified. It moves an early dialog,
/// not one the application accepted while the UPDATE was pending.
#[tokio::test]
async fn provisional_to_an_early_update_keeps_an_accepted_dialog() {
    for accepted in [false, true] {
        let mut fixture = Fixture::new(TransactionRole::Server).await;
        let id = fixture.dialog.id();
        *fixture.dialog.inner.state.lock() = DialogState::Early(id.clone(), Default::default());
        let dialog = fixture.dialog.clone();
        let mut update = Box::pin(dialog.update(None, None));
        assert!(update.as_mut().now_or_never().is_none());
        let request = fixture.next_request(Method::Update);
        if accepted {
            *dialog.inner.state.lock() = DialogState::WaitAck(id, Default::default());
        }
        fixture.respond(&request, StatusCode::SessionProgress, vec![]);
        assert!(update.as_mut().now_or_never().is_none());
        let is_progress = |state: &DialogState| matches!(state, DialogState::Early(_, r) if r.status_code == StatusCode::SessionProgress);
        assert!(is_progress(&fixture.states.try_recv().unwrap()));
        let state = dialog.state();
        assert_eq!(state.waiting_ack(), accepted, "{state}");
        assert_eq!(is_progress(&state), !accepted, "{state}");
    }
}

/// A 401/407 that ends an UPDATE ends an early dialog, not one the application
/// accepted while the UPDATE was pending: the 2xx established the session
/// (RFC 3261 §12), so it is kept as in a confirmed dialog.
#[tokio::test]
async fn challenge_to_an_early_update_keeps_an_accepted_dialog() {
    let credential = crate::dialog::authenticate::Credential {
        username: "bob".into(),
        password: "secret".into(),
        realm: None,
        auth_username: None,
    };
    for (accepted, credential) in [
        (false, None),
        (true, None),
        (false, Some(&credential)),
        (true, Some(&credential)),
    ] {
        let row = format!("accepted: {accepted}, credential: {}", credential.is_some());
        let mut fixture = Fixture::new(TransactionRole::Server).await;
        let (sender, mut invite) = unbounded_channel();
        let inner = Arc::get_mut(&mut fixture.dialog.inner).unwrap();
        inner.credential = credential.cloned();
        inner.tu_sender = sender;
        let id = fixture.dialog.id();
        *fixture.dialog.inner.state.lock() = DialogState::Early(id.clone(), Default::default());
        let dialog = fixture.dialog.clone();
        let mut update = Box::pin(dialog.update(None, None));
        let mut result = update.as_mut().now_or_never();
        if accepted {
            *dialog.inner.state.lock() = DialogState::WaitAck(id, Default::default());
        }
        // The credential answers the first challenge only.
        for _ in 0..if credential.is_some() { 2 } else { 1 } {
            assert!(result.is_none(), "{row}");
            let request = fixture.next_request(Method::Update);
            let challenge = "Digest realm=\"example.com\", nonce=\"nonce\", algorithm=MD5";
            fixture.respond(
                &request,
                StatusCode::ProxyAuthenticationRequired,
                vec![Header::ProxyAuthenticate(challenge.into())],
            );
            result = update.as_mut().now_or_never();
        }
        let state = dialog.state();
        if accepted {
            assert!(state.waiting_ack(), "{row}: {state}");
            let response = result.expect("the challenge is returned").unwrap().unwrap();
            assert_eq!(
                response.status_code,
                StatusCode::ProxyAuthenticationRequired,
                "{row}"
            );
            assert!(fixture.states.try_recv().is_err(), "{row}");
        } else {
            let is_ended = |state: &DialogState| {
                matches!(
                    state,
                    DialogState::Terminated(_, TerminatedReason::ProxyAuthRequired)
                )
            };
            assert!(is_ended(&state), "{row}: {state}");
            assert!(is_ended(&fixture.states.try_recv().unwrap()), "{row}");
            let TransactionEvent::Respond(response) =
                invite.try_recv().expect("final INVITE response")
            else {
                panic!("expected INVITE response");
            };
            assert_eq!(
                response.cseq_header().unwrap().method().unwrap(),
                Method::Invite
            );
            assert_eq!(response.status_code, StatusCode::RequestTerminated);
            dialog.reject(None, None).unwrap();
        }
        assert!(invite.try_recv().is_err(), "{row}");
    }
}

#[tokio::test]
async fn early_update_registry_lookup_requires_the_learned_remote_tag() {
    let fixture = Fixture::new(TransactionRole::Client).await;
    let id = fixture.dialog.id();
    *fixture.dialog.inner.state.lock() = DialogState::Early(id.clone(), Default::default());
    let layer =
        crate::dialog::dialog_layer::DialogLayer::new(fixture.dialog.inner.endpoint_inner.clone());
    let mut pending_id = id.clone();
    pending_id.remote_tag.clear();
    layer.inner.dialogs.insert(
        pending_id.clone(),
        crate::dialog::dialog::Dialog::Invite(fixture.dialog.clone()),
    );
    let tx = fixture.transaction(Method::Update, 2);
    assert_eq!(layer.match_dialog(&tx).unwrap().id(), id);
    for wrong in [
        DialogId {
            remote_tag: "unrelated".into(),
            ..id.clone()
        },
        DialogId {
            local_tag: "unrelated".into(),
            ..id.clone()
        },
        DialogId {
            call_id: "unrelated".into(),
            ..id.clone()
        },
    ] {
        assert!(layer.get_dialog(&wrong).is_none());
        layer.remove_dialog(&wrong);
        assert_eq!(layer.len(), 1);
    }
    layer.remove_dialog(&id);
    assert!(layer.is_empty());
    assert!(layer.get_dialog(&pending_id).is_none());
}

/// A 2xx can confirm the dialog while `hangup()` chooses between CANCEL and
/// BYE. Whichever wins, one of them must go out.
#[tokio::test]
async fn hangup_racing_a_2xx_sends_cancel_or_bye() {
    let mut fixture = Fixture::new(TransactionRole::Client).await;
    let endpoint = fixture.dialog.inner.endpoint_inner.clone();
    for round in 0..20_000 {
        (fixture.dialog, fixture.states) =
            Fixture::new_dialog(TransactionRole::Client, endpoint.clone(), &fixture.conn);
        let id = fixture.dialog.id();
        let inner = fixture.dialog.inner.clone();
        *inner.state.lock() = DialogState::Early(id.clone(), Default::default());
        let start = Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                let mut state = inner.state.lock();
                if !inner.cancel_requested.load(Ordering::SeqCst) {
                    *state = DialogState::Confirmed(id.clone(), Default::default());
                }
            });
            start.wait();
            // A BYE can outlive this poll, so each round needs its own dialog.
            let _ = tokio::task::unconstrained(fixture.dialog.hangup()).now_or_never();
        });
        let Ok(TransportEvent::Incoming(SipMessage::Request(request), _, _)) =
            fixture.wire.try_recv()
        else {
            panic!("round {round}: hangup() sent neither CANCEL nor BYE");
        };
        if request.method == Method::Bye {
            fixture.respond(&request, StatusCode::OK, vec![]);
            fixture.dialog.cancel_token().cancelled().await;
        } else {
            assert_eq!(request.method, Method::Cancel);
        }
    }
}
