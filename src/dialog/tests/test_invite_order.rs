//! An INVITE's task may still be waiting to run when the next message arrives.
use super::test_request_after_ack::Uas;
use crate::dialog::{
    authenticate::Credential,
    dialog::{DialogState, DialogStateReceiver, TerminatedReason},
    dialog_layer::DialogLayer,
    invitation::{InviteAsyncResult, InviteOption},
    invite_dialog::InviteDialog,
};
use crate::sip::{Header, HeadersExt, Method, Request, SipMessage, StatusCode};
use crate::transaction::{
    key::{TransactionKey, TransactionRole},
    TransactionTimer,
};
use crate::transport::TransportEvent;
use futures::{future::BoxFuture, FutureExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc::unbounded_channel;

impl Uas {
    fn call(
        &mut self,
        credential: Option<Credential>,
    ) -> (
        InviteDialog,
        BoxFuture<'static, InviteAsyncResult>,
        Request,
        DialogStateReceiver,
    ) {
        self.endpoint
            .transport_layer
            .add_connection(self.conn.clone());
        let layer = Arc::new(DialogLayer {
            endpoint: self.endpoint.clone(),
            inner: self.layer.inner.clone(),
        });
        let (sender, mut states) = unbounded_channel();
        let option = InviteOption {
            caller: "sip:alice@example.com".try_into().unwrap(),
            callee: "sip:bob@127.0.0.1:5060".try_into().unwrap(),
            contact: "sip:alice@127.0.0.1:5060".try_into().unwrap(),
            destination: Some(self.conn.get_addr().clone()),
            credential,
            ..Default::default()
        };
        let (dialog, invite) = layer.do_invite_future(option, sender).unwrap();
        let mut invite = invite.boxed();
        assert!(invite.as_mut().now_or_never().is_none());
        assert!(matches!(states.try_recv(), Ok(DialogState::Calling(_))));
        (dialog, invite, self.next_request(Method::Invite), states)
    }

    async fn answer(&self, request: &Request, status: u16, tag: &str) {
        let mut response = self
            .endpoint
            .make_response(request, StatusCode::from(status), None);
        response.headers.unique_push(Header::To(
            format!("<sip:bob@example.com>;tag={tag}").into(),
        ));
        response
            .headers
            .unique_push(Header::Contact("<sip:bob@127.0.0.1:5060>".into()));
        if status == 407 {
            response.headers.unique_push(Header::ProxyAuthenticate(
                r#"Digest realm="example.com", nonce="challenge", algorithm=MD5"#.into(),
            ));
        }
        self.endpoint
            .on_received_message(response.into(), self.conn.clone(), self.conn.get_addr())
            .await
            .unwrap();
    }

    pub(super) fn expire(&self, timer: TransactionTimer) {
        self.endpoint.timers.timeout(Duration::ZERO, timer);
        assert!(self.endpoint.process_timer().now_or_never().is_none());
    }
}

#[tokio::test]
async fn invite_responses_in_endpoint_order() {
    for (first, second, expected) in [
        (100, 180, &[100, 180][..]),
        (180, 183, &[180, 183]),
        (183, 200, &[183, 200]),
        (180, 486, &[180, 486]),
        (200, 200, &[200]),
        (180, 100, &[180]),
        (486, 180, &[486]),
    ] {
        let mut peer = Uas::new().await;
        let (dialog, _invite, request, mut states) = peer.call(None);
        peer.answer(&request, first, "one").await;
        peer.answer(&request, second, "two").await;
        let received: Vec<_> = std::iter::from_fn(|| states.try_recv().ok())
            .map(|state| match state {
                DialogState::Trying(_) => 100,
                DialogState::Early(_, r) | DialogState::Confirmed(_, r) => r.status_code.code(),
                DialogState::Terminated(_, TerminatedReason::UasOther(status)) => status.code(),
                other => panic!("{other}"),
            })
            .collect();
        assert_eq!(received, expected, "{first}, {second}");
        if first == 200 {
            assert_eq!(dialog.id().remote_tag, "one");
            assert!(peer.layer.get_dialog(&dialog.id()).is_some());
        }
    }
}

#[tokio::test]
async fn cancel_and_ack_in_endpoint_order() {
    for accepted in [false, true] {
        let mut uas = Uas::new().await;
        let (dialog, mut tx, _states) = uas.invite().await;
        if accepted {
            dialog.accept(None, None).unwrap();
            assert!(tx.receive().now_or_never().is_none());
        }
        uas.deliver(Method::Cancel, 1, "invite", None).await;
        uas.deliver(Method::Ack, 1, "ack", Some(&dialog.id().local_tag))
            .await;
        if accepted {
            assert!(dialog.state().is_confirmed());
        } else {
            assert!(matches!(
                dialog.state(),
                DialogState::Terminated(_, TerminatedReason::UacCancel)
            ));
        }
    }
}

#[tokio::test]
async fn invite_timer_and_response_in_both_orders() {
    for timer_c in [false, true] {
        for status in [180, 200] {
            for first in [true, false] {
                let mut peer = Uas::new().await;
                let (dialog, _invite, request, _states) = peer.call(None);
                let key = TransactionKey::from_request(&request, TransactionRole::Client).unwrap();
                let timer = if timer_c {
                    peer.answer(&request, 100, "one").await;
                    TransactionTimer::TimerC(key)
                } else {
                    TransactionTimer::TimerB(key)
                };
                if first {
                    peer.expire(timer);
                    peer.answer(&request, status, "one").await;
                } else {
                    peer.answer(&request, status, "one").await;
                    peer.expire(timer);
                }
                let state = dialog.state();
                if first || (timer_c && status == 180) {
                    assert!(
                        matches!(
                            state,
                            DialogState::Terminated(
                                _,
                                TerminatedReason::UasOther(StatusCode::RequestTimeout)
                            )
                        ),
                        "{state}"
                    );
                } else if status == 200 {
                    assert!(state.is_confirmed());
                } else {
                    assert!(matches!(state, DialogState::Early(..)));
                }
            }
        }
    }
}

#[tokio::test]
async fn timer_l_and_ack_in_both_orders() {
    for first in [true, false] {
        let mut uas = Uas::new().await;
        let (dialog, mut tx, _states) = uas.invite().await;
        dialog.accept(None, None).unwrap();
        assert!(tx.receive().now_or_never().is_none());
        let tag = uas.next_accepted_tag();
        if first {
            uas.expire(TransactionTimer::TimerL(tx.key.clone()));
        }
        uas.deliver(Method::Ack, 1, "ack", Some(&tag)).await;
        if !first {
            uas.expire(TransactionTimer::TimerL(tx.key.clone()));
        }
        if first {
            assert!(matches!(
                dialog.state(),
                DialogState::Terminated(_, TerminatedReason::Timeout)
            ));
        } else {
            assert!(dialog.state().is_confirmed());
        }
    }
}

#[tokio::test]
async fn late_success_after_timer_b() {
    for alive in [true, false] {
        let mut peer = Uas::new().await;
        let (_dialog, invite, request, _states) = peer.call(None);
        let key = TransactionKey::from_request(&request, TransactionRole::Client).unwrap();
        peer.expire(TransactionTimer::TimerB(key));
        if alive {
            peer.answer(&request, 200, "one").await;
        }
        let (_, response) = invite.now_or_never().unwrap().unwrap();
        assert_eq!(
            response.unwrap().status_code.code(),
            if alive { 200 } else { 408 }
        );
        if alive {
            peer.next_request(Method::Ack);
            tokio::task::yield_now().await;
            peer.next_request(Method::Bye);
        }
        peer.answer(&request, 200, "one").await;
        tokio::task::yield_now().await;
        if alive {
            peer.next_request(Method::Ack);
        }
        assert!(peer.wire.try_recv().is_err());
    }
}

#[tokio::test]
async fn invite_retry_confirms_before_the_ack() {
    let mut peer = Uas::new().await;
    let credential = Credential {
        username: "alice".into(),
        password: "secret".into(),
        realm: None,
        auth_username: None,
    };
    let (dialog, mut invite, request, _states) = peer.call(Some(credential));
    peer.answer(&request, 407, "one").await;
    assert!(matches!(dialog.state(), DialogState::Calling(_)));
    assert!(invite.as_mut().now_or_never().is_none());
    peer.next_request(Method::Ack);
    let retry = peer.next_request(Method::Invite);
    assert_ne!(request.cseq_header().unwrap(), retry.cseq_header().unwrap());
    peer.answer(&retry, 200, "two").await;
    assert!(dialog.state().is_confirmed());
    assert_eq!(dialog.id().remote_tag, "two");
    assert!(invite.await.is_ok());
    peer.next_request(Method::Ack);
}

#[tokio::test]
async fn dropped_invite_writes_the_ack_for_its_final_response() {
    for status in [200, 486] {
        let mut peer = Uas::new().await;
        let (dialog, invite, request, _states) = peer.call(None);
        peer.answer(&request, status, "one").await;
        drop(invite);
        tokio::task::yield_now().await;
        peer.next_request(Method::Ack);
        if status == 200 {
            peer.next_request(Method::Bye);
        }
        assert!(peer.wire.try_recv().is_err());
        assert!(peer.layer.get_dialog(&dialog.id()).is_none());
        assert_eq!(dialog.state().is_confirmed(), status == 200);
    }
}

#[tokio::test]
async fn local_request_behind_confirmation_waits_for_ack() {
    for method in [Method::Bye, Method::Invite] {
        let mut peer = Uas::new().await;
        let (dialog, invite, request, _states) = peer.call(None);
        peer.answer(&request, 200, "one").await;
        let mut sending = dialog.request(method.clone(), None, None).boxed();
        assert!(sending.as_mut().now_or_never().is_none());
        assert!(peer.wire.try_recv().is_err());
        assert!(invite.await.is_ok());
        assert!(sending.as_mut().now_or_never().is_none());
        for expected in [Method::Ack, method] {
            let TransportEvent::Incoming(SipMessage::Request(request), _, _) =
                peer.wire.try_recv().unwrap()
            else {
                panic!("expected {expected}")
            };
            assert_eq!(request.method, expected);
        }
    }
}

#[tokio::test]
async fn answer_to_our_reinvite_precedes_the_next_request() {
    for method in [Method::Refer, Method::Invite] {
        let (mut uas, dialog, tag, mut states) =
            super::test_invite_arrival_order::confirmed().await;
        while states.try_recv().is_ok() {}
        let offer = dialog.prepare_reinvite(None, Some(vec![1])).unwrap();
        let mut sending = dialog.inner.do_reinvite(offer, Default::default()).boxed();
        assert!(sending.as_mut().now_or_never().is_none());
        let request = uas.next_request(Method::Invite);
        uas.answer(&request, 200, &dialog.id().remote_tag).await;
        uas.deliver(method.clone(), 2, "next", Some(&tag)).await;
        assert!(
            matches!(states.try_recv(), Ok(DialogState::ReinviteAnswered(_, r)) if r.status_code == StatusCode::OK)
        );
        assert!(dialog.state().is_confirmed());
        let mut incoming = uas.next_transaction();
        let mut handler = dialog.clone();
        let mut serving = handler.handle(&mut incoming).boxed();
        assert!(serving.as_mut().now_or_never().is_none());
        assert!(
            matches!(states.try_recv(),Ok(DialogState::Refer(_, r, _) | DialogState::Updated(_, r, _)) if r.method == method)
        );
    }
}

#[tokio::test]
async fn next_reinvite_reserves_before_the_first_ack() {
    let (mut uas, dialog, _, _states) = super::test_invite_arrival_order::confirmed().await;
    let offer = dialog.prepare_reinvite(None, Some(vec![1])).unwrap();
    let mut first = dialog.inner.do_reinvite(offer, Default::default()).boxed();
    assert!(first.as_mut().now_or_never().is_none());
    let request = uas.next_request(Method::Invite);
    uas.answer(&request, 200, &dialog.id().remote_tag).await;
    let offer = dialog.prepare_reinvite(None, Some(vec![2])).unwrap();
    let mut second = dialog.inner.do_reinvite(offer, Default::default()).boxed();
    assert!(second.as_mut().now_or_never().is_none());
    assert!(uas.wire.try_recv().is_err());
    assert!(first.await.unwrap().is_some());
    uas.next_request(Method::Ack);
    assert!(dialog.prepare_reinvite(None, None).is_err());
    assert!(second.as_mut().now_or_never().is_none());
    uas.next_request(Method::Invite);
}

#[tokio::test]
async fn reinvite_answer_checks_dialog_and_contact() {
    for wrong_tag in [true, false] {
        let (mut uas, dialog, _, mut states) = super::test_invite_arrival_order::confirmed().await;
        while states.try_recv().is_ok() {}
        let offer = dialog.prepare_reinvite(None, Some(vec![1])).unwrap();
        let mut sending = dialog.inner.do_reinvite(offer, Default::default()).boxed();
        assert!(sending.as_mut().now_or_never().is_none());
        let request = uas.next_request(Method::Invite);
        let mut response = uas.endpoint.make_response(&request, StatusCode::OK, None);
        if wrong_tag {
            response
                .to_header_mut()
                .unwrap()
                .mut_tag("other".into())
                .unwrap();
        } else {
            response
                .headers
                .unique_push(Header::Contact("bad contact".into()));
        }
        uas.endpoint
            .on_received_message(response.into(), uas.conn.clone(), uas.conn.get_addr())
            .await
            .unwrap();
        assert!(states.try_recv().is_err());
        assert_eq!(dialog.prepare_reinvite(None, None).is_err(), wrong_tag);
        if wrong_tag {
            uas.answer(&request, 200, &dialog.id().remote_tag).await;
            assert!(matches!(
                states.try_recv(),
                Ok(DialogState::ReinviteAnswered(..))
            ));
        } else {
            assert!(sending.await.is_err());
        }
    }
}

#[tokio::test]
async fn reinvite_timeout_reports_408() {
    for proceeding in [true, false] {
        let (mut uas, dialog, _, mut states) = super::test_invite_arrival_order::confirmed().await;
        while states.try_recv().is_ok() {}
        let offer = dialog.prepare_reinvite(None, Some(vec![1])).unwrap();
        let mut sending = dialog.inner.do_reinvite(offer, Default::default()).boxed();
        assert!(sending.as_mut().now_or_never().is_none());
        let request = uas.next_request(Method::Invite);
        let key = TransactionKey::from_request(&request, TransactionRole::Client).unwrap();
        if proceeding {
            uas.answer(&request, 180, &dialog.id().remote_tag).await;
            uas.expire(TransactionTimer::TimerC(key));
        } else {
            uas.expire(TransactionTimer::TimerB(key));
        }
        assert!(
            matches!(states.try_recv(),Ok(DialogState::ReinviteAnswered(_,r)) if r.status_code == StatusCode::RequestTimeout && r.headers.is_empty())
        );
        assert!(dialog.state().is_confirmed());
        assert!(dialog.prepare_reinvite(None, None).is_ok());
    }
}
