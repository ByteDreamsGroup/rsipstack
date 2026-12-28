//! RFC 3261 §14.2: a second INVITE of the peer that arrives before the final
//! response to its first gets 500 with Retry-After. The application drives
//! each INVITE from its own task and may poll the later one first, so the
//! order of arrival decides, not the order of the tasks.
use super::test_request_after_ack::Uas;
use crate::dialog::{
    dialog::{Dialog, DialogState, DialogStateReceiver, TransactionHandle},
    invite_dialog::InviteDialog,
};
use crate::sip::{Header, HeadersExt, Method, Response, StatusCode};
use crate::transaction::{endpoint::EndpointOption, transaction::Transaction};
use crate::transport::{channel::ChannelConnection, SipConnection};
use futures::FutureExt;
use std::time::Duration;

/// A UAS whose initial INVITE is answered and confirmed.
async fn confirmed() -> (Uas, InviteDialog, String, DialogStateReceiver) {
    confirmed_with_option(Default::default()).await
}

async fn confirmed_with_option(
    option: EndpointOption,
) -> (Uas, InviteDialog, String, DialogStateReceiver) {
    let mut uas = Uas::with_option(option).await;
    let (dialog, mut first, states) = uas.invite().await;
    let mut handler = dialog.clone();
    let mut answering = Box::pin(handler.handle(&mut first));
    assert!(answering.as_mut().now_or_never().is_none());
    dialog.accept(None, Some(b"answer".to_vec())).unwrap();
    assert!(answering.as_mut().now_or_never().is_none());
    let tag = uas.next_accepted_tag();
    uas.deliver(Method::Ack, 1, "ack", Some(&tag)).await;
    assert!(matches!(answering.as_mut().now_or_never(), Some(Ok(()))));
    drop(answering);
    assert!(dialog.state().is_confirmed());
    (uas, dialog, tag, states)
}

async fn reinvite(uas: &mut Uas, tag: &str, cseq: u32) -> Transaction {
    let branch = format!("reinvite-{cseq}");
    uas.deliver(Method::Invite, cseq, &branch, Some(tag)).await;
    uas.next_transaction()
}

/// The peer's final response to our own INVITE reaches the endpoint.
async fn answer_our_own(uas: &mut Uas) {
    let request = uas.next_request(Method::Invite);
    let answer = uas
        .endpoint
        .make_response(&request, StatusCode::NotAcceptableHere, None);
    uas.endpoint
        .on_received_message(answer.into(), uas.conn.clone(), uas.conn.get_addr())
        .await
        .unwrap();
}

/// The re-INVITE with `cseq` that the application was asked to answer.
fn served(states: &mut DialogStateReceiver, cseq: u32) -> TransactionHandle {
    loop {
        let state = states.try_recv().expect("a re-INVITE for the application");
        if let DialogState::Updated(_, request, handle) = state {
            assert_eq!(request.cseq_header().unwrap().seq().unwrap(), cseq);
            return handle;
        }
    }
}

fn assert_none_served(states: &mut DialogStateReceiver) {
    while let Ok(state) = states.try_recv() {
        assert!(!matches!(state, DialogState::Updated(..)), "{state}");
    }
}

fn assert_final(response: Option<Response>, cseq: u32, status: StatusCode) -> Response {
    let response = response.expect("a final response");
    let answered = response.cseq_header().unwrap().seq().unwrap();
    assert_eq!((answered, &response.status_code), (cseq, &status));
    response
}

fn assert_refused(response: Option<Response>, cseq: u32) {
    let response = assert_final(response, cseq, StatusCode::ServerInternalError);
    let retry = response.headers.iter().find_map(|header| match header {
        Header::RetryAfter(value) => value.value().parse::<u32>().ok(),
        _ => None,
    });
    assert!(retry.is_some_and(|seconds| seconds <= 10), "{retry:?}");
}

#[tokio::test]
async fn later_of_two_overlapping_invites_is_refused() {
    let (mut uas, dialog, tag, mut states) = confirmed().await;
    let mut earlier = reinvite(&mut uas, &tag, 2).await;
    let mut later = reinvite(&mut uas, &tag, 3).await;

    // The later INVITE's task runs before the earlier one's.
    let mut handler = dialog.clone();
    let refused = handler.handle(&mut later).now_or_never();
    let mut handler = dialog.clone();
    let mut serving = Box::pin(handler.handle(&mut earlier));
    let answered = serving.as_mut().now_or_never();
    assert_refused(uas.next_final(), 3);
    assert!(matches!((refused, answered), (Some(Ok(())), None)));

    served(&mut states, 2).reply(StatusCode::OK).await.unwrap();
    assert!(serving.as_mut().now_or_never().is_none());
    assert_final(uas.next_final(), 2, StatusCode::OK);
}

/// The later INVITE arrived before the first was answered. That its task runs
/// after the answer does not change it.
#[tokio::test]
async fn overlapping_invite_is_refused_after_the_first_is_answered() {
    let (mut uas, dialog, tag, mut states) = confirmed().await;
    let mut earlier = reinvite(&mut uas, &tag, 2).await;
    let mut later = reinvite(&mut uas, &tag, 3).await;
    let mut handler = dialog.clone();
    let mut serving = Box::pin(handler.handle(&mut earlier));
    assert!(serving.as_mut().now_or_never().is_none());
    served(&mut states, 2).reply(StatusCode::OK).await.unwrap();
    assert!(serving.as_mut().now_or_never().is_none());
    assert_final(uas.next_final(), 2, StatusCode::OK);

    let mut handler = dialog.clone();
    let refused = handler.handle(&mut later).now_or_never();
    assert_refused(uas.next_final(), 3);
    assert!(matches!(refused, Some(Ok(()))));
}

/// An INVITE that will be refused is open as well until it gets its 500, so
/// the next one overlaps it although the first is answered.
#[tokio::test]
async fn invite_that_overlaps_a_refused_one_is_refused() {
    for last_first in [false, true] {
        let (mut uas, dialog, tag, mut states) = confirmed().await;
        let mut first = reinvite(&mut uas, &tag, 2).await;
        let mut handler = dialog.clone();
        let mut serving = Box::pin(handler.handle(&mut first));
        assert!(serving.as_mut().now_or_never().is_none());
        let mut second = reinvite(&mut uas, &tag, 3).await;
        served(&mut states, 2).reply(StatusCode::OK).await.unwrap();
        assert!(serving.as_mut().now_or_never().is_none());
        assert_final(uas.next_final(), 2, StatusCode::OK);
        let mut third = reinvite(&mut uas, &tag, 4).await;

        let mut later = [(&mut second, 3), (&mut third, 4)];
        if last_first {
            later.reverse();
        }
        for (tx, cseq) in later {
            let mut handler = dialog.clone();
            let refused = handler.handle(tx).now_or_never();
            assert_refused(uas.next_final(), cseq);
            assert!(matches!(refused, Some(Ok(()))));
        }
        let mut next = reinvite(&mut uas, &tag, 5).await;
        let mut handler = dialog.clone();
        assert!(handler.handle(&mut next).now_or_never().is_none());
        served(&mut states, 5);
    }
}

#[tokio::test]
async fn invite_after_the_final_response_to_the_first_is_served() {
    let (mut uas, dialog, tag, mut states) = confirmed().await;
    let mut transactions = Vec::new();
    for cseq in [2, 3] {
        let mut tx = reinvite(&mut uas, &tag, cseq).await;
        let mut handler = dialog.clone();
        let mut serving = Box::pin(async move { handler.handle(&mut tx).await });
        assert!(serving.as_mut().now_or_never().is_none());
        let handle = served(&mut states, cseq);
        handle.reply(StatusCode::OK).await.unwrap();
        assert!(serving.as_mut().now_or_never().is_none());
        assert_final(uas.next_final(), cseq, StatusCode::OK);
        transactions.push(serving);
    }
}

/// The peer has the 200 to the initial INVITE before its sender knows that it
/// is sent. Its ACK and a re-INVITE right behind it arrive meanwhile.
#[tokio::test]
async fn invite_behind_the_ack_is_admitted_while_the_200_is_being_sent() {
    let mut uas = Uas::new().await;
    let (_, from_peer) = tokio::sync::mpsc::unbounded_channel();
    // One message fits, and the 100 takes it, so the 200 waits for room.
    let (outgoing, mut wire) = tokio::sync::mpsc::channel(1);
    let addr = uas.conn.get_addr().clone();
    uas.conn = ChannelConnection::create_connection_bounded(from_peer, outgoing, addr, None)
        .await
        .unwrap()
        .into();
    let (dialog, mut first, mut states) = uas.invite().await;
    let mut handler = dialog.clone();
    let mut answering = Box::pin(handler.handle(&mut first));
    assert!(answering.as_mut().now_or_never().is_none());
    dialog.accept(None, Some(b"answer".to_vec())).unwrap();
    assert!(answering.as_mut().now_or_never().is_none());

    let tag = dialog.id().local_tag;
    uas.deliver(Method::Ack, 1, "ack", Some(&tag)).await;
    let mut tx = reinvite(&mut uas, &tag, 2).await;
    let mut handler = dialog.clone();
    let mut serving = Box::pin(handler.handle(&mut tx));
    assert!(serving.as_mut().now_or_never().is_none());
    assert!(wire.try_recv().is_ok());
    assert!(matches!(answering.as_mut().now_or_never(), Some(Ok(()))));
    assert!(serving.as_mut().now_or_never().is_none());
    served(&mut states, 2);
}

/// The peer's INVITE arrives behind its answer to our own, which still holds
/// its reservation. It is no glare if our task takes the answer first.
#[tokio::test]
async fn invite_is_served_once_our_own_has_released_its_reservation() {
    let (mut uas, dialog, tag, mut states) = confirmed().await;
    let sender = dialog.clone();
    let mut sending = Box::pin(sender.reinvite(None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    answer_our_own(&mut uas).await;
    let mut tx = reinvite(&mut uas, &tag, 2).await;
    assert!(matches!(sending.as_mut().now_or_never(), Some(Ok(Some(_)))));
    let mut handler = dialog.clone();
    assert!(handler.handle(&mut tx).now_or_never().is_none());
    served(&mut states, 2);
}

/// Two INVITEs of the peer behind that answer still overlap each other, also
/// when our task takes the answer between their arrivals.
#[tokio::test]
async fn invites_behind_the_answer_to_our_own_keep_their_order() {
    for (between, later_first) in [(true, false), (true, true), (false, false), (false, true)] {
        let (mut uas, dialog, tag, mut states) = confirmed().await;
        let sender = dialog.clone();
        let mut sending = Box::pin(sender.reinvite(None, None));
        assert!(sending.as_mut().now_or_never().is_none());
        answer_our_own(&mut uas).await;
        let mut earlier = reinvite(&mut uas, &tag, 2).await;
        if between {
            assert!(matches!(sending.as_mut().now_or_never(), Some(Ok(Some(_)))));
            assert!(dialog.prepare_reinvite(None, None).is_err());
        }
        let mut later = reinvite(&mut uas, &tag, 3).await;
        if !between {
            assert!(matches!(sending.as_mut().now_or_never(), Some(Ok(Some(_)))));
        }

        let mut handler = dialog.clone();
        let mut serving = Box::pin(handler.handle(&mut earlier));
        let mut handler = dialog.clone();
        let mut refusing = Box::pin(handler.handle(&mut later));
        if later_first {
            let _ = refusing.as_mut().now_or_never();
            let _ = serving.as_mut().now_or_never();
        } else {
            let _ = serving.as_mut().now_or_never();
            let _ = refusing.as_mut().now_or_never();
        }
        assert_refused(uas.next_final(), 3);
        served(&mut states, 2);
    }
}

/// The peer knows the dialog from a provisional response, and its second
/// INVITE overlaps the initial one. The 200 does not make it a new one.
#[tokio::test]
async fn invite_that_overlaps_the_initial_one_is_refused_before_the_ack() {
    for offer_in_200 in [false, true] {
        let mut uas = Uas::new().await;
        let (dialog, mut first, _states) = uas.invite().await;
        if offer_in_200 {
            dialog.inner.initial_request.lock().body.clear();
        }
        let mut handler = dialog.clone();
        let mut answering = Box::pin(handler.handle(&mut first));
        assert!(answering.as_mut().now_or_never().is_none());
        let mut tx = reinvite(&mut uas, &dialog.id().local_tag, 2).await;
        dialog.accept(None, Some(b"answer".to_vec())).unwrap();
        assert!(answering.as_mut().now_or_never().is_none());
        assert_final(uas.next_final(), 1, StatusCode::OK);
        let mut handler = dialog.clone();
        let refused = handler.handle(&mut tx).now_or_never();
        assert_refused(uas.next_final(), 2);
        assert!(matches!(refused, Some(Ok(()))));
    }
}

/// Without a dialog task, a reservation ends with its transaction or with the
/// final response, and at the latest after 64*T1.
#[tokio::test]
async fn invite_that_no_task_serves_does_not_block_the_dialog() {
    let t1x64 = Duration::from_millis(500);
    let option = EndpointOption {
        t1x64,
        ..Default::default()
    };
    let (mut uas, dialog, tag, mut states) = confirmed_with_option(option).await;
    let local_is_refused = || dialog.prepare_reinvite(None, None).is_err();
    let unserved = reinvite(&mut uas, &tag, 2).await;
    assert!(local_is_refused());
    drop(unserved);
    assert!(!local_is_refused());

    // The application answers this one itself and keeps the transaction.
    let mut answered = reinvite(&mut uas, &tag, 3).await;
    assert!(local_is_refused());
    answered.reply(StatusCode::NotAcceptableHere).await.unwrap();
    assert_final(uas.next_final(), 3, StatusCode::NotAcceptableHere);
    assert!(!local_is_refused());

    // An INVITE that is out of order reserves nothing.
    uas.deliver(Method::Options, 5, "options", Some(&tag)).await;
    let _options = uas.next_transaction();
    let _stale = reinvite(&mut uas, &tag, 4).await;
    assert!(!local_is_refused());

    let mut unserved = reinvite(&mut uas, &tag, 6).await;
    assert!(local_is_refused());
    tokio::time::sleep(t1x64).await;
    assert!(!local_is_refused());
    drop(reinvite(&mut uas, &tag, 7).await);
    assert!(!local_is_refused());
    let mut later = reinvite(&mut uas, &tag, 8).await;

    // The lapsed one neither takes nor releases what the later one holds.
    let mut handler = dialog.clone();
    let refused = handler.handle(&mut unserved).now_or_never();
    assert_refused(uas.next_final(), 6);
    assert!(matches!(refused, Some(Ok(()))));
    drop(unserved);
    assert!(local_is_refused());

    // Once a task serves an INVITE, it does not lapse.
    let mut handler = dialog.clone();
    let mut serving = Box::pin(handler.handle(&mut later));
    assert!(serving.as_mut().now_or_never().is_none());
    served(&mut states, 8);
    tokio::time::sleep(t1x64).await;
    assert!(local_is_refused());
}

/// The write of a refusal can fail. The INVITE has no final response then, and
/// the application may give it to the dialog again.
#[tokio::test]
async fn invite_whose_refusal_was_not_written_is_refused_again() {
    let (mut uas, dialog, tag, mut states) = confirmed().await;
    let sender = dialog.clone();
    let mut sending = Box::pin(sender.reinvite(None, None));
    assert!(sending.as_mut().now_or_never().is_none());
    let mut glare = reinvite(&mut uas, &tag, 2).await;
    assert_refused_again(&mut uas, &dialog, &mut glare).await;
    assert_final(uas.next_final(), 2, StatusCode::RequestPending);
    assert_none_served(&mut states);

    // One that lapsed before its task ran, while a later one is served.
    let t1x64 = Duration::from_millis(100);
    let option = EndpointOption {
        t1x64,
        ..Default::default()
    };
    let (mut uas, dialog, tag, mut states) = confirmed_with_option(option).await;
    let mut lapsed = reinvite(&mut uas, &tag, 2).await;
    tokio::time::sleep(t1x64).await;
    let mut later = reinvite(&mut uas, &tag, 3).await;
    let mut handler = dialog.clone();
    let mut serving = Box::pin(handler.handle(&mut later));
    assert!(serving.as_mut().now_or_never().is_none());
    let _handle = served(&mut states, 3);
    assert_refused_again(&mut uas, &dialog, &mut lapsed).await;
    assert_refused(uas.next_final(), 2);
    assert_none_served(&mut states);
}

/// The write of the final response to a served INVITE can fail as well. The
/// peer's next INVITE is let in by then, and the two are not served at once.
#[tokio::test]
async fn invite_whose_answer_was_not_written_does_not_join_a_later_one() {
    let (mut uas, dialog, tag, mut states) = confirmed().await;
    let mut unanswered = reinvite(&mut uas, &tag, 2).await;
    unanswered.connection = Some(closed_connection(&uas).await);
    let mut handler = dialog.clone();
    let mut answering = Box::pin(handler.handle(&mut unanswered));
    assert!(answering.as_mut().now_or_never().is_none());
    served(&mut states, 2).reply(StatusCode::OK).await.unwrap();
    let failed = answering.as_mut().now_or_never();
    assert!(matches!(failed, Some(Err(_))), "{failed:?}");
    drop(answering);

    let mut later = reinvite(&mut uas, &tag, 3).await;
    let mut handler = dialog.clone();
    let mut serving = Box::pin(handler.handle(&mut later));
    assert!(serving.as_mut().now_or_never().is_none());
    let handle = served(&mut states, 3);
    unanswered.connection = Some(uas.conn.clone());
    let mut handler = dialog.clone();
    let refused = handler.handle(&mut unanswered).now_or_never();
    assert!(matches!(refused, Some(Ok(()))), "{refused:?}");
    assert_refused(uas.next_final(), 2);
    assert_none_served(&mut states);

    handle.reply(StatusCode::OK).await.unwrap();
    assert!(serving.as_mut().now_or_never().is_none());
    assert_final(uas.next_final(), 3, StatusCode::OK);
}

/// The application may drop `handle()` of the initial INVITE and call it again.
/// It still takes the ACK when a re-INVITE has arrived behind that.
#[tokio::test]
async fn answered_initial_invite_takes_its_ack_beside_an_arrived_invite() {
    let mut uas = Uas::new().await;
    let (dialog, mut first, _states) = uas.invite().await;
    let mut handler = dialog.clone();
    let mut answering = Box::pin(handler.handle(&mut first));
    assert!(answering.as_mut().now_or_never().is_none());
    dialog.accept(None, Some(b"answer".to_vec())).unwrap();
    assert!(answering.as_mut().now_or_never().is_none());
    drop(answering);
    let tag = uas.next_accepted_tag();
    uas.deliver(Method::Ack, 1, "ack", Some(&tag)).await;
    let _behind = reinvite(&mut uas, &tag, 2).await;
    let mut handler = dialog.clone();
    let taken = handler.handle(&mut first).now_or_never();
    assert!(matches!(taken, Some(Ok(()))), "{taken:?}");
    assert!(dialog.state().is_confirmed());
}

/// A connection on which every write fails.
async fn closed_connection(uas: &Uas) -> SipConnection {
    let (_, from_peer) = tokio::sync::mpsc::unbounded_channel();
    let (outgoing, _) = tokio::sync::mpsc::unbounded_channel();
    let addr = uas.conn.get_addr().clone();
    let closed = ChannelConnection::create_connection(from_peer, outgoing, addr, None).await;
    closed.unwrap().into()
}

/// `handle()` fails to write its refusal, and runs again on a working
/// connection.
async fn assert_refused_again(uas: &mut Uas, dialog: &InviteDialog, tx: &mut Transaction) {
    tx.connection = Some(closed_connection(uas).await);
    let mut handler = dialog.clone();
    let failed = handler.handle(tx).now_or_never();
    assert!(matches!(failed, Some(Err(_))), "{failed:?}");
    tx.connection = Some(uas.conn.clone());
    let refused = handler.handle(tx).now_or_never();
    assert!(matches!(refused, Some(Ok(()))), "{refused:?}");
}

/// The application may replace the dialog between the arrival and the task.
#[tokio::test]
async fn arrived_invite_is_reserved_in_the_dialog_that_serves_it() {
    let (mut uas, dialog, tag, _states) = confirmed().await;
    let mut tx = reinvite(&mut uas, &tag, 2).await;
    let snapshot = dialog.snapshot();
    let id = dialog.id();
    uas.layer.remove_dialog(&id);
    let (sender, _restored_states) = tokio::sync::mpsc::unbounded_channel();
    assert!(uas.layer.restore_from_snapshot(snapshot, sender).unwrap());
    let Some(Dialog::Invite(restored)) = uas.layer.get_dialog(&id) else {
        panic!("the restored dialog");
    };
    let mut handler = restored.clone();
    let mut serving = Box::pin(handler.handle(&mut tx));
    assert!(serving.as_mut().now_or_never().is_none());
    assert!(restored.prepare_reinvite(None, None).is_err());
    assert!(dialog.prepare_reinvite(None, None).is_ok());
}
