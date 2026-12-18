use super::{test_dialog_states::create_invite_request, test_target_refresh::channel};
use crate::dialog::{
    dialog::{DialogInner, DialogState},
    invite_dialog::InviteDialog,
    DialogId,
};
use crate::sip::{Header, HeadersExt, Method, Response, SipMessage, StatusCode};
use crate::transaction::{
    key::{TransactionKey, TransactionRole},
    transaction::Transaction,
};
use crate::transport::TransportEvent;
use crate::EndpointBuilder;
use std::sync::Arc;
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver};

async fn incoming(
    role: TransactionRole,
    state: fn(DialogId, Response) -> DialogState,
    method: Method,
) -> (
    InviteDialog,
    Transaction,
    UnboundedReceiver<DialogState>,
    UnboundedReceiver<TransportEvent>,
) {
    let ep = EndpointBuilder::new().build();
    incoming_with_endpoint(ep, role, state, method).await
}

async fn incoming_with_endpoint(
    ep: crate::transaction::endpoint::Endpoint,
    role: TransactionRole,
    state: fn(DialogId, Response) -> DialogState,
    method: Method,
) -> (
    InviteDialog,
    Transaction,
    UnboundedReceiver<DialogState>,
    UnboundedReceiver<TransportEvent>,
) {
    let (conn, out) = channel().await;
    let (states, events) = unbounded_channel();
    let (tu, _) = unbounded_channel();
    let initial = create_invite_request("alice", "bob", "in-dialog");
    let id = DialogId::try_from((&initial, role)).unwrap();
    let inner = Arc::new(
        DialogInner::new(
            role,
            id.clone(),
            initial,
            ep.inner.clone(),
            states,
            None,
            None,
            tu,
        )
        .unwrap(),
    );
    *inner.state.lock() = state(id.clone(), Response::default());
    let mut request = create_invite_request(&id.remote_tag, &id.local_tag, &id.call_id);
    request
        .headers
        .unique_push(Header::CSeq(format!("2 {method}").into()));
    request.method = method;
    let key = TransactionKey::from_request(&request, TransactionRole::Server).unwrap();
    let tx = Transaction::new_server(key, request, ep.inner, Some(conn));
    (InviteDialog::from_inner(inner), tx, events, out)
}

fn response(out: &mut UnboundedReceiver<TransportEvent>) -> Response {
    let TransportEvent::Incoming(SipMessage::Response(response), _, _) = out.try_recv().unwrap()
    else {
        panic!("expected response")
    };
    response
}

async fn subscribe(role: TransactionRole, state: fn(DialogId, Response) -> DialogState) {
    let (mut dlg, mut tx, mut events, mut out) = incoming(role, state, Method::Subscribe).await;
    let before = dlg.state();
    let observer = dlg.clone();
    let mut dispatch = std::pin::pin!(dlg.handle(&mut tx));
    assert!(
        futures::poll!(&mut dispatch).is_pending(),
        "SUBSCRIBE must wait for the application"
    );
    let DialogState::Updated(_, request, handle) = events.try_recv().unwrap() else {
        panic!("expected Updated")
    };
    assert_eq!(request.method, Method::Subscribe);
    assert!(out.try_recv().is_err());
    handle.reply(StatusCode::Forbidden).await.unwrap();
    dispatch.await.unwrap();
    assert_eq!(response(&mut out).status_code, StatusCode::Forbidden);
    assert_eq!(
        std::mem::discriminant(&before),
        std::mem::discriminant(&observer.state())
    );
}

#[tokio::test]
async fn subscribe_in_confirmed_dialog() {
    subscribe(TransactionRole::Server, DialogState::Confirmed).await;
}

#[tokio::test]
async fn subscribe_before_ack() {
    subscribe(TransactionRole::Server, DialogState::WaitAck).await;
}

#[tokio::test]
async fn subscribe_in_early_server_dialog() {
    subscribe(TransactionRole::Server, DialogState::Early).await;
}

#[tokio::test]
async fn subscribe_in_early_client_dialog() {
    subscribe(TransactionRole::Client, DialogState::Early).await;
}

#[tokio::test]
async fn early_client_still_ignores_refer() {
    let (mut dlg, mut tx, mut events, mut out) =
        incoming(TransactionRole::Client, DialogState::Early, Method::Refer).await;
    dlg.handle(&mut tx).await.unwrap();
    assert!(events.try_recv().is_err());
    assert!(out.try_recv().is_err());
}

#[tokio::test]
async fn unhandled_method_in_confirmed_dialog_gets_405() {
    let (mut dlg, mut tx, mut events, mut out) = incoming(
        TransactionRole::Server,
        DialogState::Confirmed,
        Method::Publish,
    )
    .await;
    assert!(dlg.handle(&mut tx).await.is_err());
    assert!(events.try_recv().is_err());
    let reply = response(&mut out);
    assert_eq!(reply.status_code, StatusCode::MethodNotAllowed);
    assert_eq!(reply.header_value("Allow"), None);
    assert_eq!(reply.header_value("Allow-Events"), None);
}

#[tokio::test]
async fn method_not_allowed_lists_endpoint_methods() {
    for role in [TransactionRole::Server, TransactionRole::Client] {
        let ep = EndpointBuilder::new()
            .with_allows(vec![Method::Invite, Method::Bye, Method::Subscribe])
            .build();
        let (mut dlg, mut tx, mut events, mut out) =
            incoming_with_endpoint(ep, role, DialogState::Confirmed, Method::Publish).await;
        if role == TransactionRole::Client {
            let mut client =
                crate::dialog::client_dialog::ClientInviteDialog::try_from(dlg).unwrap();
            assert!(client.handle(&mut tx).await.is_err());
        } else {
            assert!(dlg.handle(&mut tx).await.is_err());
        }
        assert!(events.try_recv().is_err());
        let reply = response(&mut out);
        assert_eq!(reply.status_code, StatusCode::MethodNotAllowed);
        assert_eq!(
            reply.header_value("Allow").as_deref(),
            Some("INVITE, BYE, SUBSCRIBE")
        );
        assert_eq!(reply.header_value("Allow-Events"), None);
    }
}

#[tokio::test]
async fn refer_with_two_contacts_before_ack_gets_400_without_event() {
    let (mut dlg, mut tx, mut events, mut out) =
        incoming(TransactionRole::Server, DialogState::WaitAck, Method::Refer).await;
    tx.original
        .headers
        .push(Header::Contact("<sip:other@example.com>".into()));
    dlg.handle(&mut tx).await.unwrap();
    assert_eq!(response(&mut out).status_code, StatusCode::BadRequest);
    assert!(events.try_recv().is_err());
    assert!(dlg.state().waiting_ack());
}

#[tokio::test]
async fn invalid_contact_is_rejected_before_subscription_events() {
    for (role, method) in [
        (TransactionRole::Client, Method::Notify),
        (TransactionRole::Client, Method::Refer),
        (TransactionRole::Server, Method::Subscribe),
        (TransactionRole::Server, Method::Refer),
    ] {
        let (dlg, mut tx, mut events, mut out) =
            incoming(role, DialogState::Confirmed, method).await;
        tx.original.headers.unique_push(Header::Contact("*".into()));
        dlg.as_subscription().handle(&mut tx).await.unwrap();
        assert_eq!(response(&mut out).status_code, StatusCode::BadRequest);
        assert!(events.try_recv().is_err());
    }
}

#[tokio::test]
async fn invalid_contact_is_rejected_before_invite_dialog_events() {
    for (role, method, early) in [
        (TransactionRole::Client, Method::Subscribe, true),
        (TransactionRole::Server, Method::Subscribe, true),
        (TransactionRole::Server, Method::Notify, true),
        (TransactionRole::Server, Method::Notify, false),
        (TransactionRole::Server, Method::Subscribe, false),
        (TransactionRole::Server, Method::Refer, false),
    ] {
        let state = if early {
            DialogState::Early
        } else {
            DialogState::Confirmed
        };
        let (mut dlg, mut tx, mut events, mut out) = incoming(role, state, method).await;
        tx.original.headers.unique_push(Header::Contact("*".into()));
        dlg.handle(&mut tx).await.unwrap();
        assert_eq!(response(&mut out).status_code, StatusCode::BadRequest);
        assert!(events.try_recv().is_err());
    }
}
