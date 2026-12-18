use super::{test_dialog_states::create_invite_request, test_target_refresh::channel};
use crate::dialog::{
    dialog::{DialogInner, DialogState},
    invite_dialog::InviteDialog,
    DialogId,
};
use crate::sip::{Header, Method, Response, SipMessage, StatusCode};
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
    assert_eq!(response(&mut out).status_code, StatusCode::MethodNotAllowed);
}
