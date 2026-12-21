use super::test_dialog_states::{create_invite_request, create_test_endpoint};
use crate::dialog::{
    dialog::{DialogInner, DialogState, TerminatedReason},
    invite_dialog::InviteDialog,
    DialogId,
};
use crate::sip::{prelude::HeadersExt, typed, Header, Response, StatusCode, ToTypedHeader};
use crate::transaction::{
    key::TransactionRole,
    transaction::{TransactionEvent, TransactionEventReceiver},
};
use std::sync::Arc;
use tokio::sync::mpsc::unbounded_channel;

async fn invite_dialog(
    role: TransactionRole,
) -> crate::Result<(InviteDialog, TransactionEventReceiver)> {
    let endpoint = create_test_endpoint().await?;
    let (state_sender, _) = unbounded_channel();
    let (tu_sender, tu_receiver) = unbounded_channel();
    let id = DialogId {
        call_id: "reject-test".into(),
        local_tag: "local".into(),
        remote_tag: "remote".into(),
    };
    let invite = create_invite_request("alice-tag", "", &id.call_id);
    let inner = DialogInner::new(
        role,
        id,
        invite,
        endpoint.inner.clone(),
        state_sender,
        None,
        None,
        tu_sender,
    )?;
    Ok((InviteDialog::from_inner(Arc::new(inner)), tu_receiver))
}

#[tokio::test]
async fn test_reject_with_headers() -> crate::Result<()> {
    let (dialog, mut events) = invite_dialog(TransactionRole::Server).await?;
    let warning = Header::Warning(r#"399 example.com "Try again later""#.into());
    let retry_after = Header::RetryAfter("60".into());
    dialog.reject_with_headers(
        Some(StatusCode::BusyHere),
        Some(vec![warning.clone(), retry_after.clone()]),
    )?;

    let TransactionEvent::Respond(response) = events.try_recv().unwrap() else {
        panic!("expected rejection");
    };
    assert_eq!(response.status_code, StatusCode::BusyHere);
    assert!(response.headers.iter().any(|h| h == &warning));
    assert!(response.headers.iter().any(|h| h == &retry_after));
    assert!(response.reason_header().is_none());
    assert!(matches!(
        dialog.state(),
        DialogState::Terminated(_, TerminatedReason::UasDecline)
    ));
    Ok(())
}

#[tokio::test]
async fn test_reject_with_one_unsupported_for_multiple_require_fields() -> crate::Result<()> {
    let (dialog, mut events) = invite_dialog(TransactionRole::Server).await?;
    dialog.inner.initial_request.lock().headers.extend(vec![
        Header::Require("100rel, timer".into()),
        Header::Require("replaces".into()),
    ]);
    let mut option_tags = Vec::new();
    for header in dialog.initial_request().headers.iter() {
        if let Header::Require(require) = header {
            option_tags.extend(require.typed()?.option_tags);
        }
    }
    let unsupported = typed::Unsupported::from(option_tags);
    dialog.reject_with_headers(
        Some(StatusCode::BadExtension),
        Some(vec![unsupported.into()]),
    )?;

    let TransactionEvent::Respond(response) = events.try_recv().unwrap() else {
        panic!("expected rejection");
    };
    assert_eq!(response.status_code, StatusCode::BadExtension);
    let fields: Vec<_> = response
        .headers
        .iter()
        .filter(|h| matches!(h, Header::Unsupported(_)))
        .collect();
    assert_eq!(
        fields,
        vec![&Header::Unsupported("100rel, timer, replaces".into())]
    );
    Ok(())
}

#[tokio::test]
async fn test_reject_with_reason() -> crate::Result<()> {
    let (dialog, mut events) = invite_dialog(TransactionRole::Server).await?;
    let reason = r#"SIP;cause=486;text="Busy Here""#;
    dialog.reject(Some(StatusCode::BusyHere), Some(reason.into()))?;

    let TransactionEvent::Respond(response) = events.try_recv().unwrap() else {
        panic!("expected rejection");
    };
    assert_eq!(response.status_code, StatusCode::BusyHere);
    let reasons: Vec<_> = response
        .headers
        .iter()
        .filter(|h| matches!(h, Header::Reason(_)))
        .collect();
    assert_eq!(reasons, vec![&Header::Reason(reason.into())]);
    Ok(())
}

#[tokio::test]
async fn test_reject_defaults_and_terminated_no_op() -> crate::Result<()> {
    let (dialog, mut events) = invite_dialog(TransactionRole::Server).await?;
    dialog.reject(None, None)?;
    let TransactionEvent::Respond(response) = events.try_recv().unwrap() else {
        panic!("expected rejection");
    };
    assert_eq!(response.status_code, StatusCode::Decline);
    assert!(response.reason_header().is_none());

    dialog.reject_with_headers(None, None)?;
    assert!(events.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn test_reject_client_and_confirmed_no_op() -> crate::Result<()> {
    let (client, mut events) = invite_dialog(TransactionRole::Client).await?;
    client.reject_with_headers(None, None)?;
    assert!(events.try_recv().is_err());

    let (server, mut events) = invite_dialog(TransactionRole::Server).await?;
    server
        .inner
        .transition(DialogState::Confirmed(server.id(), Response::default()));
    server.reject_with_headers(None, None)?;
    assert!(events.try_recv().is_err());
    assert!(server.state().is_confirmed());
    Ok(())
}
