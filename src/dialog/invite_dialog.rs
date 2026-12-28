//! Unified INVITE dialog (`InviteDialog`).
//!
//! `InviteDialog` is the role-agnostic INVITE dialog type. It wraps the same
//! [`DialogInnerRef`] as the legacy [`ServerInviteDialog`] /
//! [`ClientInviteDialog`] wrappers and exposes the full method surface of
//! both, with role-specific behavior selected by [`InviteDialog::role`].
//!
//! This is the preferred type going forward; the legacy types are retained
//! as thin forwarding wrappers marked `#[deprecated]`.
//!
//! [`ServerInviteDialog`]: crate::dialog::server_dialog::ServerInviteDialog
//! [`ClientInviteDialog`]: crate::dialog::client_dialog::ClientInviteDialog

use super::dialog::DialogInner;
use super::dialog::InviteAck;
use super::dialog::{
    build_refer_notify, is_system_header, Dialog, DialogInnerRef, DialogState, TerminatedReason,
    TransactionHandle,
};
use super::subscription::{ClientSubscriptionDialog, ServerSubscriptionDialog};
use super::DialogId;
use crate::platform::CancellationToken;
use crate::prelude::*;
use crate::sip::headers::subscription_state::ReferSubscriptionState;
use crate::sip::prelude::HeadersExt;
use crate::sip::{Header, Method, Request, Response, SipMessage, StatusCode, StatusCodeKind};
use crate::transaction::key::{TransactionKey, TransactionRole};
use crate::transaction::transaction::{Transaction, TransactionEvent};
use crate::transaction::TransactionTimer;
use crate::Result;
use core::sync::atomic::Ordering;
use futures_util::stream::{FuturesUnordered, StreamExt};
use tracing::{debug, info, trace, warn};

/// Unified INVITE dialog that can act as either a UAS (Server) or UAC (Client).
///
/// Role-specific methods (e.g. `ringing`/`accept`/`reject` for UAS, or
/// `cancel`/`hangup`/`options`/`process_invite` for UAC) are no-ops when
/// invoked on the "wrong" role, except `cancel` and `process_invite`, which
/// return an error for a UAS.
#[derive(Clone)]
pub struct InviteDialog {
    pub(super) inner: DialogInnerRef,
}

// Wake local teardown if the INVITE driver is dropped during ACK. It must
// report an interrupted ACK instead of waiting forever or sending BYE first.
struct InitialAckGuard(Arc<InviteAck>);

impl Drop for InitialAckGuard {
    fn drop(&mut self) {
        self.0.done.cancel();
    }
}

#[derive(PartialEq)]
enum Answerer {
    Tag(Option<String>),
    Faulty(String),
}

impl Answerer {
    fn from_response(resp: &Response) -> Option<Self> {
        if resp.status_code.kind() != StatusCodeKind::Successful
            || resp.typed_contact_headers().ok()?.is_empty()
        {
            return None;
        }
        Some(match super::to_tag(resp) {
            Ok(tag) => Self::Tag(tag),
            Err(_) => Self::Faulty(resp.to_header().ok()?.value().to_string()),
        })
    }
}

impl InviteDialog {
    pub fn from_inner(inner: DialogInnerRef) -> Self {
        Self { inner }
    }

    /// The dialog role (Client = UAC we initiated, Server = UAS we received).
    pub fn role(&self) -> TransactionRole {
        self.inner.role
    }

    /// Use this connection for subsequent dialog requests. A UDP peer address
    /// applies only with `symmetric_udp` and without a route set or outbound proxy.
    /// Ignored on unconfirmed client dialogs so CANCEL follows the INVITE.
    pub fn set_connection(&self, connection: crate::transport::SipConnection) {
        if self.role() == TransactionRole::Client && !self.inner.is_confirmed() {
            return;
        }
        self.inner.set_server_connection(Some(connection));
    }

    pub fn id(&self) -> DialogId {
        self.inner.id.lock().clone()
    }

    pub fn state(&self) -> DialogState {
        self.inner.state.lock().clone()
    }

    pub fn snapshot(&self) -> super::dialog::DialogSnapshot {
        self.inner.snapshot()
    }

    pub fn cancel_token(&self) -> &CancellationToken {
        &self.inner.cancel_token
    }

    /// The most recent ACK received for an INVITE or re-INVITE this dialog
    /// answered (the whole request, headers and body), or `None` if none has
    /// been received since the dialog was created or restored.
    ///
    /// When the INVITE or re-INVITE carried no offer, the offer goes in the
    /// 2xx and the answer comes back in the ACK body (RFC 3261 §13.2.1,
    /// §14.2). The ACK is recorded once it has arrived, before the
    /// `Confirmed` state it causes is notified. Each such ACK replaces the
    /// previous one, but one that overtakes the ACK for the initial INVITE is
    /// not recorded; a new re-INVITE does not clear it, so until its ACK
    /// arrives this still returns the previous one. `Confirmed` is also
    /// notified after the ACK of a re-INVITE that met a confirmed dialog:
    /// match the ACK's CSeq number against the INVITE it should acknowledge.
    pub fn last_remote_ack(&self) -> Option<Request> {
        self.inner.remote_ack.lock().clone()
    }

    /// The remote BYE or CANCEL that terminated this dialog and its transport
    /// source, when available. The request retains headers such as `Reason`.
    ///
    /// Available when the Terminated state is delivered. Local hangup and
    /// other termination paths return None.
    pub fn remote_termination_request(
        &self,
    ) -> Option<(Request, Option<crate::transport::SipAddr>)> {
        self.inner
            .remote_termination_request
            .lock()
            .as_deref()
            .cloned()
    }

    /// The initial INVITE request that created this dialog.
    pub fn initial_request(&self) -> Request {
        self.inner.initial_request.lock().clone()
    }

    // ── UAS (Server) semantics ────────────────────────────────────────────

    /// Send `180 Ringing` (or `183 Session Progress` when a body is given).
    /// No-op for UAC dialogs.
    pub fn ringing(&self, headers: Option<Vec<Header>>, body: Option<Vec<u8>>) -> Result<()> {
        if self.role() != TransactionRole::Server {
            return Ok(());
        }
        debug!(id = %self.id(), "sending ringing response");
        let resp = self.inner.make_response(
            &self.initial_request(),
            if body.is_some() {
                StatusCode::SessionProgress
            } else {
                StatusCode::Ringing
            },
            headers,
            body,
        );
        self.inner.respond_to_initial_invite(resp)
    }

    /// Accept the incoming INVITE with a `200 OK`.
    /// No-op for UAC dialogs.
    pub fn accept(&self, headers: Option<Vec<Header>>, body: Option<Vec<u8>>) -> Result<()> {
        if self.role() != TransactionRole::Server {
            return Ok(());
        }
        let resp = self
            .inner
            .make_response(&self.initial_request(), StatusCode::OK, headers, body);
        self.inner.respond_to_initial_invite(resp)
    }

    /// Accept the incoming INVITE with a NAT-aware public Contact header.
    /// No-op for UAC dialogs.
    pub fn accept_with_public_contact(
        &self,
        username: &str,
        public_address: Option<crate::sip::HostWithPort>,
        local_address: &crate::transport::SipAddr,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<()> {
        use super::registration::Registration;

        let contact_header =
            Registration::create_nat_aware_contact(username, public_address, local_address);

        let mut final_headers = headers.unwrap_or_default();
        final_headers.push(contact_header.into());

        self.accept(Some(final_headers), body)
    }

    /// Reject the incoming INVITE (default `603 Decline`). Even if the write
    /// fails, the transaction waits for the ACK or Timer H.
    /// No-op for UAC dialogs or once a final response has been queued.
    pub fn reject(&self, code: Option<StatusCode>, reason: Option<String>) -> Result<()> {
        let headers = reason.map(|reason| vec![Header::Reason(reason.into())]);
        self.reject_with_headers(code, headers)
    }

    /// Reject the incoming INVITE with additional headers (default `603 Decline`).
    /// No-op for UAC dialogs or once a final response has been queued.
    pub fn reject_with_headers(
        &self,
        code: Option<StatusCode>,
        headers: Option<Vec<Header>>,
    ) -> Result<()> {
        if self.role() != TransactionRole::Server {
            return Ok(());
        }
        let resp = self.inner.make_response(
            &self.initial_request(),
            code.unwrap_or(StatusCode::Decline),
            headers,
            None,
        );
        self.inner.reject_initial_invite(resp);
        Ok(())
    }

    // ── UAC (Client) semantics ────────────────────────────────────────────

    /// Hang up as in [`Self::hangup_with_headers`], without extra headers.
    ///
    /// If our BYE is in progress, this returns `Ok(())` without sending
    /// another BYE. The dialog becomes `Terminated` when that BYE ends.
    pub async fn hangup(&self) -> Result<()> {
        self.hangup_with_headers(None).await
    }

    /// Terminate the dialog: send BYE when confirmed, CANCEL when still early.
    /// Role-agnostic: an unanswered UAS dialog is left alone (it ends with
    /// `reject()`), and `bye_with_headers()` handles the confirmed UAS/UAC
    /// case uniformly.
    ///
    /// If our BYE is in progress, this returns `Ok(())` without sending
    /// the new headers. The dialog becomes `Terminated` when that BYE ends.
    pub async fn hangup_with_headers(&self, headers: Option<Vec<Header>>) -> Result<()> {
        if self.inner.can_cancel() {
            if self.role() != TransactionRole::Client {
                return Ok(());
            }
            self.cancel().await?;
            // A 2xx may have confirmed the dialog before cancel() took the lock.
            if !self.inner.is_confirmed() {
                return Ok(());
            }
        }
        self.bye_with_headers(headers).await
    }

    /// Hang up as in [`Self::hangup_with_headers`], with a SIP `Reason` header on the BYE.
    ///
    /// If our BYE is in progress, this returns `Ok(())` without sending
    /// the new headers. The dialog becomes `Terminated` when that BYE ends.
    pub async fn hangup_with_reason(&self, reason: String) -> Result<()> {
        self.hangup_with_headers(Some(vec![Header::Reason(reason.into())]))
            .await
    }

    /// Send a CANCEL request to abort an unanswered INVITE.
    /// Convenience alias for [`cancel_with_headers`](Self::cancel_with_headers).
    pub async fn cancel(&self) -> Result<()> {
        self.cancel_with_headers(None).await
    }

    /// Send a CANCEL request with additional headers, such as `Reason`
    /// (RFC 3326 §2).
    ///
    /// The headers also go on a CANCEL that waits for the first provisional
    /// response (RFC 3261 §9.1); a later call with `None` keeps them.
    /// System headers are ignored, as on a BYE. `Require` and
    /// `Proxy-Require` are ignored too (RFC 3261 §9.1), and so are
    /// `Session-ID` (RFC 7989 §6) and `User-Agent`, which stay those of the
    /// INVITE.
    ///
    /// * `Calling` (no response yet): returns `Ok(())` at once. The CANCEL
    ///   is sent when the first provisional response arrives (RFC 3261
    ///   §9.1); `process_invite` (`do_invite`, `do_invite_async`) sends it.
    /// * `Trying` / `Early`: sends the CANCEL and returns its outcome.
    ///
    /// In both cases a 2xx to the INVITE is ACKed and then ended with a BYE
    /// (with `auto_ack_2xx` off the ACK stays the caller's), the dialog
    /// reports `Terminated(UacCancel)`, never `Confirmed`, and is not
    /// registered in the dialog layer. A challenge (401/407) is final.
    /// Without a final response within 64*T1 of the CANCEL, the INVITE ends
    /// with a local 408 (RFC 3261 §9.1).
    /// Once a final response arrived there is nothing to cancel: `Ok(())`.
    /// A UAS cannot send CANCEL: an error; end the INVITE with `reject()`.
    pub async fn cancel_with_headers(&self, headers: Option<Vec<Header>>) -> Result<()> {
        if self.role() != TransactionRole::Client {
            return Err(crate::Error::DialogError(
                "cancel is a UAC operation; use reject()".to_string(),
                self.id(),
                StatusCode::ServerInternalError,
            ));
        }
        {
            // Decided under the state lock, so `process_invite` either sees
            // the deferred CANCEL after leaving Calling or we see it left.
            let state = self.inner.state.lock();
            match *state {
                DialogState::Calling(_) => {
                    self.inner.record_local_termination();
                    if headers.is_some() {
                        *self.inner.cancel_headers.lock() = headers;
                    }
                    self.inner.cancel_requested.store(true, Ordering::SeqCst);
                    self.inner.cancel_deferred.store(true, Ordering::SeqCst);
                    return Ok(());
                }
                DialogState::Trying(_) | DialogState::Early(_, _) => {
                    self.inner.record_local_termination();
                    if headers.is_some() {
                        *self.inner.cancel_headers.lock() = headers;
                    }
                    self.inner.cancel_requested.store(true, Ordering::SeqCst);
                }
                _ => return Ok(()),
            }
        }
        self.send_cancel().await
    }

    /// Send the CANCEL `cancel()` deferred in Calling, once the INVITE got a
    /// provisional response. Skipped when a final response was processed
    /// before the task ran.
    pub(super) fn send_deferred_cancel(&self) {
        if !self.inner.cancel_deferred.swap(false, Ordering::SeqCst) {
            return;
        }
        let dialog = self.clone();
        crate::platform::spawn_detached(async move {
            if !dialog.inner.can_cancel() {
                return;
            }
            if let Err(e) = dialog.send_cancel().await {
                warn!(id = %dialog.id(), error = %e, "deferred cancel failed");
            }
        });
    }

    /// End the session a 2xx to a cancelled INVITE established: the CANCEL
    /// had no effect on it (RFC 3261 §9.1, §15). The transaction ACKs the
    /// 2xx (unless `auto_ack_2xx` is off), then a BYE follows.
    pub(super) fn bye_2xx_of_cancelled(&self, resp: Response) {
        let dialog = self.clone();
        crate::platform::spawn_detached(async move {
            super::invitation::bye_if_2xx(&dialog, Some(resp)).await;
        });
    }

    /// Send the CANCEL for the initial INVITE, whatever the dialog state.
    pub(super) async fn send_cancel(&self) -> Result<()> {
        debug!(id = %self.id(), "sending cancel request");
        let mut cancel_request = self
            .inner
            .endpoint_inner
            .make_cancel(&self.inner.initial_request.lock())?;
        if let Some(extra) = self.inner.cancel_headers.lock().as_ref() {
            for h in extra {
                if !is_system_header(h)
                    && !matches!(
                        h,
                        Header::Require(_)
                            | Header::ProxyRequire(_)
                            | Header::SessionId(_)
                            | Header::UserAgent(_)
                    )
                {
                    cancel_request.headers.push(h.clone());
                }
            }
        }
        // RFC 3261 §9.1: without a final response the INVITE ends 64*T1 after
        // its CANCEL. Armed first, because the CANCEL can itself take that long.
        let endpoint = &self.inner.endpoint_inner;
        let key = TransactionKey::from_request(
            &self.inner.initial_request.lock(),
            TransactionRole::Client,
        )?;
        endpoint
            .timers
            .timeout(endpoint.option.t1x64, TransactionTimer::TimerC(key));
        let Some(response) = self.inner.do_request(cancel_request).await? else {
            return Ok(());
        };
        let status = response.status_code;
        if status.kind() != StatusCodeKind::Successful {
            return Err(crate::Error::DialogError(
                format!("CANCEL failed with response {status}"),
                self.id(),
                status,
            ));
        }
        Ok(())
    }

    /// Send an OPTIONS request within the dialog.
    /// No-op for UAS dialogs.
    pub async fn options(&self, headers: Option<Vec<Header>>) -> Result<Option<Response>> {
        if self.role() != TransactionRole::Client {
            return Ok(None);
        }
        self.request(Method::Options, headers, None).await
    }

    /// Drive the outbound INVITE transaction until a final response arrives.
    /// Only meaningful for UAC dialogs.
    /// `Confirmed` is notified before sending the initial ACK, allowing an
    /// incoming BYE immediately. This method returns after the ACK attempt;
    /// local `bye()`/`hangup()` calls wait for that attempt to complete.
    pub async fn process_invite(
        &self,
        tx: &mut Transaction,
    ) -> Result<(DialogId, Option<Response>)> {
        self.process_invite_with_registration(tx, |_| {}).await
    }

    pub(super) async fn process_invite_with_registration(
        &self,
        tx: &mut Transaction,
        mut register: impl FnMut(&DialogId) + Send,
    ) -> Result<(DialogId, Option<Response>)> {
        if self.role() != TransactionRole::Client {
            return Err(crate::Error::DialogError(
                "process_invite requires a UAC (Client) dialog".to_string(),
                self.id(),
                StatusCode::ServerInternalError,
            ));
        }
        use super::authenticate::{handle_client_authenticate, AuthRetry};

        self.inner.reserve_invite(tx)?;
        self.inner.transition(DialogState::Calling(self.id()));
        let mut auth = AuthRetry::new();
        tx.track_receipt_times(self.inner.lifecycle.lock().sender.is_some());
        tx.send().await?;
        // Record the flow the INVITE actually went out on, so later
        // in-dialog requests (BYE / re-INVITE / INFO) reuse it instead of
        // destination-routing off a possibly unroutable Contact.
        self.inner.set_server_connection(tx.connection.clone());
        self.inner.record_invite_destination(tx);
        let mut dialog_id = self.id();
        let mut final_response = None;
        loop {
            let ack = InviteAck::new();
            let _ack_guard = InitialAckGuard(ack.clone());
            let mut established = Ok(false);
            let msg = tx
                .receive_with_response_observer(|resp, received_at| {
                    let peer_uuid = resp.session_id_header().and_then(|s| s.local_uuid());
                    self.inner.observe_peer_session_uuid(peer_uuid);
                    if matches!(
                        resp.status_code,
                        StatusCode::Unauthorized | StatusCode::ProxyAuthenticationRequired
                    ) {
                        self.inner
                            .update_peer(super::identity::DialogIdentity::restart);
                    }
                    if resp.status_code.kind() == StatusCodeKind::Successful {
                        self.inner.initial_ack.lock().replace(ack.clone());
                        established = self.establish_from_2xx(resp, received_at, &mut register);
                        if established.is_err() {
                            self.inner.reject_2xx();
                        }
                    }
                })
                .await;
            ack.finish();
            let cancelled = match established {
                Ok(cancelled) => cancelled,
                Err(error) => {
                    if let Some(SipMessage::Response(resp)) = msg {
                        self.bye_2xx_of_cancelled(resp);
                    }
                    return Err(error);
                }
            };
            let Some(msg) = msg else { break };
            if let SipMessage::Response(response) = &msg {
                if response.status_code.kind() == StatusCodeKind::Provisional {
                    // Timer A may have resolved the INVITE after the first send.
                    // A 2xx auto-ACK can replace the transaction's destination.
                    self.inner.record_invite_destination(tx);
                } else {
                    tx.track_receipt_times(false);
                }
            }
            match msg {
                SipMessage::Request(_) => {}
                SipMessage::Response(resp) => {
                    let status = resp.status_code.clone();

                    if status == StatusCode::Trying {
                        self.inner.transition(DialogState::Trying(self.id()));
                        self.send_deferred_cancel();
                        continue;
                    }

                    if matches!(status.kind(), crate::sip::StatusCodeKind::Provisional) {
                        // Not held back by a PRACK (RFC 3262); again after
                        // the transition for a cancel() racing this one.
                        self.send_deferred_cancel();
                        if let Ok(Some(tag)) = super::to_tag(&resp) {
                            let tag_changed = self.inner.update_peer(|id, seq| id.hear(&tag, seq));
                            // RFC 3261 §12.1.2 / RFC 3262 §4: establish (or refresh
                            // when the To tag changes) the early dialog route set
                            // from Record-Route so PRACK and early UPDATE traverse
                            // the proxy chain. Keep an already-learned early route
                            // set if a later provisional in the same early dialog
                            // omits Record-Route.
                            if tag_changed || !resp.record_route_headers().is_empty() {
                                self.inner.update_route_set_from_response(&resp);
                            }
                        }
                        let prack = if resp.header_contains_token("Require", "100rel") {
                            let guard = self.inner.outgoing.lock().await;
                            match self.inner.prepare_prack_request(&resp) {
                                Ok(Some(prack)) => Some((guard, prack)),
                                Ok(None) => None,
                                Err(e) => {
                                    warn!(
                                        id = %self.id(),
                                        error = %e,
                                        "failed to prepare PRACK for reliable provisional"
                                    );
                                    None
                                }
                            }
                        } else {
                            None
                        };
                        // The provisional establishes the early dialog before
                        // PRACK completes. IMS may send UPDATE as soon as it
                        // receives PRACK, even before we consume its 200 OK.
                        self.inner.transition(DialogState::Early(self.id(), resp));
                        self.send_deferred_cancel();
                        if let Some((guard, prack)) = prack {
                            self.inner.spawn_prack_request(prack, guard).await;
                        }
                        continue;
                    }

                    // A challenge to a cancelled INVITE is its final response.
                    if matches!(
                        status,
                        StatusCode::ProxyAuthenticationRequired | StatusCode::Unauthorized
                    ) && !self.inner.cancel_requested.load(Ordering::SeqCst)
                    {
                        if let Some(credential) = self
                            .inner
                            .credential
                            .as_ref()
                            .filter(|_| auth.should_answer(&resp))
                        {
                            *tx = handle_client_authenticate(
                                self.inner.increment_local_seq(),
                                tx,
                                resp,
                                credential,
                            )
                            .await?;
                            self.inner.reserve_invite(tx)?;
                            tx.track_receipt_times(self.inner.lifecycle.lock().sender.is_some());
                            tx.send().await?;
                            self.inner.set_server_connection(tx.connection.clone());
                            self.inner.record_invite_destination(tx);
                            {
                                let mut req = self.inner.initial_request.lock();
                                *req = tx.original.clone();
                            }
                            continue;
                        }
                        if let Ok(Some(tag)) = super::to_tag(&resp) {
                            self.inner.update_peer(|id, seq| id.hear(&tag, seq));
                        }
                        dialog_id = self.id();
                        final_response = Some(resp);
                        self.inner.transition(DialogState::Terminated(
                            dialog_id.clone(),
                            TerminatedReason::ProxyAuthRequired,
                        ));
                        break;
                    }
                    final_response = Some(resp.clone());
                    if resp.status_code.kind() != StatusCodeKind::Successful {
                        if let Ok(Some(tag)) = super::to_tag(&resp) {
                            self.inner.update_peer(|id, seq| id.hear(&tag, seq));
                        }
                    }
                    dialog_id = self.id();
                    match resp.status_code {
                        _ if resp.status_code.kind() == StatusCodeKind::Successful => {
                            // Already established before the ACK. Never confirm
                            // again: an incoming BYE may have terminated it.
                            if cancelled {
                                self.bye_2xx_of_cancelled(resp);
                            }
                        }
                        _ => {
                            self.inner.transition(DialogState::Terminated(
                                self.id(),
                                TerminatedReason::UasOther(resp.status_code.clone()),
                            ));
                        }
                    }
                    break;
                }
            }
        }
        Ok((dialog_id, final_response))
    }

    fn establish_from_2xx(
        &self,
        resp: &Response,
        received_at: super::lifecycle::LifecycleTime,
        register: &mut impl FnMut(&DialogId),
    ) -> Result<bool> {
        let tag = super::to_tag(resp)?.unwrap_or_default();
        let contact = Self::contact_uri(resp)?;
        Ok(self
            .inner
            .confirm_unless_cancelled(resp, &tag, contact, received_at, register))
    }

    fn contact_uri(resp: &Response) -> Result<crate::sip::Uri> {
        resp.typed_contact_headers()?
            .into_iter()
            .next()
            .map(|c| c.uri)
            .ok_or_else(|| crate::Error::Error("missing Contact header".into()))
    }

    /// End the session a 2xx established after we cancelled the INVITE.
    ///
    /// A CANCEL that crosses a 2xx has no effect on the INVITE (RFC 3261
    /// §9.1, §15), so the UAC has to send a BYE once the 2xx is ACKed. The
    /// dialog was already abandoned, so no `Confirmed` state is reported.
    pub(super) async fn bye_2xx_after_cancel(&self, resp: &Response) -> Result<()> {
        let Ok(tag) = super::to_tag(resp) else {
            return self.inner.bye_forked_branch(resp).await;
        };
        let contact = Self::contact_uri(resp)?;
        self.inner.update_route_set_from_response(resp);
        self.inner
            .set_remote_target(contact, Some(resp.contact_header()?.clone()));
        self.inner
            .update_peer(|id, seq| id.hear(tag.as_deref().unwrap_or_default(), seq));
        self.inner.send_cleanup_bye().await?;
        Ok(())
    }

    fn end_forked_branch(
        &self,
        msg: &SipMessage,
        seen: &mut Vec<Answerer>,
    ) -> Option<impl core::future::Future<Output = ()> + Send + 'static> {
        let SipMessage::Response(resp) = msg else {
            return None;
        };
        let answerer = Answerer::from_response(resp)?;
        if seen.contains(&answerer) {
            return None;
        }
        let tag = match &answerer {
            Answerer::Tag(Some(tag)) => tag.clone(),
            Answerer::Tag(None) => "none".into(),
            Answerer::Faulty(_) => "faulty".into(),
        };
        seen.push(answerer);
        let id = self.id();
        info!(%id, %tag, "ending extra branch with a BYE (RFC 3261 §13.2.2.4)");
        let dialog = self.clone();
        let response = resp.clone();
        Some(async move {
            if let Err(e) = dialog.inner.bye_forked_branch(&response).await {
                warn!(%id, %tag, error = %e, "failed to BYE the forked branch");
            }
        })
    }

    /// One owner drives the Accepted INVITE and its independent fork BYEs.
    /// Retain receive() across cleanup completions: cancelling a partially
    /// polled receive could interrupt its ACK send. Dropping this owner drops
    /// every pending cleanup; normal completion drains them using their own
    /// transaction deadlines, without a second timeout or detached tasks.
    pub(super) async fn drain_accepted(&self, mut tx: Transaction) {
        let mut seen = tx
            .last_response
            .as_ref()
            .and_then(Answerer::from_response)
            .into_iter()
            .collect();
        let mut cleanups = FuturesUnordered::new();
        loop {
            let message = {
                let mut received = core::pin::pin!(tx.receive_with_response_observer(|resp, _| {
                    if resp.status_code.kind() == StatusCodeKind::Successful {
                        if let Ok(Some(tag)) = super::to_tag(resp) {
                            self.inner.id.lock().fork_answered(&tag);
                        }
                    }
                }));
                loop {
                    if cleanups.is_empty() {
                        break received.await;
                    }
                    match crate::platform::select2(cleanups.next(), &mut received).await {
                        crate::platform::Either::A(_) => {}
                        crate::platform::Either::B(message) => break message,
                    }
                }
            };
            let Some(message) = message else { break };
            if let Some(cleanup) = self.end_forked_branch(&message, &mut seen) {
                cleanups.push(cleanup);
            }
        }
        while cleanups.next().await.is_some() {}
    }

    // ── Shared request semantics ──────────────────────────────────────────

    /// Send a BYE request to terminate the dialog.
    /// Convenience alias for [`Self::bye_with_headers`] without extra headers.
    ///
    /// If our BYE is in progress, this returns `Ok(())` without sending
    /// another BYE. The dialog becomes `Terminated` when that BYE ends.
    /// Dropping this future while waiting for an ACK to go out cancels the
    /// hang-up and allows another attempt. Once queued, the BYE continues.
    pub async fn bye(&self) -> Result<()> {
        self.bye_with_headers(None).await
    }

    /// Send a BYE request with custom headers (role-aware termination reason).
    ///
    /// BYE can only be sent from `Confirmed` (or `WaitAck` for a server dialog).
    /// A UAC waits for its initial ACK attempt before sending the BYE.
    /// Calling BYE in any other non-terminated state returns an error; terminated
    /// dialogs remain a silent no-op.
    ///
    /// # Returns
    /// * `Ok(())` - BYE completed, the dialog already ended, or our BYE is still in progress.
    /// * `Err(Error)` - Failed to build/send BYE request, or dialog is in a state where BYE does not apply.
    ///
    /// The dialog becomes `Terminated` when the BYE transaction ends, even
    /// on error (RFC 3261 §15.1.1). A second call returns `Ok(())` without
    /// sending its headers.
    ///
    /// Once queued, the BYE continues if the caller stops waiting. Dropping
    /// the future while it still waits for an ACK to go out cancels this
    /// hang-up. A later call can still send the BYE.
    ///
    /// Hang up before cancelling the endpoint's token because after cancellation
    /// only a BYE that can be written immediately goes out.
    pub async fn bye_with_headers(&self, headers: Option<Vec<Header>>) -> Result<()> {
        let confirmed_or_waiting_ack = self.inner.is_confirmed()
            || (self.role() == TransactionRole::Server && self.inner.waiting_ack());
        if !confirmed_or_waiting_ack {
            if !self.inner.is_terminated() {
                warn!(
                    dialog_id = %self.id(),
                    state = %self.state(),
                    "bye skipped: dialog not confirmed or waiting ack"
                );
                return Err(crate::Error::Error(format!(
                    "dialog {} cannot send BYE in state {}",
                    self.id(),
                    self.state()
                )));
            }
            return Ok(());
        }

        let reason = match self.role() {
            TransactionRole::Server => TerminatedReason::UasBye,
            TransactionRole::Client => TerminatedReason::UacBye,
        };
        self.inner.send_bye(headers, reason).await
    }

    /// Send a BYE as in [`Self::bye_with_headers`], with a SIP `Reason` header.
    ///
    /// If our BYE is in progress, this returns `Ok(())` without sending
    /// the new headers. The dialog becomes `Terminated` when that BYE ends.
    pub async fn bye_with_reason(&self, reason: String) -> Result<()> {
        self.bye_with_headers(Some(vec![Header::Reason(reason.into())]))
            .await
    }

    /// Send a re-INVITE request to modify the session.
    /// Returns `DialogError` with `RequestPending` while another INVITE
    /// transaction prevents a new local INVITE (RFC 3261 §14.1).
    pub async fn reinvite(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !self.inner.is_confirmed() {
            return Ok(None);
        }
        debug!(
            id = %self.id(),
            body = ?body.as_deref().map(String::from_utf8_lossy),
            "sending re-invite request"
        );
        self.inner.send_request(Method::Invite, headers, body).await
    }

    /// Return a random delay before retrying a re-INVITE after a
    /// `491 Request Pending` (RFC 3261 §14.1). The original caller (Call-ID
    /// owner) waits 2.1–4.0 s and the original callee 0–2.0 s, in 10 ms units.
    pub fn glare_backoff(&self) -> Duration {
        let mut bytes = [0u8; 8];
        crate::transaction::fill_random_bytes(&mut bytes);
        let random = u64::from_le_bytes(bytes);
        let units = match self.role() {
            TransactionRole::Client => 210 + random % 191,
            TransactionRole::Server => random % 201,
        };
        Duration::from_millis(units * 10)
    }

    /// re-INVITE with glare handling (RFC 3261 §14.1): on 491 retry after
    /// [`Self::glare_backoff`], up to `max_attempts` total.
    pub async fn reinvite_with_glare_retry(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
        max_attempts: usize,
    ) -> Result<Option<Response>> {
        for attempt in 0..max_attempts {
            let resp = self.reinvite(headers.clone(), body.clone()).await?;
            let glare = matches!(
                resp.as_ref(),
                Some(r) if r.status_code == StatusCode::RequestPending
            );
            if !glare {
                return Ok(resp);
            }
            if attempt + 1 == max_attempts {
                return Err(crate::Error::Error(alloc::format!(
                    "re-INVITE glare: exhausted {max_attempts} retries (491)"
                )));
            }
            let backoff = self.glare_backoff();
            warn!(
                id = %self.id(),
                attempt,
                backoff_ms = backoff.as_millis() as u64,
                "re-INVITE glare (491), retrying"
            );
            crate::platform::sleep(backoff).await;
        }
        Err(crate::Error::Error(alloc::string::String::from(
            "re-INVITE glare: no attempts made",
        )))
    }

    /// Send an UPDATE request to modify session parameters.
    pub async fn update(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !matches!(
            self.state(),
            DialogState::Early(..) | DialogState::WaitAck(..) | DialogState::Confirmed(..)
        ) {
            return Ok(None);
        }
        debug!(
            id = %self.id(),
            body = ?body.as_deref().map(String::from_utf8_lossy),
            "sending update request"
        );
        self.inner.send_request(Method::Update, headers, body).await
    }

    /// Send an INFO request for mid-dialog information.
    pub async fn info(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !self.inner.is_confirmed() {
            return Ok(None);
        }
        debug!(
            id = %self.id(),
            body = ?body.as_deref().map(String::from_utf8_lossy),
            "sending info request"
        );
        self.inner.send_request(Method::Info, headers, body).await
    }

    /// Send a generic in-dialog request.
    /// A BYE ends the dialog and continues once queued even if the caller stops waiting.
    pub async fn request(
        &self,
        method: Method,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        if !self.inner.is_confirmed() {
            return Ok(None);
        }
        debug!(id = %self.id(), %method, "sending request");
        self.inner.send_request(method, headers, body).await
    }

    /// Send a NOTIFY request.
    pub async fn notify(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        self.request(Method::Notify, headers, body).await
    }

    /// Send a REFER request to transfer the call.
    pub async fn refer(
        &self,
        refer_to: impl Into<crate::sip::ReferTo>,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        let mut headers = headers.unwrap_or_default();
        headers.push(Header::ReferTo(refer_to.into()));
        self.request(Method::Refer, Some(headers), body).await
    }

    /// Send a REFER progress notification (RFC 3515).
    pub async fn notify_refer(
        &self,
        status: StatusCode,
        sub_state: &str,
    ) -> Result<Option<Response>> {
        let (headers, body) = build_refer_notify(None, status, sub_state.into());
        self.notify(Some(headers), Some(body)).await
    }

    /// Send a REFER progress notification that names its REFER (RFC 3515).
    ///
    /// Unlike [`notify_refer`](Self::notify_refer), the `Event` header
    /// carries the CSeq number of the REFER this NOTIFY reports on
    /// (`Event: refer;id=<refer_cseq>`, RFC 3515 §2.4.6) and the
    /// subscription state is typed. The NOTIFY that reports the final
    /// status ends the subscription with
    /// `ReferSubscriptionState::Terminated(SubscriptionTerminationReason::NoResource)`
    /// (RFC 3515 §2.4.7).
    pub async fn notify_refer_with_id(
        &self,
        refer_cseq: u32,
        status: StatusCode,
        sub_state: ReferSubscriptionState,
    ) -> Result<Option<Response>> {
        let (headers, body) =
            build_refer_notify(Some(refer_cseq), status, sub_state.to_string().into());
        self.notify(Some(headers), Some(body)).await
    }

    /// Send a MESSAGE request within the dialog.
    pub async fn message(
        &self,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<Response>> {
        self.request(Method::Message, headers, body).await
    }

    /// Convert this INVITE dialog to a subscription dialog (role-aware).
    pub fn as_subscription(&self) -> super::dialog::Dialog {
        match self.role() {
            TransactionRole::Server => Dialog::ServerSubscription(ServerSubscriptionDialog {
                inner: self.inner.clone(),
            }),
            TransactionRole::Client => Dialog::ClientSubscription(ClientSubscriptionDialog {
                inner: self.inner.clone(),
            }),
        }
    }

    // ── Incoming request handling ─────────────────────────────────────────

    /// Handle an incoming transaction routed to this dialog.
    ///
    /// A request that arrives behind the ACK for the 2xx confirms the dialog
    /// first, even if the `handle()` of the initial INVITE has yet to run.
    pub async fn handle(&mut self, tx: &mut Transaction) -> Result<()> {
        trace!(
            id = %self.id(),
            method = %tx.original.method,
            state = %self.inner.state.lock(),
            "handle request"
        );

        // RFC 7989 §8: a mid-dialog request may carry a new peer UUID;
        // responses to it must mirror the new value. CANCEL is exempt —
        // its Session-ID is always identical to the original INVITE's and
        // MUST NOT update the stored peer UUID.
        if tx.original.method != Method::Cancel {
            let peer_uuid = tx.original.session_id_header().and_then(|s| s.local_uuid());
            self.inner.observe_peer_session_uuid(peer_uuid);
        }

        // accept() may run before this task, and another request can already
        // have advanced the remote CSeq. The original transaction owns both
        // the 200's ACK and its timer, independently of the current state.
        if self.role() == TransactionRole::Server
            && tx.original.method == Method::Invite
            && (tx
                .initial_dialog
                .lock()
                .as_ref()
                .is_some_and(|owner| core::ptr::eq(owner.as_ptr(), Arc::as_ptr(&self.inner)))
                || tx.original.to_header()?.tag()?.is_none())
        {
            self.inner.reserve_invite(tx)?;
            return self.handle_invite(tx).await;
        }

        let cseq = tx.original.cseq_header()?.seq()?;
        // ACK and CANCEL reuse their INVITE's CSeq and are matched by the
        // transaction layer. Neither participates in the dialog sequence.
        let sequence = if matches!(tx.original.method, Method::Ack | Method::Cancel) {
            Ok(self.inner.remote_seq.load(Ordering::Relaxed))
        } else {
            match &tx.remote_cseq_admission {
                Some((owner, seq, admission))
                    if *seq == cseq
                        && owner
                            .upgrade()
                            .is_some_and(|inner| Arc::ptr_eq(&inner, &self.inner)) =>
                {
                    *admission
                }
                _ => self.inner.admit_remote_cseq(cseq),
            }
        };
        if let Err(remote_seq) = sequence {
            // The receiver is the UAS of this request, regardless of who
            // originated the dialog (RFC 3261 section 12.2.2).
            debug!(
                id = %self.id(),
                method = %tx.original.method,
                remote_seq = %remote_seq,
                cseq = %cseq,
                "received old request"
            );
            tx.reply(StatusCode::ServerInternalError).await?;
            return Ok(());
        }

        // The initial ACK may be in, with its transaction yet to take it:
        // confirm here so Confirmed precedes this request's event.
        if self.inner.waiting_ack() {
            if let Some(ack) = self.last_remote_ack() {
                self.inner.confirm_initial_ack(ack);
            }
        }

        // Read the state first: a session that ends beside this task is then
        // seen as over.
        let state = self.state();
        if self.inner.is_session_over() {
            return self.handle_after_session(tx).await;
        }
        let active = matches!(
            state,
            DialogState::Early(..) | DialogState::WaitAck(..) | DialogState::Confirmed(..)
        );

        match tx.original.method {
            // Mid-dialog non-INVITE requests valid in Early (RFC 3261/3311),
            // WaitAck (dialog established on 2xx, RFC 3261 §12), and Confirmed.
            // Delivered as events without altering the INVITE lifecycle state.
            Method::Update if active => {
                if DialogInner::parse_target_refresh_contact(&tx.original).is_err() {
                    return tx.reply(StatusCode::BadRequest).await;
                }
                self.handle_request_event(tx, DialogState::Updated).await
            }
            Method::Info if active => self.handle_request_event(tx, DialogState::Info).await,
            Method::Options if active => self.handle_request_event(tx, DialogState::Options).await,
            Method::Refer if active => {
                self.inner
                    .handle_subscription_request(tx, DialogState::Refer)
                    .await
            }
            Method::Message if active => self.handle_request_event(tx, DialogState::Message).await,
            Method::Notify if active => {
                self.inner
                    .handle_subscription_request(tx, DialogState::Notify)
                    .await
            }
            Method::Subscribe if active => {
                self.inner
                    .handle_subscription_request(tx, DialogState::Updated)
                    .await
            }

            // Re-INVITE and overlapping INVITE admission.
            Method::Invite => match &state {
                DialogState::WaitAck(_, invite_2xx)
                    if !tx.overlaps_invite
                        && !invite_2xx.body.is_empty()
                        && self.inner.initial_request.lock().body.is_empty() =>
                {
                    // RFC 5407 §3.1.5: if our initial 2xx carried an SDP offer
                    // (offerless initial INVITE), the ACK owes the answer -> 491.
                    // An INVITE from before that 2xx gets 500 (RFC 3261 §14.2).
                    tx.reply(StatusCode::RequestPending).await
                }
                DialogState::Confirmed(..) | DialogState::WaitAck(..) => {
                    if DialogInner::parse_target_refresh_contact(&tx.original).is_err() {
                        return tx.reply(StatusCode::BadRequest).await;
                    }
                    if !self.admit_incoming_invite(tx).await? {
                        return Ok(());
                    }
                    // RFC 5407 §3.1.4: when offer/answer already finished in the
                    // initial 2xx, serve WaitAck re-INVITE with notify_confirmed=false
                    // so WaitAck (and its 64*T1 ACK timeout) stays intact.
                    self.inner.process_reinvite(tx, state.is_confirmed()).await
                }
                // Pre-confirmed (Calling / Trying / Early): initial INVITE is still
                // in progress, so another INVITE is rejected per RFC 3261 §14.2.
                _ => self.reply_invite_overlap(tx, self.role()).await,
            },

            Method::Bye => self.handle_bye(tx).await,

            Method::PRack => self.handle_prack(tx).await,

            Method::Ack if self.role() == TransactionRole::Server && !state.is_confirmed() => {
                self.inner.tu_sender.send(TransactionEvent::Received(
                    tx.original.clone().into(),
                    tx.connection.clone(),
                ))?;
                Ok(())
            }

            // Unsupported methods in Confirmed state get 405 Method Not Allowed.
            _ if state.is_confirmed()
                && !matches!(tx.original.method, Method::Cancel | Method::Ack) =>
            {
                debug!(id = %self.id(), method = ?tx.original.method, "invalid request method");
                self.inner.reply_method_not_allowed(tx).await?;
                Err(crate::Error::DialogError(
                    "invalid request".to_string(),
                    self.id(),
                    StatusCode::MethodNotAllowed,
                ))
            }

            _ => Ok(()),
        }
    }

    /// Answer a request that meets a session which has ended.
    async fn handle_after_session(&mut self, tx: &mut Transaction) -> Result<()> {
        match tx.original.method {
            Method::Bye => self.handle_bye(tx).await,
            Method::Notify => {
                self.inner
                    .handle_subscription_request(tx, DialogState::Notify)
                    .await
            }
            Method::Subscribe => {
                self.inner
                    .handle_subscription_request(tx, DialogState::Updated)
                    .await
            }
            // It can cross our final response (RFC 3262 §3).
            Method::PRack => self.handle_prack(tx).await,
            Method::Ack if self.role() == TransactionRole::Server => {
                self.inner.tu_sender.send(TransactionEvent::Received(
                    tx.original.clone().into(),
                    tx.connection.clone(),
                ))?;
                Ok(())
            }
            Method::Ack => Ok(()),
            _ => {
                // A request that crossed our own BYE finds no dialog
                // (RFC 5407 §3.2.2), and a stray CANCEL no transaction
                // (RFC 3261 §9.2). Any other request that the peer sent
                // before its BYE was still pending (§15.1.2).
                let status = if tx.original.method != Method::Cancel
                    && self.remote_termination_request().is_some()
                {
                    StatusCode::RequestTerminated
                } else {
                    StatusCode::CallTransactionDoesNotExist
                };
                tx.reply(status).await
            }
        }
    }

    /// Apply RFC 3261 §14.2 before dispatching an INVITE to the application.
    async fn admit_incoming_invite(&self, tx: &mut Transaction) -> Result<bool> {
        if tx.original.method != Method::Invite {
            return Ok(true);
        }
        let Err(pending_role) = tx.reserve_invite(&self.inner.invite_usage) else {
            return Ok(true);
        };
        self.reply_invite_overlap(tx, pending_role).await?;
        Ok(false)
    }

    async fn reply_invite_overlap(
        &self,
        tx: &mut Transaction,
        pending_role: TransactionRole,
    ) -> Result<()> {
        let (status, headers) = match pending_role {
            TransactionRole::Client => (StatusCode::RequestPending, None),
            TransactionRole::Server => {
                let mut random = [0u8; 4];
                crate::transaction::fill_random_bytes(&mut random);
                let delay = u32::from_ne_bytes(random) % 11;
                (
                    StatusCode::ServerInternalError,
                    Some(vec![Header::RetryAfter(delay.to_string().into())]),
                )
            }
        };
        let response = self
            .inner
            .make_response(&tx.original, status, headers, None);
        tx.respond(response).await
    }

    async fn handle_bye(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received bye");
        let reason = match self.role() {
            TransactionRole::Server => TerminatedReason::UacBye,
            TransactionRole::Client => TerminatedReason::UasBye,
        };
        self.inner.terminate_from_remote_bye(self.id(), reason, tx);
        tx.reply(StatusCode::OK).await?;
        Ok(())
    }

    /// Deliver a mid-dialog request to the application as a non-lifecycle
    /// event and drive its response without altering the dialog's lifecycle
    /// state (`Early`, `WaitAck`, `Confirmed`, or `Terminated`).
    async fn handle_request_event(
        &self,
        tx: &mut Transaction,
        event: fn(DialogId, Request, TransactionHandle) -> DialogState,
    ) -> Result<()> {
        debug!(id = %self.id(), method = %tx.original.method, uri = %tx.original.uri, "received request");
        let (handle, rx) = TransactionHandle::new();
        self.inner
            .transition(event(self.id(), tx.original.clone(), handle));
        self.inner.process_transaction_handle(tx, rx).await
    }

    async fn handle_prack(&mut self, tx: &mut Transaction) -> Result<()> {
        debug!(id = %self.id(), uri = %tx.original.uri, "received prack");

        let rack_ok = tx.original.rack_value().is_some()
            || tx
                .original
                .header_value("RAck")
                .and_then(|value| {
                    let mut items = value.split_whitespace();
                    let rseq = items.next()?.parse::<u32>().ok()?;
                    let cseq = items.next()?.parse::<u32>().ok()?;
                    let method = items.next()?.parse::<Method>().ok()?;
                    Some((rseq, cseq, method))
                })
                .is_some();

        if !rack_ok {
            warn!(id = %self.id(), "received PRACK without RAck header");
            tx.reply(StatusCode::BadRequest).await?;
            return Ok(());
        }

        tx.reply(StatusCode::OK).await?;
        Ok(())
    }

    async fn handle_invite(&mut self, tx: &mut Transaction) -> Result<()> {
        *tx.initial_dialog.lock() = Some(Arc::downgrade(&self.inner));
        let handle_loop = async {
            if matches!(tx.original.method, Method::Invite)
                && self.inner.transition_if_calling()
                && tx.last_response.is_none()
            {
                tx.send_trying().await.ok();
            }

            while let Some(msg) = tx.receive().await {
                match msg {
                    SipMessage::Request(req) => match req.method {
                        Method::Ack => {
                            debug!(id = %self.id(), "received ack {}", req.uri);
                            self.inner.confirm_initial_ack(req);
                            break;
                        }
                        Method::Cancel => {
                            debug!(id = %self.id(), "received cancel {}", req.uri);
                            // Decided before the 487 is sent: accept() may
                            // run meanwhile. If the application accepted
                            // first, its 200 is still queued behind this
                            // CANCEL, which the transaction has answered. It
                            // has no effect on the INVITE (RFC 3261 §9.2).
                            if !self.inner.terminate_from_remote_cancel(
                                self.id(),
                                req,
                                tx.remote_cancel_source.take(),
                            ) {
                                continue;
                            }
                            tx.reply(StatusCode::RequestTerminated).await?;
                            if tx
                                .connection
                                .as_ref()
                                .is_some_and(|conn| !conn.is_reliable())
                            {
                                // In Completed only ACK reaches the dialog. Timers stop
                                // with the endpoint, so stop waiting then as well.
                                let shutdown = tx.endpoint_inner.cancel_token.clone();
                                crate::platform::select2(
                                    core::pin::pin!(shutdown.cancelled()),
                                    core::pin::pin!(tx.receive()),
                                )
                                .await;
                            }
                            break;
                        }
                        _ => {}
                    },
                    SipMessage::Response(_) => {}
                }
            }
            let answered_2xx = self.inner.waiting_ack();
            self.inner.end_session_without_ack(tx, answered_2xx).await;
            Ok::<(), crate::Error>(())
        };
        match handle_loop.await {
            Ok(_) => {
                trace!(id = %self.id(), "process done");
                Ok(())
            }
            Err(e) => {
                warn!(id = %self.id(), "handle_invite error: {:?}", e);
                Err(e)
            }
        }
    }
}

impl From<crate::dialog::server_dialog::ServerInviteDialog> for InviteDialog {
    fn from(d: crate::dialog::server_dialog::ServerInviteDialog) -> Self {
        Self { inner: d.inner }
    }
}

impl From<crate::dialog::client_dialog::ClientInviteDialog> for InviteDialog {
    fn from(d: crate::dialog::client_dialog::ClientInviteDialog) -> Self {
        Self { inner: d.inner }
    }
}

impl TryFrom<InviteDialog> for crate::dialog::server_dialog::ServerInviteDialog {
    type Error = crate::Error;

    fn try_from(d: InviteDialog) -> Result<Self> {
        if d.role() != TransactionRole::Server {
            return Err(crate::Error::DialogError(
                "InviteDialog is not a Server dialog".to_string(),
                d.id(),
                StatusCode::BadRequest,
            ));
        }
        Ok(Self { inner: d.inner })
    }
}

impl TryFrom<InviteDialog> for crate::dialog::client_dialog::ClientInviteDialog {
    type Error = crate::Error;

    fn try_from(d: InviteDialog) -> Result<Self> {
        if d.role() != TransactionRole::Client {
            return Err(crate::Error::DialogError(
                "InviteDialog is not a Client dialog".to_string(),
                d.id(),
                StatusCode::BadRequest,
            ));
        }
        Ok(Self { inner: d.inner })
    }
}
