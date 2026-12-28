use super::{
    authenticate::{handle_client_authenticate, AuthRetry, Credential},
    identity::{DialogIdentity, EarlyDialog},
    invite_dialog::InviteDialog,
    publication::{ClientPublicationDialog, ServerPublicationDialog},
    subscription::{ClientSubscriptionDialog, ServerSubscriptionDialog},
    DialogId,
};
use crate::platform::mpsc::{self, UnboundedReceiver, UnboundedSender};
use crate::platform::sync::{Mutex, MutexGuard};
use crate::platform::{AsyncMutex, AsyncMutexGuard, CancellationToken};
use crate::prelude::*;
use crate::sip::{
    headers::typed::record_route::split_rr_values,
    prelude::{HeadersExt, ToTypedHeader},
    typed::{CSeq, Contact},
    Header, Method, Param, Request, Response, Route, SipMessage, StatusCode, StatusCodeKind,
};
use crate::{
    transaction::{
        endpoint::EndpointInnerRef,
        invite_usage::{InviteReservation, InviteUsage},
        key::{TransactionKey, TransactionRole},
        make_uuid_v4,
        transaction::{Transaction, TransactionEvent, TransactionEventSender},
        TransactionState,
    },
    transport::{SipAddr, SipConnection},
    Result,
};
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use futures::FutureExt;
use tracing::{debug, info, warn};

pub type TransactionCommandSender = crate::platform::BoundedSender<TransactionCommand>;
pub type TransactionCommandReceiver = crate::platform::BoundedReceiver<TransactionCommand>;
#[derive(Debug)]
pub enum TransactionCommand {
    Respond {
        status: StatusCode,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
        /// Notifies the caller once `tx.respond(...)` has handed the response
        /// to the transport, preventing follow-up in-dialog requests (e.g.
        /// REFER `NOTIFY`) from racing ahead of `202 Accepted` on the wire.
        flushed: Option<crate::platform::BoundedSender<()>>,
    },
}

#[derive(Clone, Debug)]
pub struct TransactionHandle {
    sender: TransactionCommandSender,
    pub(super) control: Arc<super::reinvite::HandleControl>,
}

impl TransactionHandle {
    pub fn new() -> (Self, TransactionCommandReceiver) {
        let (tx, rx) = mpsc::channel(4);
        (
            Self {
                sender: tx,
                control: Arc::default(),
            },
            rx,
        )
    }

    /// Once true, the dialog accepts no more replies through this handle.
    /// False is only a snapshot. Use [`Self::respond_and_wait`] to find out
    /// whether the response was sent.
    pub fn is_closed(&self) -> bool {
        self.sender.is_closed()
    }

    pub async fn reply(
        &self,
        status: StatusCode,
    ) -> core::result::Result<(), mpsc::error::SendError<TransactionCommand>> {
        self.respond(status, None, None).await
    }

    pub async fn respond(
        &self,
        status: StatusCode,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> core::result::Result<(), mpsc::error::SendError<TransactionCommand>> {
        self.sender
            .send(TransactionCommand::Respond {
                status,
                headers,
                body,
                flushed: None,
            })
            .await
    }

    /// Send a status reply and wait until the server transaction has handed
    /// the response to the transport. A dropped or failed reply returns an
    /// error. Use this before sending a follow-up in-dialog request (e.g.
    /// `NOTIFY` after `REFER` `202 Accepted`) so the follow-up cannot race
    /// ahead of the reply on the wire.
    pub async fn reply_and_wait(&self, status: StatusCode) -> Result<()> {
        self.respond_and_wait(status, None, None).await
    }

    /// Send a response with optional headers/body and wait until the server
    /// transaction has handed it to the transport. On success, any target
    /// refresh accepted by the response is already in effect for the next
    /// in-dialog request. A dropped or failed response returns an error.
    pub async fn respond_and_wait(
        &self,
        status: StatusCode,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<()> {
        #[cfg_attr(not(feature = "platform-tokio"), allow(unused_mut))]
        let (flushed_tx, mut flushed_rx) = mpsc::channel(1);
        self.sender
            .send(TransactionCommand::Respond {
                status,
                headers,
                body,
                flushed: Some(flushed_tx),
            })
            .await?;
        flushed_rx
            .recv()
            .await
            .ok_or_else(|| crate::Error::Error("the response was dropped".into()))
    }
}

/// SIP Dialog State
///
/// Represents the various states a SIP dialog can be in during its lifecycle.
/// These states follow the SIP dialog state machine as defined in RFC 3261.
///
/// # States
///
/// * `Calling` - Initial state when a dialog is created for an outgoing INVITE
/// * `Trying` - Dialog has received a 100 Trying response
/// * `Early` - Dialog is in early state (1xx response received, except 100)
/// * `WaitAck` - Server dialog waiting for ACK after sending 2xx response
/// * `Confirmed` - UAC received 2xx (ACK may still be sending); UAS received ACK
/// * `Updated` - Dialog received an UPDATE, re-INVITE or SUBSCRIBE request
/// * `Notify` - Dialog received a NOTIFY request
/// * `Info` - Dialog received an INFO request
/// * `Options` - Dialog received an OPTIONS request
/// * `Terminated` - Dialog has been terminated
///
/// # Examples
///
/// ```rust,no_run
/// use rsipstack::dialog::dialog::DialogState;
/// use rsipstack::dialog::DialogId;
///
/// # fn example() {
/// # let dialog_id = DialogId {
/// #     call_id: "test@example.com".to_string(),
/// #     local_tag: "from-tag".to_string(),
/// #     remote_tag: "to-tag".to_string(),
/// # };
/// let state = DialogState::Confirmed(dialog_id, rsipstack::sip::Response::default());
/// if state.is_confirmed() {
///     println!("Dialog is established");
/// }
/// # }
/// ```
#[derive(Clone, Debug)]
pub enum DialogState {
    Calling(DialogId),
    Trying(DialogId),
    Early(DialogId, crate::sip::Response),
    WaitAck(DialogId, crate::sip::Response),
    Confirmed(DialogId, crate::sip::Response),
    Updated(DialogId, crate::sip::Request, TransactionHandle),
    Publish(DialogId, crate::sip::Request, TransactionHandle),
    Notify(DialogId, crate::sip::Request, TransactionHandle),
    Refer(DialogId, crate::sip::Request, TransactionHandle),
    Message(DialogId, crate::sip::Request, TransactionHandle),
    Info(DialogId, crate::sip::Request, TransactionHandle),
    Options(DialogId, crate::sip::Request, TransactionHandle),
    Terminated(DialogId, TerminatedReason),
}

#[derive(Debug, Clone)]
pub enum TerminatedReason {
    Timeout,
    UacCancel,
    UacBye,
    UasBye,
    UacBusy,
    UasBusy,
    UasDecline,
    ProxyError(crate::sip::StatusCode),
    ProxyAuthRequired,
    UacOther(crate::sip::StatusCode),
    UasOther(crate::sip::StatusCode),
}

/// Represents the status of a REFER operation parsed from a NOTIFY request.
#[derive(Debug, Clone)]
pub struct ReferStatus {
    pub status_code: crate::sip::StatusCode,
    pub is_terminated: bool,
}

impl ReferStatus {
    pub fn parse(req: &crate::sip::Request) -> Option<Self> {
        use crate::sip::HasHeaders;

        let mut event = None;
        for header in req.headers().iter() {
            if let crate::sip::Header::Other(name, value) = header {
                if name.to_string().eq_ignore_ascii_case("event") {
                    event = Some(value.to_string().to_lowercase());
                    break;
                }
            }
        }
        let event = event?;
        if !event.contains("refer") {
            return None;
        }

        let mut sub_state = None;
        for header in req.headers().iter() {
            if let crate::sip::Header::Other(name, value) = header {
                if name.to_string().eq_ignore_ascii_case("subscription-state") {
                    sub_state = Some(value.to_string().to_lowercase());
                    break;
                }
            }
        }
        let sub_state = sub_state?;
        let is_terminated = sub_state.contains("terminated");

        let body = core::str::from_utf8(&req.body).ok()?;
        let status_line = body.lines().find(|l| l.starts_with("SIP/2.0"))?;
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        if parts.len() < 2 {
            return None;
        }
        let code: u16 = parts[1].parse().ok()?;
        let status_code = crate::sip::StatusCode::from(code);

        Some(Self {
            status_code,
            is_terminated,
        })
    }
}

/// SIP Dialog
///
/// Represents a SIP dialog which can be either a server-side or client-side INVITE dialog.
/// A dialog is a peer-to-peer SIP relationship between two user agents that persists
/// for some time. Dialogs are established by SIP methods like INVITE.
///
/// # Variants
///
/// * `ServerInvite` - Server-side INVITE dialog (UAS)
/// * `ClientInvite` - Client-side INVITE dialog (UAC)
///
/// # Examples
///
/// ```rust,no_run
/// use rsipstack::dialog::dialog::Dialog;
///
/// # fn handle_dialog(dialog: Dialog) {
/// match dialog {
///     Dialog::Invite(invite_dialog) => {
///         // Handle invite dialog (role via invite_dialog.role())
///     },
///     Dialog::ServerSubscription(server_dialog) => {
///         // Handle server subscription dialog
///     },
///     Dialog::ClientSubscription(client_dialog) => {
///         // Handle client subscription dialog
///     },
///     Dialog::ServerPublication(server_dialog) => {
///         // Handle server publication dialog
///     },
///     Dialog::ClientPublication(client_dialog) => {
///         // Handle client publication dialog
///     }
/// }
/// # }
/// ```
#[derive(Clone)]
pub enum Dialog {
    Invite(InviteDialog),
    ServerSubscription(ServerSubscriptionDialog),
    ClientSubscription(ClientSubscriptionDialog),
    ServerPublication(ServerPublicationDialog),
    ClientPublication(ClientPublicationDialog),
}

impl Dialog {
    pub fn state(&self) -> DialogState {
        match self {
            Dialog::Invite(d) => d.state(),
            Dialog::ServerSubscription(d) => d.state(),
            Dialog::ClientSubscription(d) => d.state(),
            Dialog::ServerPublication(d) => d.state(),
            Dialog::ClientPublication(d) => d.state(),
        }
    }

    /// Convert this dialog to a subscription dialog if possible.
    /// For INVITE dialogs, this creates a subscription dialog sharing the same inner state.
    pub fn as_subscription(&self) -> Option<Dialog> {
        match self {
            Dialog::Invite(d) => Some(d.as_subscription()),
            Dialog::ServerSubscription(_) => Some(self.clone()),
            Dialog::ClientSubscription(_) => Some(self.clone()),
            _ => None,
        }
    }
}

pub(super) type RoutedRequest = (Request, Vec<Route>);

pub(super) enum RequestOwner {
    // Preserve delivery of non-refresh requests even if their id cannot be read.
    Dialog(Option<DialogId>),
    Cancel,
    ForkBye,
}

#[derive(Clone)]
pub(super) struct RemoteReliableState {
    last_rseq: u32,
    invite_cseq: u32,
    prack_request: Option<RoutedRequest>,
}

pub(super) enum Provisional {
    Ringing,
    Ignore,
    Prack {
        tag: String,
        cseq: u32,
        rseq: u32,
        repeat: bool,
    },
}

impl Provisional {
    // RFC 3262 §§3–4: only the first RSeq has a 31-bit limit.
    fn check(
        id: &DialogIdentity,
        resp: &Response,
        tag: &str,
        previous: Option<&RemoteReliableState>,
    ) -> Self {
        if !resp.header_contains_token("Require", "100rel") {
            return Self::Ringing;
        }
        let Some(rseq) = resp.rseq_value().filter(|n| *n != 0) else {
            warn!(id = %id, "reliable provisional response without a valid RSeq");
            return Self::Ringing;
        };
        let Ok(header) = resp.cseq_header() else {
            return Self::Ringing;
        };
        let (Ok(cseq), Ok(Method::Invite)) = (header.seq(), header.method()) else {
            return Self::Ringing;
        };
        let repeat = match previous {
            Some(last) if cseq < last.invite_cseq => return Self::Ignore,
            Some(last) if cseq == last.invite_cseq => {
                if rseq != last.last_rseq && last.last_rseq.checked_add(1) != Some(rseq) {
                    debug!(id = %id, rseq, last_rseq = last.last_rseq, "ignoring out-of-order reliable provisional response");
                    return Self::Ignore;
                }
                rseq == last.last_rseq
            }
            _ if rseq > 0x7fff_ffff => {
                warn!(id = %id, rseq, "invalid first RSeq");
                return Self::Ringing;
            }
            _ => false,
        };
        Self::Prack {
            tag: tag.into(),
            cseq,
            rseq,
            repeat,
        }
    }

    pub(super) fn publish(&self) -> bool {
        matches!(self, Self::Ringing | Self::Prack { repeat: false, .. })
    }

    pub(super) fn needs_prack(&self) -> bool {
        matches!(self, Self::Prack { .. })
    }
}

/// A validated Contact, kept separate from the dialog until its refresh is accepted.
#[derive(Clone)]
pub(super) struct RemoteTarget {
    uri: crate::sip::Uri,
    contact: crate::sip::headers::untyped::Contact,
}

/// Internal Dialog State and Management
///
/// `DialogInner` contains the core state and functionality shared between
/// client and server dialogs. It manages dialog state transitions, sequence numbers,
/// routing information, and communication with the transaction layer.
///
/// # Key Responsibilities
///
/// * Managing dialog state transitions
/// * Tracking local and remote sequence numbers
/// * Maintaining routing information (route set, contact URIs)
/// * Handling authentication credentials
/// * Coordinating with the transaction layer
///
/// # Fields
///
/// * `role` - Whether this is a client or server dialog
/// * `cancel_token` - Token for canceling dialog operations
/// * `id` - Unique dialog identifier
/// * `state` - Current dialog state
/// * `local_seq` - Local CSeq number for outgoing requests
/// * `remote_seq` - Remote CSeq number for incoming requests
/// * `local_contact` - Local contact URI
/// * `remote_uri` - Remote target URI
/// * `from` - From header value
/// * `to` - To header value
/// * `credential` - Authentication credentials if needed
/// * `route_set` - Route set for request routing
/// * `endpoint_inner` - Reference to the SIP endpoint
/// * `state_sender` - Channel for sending state updates
/// * `tu_sender` - Transaction user sender
/// * `initial_request` - The initial request that created this dialog
pub(super) type RemoteTerminationRequest = (Request, Option<SipAddr>);

struct ActiveClientTxGuard<'a> {
    dialog: &'a DialogInner,
    key: TransactionKey,
}

impl Drop for ActiveClientTxGuard<'_> {
    fn drop(&mut self) {
        if let Some(txs) = self.dialog.active_client_txs.lock().as_mut() {
            txs.retain(|(k, _)| k != &self.key);
        }
    }
}

pub struct DialogInner {
    pub(super) invite_usage: Arc<Mutex<InviteUsage>>,
    pub role: TransactionRole,
    pub cancel_token: CancellationToken,
    /// Active abortable mid-dialog client transactions (`REFER`, `re-INVITE`,
    /// `INFO`, `UPDATE`, `OPTIONS`). Set to `None` once the dialog
    /// terminates and dispatches `TransactionEvent::Terminate` to each entry.
    pub(super) active_client_txs: Mutex<Option<Vec<(TransactionKey, TransactionEventSender)>>>,
    // Lock order: state, dialog registry, identity, then sequence and target.
    // The peer changes only while holding state.
    pub(super) id: Mutex<DialogIdentity>,
    pub state: Mutex<DialogState>,

    pub local_seq: AtomicU32,
    pub(super) outgoing: AsyncMutex<()>,
    pub local_contact: Option<crate::sip::Uri>,
    pub remote_contact: Mutex<Option<crate::sip::headers::untyped::Contact>>,

    pub remote_seq: AtomicU32,
    pub remote_uri: Mutex<crate::sip::Uri>,
    // Latest accepted incoming target refresh. A slow older transaction must
    // not overwrite a newer refresh when its application finally responds.
    remote_target_cseq: Mutex<Option<u32>>,

    pub from: crate::sip::typed::From,
    to: crate::sip::typed::To,

    pub credential: Option<Credential>,
    pub route_set: Mutex<Vec<Route>>,

    pub(super) endpoint_inner: EndpointInnerRef,
    pub(super) state_sender: DialogStateSender,
    pub(crate) lifecycle: Mutex<super::lifecycle::LifecycleState>,
    pub(super) tu_sender: TransactionEventSender,
    /// RFC 7989 Session-ID state; `None` when the dialog does not participate
    /// (no UUID supplied by the application and none received from the peer).
    pub(super) session_id: Mutex<Option<SessionIdState>>,
    // initial request updated when INVITE auth failed with new INVITE
    pub(super) initial_request: Mutex<Request>,
    pub(super) supports_100rel: bool,
    pub(super) remote_reliable: Mutex<Option<RemoteReliableState>>,
    /// The last ACK received for an INVITE or re-INVITE this dialog answered
    /// (UAS role). Carries the answer when the 2xx carried the offer.
    pub(super) remote_ack: Mutex<Option<Request>>,
    pub(super) remote_termination_request: Mutex<Option<Box<RemoteTerminationRequest>>>,
    pub(super) server_connection: Mutex<Option<SipConnection>>,
    /// Structural source address of the flow that created this server dialog,
    /// captured at creation time from the connection itself (not parsed from
    /// Via headers). First tier of the dial-back ladder when the affinity
    /// connection is unavailable: immune to missing received/rport params and
    /// valid even after the socket object died.
    pub(super) dialback_target: Mutex<Option<SipAddr>>,
    /// Where a UAC dialog's initial INVITE was sent. Its CANCEL must go to
    /// the same address, port and transport (RFC 3261 §9.1), whatever the
    /// Request-URI resolves to.
    pub(super) invite_destination: Mutex<Option<SipAddr>>,
    /// `cancel()` was called on this UAC dialog's INVITE.
    pub(super) cancel_requested: AtomicBool,
    /// That CANCEL waits for a provisional response (RFC 3261 §9.1).
    pub(super) cancel_deferred: AtomicBool,
    pub(super) cancel_headers: Mutex<Option<Vec<Header>>>,
    pub(super) initial_ack: Mutex<Option<Arc<InviteAck>>>,
    pub(super) reinvite_ack: Mutex<Option<Arc<InviteAck>>>,
    /// Local teardown has claimed the BYE, possibly before the transaction
    /// starts. The guard ends the dialog when the attempt finishes.
    bye_sent: AtomicBool,
}

pub type DialogStateReceiver = UnboundedReceiver<DialogState>;
pub type DialogStateSender = UnboundedSender<DialogState>;

pub(super) type DialogInnerRef = Arc<DialogInner>;

enum Bye {
    Hangup(TerminatedReason),
    Request(TerminatedReason),
    // The session already ended. Its cleanup must survive the queue too.
    Cleanup(ByeGuard),
}

struct ByeGuard {
    dialog: DialogInnerRef,
    reason: TerminatedReason,
}

impl ByeGuard {
    // Called under the state lock. A claimed BYE ends the dialog even if
    // the executor drops its task before the transaction returns.
    fn claim(dialog: &DialogInnerRef, reason: TerminatedReason) -> Self {
        dialog.bye_sent.store(true, Ordering::SeqCst);
        dialog.record_local_termination();
        Self {
            dialog: dialog.clone(),
            reason,
        }
    }
}

impl Drop for ByeGuard {
    fn drop(&mut self) {
        let mut state = self.dialog.state.lock();
        if state.is_terminated() {
            // Timer L publishes Timeout before queuing the BYE.
            self.dialog.abort_active_client_txs();
        } else {
            let id = state.id().clone();
            self.dialog
                .transition_locked(&mut state, DialogState::Terminated(id, self.reason.clone()));
        }
    }
}

/// Outgoing teardown waits for an ACK attempt; incoming BYE does not.
pub(super) struct InviteAck {
    pub done: CancellationToken,
    completed: AtomicBool,
}

impl InviteAck {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            done: CancellationToken::new(),
            completed: AtomicBool::new(false),
        })
    }

    pub fn finish(&self) {
        self.completed.store(true, Ordering::SeqCst);
        self.done.cancel();
    }
}

impl DialogState {
    pub fn id(&self) -> &DialogId {
        match self {
            DialogState::Calling(id)
            | DialogState::Trying(id)
            | DialogState::Early(id, _)
            | DialogState::WaitAck(id, _)
            | DialogState::Confirmed(id, _)
            | DialogState::Updated(id, _, _)
            | DialogState::Publish(id, _, _)
            | DialogState::Notify(id, _, _)
            | DialogState::Info(id, _, _)
            | DialogState::Options(id, _, _)
            | DialogState::Refer(id, _, _)
            | DialogState::Message(id, _, _)
            | DialogState::Terminated(id, _) => id,
        }
    }

    fn id_mut(&mut self) -> &mut DialogId {
        match self {
            DialogState::Calling(id)
            | DialogState::Trying(id)
            | DialogState::Early(id, _)
            | DialogState::WaitAck(id, _)
            | DialogState::Confirmed(id, _)
            | DialogState::Updated(id, _, _)
            | DialogState::Publish(id, _, _)
            | DialogState::Notify(id, _, _)
            | DialogState::Info(id, _, _)
            | DialogState::Options(id, _, _)
            | DialogState::Refer(id, _, _)
            | DialogState::Message(id, _, _)
            | DialogState::Terminated(id, _) => id,
        }
    }

    pub fn can_cancel(&self) -> bool {
        matches!(
            self,
            DialogState::Calling(_) | DialogState::Trying(_) | DialogState::Early(_, _)
        )
    }
    pub fn is_confirmed(&self) -> bool {
        matches!(self, DialogState::Confirmed(_, _))
    }
    pub fn is_terminated(&self) -> bool {
        matches!(self, DialogState::Terminated(_, _))
    }
    pub fn waiting_ack(&self) -> bool {
        matches!(self, DialogState::WaitAck(_, _))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DialogSnapshotState {
    Calling,
    Trying,
    Early,
    WaitAck,
    Confirmed,
    Terminated,
}

/// RFC 7989 session-identifier state for a dialog.
///
/// `local` is this endpoint's UUID (stable for the dialog lifetime);
/// `remote` is the peer's UUID, learned from received messages (§8).
/// A dialog only participates in Session-ID when this is `Some` — i.e. the
/// application supplied a UUID (UAC) or the peer sent a Session-ID header
/// (UAS). No UUID is ever generated speculatively.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionIdState {
    pub local: String,
    pub remote: Option<String>,
}
#[derive(Clone, Debug)]
pub struct DialogSnapshot {
    pub state: DialogSnapshotState,
    pub role: TransactionRole,
    pub id: DialogId,

    pub from: crate::sip::typed::From,
    pub to: crate::sip::typed::To,

    pub local_cseq: u32,
    pub remote_cseq: u32,

    pub local_contact: Option<crate::sip::Uri>,

    pub remote_uri: crate::sip::Uri,
    pub remote_contact: Option<crate::sip::headers::untyped::Contact>,

    pub route_set: Vec<Route>,
    pub supports_100rel: bool,
    /// RFC 7989 Session-ID state, preserved across snapshot restore.
    pub session_id: Option<SessionIdState>,
}
impl DialogInner {
    pub(super) fn admit_remote_cseq(&self, cseq: u32) -> core::result::Result<u32, u32> {
        self.remote_seq
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |remote_seq| {
                (cseq >= remote_seq).then_some(cseq)
            })
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new(
        role: TransactionRole,
        id: DialogId,
        initial_request: Request,
        endpoint_inner: EndpointInnerRef,
        state_sender: DialogStateSender,
        credential: Option<Credential>,
        local_contact: Option<crate::sip::Uri>,
        tu_sender: TransactionEventSender,
    ) -> Result<Self> {
        let cseq = initial_request.cseq_header()?.seq()?;

        let remote_uri = match role {
            TransactionRole::Client => initial_request.uri.clone(),
            TransactionRole::Server => initial_request
                .typed_contact_headers()?
                .first()
                .map(|c| c.uri.clone())
                .ok_or_else(|| crate::Error::Error("missing Contact header".to_string()))?,
        };

        let from = initial_request.from_header()?.typed()?;
        let mut to = initial_request.to_header()?.typed()?;
        if role == TransactionRole::Client {
            to.params.retain(|p| !matches!(p, Param::Tag(_)));
        } else if to.tag().is_none() && !id.local_tag.is_empty() {
            to.params.push(Param::Tag(id.local_tag.clone().into()));
        }

        let mut route_set: Vec<Route> = Vec::new();
        if let TransactionRole::Server = role {
            route_set = initial_request
                .record_route_headers()
                .into_iter()
                .flat_map(|rr| split_rr_values(rr.value()))
                .map(Route::from)
                .collect();
        }

        let supports_100rel = initial_request.header_contains_token("Supported", "100rel")
            || initial_request.header_contains_token("Require", "100rel");

        let session_id = Self::extract_session_id(&initial_request, role);

        Ok(Self {
            invite_usage: Arc::new(Mutex::new(InviteUsage::default())),
            role,
            cancel_token: CancellationToken::new(),
            active_client_txs: Mutex::new(Some(Vec::new())),
            id: Mutex::new(match role {
                TransactionRole::Client => DialogIdentity::awaiting(
                    id.clone(),
                    (initial_request.method == Method::Invite).then(|| {
                        Box::new(EarlyDialog {
                            target: (remote_uri.clone(), None),
                            peer_uuid: session_id.as_ref().and_then(|sid| sid.remote.clone()),
                            ..Default::default()
                        })
                    }),
                ),
                TransactionRole::Server => DialogIdentity::settled(id.clone()),
            }),
            from,
            to,
            local_seq: AtomicU32::new(cseq),
            outgoing: AsyncMutex::new(()),
            remote_uri: Mutex::new(remote_uri),
            remote_target_cseq: Mutex::new(None),
            remote_seq: AtomicU32::new(match role {
                TransactionRole::Server => cseq,
                TransactionRole::Client => 0,
            }),
            credential,
            route_set: Mutex::new(route_set),
            endpoint_inner,
            state_sender,
            lifecycle: Mutex::new(super::lifecycle::LifecycleState::default()),
            tu_sender,
            state: Mutex::new(DialogState::Calling(id)),
            initial_request: Mutex::new(initial_request),
            session_id: Mutex::new(session_id),
            local_contact,
            remote_contact: Mutex::new(None),
            supports_100rel,
            remote_reliable: Mutex::new(None),
            remote_ack: Mutex::new(None),
            remote_termination_request: Mutex::new(None),
            server_connection: Mutex::new(None),
            dialback_target: Mutex::new(None),
            invite_destination: Mutex::new(None),
            cancel_requested: AtomicBool::new(false),
            cancel_deferred: AtomicBool::new(false),
            cancel_headers: Mutex::new(None),
            initial_ack: Mutex::new(None),
            reinvite_ack: Mutex::new(None),
            bye_sent: AtomicBool::new(false),
        })
    }
    /// Extract RFC 7989 Session-ID state from the initial request.
    ///
    /// * Client role: the header's local-uuid is ours (the application had to
    ///   supply it — the stack never generates one for outgoing requests);
    ///   its remote= value (usually nil) is kept as the initial peer hint.
    /// * Server role: the header's local-uuid belongs to the peer; a local
    ///   UUID is generated so responses can mirror correctly (§6).
    ///
    /// Malformed headers (non-nil local-uuid that is not 32 hex chars) are
    /// discarded per RFC 7989 §6 and the dialog does not participate.
    fn extract_session_id(
        initial_request: &Request,
        role: TransactionRole,
    ) -> Option<SessionIdState> {
        let sid = initial_request.session_id_header()?;
        if !sid.is_valid_header() {
            return None;
        }
        let peer = sid.local_uuid()?;
        match role {
            TransactionRole::Client => Some(SessionIdState {
                local: peer,
                remote: sid.remote_uuid(),
            }),
            TransactionRole::Server => Some(SessionIdState {
                local: make_dialog_session_uuid(),
                remote: Some(peer),
            }),
        }
    }

    /// RFC 7989 §8: learn/refresh the peer's UUID from a received message.
    /// `None` (missing Session-ID) leaves the stored value untouched — the
    /// caller decides CANCEL exemptions per §8. Nil or malformed values are
    /// rejected here as well: the nil UUID is never a valid peer identity.
    pub fn observe_peer_session_uuid(&self, peer: Option<String>) {
        self.observe_uuid(peer, None);
    }

    fn observe_uuid(&self, peer: Option<String>, other: Option<&mut EarlyDialog>) {
        use crate::sip::headers::SessionId;
        let Some(uuid) = peer else { return };
        let mut state = self.session_id.lock();
        let Some(sid) = state.as_mut() else { return };
        if SessionId::is_valid(&uuid) && uuid != SessionId::NIL && uuid != sid.local {
            match other {
                Some(record) => record.peer_uuid = Some(uuid),
                None => sid.remote = Some(uuid),
            }
        }
    }

    /// Current session-identifier state, if this dialog participates.
    pub fn session_id_state(&self) -> Option<SessionIdState> {
        self.session_id.lock().clone()
    }

    pub fn set_server_connection(&self, connection: Option<SipConnection>) {
        // Recorded for both roles: server dialogs get it at creation time,
        // client dialogs after the initial INVITE is sent (see
        // `ClientInviteDialog::process_invite`). Drives RFC 5626/7118 flow
        // affinity and the dial-back ladder for both legs.
        *self.server_connection.lock() = connection.clone();
        // Capture the structural source address for the dial-back ladder.
        *self.dialback_target.lock() = connection.and_then(|conn| conn.get_remote_addr().cloned());
    }

    /// Remember the concrete peer address an unreliable (UDP) initial INVITE
    /// actually went out to, so CANCEL follows RFC 3261 §9.1 without re-running
    /// DNS or TargetLocator (which can lag or pick another peer). Reliable flows
    /// already reuse their exact connection via `resolve_affinity_connection()`.
    /// Symmetric UDP also uses this address without changing the Request-URI.
    pub(super) fn record_invite_destination(&self, tx: &Transaction) {
        if let (Some(conn), Some(dest)) = (&tx.connection, &tx.destination) {
            if !conn.is_reliable() {
                *self.invite_destination.lock() = Some(dest.clone());
            }
        }
    }

    fn symmetric_destination(&self, routes: &[Route]) -> Option<SipAddr> {
        let endpoint = &self.endpoint_inner;
        if !endpoint.option.symmetric_udp
            || endpoint.transport_layer.outbound.is_some()
            || !routes.is_empty()
        {
            return None;
        }
        let source = self.dialback_target.lock().clone();
        source
            .or_else(|| self.invite_destination.lock().clone())
            .filter(|addr| addr.r#type.unwrap_or_default() == crate::sip::Transport::Udp)
            .map(|addr| SipAddr::new(crate::sip::Transport::Udp, addr.addr))
    }

    pub fn can_cancel(&self) -> bool {
        self.state.lock().can_cancel()
    }
    pub fn is_confirmed(&self) -> bool {
        self.state.lock().is_confirmed()
    }
    pub fn is_terminated(&self) -> bool {
        self.state.lock().is_terminated()
    }
    pub fn waiting_ack(&self) -> bool {
        self.state.lock().waiting_ack()
    }
    pub fn get_local_seq(&self) -> u32 {
        self.local_seq.load(Ordering::Relaxed)
    }
    pub fn increment_local_seq(&self) -> u32 {
        // Return this caller's reservation, not a subsequent caller's value.
        self.local_seq
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    fn to(&self) -> crate::sip::typed::To {
        self.to_for(&self.id.lock())
    }

    fn to_for(&self, id: &DialogId) -> crate::sip::typed::To {
        let mut to = self.to.clone();
        if self.role == TransactionRole::Client && !id.remote_tag.is_empty() {
            to.params.push(Param::Tag(id.remote_tag.clone().into()));
        }
        to
    }

    pub(super) fn update_peer(
        &self,
        update: impl FnOnce(&mut DialogIdentity, EarlyDialog) -> (EarlyDialog, bool),
    ) {
        let _state = self.state.lock();
        self.update_peer_locked(&mut self.id.lock(), update);
    }

    fn update_peer_locked(
        &self,
        id: &mut DialogIdentity,
        update: impl FnOnce(&mut DialogIdentity, EarlyDialog) -> (EarlyDialog, bool),
    ) -> bool {
        let old = id.remote_tag.clone();
        let current = EarlyDialog {
            remote_seq: self.remote_seq.load(Ordering::Relaxed),
            remote_target_cseq: *self.remote_target_cseq.lock(),
            target: (
                self.remote_uri.lock().clone(),
                self.remote_contact.lock().clone(),
            ),
            routes: self.route_set.lock().clone(),
            reliable: self.remote_reliable.lock().clone(),
            peer_uuid: self
                .session_id
                .lock()
                .as_ref()
                .and_then(|sid| sid.remote.clone()),
        };
        let (next, fresh) = update(id, current);
        // An authentication restart also resets an untagged early dialog.
        if fresh || old != id.remote_tag {
            self.remote_seq.store(next.remote_seq, Ordering::Relaxed);
            *self.remote_target_cseq.lock() = next.remote_target_cseq;
            self.set_target_locked(next.target.0, next.target.1);
            *self.route_set.lock() = next.routes;
            *self.remote_reliable.lock() = next.reliable;
            if let Some(sid) = self.session_id.lock().as_mut() {
                sid.remote = next.peer_uuid;
            }
        }
        fresh
    }

    pub(super) fn hear_failure(&self, response: &Response) {
        let Ok(tag) = super::to_tag(response) else {
            return;
        };
        let _state = self.state.lock();
        let mut id = self.id.lock();
        if let Some(tag) = tag {
            self.update_peer_locked(&mut id, |id, current| id.hear(&tag, current));
        }
        if !matches!(
            response.status_code,
            StatusCode::Unauthorized | StatusCode::ProxyAuthenticationRequired
        ) {
            self.observe_peer_session_uuid(
                response.session_id_header().and_then(|s| s.local_uuid()),
            );
        }
    }

    pub(super) fn hear_provisional(&self, response: &Response) -> Provisional {
        let _state = self.state.lock();
        self.admit_provisional(response, true)
    }

    // The caller holds state. A re-INVITE always uses the established peer.
    pub(super) fn admit_provisional(&self, resp: &Response, initial: bool) -> Provisional {
        let Ok(tag) = super::to_tag(resp) else {
            return Provisional::Ringing;
        };
        let mut id = self.id.lock();
        let peer = if initial {
            tag.as_deref().unwrap_or(&id.remote_tag)
        } else {
            &id.remote_tag
        };
        let admission = {
            let current = self.remote_reliable.lock();
            let previous = if peer == id.remote_tag {
                current.as_ref()
            } else {
                id.other(peer).and_then(|other| other.reliable.as_ref())
            };
            Provisional::check(&id, resp, peer, previous)
        };
        if !admission.publish() {
            return admission;
        }

        let mut fresh = false;
        if initial {
            if !id.is_awaited() {
                return Provisional::Ringing;
            }
            if let Some(tag) = tag {
                if tag != id.remote_tag {
                    fresh = self.update_peer_locked(&mut id, |id, current| id.hear(&tag, current));
                }
                if fresh || !resp.record_route_headers().is_empty() {
                    self.update_route_set_from_response(resp);
                }
            }
        }
        self.observe_peer_session_uuid(resp.session_id_header().and_then(|s| s.local_uuid()));
        // RFC 3261 §12.1.2 and RFC 6141 §4.9: establish the target once,
        // then refresh it only on an admitted reliable provisional.
        if fresh || admission.needs_prack() {
            match Self::parse_target_refresh_contact(resp) {
                Ok(Some(target)) => self.set_target_locked(target.uri, Some(target.contact)),
                Ok(None) => {}
                Err(e) => {
                    // SIP parse errors can include the header value.
                    let error = match &e {
                        crate::Error::Error(reason) => reason.as_str(),
                        _ => "invalid Contact syntax",
                    };
                    warn!(id = %*id, error, "invalid provisional Contact");
                    return Provisional::Ringing;
                }
            }
        }
        if let Provisional::Prack { cseq, rseq, .. } = &admission {
            *self.remote_reliable.lock() = Some(RemoteReliableState {
                last_rseq: *rseq,
                invite_cseq: *cseq,
                prack_request: None,
            });
        }
        admission
    }

    // The caller holds state and outgoing. Admission and target learning
    // happened before the wait for outgoing.
    pub(super) fn prepare_prack_request(
        &self,
        admission: &Provisional,
    ) -> Result<Option<RoutedRequest>> {
        let Provisional::Prack {
            tag, cseq, rseq, ..
        } = admission
        else {
            return Ok(None);
        };
        {
            let id = self.id.lock();
            if *tag != id.remote_tag {
                return Ok(id
                    .other(tag)
                    .and_then(|other| other.reliable.as_ref())
                    .and_then(|state| state.prack_request.clone()));
            }
        }
        if let Some(request) = self
            .remote_reliable
            .lock()
            .as_ref()
            .and_then(|s| s.prack_request.clone())
        {
            return Ok(Some(request));
        }
        let rack_value = format!("{rseq} {cseq} INVITE");
        let mut headers = vec![Header::RAck(rack_value.into())];
        if self.supports_100rel {
            headers.push(Header::Supported("100rel".into()));
        }

        let prack_request = self.make_request(
            Method::PRack,
            Some(self.increment_local_seq()),
            None,
            None,
            Some(headers),
            None,
        )?;

        if let Some(state) = self.remote_reliable.lock().as_mut() {
            state.prack_request = Some(prack_request.clone());
        }
        Ok(Some(prack_request))
    }

    pub(super) async fn handle_provisional_response(
        &self,
        admission: &Provisional,
        owner: &RequestOwner,
    ) -> Result<()> {
        if !admission.needs_prack() {
            return Ok(());
        }
        let guard = self.outgoing.lock().await;
        let prack = {
            let Some(_state) = self.answer_state(owner) else {
                return Ok(());
            };
            self.prepare_prack_request(admission)?
        };
        if let Some(prack) = prack {
            let _ = self.send_prack_request(prack, guard).await?;
        }

        Ok(())
    }

    async fn start_prack_transaction(
        &self,
        (request, routes): RoutedRequest,
    ) -> Result<Transaction> {
        let method = request.method().to_owned();
        let key = TransactionKey::from_request(&request, TransactionRole::Client)?;
        // RFC 5626 flow affinity: reuse the reliable connection recorded for
        // this server dialog instead of resolving the remote Contact.
        let affinity_connection = self.resolve_affinity_connection();
        let mut tx = Transaction::new_client(
            key,
            request,
            self.endpoint_inner.clone(),
            affinity_connection,
        );

        if tx.connection.is_none() {
            tx.destination = self.symmetric_destination(&routes);
        }
        tx.dialog_route_set = Some(routes);

        match tx.send().await {
            Ok(_) => {
                debug!(
                    id = self.id.lock().to_string(),
                    method = %method,
                    destination=tx.destination.as_ref().map(|d| d.to_string()).as_deref(),
                    key=%tx.key,
                    "request sent done",
                );
                Ok(tx)
            }
            Err(e) => {
                warn!(
                    id = self.id.lock().to_string(),
                    destination = tx.destination.as_ref().map(|d| d.to_string()).as_deref(),
                    method = %method,
                    "failed to send request error: {}",
                    e
                );
                debug!(id = self.id.lock().to_string(), req = %tx.original, "request that failed to send");
                Err(e)
            }
        }
    }

    async fn drive_prack_transaction(
        &self,
        mut tx: Transaction,
        mut send_guard: Option<AsyncMutexGuard<'_, ()>>,
    ) -> Result<Option<Response>> {
        let mut auth = AuthRetry::new();
        while let Some(msg) = tx
            .receive_with_write_callback(|| drop(send_guard.take()))
            .await
        {
            drop(send_guard.take());
            match msg {
                SipMessage::Response(resp) => match resp.status_code {
                    StatusCode::Trying => continue,
                    StatusCode::ProxyAuthenticationRequired | StatusCode::Unauthorized => {
                        if !auth.should_answer(&resp) {
                            warn!(
                                id = self.id.lock().to_string(),
                                status = %resp.status_code,
                                "PRACK received auth challenge after auth retry"
                            );
                            return Ok(Some(resp));
                        }
                        if let Some(cred) = &self.credential {
                            let guard = self.outgoing.lock().await;
                            let new_seq = self.increment_local_seq();
                            tx = handle_client_authenticate(new_seq, &tx, resp, cred).await?;
                            tx.send().await?;
                            drop(guard);
                            continue;
                        } else {
                            warn!(
                                id = self.id.lock().to_string(),
                                status = %resp.status_code,
                                "PRACK received auth challenge without credential"
                            );
                            return Ok(Some(resp));
                        }
                    }
                    _ => {
                        return Ok(Some(resp));
                    }
                },
                _ => break,
            }
        }
        Ok(None)
    }

    pub(super) async fn send_prack_request(
        &self,
        request: RoutedRequest,
        guard: AsyncMutexGuard<'_, ()>,
    ) -> Result<Option<Response>> {
        let tx = self.start_prack_transaction(request).await?;
        self.drive_prack_transaction(tx, Some(guard)).await
    }

    /// Transmit a prepared PRACK while holding `outgoing` (preserving CSeq wire
    /// order), then finish its client transaction in a background task so an
    /// unanswered or failing PRACK never blocks or aborts the INVITE loop.
    pub(super) async fn spawn_prack_request(
        self: &Arc<Self>,
        request: RoutedRequest,
        guard: AsyncMutexGuard<'_, ()>,
    ) {
        let key = match TransactionKey::from_request(&request.0, TransactionRole::Client) {
            Ok(key) => key,
            Err(e) => {
                warn!(id = self.id.lock().to_string(), error = %e, "invalid PRACK transaction key");
                drop(guard);
                return;
            }
        };
        if self.endpoint_inner.transactions.contains_key(&key) {
            debug!(
                id = self.id.lock().to_string(),
                key = %key,
                "PRACK transaction already in flight; skipping duplicate send"
            );
            drop(guard);
            return;
        }
        let tx = match self.start_prack_transaction(request).await {
            Ok(tx) => tx,
            Err(_) => {
                drop(guard);
                return;
            }
        };
        drop(guard);
        let inner = Arc::clone(self);
        crate::platform::spawn_detached(async move {
            if let Err(e) = inner.drive_prack_transaction(tx, None).await {
                warn!(
                    id = inner.id.lock().to_string(),
                    error = %e,
                    "background PRACK transaction failed"
                );
            }
        });
    }

    /// Update the dialog's remote target URI and optional Contact header.
    ///
    /// When a 2xx/UPDATE response carries a new Contact, call this to ensure
    /// subsequent in-dialog requests route to the latest remote target.
    pub fn set_remote_target(
        &self,
        uri: crate::sip::Uri,
        contact: Option<crate::sip::headers::untyped::Contact>,
    ) {
        let _id = self.id.lock();
        self.set_target_locked(uri, contact);
    }

    fn set_target_locked(
        &self,
        uri: crate::sip::Uri,
        contact: Option<crate::sip::headers::untyped::Contact>,
    ) {
        *self.remote_uri.lock() = uri;
        *self.remote_contact.lock() = contact;
    }

    pub(super) fn is_target_refresh(method: &Method) -> bool {
        matches!(
            method,
            Method::Invite | Method::Update | Method::Refer | Method::Subscribe | Method::Notify
        )
    }

    /// Parse without changing any dialog state. A refresh never learns a new
    /// route set; that only happens when the dialog is established (RFC 3261 §12.2).
    pub(super) fn parse_target_refresh_contact(
        message: &impl HeadersExt,
    ) -> Result<Option<RemoteTarget>> {
        let headers = message.contact_headers();
        if headers.is_empty() {
            return Ok(None);
        }
        let contacts = message.typed_contact_headers()?;
        if headers.len() != 1 || contacts.len() != 1 {
            return Err(crate::Error::Error(
                "target refresh requires a single Contact URI".into(),
            ));
        }
        let uri = contacts[0].uri.clone();
        if !matches!(
            uri.scheme,
            Some(crate::sip::Scheme::Sip | crate::sip::Scheme::Sips)
        ) || uri.host_with_port.host.to_string().is_empty()
        {
            return Err(crate::Error::Error(
                "target refresh requires a SIP or SIPS Contact URI".into(),
            ));
        }
        Ok(Some(RemoteTarget {
            uri,
            contact: headers[0].clone(),
        }))
    }

    // A phone may have stopped being current since the request was matched
    // or sent. Keep its Contact and UUID with its own early dialog.
    pub(super) fn learn_peer(
        &self,
        request: Option<&DialogId>,
        uuid: Option<String>,
        refresh: Option<&Response>,
        accepted: Option<(&RemoteTarget, u32)>,
    ) -> Result<()> {
        let mut id = self.id.lock();
        let mut other = match request {
            Some(req) if !(id.owns(req) || (id.is_awaited() && **id == *req)) => {
                let Some(record) = id.other_mut(req) else {
                    return Ok(());
                };
                Some(record)
            }
            _ => None,
        };
        let target = if let Some((target, seq)) = accepted {
            let mut current = self.remote_target_cseq.lock();
            let last = match &mut other {
                Some(record) => &mut record.remote_target_cseq,
                None => &mut *current,
            };
            if last.is_some_and(|accepted| seq <= accepted) {
                return Ok(());
            }
            *last = Some(seq);
            Some(target.clone())
        } else if let Some(response) = refresh {
            Self::parse_target_refresh_contact(response)?
        } else {
            None
        };
        if let Some(target) = target {
            match &mut other {
                Some(record) => record.target = (target.uri, Some(target.contact)),
                None => self.set_target_locked(target.uri, Some(target.contact)),
            }
        }
        self.observe_uuid(uuid, other);
        Ok(())
    }

    pub(super) fn accept_target_refresh(
        &self,
        request: &Request,
        cseq: u32,
        target: &RemoteTarget,
    ) -> Result<()> {
        if let Ok(req) = DialogId::try_from((request, TransactionRole::Server)) {
            self.learn_peer(Some(&req), None, None, Some((target, cseq)))?;
        }
        Ok(())
    }

    pub(super) fn accepts_target_refresh(method: &Method, response: &Response) -> bool {
        Self::is_target_refresh(method)
            && (response.status_code.kind() == StatusCodeKind::Successful
                || (*method == Method::Invite
                    && response.status_code.kind() == StatusCodeKind::Provisional
                    && response.status_code != StatusCode::Trying
                    && response.header_contains_token("Require", "100rel")
                    && response
                        .rseq_value()
                        .is_some_and(|rseq| (1..=0x7fff_ffff).contains(&rseq))))
    }

    /// Update the stored route set from Record-Route headers present in a response.
    ///
    /// Client dialogs learn their route set from the 2xx response that establishes
    /// the dialog (RFC 3261 §12.1.2). Persisting it here ensures all subsequent
    /// in-dialog requests reuse the same proxy chain instead of targeting the
    /// remote contact directly.
    pub(crate) fn update_route_set_from_response(&self, resp: &Response) {
        if !matches!(self.role, TransactionRole::Client) {
            return;
        }

        let mut new_route_set: Vec<Route> = resp
            .record_route_headers()
            .into_iter()
            .flat_map(|rr| split_rr_values(rr.value()))
            .map(Route::from)
            .collect();

        new_route_set.reverse();
        *self.route_set.lock() = new_route_set;
    }

    pub(super) fn make_request_with_vias(
        &self,
        method: crate::sip::Method,
        cseq: Option<u32>,
        vias: impl FnOnce(&[Route], &crate::sip::Uri) -> Result<Vec<crate::sip::typed::Via>>,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<RoutedRequest> {
        let mut out: Vec<Header> = Vec::new();

        // --- system headers first ---

        let cseq_header = CSeq {
            seq: cseq.unwrap_or_else(|| self.increment_local_seq()),
            method: method.clone(),
        };

        let (call_id, to, target, routes, session_id) = {
            let id = self.id.lock();
            (
                id.call_id.clone(),
                self.to_for(&id),
                self.remote_uri.lock().clone(),
                self.route_set.lock().clone(),
                self.session_id.lock().clone(),
            )
        };
        for via in vias(&routes, &target)? {
            out.push(Header::Via(via.into()));
        }
        out.push(Header::CallId(call_id.into()));
        let to = to.to_string();
        let from = self.from.clone().to_string();

        match self.role {
            TransactionRole::Client => {
                out.push(Header::From(from.into()));
                out.push(Header::To(to.into()));
            }
            TransactionRole::Server => {
                out.push(Header::From(to.into()));
                out.push(Header::To(from.into()));
            }
        }

        out.push(Header::CSeq(cseq_header.into()));
        out.push(Header::UserAgent(
            self.endpoint_inner.user_agent.clone().into(),
        ));

        // RFC 3261 section 20 (BYE, CANCEL), RFC 3262 (PRACK), RFC 3428 section
        // 4 (MESSAGE) and RFC 6086 section 6.1 (INFO) allow no Contact.
        let has_contact = !matches!(
            method,
            Method::Bye | Method::Cancel | Method::PRack | Method::Message | Method::Info
        );
        if let Some(uri) = self.local_contact.as_ref().filter(|_| has_contact) {
            out.push(Contact::from(uri.clone()).into());
        }

        let (request_uri, encoded) = crate::sip::routing::encode(target, &routes)?;
        out.extend(encoded.into_iter().map(Header::Route));

        out.push(
            crate::sip::typed::MaxForwards::from(self.endpoint_inner.option.max_forwards).into(),
        );

        // RFC 7989: participating dialogs carry `Session-ID: <local>;remote=<peer>`
        // on every in-dialog request. Skipped when the caller supplies their own.
        if let Some(sid) = session_id.as_ref() {
            let caller_supplied = headers
                .as_ref()
                .is_some_and(|hs| hs.iter().any(|h| matches!(h, Header::SessionId(_))));
            if !caller_supplied {
                if let Some(h) = build_session_id_header(&sid.local, sid.remote.as_deref()) {
                    out.push(h);
                }
            }
        }

        out.push(Header::ContentLength(
            body.as_ref().map_or(0u32, |b| b.len() as u32).into(),
        ));

        // --- custom headers LAST (filtered) ---
        if let Some(extra) = headers {
            for h in extra {
                if !is_system_header(&h) {
                    out.push(h);
                }
            }
        }

        Ok((
            crate::sip::Request {
                method,
                uri: request_uri,
                headers: out.into(),
                body: body.unwrap_or_default(),
                version: crate::sip::Version::V2,
            },
            routes,
        ))
    }

    pub(super) fn make_request(
        &self,
        method: crate::sip::Method,
        cseq: Option<u32>,
        addr: Option<crate::transport::SipAddr>,
        branch: Option<Param>,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<RoutedRequest> {
        self.make_request_with_vias(
            method,
            cseq,
            |routes, target| {
                let addr = addr.or_else(|| {
                    self.via_addr_for_send_transport(
                        routes,
                        target,
                        self.resolve_affinity_connection().as_ref(),
                    )
                });
                Ok(vec![self.endpoint_inner.get_via(addr, branch)?])
            },
            headers,
            body,
        )
    }

    /// The listener address whose transport matches the one an in-dialog
    /// request will be sent over (RFC 3261 §18.1.1). A reused flow or a
    /// symmetric UDP destination takes precedence over the target locator.
    /// Otherwise use the proxy, first route or remote target transport.
    /// `None` keeps the default listener, also when the locator decides.
    fn via_addr_for_send_transport(
        &self,
        routes: &[Route],
        target: &crate::sip::Uri,
        affinity: Option<&SipConnection>,
    ) -> Option<crate::transport::SipAddr> {
        use crate::sip::uri::ParamsExt;

        let transport = match affinity {
            Some(connection) => connection.get_addr().r#type,
            None if self.symmetric_destination(routes).is_some() => {
                return self
                    .endpoint_inner
                    .transport_layer
                    .get_listen_addrs()
                    .into_iter()
                    .find(|addr| addr.r#type == Some(crate::sip::Transport::Udp));
            }
            None if self.endpoint_inner.locator.is_some() => None,
            None => match self.endpoint_inner.transport_layer.outbound.as_ref() {
                Some(outbound) => outbound.r#type,
                None => {
                    let route = routes.first();
                    match route {
                        Some(route) => route
                            .typed()
                            .ok()
                            .and_then(|route| route.uri.transport().cloned()),
                        None => target.transport().cloned(),
                    }
                }
            },
        }
        .filter(|t| *t != crate::sip::Transport::Udp)?;

        // The Via must advertise one of OUR addresses (RFC 3261 §18.1.1).
        // Search the listeners only: the connection cache holds remote peer
        // addresses, and a WS/WSS client's channel connection carries the
        // client's own ip:port — matching it here pointed the Via of every
        // in-dialog request (BYE / re-INVITE / UPDATE / INFO) back at the
        // remote client.
        let listens = self.endpoint_inner.transport_layer.get_listen_addrs();
        if let Some(addr) = listens.iter().find(|a| a.r#type == Some(transport)) {
            return Some(addr.clone());
        }
        // No listener of this transport (WS served through an HTTP upgrade,
        // for example): advertise the default listener's address with this
        // request's transport token, mirroring the manual Via dial-back
        // requests build. Responses to reliable-transport requests return on
        // the flow itself, so the token keeps them consistent.
        let mut addr = listens.first().cloned()?;
        addr.r#type = Some(transport);
        Some(addr)
    }

    pub(super) async fn reply_method_not_allowed(&self, tx: &mut Transaction) -> Result<()> {
        let headers = self
            .endpoint_inner
            .allows
            .lock()
            .as_ref()
            .filter(|methods| !methods.is_empty())
            .map(|methods| vec![crate::sip::typed::Allow::from(methods.clone()).into()])
            .unwrap_or_default();
        tx.reply_with(StatusCode::MethodNotAllowed, headers, None)
            .await
    }

    pub(super) fn make_response(
        &self,
        request: &Request,
        status: StatusCode,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> crate::sip::Response {
        let mut resp_headers = crate::sip::Headers::default();

        // RFC 7989 §6: the response mirrors `<local=ours>;remote=<peer>`,
        // where the peer UUID is the local-uuid of the *request* (it may have
        // just changed on a mid-dialog request — §8). History-Info entries
        // are mirrored per RFC 7044 §9.4 only when the request carried any.
        let request_peer_uuid = request.session_id_header().and_then(|s| s.local_uuid());
        let request_has_history = !request.history_info_headers().is_empty();
        let user_supplied_history = headers
            .as_ref()
            .is_some_and(|hs| hs.iter().any(|h| matches!(h, Header::HistoryInfo(_))));

        for header in request.headers.iter() {
            match header {
                Header::Via(via) => {
                    resp_headers.push(Header::Via(via.clone()));
                }
                Header::From(from) => {
                    resp_headers.push(Header::From(from.clone()));
                }
                Header::To(to) => {
                    let mut to = match to.clone().typed() {
                        Ok(to) => to,
                        Err(e) => {
                            info!(error = %e, "error parsing to header");
                            continue;
                        }
                    };

                    if status != StatusCode::Trying
                        && !to.params.iter().any(|p| matches!(p, Param::Tag(_)))
                    {
                        to.params.push(crate::sip::Param::Tag(
                            self.id.lock().local_tag.clone().into(),
                        ));
                    }
                    resp_headers.push(Header::To(to.into()));
                }
                Header::CSeq(cseq) => {
                    resp_headers.push(Header::CSeq(cseq.clone()));
                }
                Header::CallId(call_id) => {
                    resp_headers.push(Header::CallId(call_id.clone()));
                }
                Header::RecordRoute(rr) => {
                    // Copy Record-Route headers from request to response (RFC 3261)
                    resp_headers.push(Header::RecordRoute(rr.clone()));
                }
                _ => {}
            }
        }

        if let Some(c) = self.local_contact.as_ref() {
            resp_headers.push(Contact::from(c.clone()).into())
        }

        if status != StatusCode::Trying {
            {
                let state = self.session_id.lock();
                if let Some(sid) = state.as_ref() {
                    let remote = request_peer_uuid.clone().or_else(|| sid.remote.clone());
                    if let Some(h) = build_session_id_header(&sid.local, remote.as_deref()) {
                        resp_headers.push(h);
                    }
                }
            }
            if request_has_history && !user_supplied_history {
                for h in request.headers.iter() {
                    if let Header::HistoryInfo(hi) = h {
                        resp_headers.push(Header::HistoryInfo(hi.clone()));
                    }
                }
            }
        }

        if let Some(headers) = headers {
            for header in headers {
                match &header {
                    crate::sip::Header::Other(name, _) => {
                        let lname = name.to_ascii_lowercase();
                        resp_headers.retain(|h| {
                            !matches!(
                                h,
                                crate::sip::Header::Other(n, _) if n.to_ascii_lowercase() == lname
                            )
                        });
                        resp_headers.push(header);
                    }
                    // History-Info is multi-instance; never dedup entries.
                    crate::sip::Header::HistoryInfo(_) => {
                        resp_headers.push(header);
                    }
                    _ => resp_headers.unique_push(header),
                }
            }
        }

        resp_headers.retain(|h| !matches!(h, Header::ContentLength(_) | Header::UserAgent(_)));

        resp_headers.push(Header::ContentLength(
            body.as_ref().map_or(0u32, |b| b.len() as u32).into(),
        ));

        resp_headers.push(Header::UserAgent(
            self.endpoint_inner.user_agent.clone().into(),
        ));

        Response {
            status_code: status,
            wire_reason: None,
            headers: resp_headers,
            body: body.unwrap_or_default(),
            version: *request.version(),
        }
    }

    /// Resolve the connection to reuse for outgoing in-dialog requests
    /// (RFC 5626 flow affinity / RFC 7118 §6.2).
    ///
    /// Returns `Some(connection)` when all of the following hold:
    /// * the recorded connection uses a reliable transport (WS/WSS/TCP/TLS)
    ///   — UDP dialogs keep the classic destination-based routing,
    /// * the flow is still alive.
    ///
    /// Applies to both dialog roles: a UAS dialog rides the flow the initial
    /// request arrived on; a UAC dialog rides the flow its initial INVITE
    /// was sent on (e.g. a proxy dialing a WebSocket callee).
    ///
    /// A route set does NOT defeat the affinity: a TLS/WSS flow-bound peer
    /// (rustpbx among them) keeps its dialog state on the flow, so a BYE
    /// routed off-flow via a UDP Record-Route hop comes back 481 and the
    /// retransmissions burn Timer F. Reliable-transport flows are reused
    /// whenever they exist; UDP-only dialogs are unaffected.
    fn resolve_affinity_connection(&self) -> Option<SipConnection> {
        let conn = self.server_connection.lock().clone();
        let reason = match &conn {
            None => "no-recorded-connection",
            Some(c) if !c.is_reliable() => "connection-not-reliable",
            Some(c) => match c.cancel_token() {
                Some(token) if token.is_cancelled() => "connection-cancelled",
                _ => return conn,
            },
        };
        debug!(
            id = %self.id.lock(),
            has_route_set = !self.route_set.lock().is_empty(),
            why = reason,
            "affinity unavailable"
        );
        None
    }

    /// Test-visible wrapper around [`Self::resolve_affinity_connection`].
    #[cfg(test)]
    pub fn test_resolve_affinity_connection(&self) -> Option<SipConnection> {
        self.resolve_affinity_connection()
    }

    /// Extract a routable SipAddr from the initial request's top Via header
    /// (`received` + `rport`), usable as a last-resort dial-back target when
    /// normal resolution fails and no affinity connection exists.
    fn fallback_target_from_initial_via(initial_request: &Request) -> Option<SipAddr> {
        let via = initial_request.via_header().ok()?.typed().ok()?;
        let received = via.received()?.ok()?;
        let port: u16 = via.rport()??;
        Some(SipAddr {
            r#type: Some(via.transport),
            addr: crate::sip::HostWithPort {
                host: crate::sip::Host::IpAddr(received),
                port: Some(port.into()),
            },
        })
    }

    fn register_active_client_tx(&self, tx: &Transaction) -> Option<ActiveClientTxGuard<'_>> {
        let mut active = self.active_client_txs.lock();
        let txs = active.as_mut()?;
        txs.push((tx.key.clone(), tx.tu_sender.clone()));
        Some(ActiveClientTxGuard {
            dialog: self,
            key: tx.key.clone(),
        })
    }

    fn abort_active_client_txs(&self) {
        let txs = self.active_client_txs.lock().take();
        if let Some(txs) = txs {
            for (key, tu_sender) in txs {
                tu_sender.send(TransactionEvent::Terminate(key)).ok();
            }
        }
    }

    async fn send_dialog_request(
        self: &Arc<Self>,
        (request, routes): RoutedRequest,
        options: Option<super::reinvite::ReinviteOptions>,
        send_guard: Option<AsyncMutexGuard<'_, ()>>,
        reservation: Option<InviteReservation>,
    ) -> Result<Option<Response>> {
        use crate::platform::{select2, Either};

        let method = &request.method;
        let answer_in_ack = options.as_ref().is_some_and(|o| o.answer_handler.is_some());
        // NOTIFY and SUBSCRIBE can belong to a subscription that outlives the
        // session (RFC 5057 §5.5). A re-INVITE without an offer keeps its
        // answer handler until the final response: the ACK for a 2xx has to
        // carry the answer (RFC 3261 §13.2.2.4).
        let abort_on_terminated = !answer_in_ack
            && !matches!(
                method,
                Method::Bye | Method::Cancel | Method::Ack | Method::Notify | Method::Subscribe
            );
        if abort_on_terminated && self.active_client_txs.lock().is_none() {
            return Ok(None);
        }
        let key = TransactionKey::from_request(&request, TransactionRole::Client)?;
        // RFC 5626 flow affinity: deliver in-dialog requests to the remote
        // UA over the same reliable connection the initial request used.
        let affinity_connection = self.resolve_affinity_connection();
        let mut tx = Transaction::new_client(
            key,
            request,
            self.endpoint_inner.clone(),
            affinity_connection,
        );
        tx.dialog_route_set = Some(routes);
        let active_tx = if abort_on_terminated {
            match self.register_active_client_tx(&tx) {
                Some(guard) => Some(guard),
                None => return Ok(None),
            }
        } else {
            None
        };
        tx.defer_success_ack = answer_in_ack;
        tx.force_success_ack = options.is_some() && !tx.defer_success_ack;
        tx.set_invite_reservation(reservation);

        // A BYE on a forked dialog does not use this dialog's queue.
        let queued_bye = tx.original.method == Method::Bye && send_guard.is_some();
        let exchange = self.exchange_dialog_request(tx, options, send_guard, active_tx);
        let exchange = core::pin::pin!(exchange);
        let stopped = if abort_on_terminated {
            "endpoint shut down during request"
        } else if queued_bye {
            "endpoint shut down during BYE"
        } else {
            return exchange.await;
        };

        // Timers stop with the endpoint. A retry inside receive() can block
        // on a connect or write, so poll the whole exchange before shutdown.
        let shutdown = self.endpoint_inner.cancel_token.cancelled();
        match select2(exchange, core::pin::pin!(shutdown)).await {
            Either::A(result) => result,
            Either::B(()) => Err(crate::Error::Error(stopped.into())),
        }
    }

    // The caller holds the guard while applying the answer.
    fn answer_state(&self, owner: &RequestOwner) -> Option<MutexGuard<'_, DialogState>> {
        let state = self.state.lock();
        match owner {
            RequestOwner::Dialog(Some(req)) => {
                let id = self.id.lock();
                // Our first request can precede the peer's first tag.
                (id.owns(req) || (id.is_awaited() && **id == *req)).then_some(state)
            }
            RequestOwner::Dialog(None) | RequestOwner::Cancel => Some(state),
            RequestOwner::ForkBye => None,
        }
    }

    async fn exchange_dialog_request<'a>(
        self: &'a Arc<Self>,
        mut tx: Transaction,
        options: Option<super::reinvite::ReinviteOptions>,
        mut send_guard: Option<AsyncMutexGuard<'_, ()>>,
        mut active_tx: Option<ActiveClientTxGuard<'a>>,
    ) -> Result<Option<Response>> {
        let method = tx.original.method().to_owned();
        let owner = match method {
            Method::Cancel => RequestOwner::Cancel,
            Method::Bye if send_guard.is_none() => RequestOwner::ForkBye,
            _ => {
                let id = DialogId::try_from((&tx.original, TransactionRole::Client));
                RequestOwner::Dialog(if Self::is_target_refresh(&method) {
                    Some(id?)
                } else {
                    id.ok()
                })
            }
        };
        let answer_in_ack = tx.defer_success_ack;
        let abort_on_terminated = active_tx.is_some();
        // A live flow supplies its actual peer address to before_send.
        if tx.connection.is_none() {
            tx.destination = if method == Method::Cancel {
                self.invite_destination.lock().clone()
            } else {
                self.symmetric_destination(tx.dialog_route_set.as_deref().unwrap_or_default())
            };
        }
        let need_fallback_retry;
        let mut send_error = None;
        match tx.send().await {
            Ok(_) => {
                debug!(
                    id = self.id.lock().to_string(),
                    method = %method,
                    destination=tx.destination.as_ref().map(|d| d.to_string()).as_deref(),
                    key=%tx.key,
                    "request sent done",
                );
                need_fallback_retry = tx.connection.is_none();
            }
            Err(e) => {
                // Hard transport-resolution failures must not abort server
                // legs whose remote target cannot be routed the classic way;
                // fall through to the dial-back retry below.
                need_fallback_retry = self.role == TransactionRole::Server && method != Method::Ack;
                if !need_fallback_retry {
                    warn!(
                        id = self.id.lock().to_string(),
                        destination = tx.destination.as_ref().map(|d| d.to_string()).as_deref(),
                        method = %method,
                        "failed to send request error: {}",
                        e
                    );
                    debug!(id = self.id.lock().to_string(), req = %tx.original, "request that failed to send");
                    return Err(e);
                }
                send_error = Some(e);
            }
        }

        // Last resort for server dialogs: when no usable connection was found
        // (dead WebSocket flow, restored dialog, unroutable Contact), retry
        // against the flow's real source address. Ladder:
        //   1. address captured from the connection at dialog creation
        //      (immune to missing received/rport parameters),
        //   2. initial request's Via header (`received` + `rport`),
        //      covering snapshot-restored dialogs with no stored connection.
        if need_fallback_retry && method != Method::Ack {
            let fallback_addr = {
                let stored = self.dialback_target.lock().clone();
                match stored {
                    Some(addr) => Some(addr),
                    None => {
                        let initial = self.initial_request.lock();
                        Self::fallback_target_from_initial_via(&initial)
                    }
                }
            };
            if let Some(fallback_addr) = fallback_addr {
                info!(
                    id = self.id.lock().to_string(),
                    method = %method,
                    fallback = %fallback_addr,
                    "no usable connection, retrying via recorded flow address"
                );
                tx.destination = Some(fallback_addr.clone());
                // The dial-back can leave on another transport than the one
                // the Via was built for; keep the Via matching it.
                let transport = fallback_addr.r#type.unwrap_or_default();
                // Listeners only (see `via_addr_for_send_transport`): a
                // connection-cache match here advertised the remote peer's
                // address as our own Via.
                let listens = self.endpoint_inner.transport_layer.get_listen_addrs();
                let listener = listens
                    .iter()
                    .find(|a| a.r#type.unwrap_or_default() == transport)
                    .cloned()
                    .or_else(|| {
                        let mut addr = listens.first().cloned()?;
                        addr.r#type = Some(transport);
                        Some(addr)
                    });
                let branch = tx
                    .original
                    .top_via_header()
                    .and_then(|via| via.typed())
                    .ok()
                    .filter(|via| via.transport != transport)
                    .and_then(|via| {
                        via.params
                            .into_iter()
                            .find(|p| matches!(p, Param::Branch(_)))
                    });
                if let (Some(listener), Some(branch)) = (listener, branch) {
                    if let (Ok(new_via), Ok(via)) = (
                        self.endpoint_inner.get_via(Some(listener), Some(branch)),
                        tx.original.via_header_mut(),
                    ) {
                        via.update_first_value(|_| Ok(new_via.into())).ok();
                    }
                }
                if let Err(e) = tx.send().await {
                    warn!(
                        id = self.id.lock().to_string(),
                        destination = %fallback_addr,
                        "fallback send failed error: {}",
                        e
                    );
                }
            } else {
                debug!(
                    id = self.id.lock().to_string(),
                    method = %method,
                    "no usable connection and no dial-back target; giving up after first send"
                );
                // The failed send never started the transaction: no response
                // or timer will ever end it, so report the error now.
                if let Some(e) = send_error {
                    return Err(e);
                }
            }
        }

        let mut cancel_watch = options
            .as_ref()
            .map(|o| super::reinvite::RequestCancellation::new(&tx, Some(o.cancellation.clone())));
        let mut auth = AuthRetry::new();
        while let Some(msg) = tx
            .receive_with_write_callback(|| drop(send_guard.take()))
            .await
        {
            drop(send_guard.take());
            match msg {
                SipMessage::Response(resp) => {
                    let status = resp.status_code.clone();
                    if let Some(watch) = &cancel_watch {
                        if status.kind() == StatusCodeKind::Provisional {
                            watch.provisional.cancel();
                        } else {
                            watch.finished.cancel();
                        }
                    }
                    if status == StatusCode::Trying {
                        continue;
                    }

                    // In-dialog responses cannot establish a different dialog.
                    // Do not let a mismatched tag rewrite either the target or
                    // the tag used for the next PRACK/request.
                    if let RequestOwner::Dialog(Some(id)) = &owner {
                        if Self::is_target_refresh(&method) && !id.matches_response(&resp) {
                            warn!(id = %id, "ignoring target refresh response for another dialog");
                            continue;
                        }
                    }
                    let mut admission = Provisional::Ringing;
                    if method == Method::Invite && status.kind() == StatusCodeKind::Provisional {
                        if let Some(_state) = self.answer_state(&owner) {
                            admission = self.admit_provisional(&resp, false);
                        }
                    } else if let RequestOwner::Dialog(req) = &owner {
                        let _state = self.state.lock();
                        let refresh = Self::is_target_refresh(&method)
                            && status.kind() == StatusCodeKind::Successful;
                        let uuid = resp.session_id_header().and_then(|s| s.local_uuid());
                        self.learn_peer(req.as_ref(), uuid, refresh.then_some(&resp), None)?;
                    }

                    if status.kind() == StatusCodeKind::Provisional {
                        if admission.publish() {
                            if let Some(sender) = options
                                .as_ref()
                                .and_then(|o| o.provisional_responses.as_ref())
                            {
                                sender.send(resp.clone()).ok();
                            }
                        }
                        if admission.needs_prack() {
                            if let Err(e) =
                                self.handle_provisional_response(&admission, &owner).await
                            {
                                warn!(
                                    id = %self.id.lock(),
                                    error = %e,
                                    "failed to handle provisional response for in-dialog INVITE"
                                );
                            }
                        }
                        if !admission.publish() {
                            continue;
                        }
                        // RFC 3261 §12: a dialog moves from early to confirmed
                        // and never back. A 1xx to a mid-dialog request (re-INVITE,
                        // UPDATE, ...) must not regress an established dialog to
                        // Early, or BYE is refused and hangup() tries to CANCEL.
                        // The provisional is still notified so the caller sees it.
                        // Decided under the state lock `accept()` takes, so its
                        // `WaitAck` is never undone.
                        if let Some(mut state) = self.answer_state(&owner) {
                            let early = DialogState::Early(self.id.lock().clone(), resp);
                            if state.can_cancel() {
                                self.transition_locked(&mut state, early);
                            } else if !state.is_terminated() {
                                // Still notify the provisional so the caller
                                // sees it (e.g. a reliable 183 with SDP to a
                                // re-INVITE) — but never after the dialog
                                // terminated, matching `transition`'s contract.
                                self.state_sender.send(early).ok();
                            }
                        }
                        continue;
                    }

                    if matches!(
                        status,
                        StatusCode::ProxyAuthenticationRequired | StatusCode::Unauthorized
                    ) && !options
                        .as_ref()
                        .is_some_and(|o| o.cancellation.is_cancelled())
                    {
                        if let Some(cred) = self
                            .credential
                            .as_ref()
                            .filter(|_| auth.should_answer(&resp))
                        {
                            let new_seq = match owner {
                                RequestOwner::Cancel => tx.original.cseq_header()?.seq()?,
                                RequestOwner::ForkBye => self.increment_local_seq(),
                                RequestOwner::Dialog(_) => {
                                    if self.answer_state(&owner).is_none() {
                                        return Ok(Some(resp));
                                    }
                                    if abort_on_terminated
                                        && self.active_client_txs.lock().is_none()
                                    {
                                        break;
                                    }
                                    send_guard = Some(self.outgoing.lock().await);
                                    let Some(state) = self.answer_state(&owner) else {
                                        return Ok(Some(resp));
                                    };
                                    if !self.can_send_locked(&method, &state) {
                                        return Ok(Some(resp));
                                    }
                                    self.increment_local_seq()
                                }
                            };
                            drop(active_tx.take());
                            tx = handle_client_authenticate(new_seq, &tx, resp, cred).await?;
                            if abort_on_terminated {
                                match self.register_active_client_tx(&tx) {
                                    Some(guard) => active_tx = Some(guard),
                                    None => break,
                                }
                            }
                            tx.defer_success_ack = answer_in_ack;
                            tx.force_success_ack = options.is_some() && !tx.defer_success_ack;
                            self.reserve_invite(&tx)?;
                            tx.send().await?;
                            cancel_watch = options.as_ref().map(|o| {
                                super::reinvite::RequestCancellation::new(
                                    &tx,
                                    Some(o.cancellation.clone()),
                                )
                            });
                            continue;
                        }
                        if let Some(mut state) = self.answer_state(&owner) {
                            if self.terminate_unless_established(&mut state) {
                                break;
                            }
                        }
                        return Ok(Some(resp));
                    }

                    debug!(
                        id = self.id.lock().to_string(),
                        method = %method,
                        "dialog do_request done: {:?}", status
                    );
                    if let Some(options) = &options {
                        if status.kind() == StatusCodeKind::Successful {
                            let gate = options.answer_handler.as_ref().map(|_| {
                                let gate = InviteAck::new();
                                self.reinvite_ack.lock().replace(gate.clone());
                                super::reinvite::AckGuard(gate)
                            });
                            let answer = if let Some(handler) = &options.answer_handler {
                                self.answer_reinvite(&mut tx, &resp, handler).await
                            } else {
                                Ok(())
                            };
                            // Keep the exact ACK (including SDP) until Timer M,
                            // including a rejecting answer followed by BYE.
                            crate::platform::spawn_detached(async move {
                                while tx.receive().await.is_some() {}
                            });
                            if let Err(error) = answer {
                                let end = self.answer_state(&owner).is_some_and(|mut state| {
                                    if state.is_terminated() {
                                        return false;
                                    }
                                    let id = self.id.lock().clone();
                                    self.transition_locked(
                                        &mut state,
                                        DialogState::Terminated(
                                            id,
                                            TerminatedReason::UacOther(
                                                StatusCode::NotAcceptableHere,
                                            ),
                                        ),
                                    );
                                    true
                                });
                                if let Some(gate) = &gate {
                                    gate.0.finish();
                                }
                                if end {
                                    self.send_cleanup_bye().await.ok();
                                }
                                return Err(error);
                            }
                            if let Some(gate) = &gate {
                                gate.0.finish();
                            }
                        }
                    }
                    return Ok(Some(resp));
                }
                _ => break,
            }
        }
        // A BYE does not end a re-INVITE that crosses it. The peer still answers
        // (RFC 3261 §15.1.2), and its final response needs our ACK (§17.1.1.2).
        // One that was never sent has no timer, and nothing would end the task.
        if method == Method::Invite
            && !matches!(
                tx.state,
                TransactionState::Nothing | TransactionState::Terminated
            )
        {
            tx.stop_retransmissions();
            tx.force_success_ack = true;
            // Timers stop with the endpoint, so the task ends with it as well.
            let shutdown = self.endpoint_inner.cancel_token.clone();
            crate::platform::spawn_detached(async move {
                let finished = async { while tx.receive().await.is_some() {} };
                crate::platform::select2(
                    core::pin::pin!(shutdown.cancelled()),
                    core::pin::pin!(finished),
                )
                .await;
            });
        }
        Ok(None)
    }

    pub(super) fn do_request(
        self: &Arc<Self>,
        request: RoutedRequest,
    ) -> futures::future::BoxFuture<'_, Result<Option<Response>>> {
        // CANCEL and BYEs on separate forked dialogs do not use this dialog's
        // ordered request lane.
        self.send_dialog_request(request, None, None, None).boxed()
    }

    pub(super) fn send_request(
        self: &Arc<Self>,
        method: Method,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
    ) -> futures::future::BoxFuture<'_, Result<Option<Response>>> {
        if method == Method::Bye {
            return self
                .send_bye_request(headers, body, Bye::Request(self.local_bye_reason()))
                .boxed();
        }
        async move {
            let reservation = if method == Method::Invite {
                Some(
                    InviteReservation::acquire(&self.invite_usage, TransactionRole::Client)
                        .map_err(|_| self.invite_pending_error())?,
                )
            } else {
                None
            };
            let guard = if matches!(method, Method::Ack | Method::Cancel) {
                None
            } else {
                Some(self.outgoing.lock().await)
            };
            if !self.can_send(&method) {
                return Ok(None);
            }
            let request = self.make_request(method, None, None, None, headers, body)?;
            self.send_dialog_request(request, None, guard, reservation)
                .await
        }
        .boxed()
    }

    pub(super) async fn do_reinvite(
        self: &Arc<Self>,
        mut request: Request,
        options: super::reinvite::ReinviteOptions,
    ) -> Result<Option<Response>> {
        let reservation = InviteReservation::acquire(&self.invite_usage, TransactionRole::Client)
            .map_err(|_| self.invite_pending_error())?;
        let guard = self.outgoing.lock().await;
        if !self.can_send(&Method::Invite) {
            return Err(crate::Error::Error(
                "re-INVITE requires a session that has not ended".into(),
            ));
        }
        if options.superseded.is_cancelled() {
            return Err(crate::Error::Error("re-INVITE was superseded".into()));
        }
        // Other requests can have been sent since this one was prepared.
        request
            .cseq_header_mut()?
            .mut_seq(self.increment_local_seq())?;
        let routes = self.route_set.lock().clone();
        self.send_dialog_request(
            (request, routes),
            Some(options),
            Some(guard),
            Some(reservation),
        )
        .boxed()
        .await
    }

    /// Asked while holding `outgoing`, so that no BYE gets ahead of the request.
    /// NOTIFY and SUBSCRIBE can belong to a subscription that outlives the
    /// session (RFC 5057 §5.5).
    fn can_send(&self, method: &Method) -> bool {
        self.can_send_locked(method, &self.state.lock())
    }

    fn can_send_locked(&self, method: &Method, state: &DialogState) -> bool {
        !matches!(
            method,
            Method::Invite
                | Method::Update
                | Method::Info
                | Method::Options
                | Method::Refer
                | Method::Message
        ) || !(state.is_terminated() || self.bye_sent.load(Ordering::SeqCst))
    }

    /// Whether either side has ended the session. Our BYE does so once it is
    /// sent, although the dialog is confirmed until its answer (RFC 5407 §2).
    pub(super) fn is_session_over(&self) -> bool {
        self.is_terminated() || self.bye_sent.load(Ordering::SeqCst)
    }

    pub(super) fn invite_pending_error(&self) -> crate::Error {
        crate::Error::DialogError(
            "an INVITE transaction is already in progress".into(),
            self.id.lock().clone(),
            StatusCode::RequestPending,
        )
    }

    pub(super) fn reserve_invite(&self, tx: &Transaction) -> Result<()> {
        tx.reserve_invite(&self.invite_usage)
            .map_err(|_| self.invite_pending_error())
    }

    pub(super) fn finish_initial_ack(&self) {
        if let Some(ack) = self.initial_ack.lock().as_ref() {
            ack.finish();
        }
    }

    /// Send the BYE that ends this dialog. RFC 3261 §15.1.1: the session ends
    /// once the BYE is handed to its transaction, and a 481, a 408 or no
    /// response ends the dialog. So whatever the transaction returns, the
    /// dialog is `Terminated(reason)`; a failure is still returned.
    pub(super) async fn send_bye(
        self: &Arc<Self>,
        headers: Option<Vec<Header>>,
        reason: TerminatedReason,
    ) -> Result<()> {
        {
            let state = self.state.lock();
            if state.is_terminated() || self.bye_sent.load(Ordering::SeqCst) {
                return Ok(());
            }
            self.record_local_termination();
        }
        let initial_ack = self.initial_ack.lock().clone();
        let reinvite_ack = self.reinvite_ack.lock().clone();
        for ack in [initial_ack, reinvite_ack].into_iter().flatten() {
            ack.done.cancelled().await;
            // The peer may have ended the dialog while our ACK was blocked.
            if self.is_terminated() {
                return Ok(());
            }
            if !ack.completed.load(Ordering::SeqCst) {
                return Err(crate::Error::Error("INVITE ACK was interrupted".into()));
            }
        }
        self.send_bye_request(headers, None, Bye::Hangup(reason))
            .await
            .map(|_| ())
    }

    fn local_bye_reason(&self) -> TerminatedReason {
        match self.role {
            TransactionRole::Client => TerminatedReason::UacBye,
            TransactionRole::Server => TerminatedReason::UasBye,
        }
    }

    // The caller owns teardown even if another event ended the dialog first.
    // Keep that event's reason and suppress only a duplicate local BYE.
    pub(super) fn send_cleanup_bye(
        self: &Arc<Self>,
    ) -> futures::future::BoxFuture<'_, Result<Option<Response>>> {
        async move {
            let claim = {
                let state = self.state.lock();
                if self.bye_sent.load(Ordering::SeqCst) {
                    return Ok(None);
                }
                let reason = match &*state {
                    DialogState::Terminated(_, reason) => reason.clone(),
                    _ => self.local_bye_reason(),
                };
                ByeGuard::claim(self, reason)
            };
            self.send_bye_request(None, None, Bye::Cleanup(claim)).await
        }
        .boxed()
    }

    async fn send_bye_request(
        self: &Arc<Self>,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
        bye: Bye,
    ) -> Result<Option<Response>> {
        // Take our place in the send queue on the first poll. Hand off any
        // unfinished work before the caller can drop its future, including
        // the wait for the queue after Timer L.
        let inner = self.clone();
        let mut sending = async move { inner.do_bye(headers, body, bye).await }.boxed();
        if let core::task::Poll::Ready(result) = futures::poll!(&mut sending) {
            return result;
        }
        #[cfg_attr(not(feature = "platform-tokio"), allow(unused_mut))]
        let (tx, mut rx) = mpsc::channel(1);
        crate::platform::spawn_detached(async move {
            let _ = tx.try_send(sending.await);
        });
        rx.recv()
            .await
            .ok_or_else(|| crate::Error::Error("BYE task ended without a result".into()))?
    }

    async fn do_bye(
        self: &Arc<Self>,
        headers: Option<Vec<Header>>,
        body: Option<Vec<u8>>,
        bye: Bye,
    ) -> Result<Option<Response>> {
        use crate::platform::{select2, Either};

        // Poll the queue and send first so shutdown still allows an immediate
        // BYE, but never waits for the queue or a response once timers stop.
        let shutdown = core::pin::pin!(self.endpoint_inner.cancel_token.cancelled());
        let guard = match select2(core::pin::pin!(self.outgoing.lock()), shutdown).await {
            Either::A(guard) => Some(guard),
            Either::B(()) => None,
        };
        let (_claim, request) = {
            let state = self.state.lock();
            if !matches!(bye, Bye::Cleanup(_))
                && (state.is_terminated() || self.bye_sent.load(Ordering::SeqCst))
            {
                return Ok(None);
            }
            let request = match &guard {
                Some(_) => self.make_request(Method::Bye, None, None, None, headers, body),
                None => Err(crate::Error::Error("endpoint shut down during BYE".into())),
            };
            match (bye, request) {
                (Bye::Cleanup(claim), request) => (claim, request),
                // A generic request that could not be built leaves the session open.
                (Bye::Request(_), Err(e)) if guard.is_some() => return Err(e),
                (Bye::Request(reason) | Bye::Hangup(reason), request) => {
                    (ByeGuard::claim(self, reason), request)
                }
            }
        };
        self.send_dialog_request(request?, None, guard, None).await
    }

    /// End a dialog a forked 2xx established (RFC 3261 §13.2.2.4).
    ///
    /// Every 2xx to the INVITE with a new To tag creates its own dialog; the
    /// UAC keeps a single session (the first 2xx's), so the transaction has
    /// already ACKed the forked 2xx and this sends the BYE that terminates
    /// the extra branch. The BYE is built from that response's own remote
    /// target (Contact) and route set (Record-Route); the confirmed dialog's
    /// state is not touched and no dialog is registered for the branch.
    pub(super) async fn bye_forked_branch(self: &Arc<Self>, resp: &Response) -> Result<()> {
        let contact_uri = resp
            .typed_contact_headers()?
            .first()
            .map(|c| c.uri.clone())
            .ok_or_else(|| crate::Error::Error("missing Contact header".to_string()))?;

        // §12.2.1.1: the forked dialog's route set is the 2xx's Record-Route.
        let mut routes: Vec<Route> = resp
            .record_route_headers()
            .into_iter()
            .flat_map(|rr| split_rr_values(rr.value()))
            .map(Route::from)
            .collect();
        routes.reverse();

        // To carries the forked branch's tag, From keeps ours.
        let to = resp.to_header()?.clone();
        let id = self.id.lock().clone();
        let affinity = self.resolve_affinity_connection();
        let via = self.endpoint_inner.get_via(
            self.via_addr_for_send_transport(&routes, &contact_uri, affinity.as_ref()),
            None,
        )?;
        let cseq = CSeq {
            seq: self.increment_local_seq(),
            method: Method::Bye,
        };

        let mut headers: Vec<Header> = vec![
            Header::Via(via.into()),
            Header::CallId(id.call_id.clone().into()),
            Header::From(self.from.clone().to_string().into()),
            Header::To(to),
            Header::CSeq(cseq.into()),
            Header::UserAgent(self.endpoint_inner.user_agent.clone().into()),
        ];
        let (uri, encoded) = crate::sip::routing::encode(contact_uri, &routes)?;
        headers.extend(encoded.into_iter().map(Header::Route));
        headers.push(
            crate::sip::typed::MaxForwards::from(self.endpoint_inner.option.max_forwards).into(),
        );

        debug!(id = %id, %uri, "sending BYE to a forked dialog");
        let request = Request {
            method: Method::Bye,
            uri,
            headers: headers.into(),
            body: Vec::new(),
            version: crate::sip::Version::V2,
        };
        let key = TransactionKey::from_request(&request, TransactionRole::Client)?;
        let mut tx = Transaction::new_client(key, request, self.endpoint_inner.clone(), affinity);
        tx.dialog_route_set = Some(routes);
        self.exchange_dialog_request(tx, None, None, None).await?;
        Ok(())
    }

    /// RFC 3261 §13.3.1.4: the server transaction of an INVITE or re-INVITE
    /// retransmitted our 2xx (`answered_2xx`) for 64*T1 and ended without an
    /// ACK. The dialog is terminated with [`TerminatedReason::Timeout`] and the
    /// session is ended with a BYE.
    pub(super) async fn end_session_without_ack(
        self: &Arc<Self>,
        tx: &Transaction,
        answered_2xx: bool,
    ) {
        if !answered_2xx || tx.state != crate::transaction::TransactionState::Terminated {
            return;
        }
        let id = self.id.lock().clone();
        {
            let mut state = self.state.lock();
            if state.is_terminated() || self.bye_sent.load(Ordering::SeqCst) {
                return;
            }
            warn!(%id, "no ACK for the 2xx within 64*T1, ending the session");
            self.transition_locked(
                &mut state,
                DialogState::Terminated(id.clone(), TerminatedReason::Timeout),
            );
        }
        if let Err(e) = self.send_cleanup_bye().await {
            warn!(%id, error = %e, "BYE after missing ACK failed");
        }
    }

    pub fn snapshot(&self) -> DialogSnapshot {
        let guard = self.state.lock();
        let id = self.id.lock();
        let to = self.to_for(&id);
        let state = match &*guard {
            DialogState::Calling(_) => DialogSnapshotState::Calling,
            DialogState::Trying(_) => DialogSnapshotState::Trying,
            DialogState::Early(_, _) => DialogSnapshotState::Early,
            DialogState::WaitAck(_, _) => DialogSnapshotState::WaitAck,
            DialogState::Confirmed(_, _) => DialogSnapshotState::Confirmed,
            DialogState::Terminated(_, _) => DialogSnapshotState::Terminated,

            DialogState::Updated(_, _, _)
            | DialogState::Publish(_, _, _)
            | DialogState::Notify(_, _, _)
            | DialogState::Refer(_, _, _)
            | DialogState::Message(_, _, _)
            | DialogState::Info(_, _, _)
            | DialogState::Options(_, _, _) => DialogSnapshotState::Confirmed,
        };

        DialogSnapshot {
            state,

            role: self.role,
            id: id.clone(),

            from: self.from.clone(),
            to,

            local_cseq: self.local_seq.load(Ordering::Relaxed),
            remote_cseq: self.remote_seq.load(Ordering::Relaxed),

            local_contact: self.local_contact.clone(),
            remote_uri: self.remote_uri.lock().clone(),
            remote_contact: self.remote_contact.lock().clone(),

            route_set: self.route_set.lock().clone(),
            supports_100rel: self.supports_100rel,
            session_id: self.session_id.lock().clone(),
        }
    }

    pub(crate) fn try_restore_from_snapshot(
        snapshot: DialogSnapshot,
        endpoint_inner: EndpointInnerRef,
        state_sender: DialogStateSender,
        tu_sender: TransactionEventSender,
    ) -> Result<Option<Self>> {
        if snapshot.state != DialogSnapshotState::Confirmed {
            warn!(
                dialog_id = %snapshot.id,
                state = ?snapshot.state,
                "ignoring non-confirmed dialog snapshot during restore"
            );
            return Ok(None);
        }

        // Ensure To has tag
        let mut to = snapshot.to.clone();
        to.params
            .retain(|p| !matches!(p, Param::Tag(t) if t.is_empty()));
        let to_tag = match snapshot.role {
            TransactionRole::Client => snapshot.id.remote_tag.clone(),
            TransactionRole::Server => snapshot.id.local_tag.clone(),
        };
        if !to_tag.is_empty()
            && !to
                .params
                .iter()
                .any(|p| matches!(p, crate::sip::Param::Tag(_)))
        {
            to.params.push(crate::sip::Param::Tag(to_tag.into()));
        }

        // Ensure From has tag
        let mut from = snapshot.from.clone();
        from.params
            .retain(|p| !matches!(p, Param::Tag(t) if t.is_empty()));
        let from_tag = match snapshot.role {
            TransactionRole::Client => snapshot.id.local_tag.clone(),
            TransactionRole::Server => snapshot.id.remote_tag.clone(),
        };
        if !from_tag.is_empty() && from.tag().is_none() {
            from = from.with_tag(from_tag.into());
        }

        let role = snapshot.role;

        let initial_request = Mutex::new(Self::build_restored_initial_request(
            role,
            &snapshot.id,
            &from,
            &to,
            &snapshot.remote_uri,
            snapshot.local_cseq,
            snapshot.local_contact.as_ref(),
            endpoint_inner.user_agent.as_str(),
            snapshot.session_id.as_ref(),
        ));

        if role == TransactionRole::Client {
            to.params.retain(|p| !matches!(p, Param::Tag(_)));
        }
        Ok(Some(Self {
            invite_usage: Arc::new(Mutex::new(InviteUsage::default())),
            role,
            cancel_token: CancellationToken::new(),
            active_client_txs: Mutex::new(Some(Vec::new())),

            id: Mutex::new(DialogIdentity::settled(snapshot.id.clone())),
            state: Mutex::new(DialogState::Confirmed(
                snapshot.id.clone(),
                Response::default(),
            )),

            local_seq: AtomicU32::new(snapshot.local_cseq),
            outgoing: AsyncMutex::new(()),
            remote_seq: AtomicU32::new(snapshot.remote_cseq),

            local_contact: snapshot.local_contact,
            remote_uri: Mutex::new(snapshot.remote_uri),
            remote_target_cseq: Mutex::new(Some(snapshot.remote_cseq)),
            remote_contact: Mutex::new(snapshot.remote_contact),

            from,
            to,

            credential: None,
            route_set: Mutex::new(snapshot.route_set),

            endpoint_inner,
            state_sender,
            lifecycle: Mutex::new(super::lifecycle::LifecycleState::default()),
            tu_sender,

            initial_request,
            session_id: Mutex::new(snapshot.session_id),
            supports_100rel: snapshot.supports_100rel,
            remote_reliable: Mutex::new(None),
            remote_ack: Mutex::new(None),
            remote_termination_request: Mutex::new(None),
            server_connection: Mutex::new(None),
            dialback_target: Mutex::new(None),
            invite_destination: Mutex::new(None),
            cancel_requested: AtomicBool::new(false),
            cancel_deferred: AtomicBool::new(false),
            cancel_headers: Mutex::new(None),
            initial_ack: Mutex::new(None),
            reinvite_ack: Mutex::new(None),
            bye_sent: AtomicBool::new(false),
        }))
    }
    fn build_restored_initial_request(
        role: TransactionRole,
        id: &DialogId,
        from: &crate::sip::typed::From,
        to: &crate::sip::typed::To,
        remote_uri: &crate::sip::Uri,
        local_seq: u32,
        local_contact: Option<&crate::sip::Uri>,
        user_agent: &str,
        session_id: Option<&SessionIdState>,
    ) -> Request {
        use crate::sip::Version;

        let mut headers: Vec<Header> = Vec::new();

        headers.push(Header::CallId(id.call_id.clone().into()));

        let from_str = from.clone().to_string();
        let to_str = to.clone().to_string();
        match role {
            TransactionRole::Client => {
                headers.push(Header::From(from_str.into()));
                headers.push(Header::To(to_str.into()));
            }
            TransactionRole::Server => {
                headers.push(Header::From(to_str.into()));
                headers.push(Header::To(from_str.into()));
            }
        }

        let cseq = CSeq {
            seq: local_seq,
            method: Method::Invite,
        };
        headers.push(Header::CSeq(cseq.into()));

        headers.push(Header::UserAgent(user_agent.to_string().into()));

        if let Some(uri) = local_contact {
            headers.push(Contact::from(uri.clone()).into());
        }

        if let Some(sid) = session_id {
            let header = match role {
                // Client: the synthetic initial request is our outgoing INVITE.
                TransactionRole::Client => {
                    build_session_id_header(&sid.local, sid.remote.as_deref())
                }
                // Server: it mirrors the incoming INVITE (peer's uuid first).
                TransactionRole::Server => build_session_id_header(
                    sid.remote
                        .as_deref()
                        .unwrap_or(crate::sip::headers::SessionId::NIL),
                    Some(&sid.local),
                ),
            };
            if let Some(h) = header {
                headers.push(h);
            }
        }

        // Content-Length = 0
        headers.push(Header::ContentLength(0u32.into()));

        Request {
            method: Method::Invite,
            uri: remote_uri.clone(),
            headers: headers.into(),
            body: Vec::new(),
            version: Version::V2,
        }
    }
    pub(crate) fn record_initial_acceptance(
        &self,
        response: &Response,
        time: super::lifecycle::LifecycleTime,
    ) {
        let _state = self.state.lock();
        // The send may complete after a concurrent BYE. Report the successful
        // send as a fact even then, without resurrecting the dialog state.
        self.lifecycle.lock().emit(
            self.id.lock().clone(),
            self.role,
            time,
            super::lifecycle::DialogLifecycleKind::InviteAccepted {
                status: response.status_code.clone(),
            },
        );
    }

    // Called under the state lock by admitted local teardown paths.
    pub(crate) fn record_local_termination(&self) {
        self.lifecycle.lock().emit(
            self.id.lock().clone(),
            self.role,
            super::lifecycle::LifecycleTime::now(),
            super::lifecycle::DialogLifecycleKind::LocalTerminationRequested,
        );
    }

    pub(super) fn terminate_from_remote_bye(&self, reason: TerminatedReason, tx: &Transaction) {
        let mut state = self.state.lock();
        if state.is_terminated() {
            return;
        }

        let id = self.id.lock().clone();
        let source = tx
            .connection
            .as_ref()
            .and_then(SipConnection::get_remote_addr)
            .cloned();
        *self.remote_termination_request.lock() = Some(Box::new((tx.original.clone(), source)));
        self.lifecycle.lock().emit(
            id.clone(),
            self.role,
            tx.original_received_at
                .unwrap_or_else(super::lifecycle::LifecycleTime::now),
            super::lifecycle::DialogLifecycleKind::RemoteByeReceived,
        );
        self.terminate_with_pending_invite(&mut state, id, reason);
    }

    // A BYE or a failed in-dialog request may end the call before its
    // initial INVITE has an answer. A dropped transaction cannot receive
    // the 487, but must not prevent teardown or the response to the BYE.
    pub(super) fn terminate_with_pending_invite(
        &self,
        state: &mut DialogState,
        id: DialogId,
        reason: TerminatedReason,
    ) {
        if self.role == TransactionRole::Server && state.can_cancel() {
            let initial = self.initial_request.lock().clone();
            if initial.method == Method::Invite {
                let response =
                    self.make_response(&initial, StatusCode::RequestTerminated, None, None);
                self.tu_sender
                    .send(TransactionEvent::Respond(response))
                    .ok();
            }
        }
        self.transition_locked(state, DialogState::Terminated(id, reason));
    }

    /// Queue a provisional response or the initial 200 and publish its state
    /// as one operation. The transaction may wake on another thread in send().
    pub(super) fn respond_to_initial_invite(&self, response: Response) -> Result<()> {
        let mut state = self.state.lock();
        let id = self.id.lock().clone();
        if !state.can_cancel() {
            return Ok(());
        }
        self.tu_sender
            .send(TransactionEvent::Respond(response.clone()))?;
        let next = if response.status_code == StatusCode::OK {
            DialogState::WaitAck(id, response)
        } else {
            DialogState::Early(id, response)
        };
        self.transition_locked(&mut state, next);
        Ok(())
    }

    pub(super) fn reject_initial_invite(&self, response: Response) {
        let mut state = self.state.lock();
        let id = self.id.lock().clone();
        if !state.can_cancel() {
            return;
        }
        self.record_local_termination();
        self.tu_sender
            .send(TransactionEvent::Respond(response))
            .ok();
        self.transition_locked(
            &mut state,
            DialogState::Terminated(id, TerminatedReason::UasDecline),
        );
    }

    /// Keep the initial ACK for a re-INVITE that is handled before the INVITE
    /// transaction takes it. Only records the ACK matching the initial INVITE's
    /// CSeq so a re-INVITE's ACK during `WaitAck` cannot masquerade as it.
    pub(super) fn save_initial_ack(&self, ack: &Request) {
        let ack_seq = ack.cseq_header().and_then(|c| c.seq()).ok();
        let invite_seq = self
            .initial_request
            .lock()
            .cseq_header()
            .and_then(|c| c.seq())
            .ok();
        match (ack_seq, invite_seq) {
            (Some(a), Some(i)) if a == i => {}
            _ => return,
        }
        let state = self.state.lock();
        if state.waiting_ack() {
            self.remote_ack.lock().replace(ack.clone());
        }
    }

    /// Only the initial INVITE transaction can supply this ACK. Publish the
    /// answer before notifying observers, preserving the INVITE response.
    pub(super) fn confirm_initial_ack(&self, ack: Request) {
        let mut state = self.state.lock();
        if let DialogState::WaitAck(id, response) = &*state {
            let next = DialogState::Confirmed(id.clone(), response.clone());
            self.remote_ack.lock().replace(ack);
            self.invite_usage.lock().acknowledge_initial();
            self.transition_locked(&mut state, next);
        }
    }

    /// A CANCEL of the initial INVITE: `Terminated(UacCancel)`, unless the
    /// application has accepted (RFC 3261 §9.2). Decided under the state lock
    /// `accept()` takes, so a racing `accept()` is either seen here or sees
    /// `Terminated` and queues no 200. Returns whether the INVITE is answered
    /// with 487.
    pub(super) fn terminate_from_remote_cancel(
        &self,
        id: DialogId,
        request: Request,
        source: Option<SipAddr>,
    ) -> bool {
        let mut state = self.state.lock();
        if !state.can_cancel() {
            return false;
        }

        *self.remote_termination_request.lock() = Some(Box::new((request, source)));
        self.transition_locked(
            &mut state,
            DialogState::Terminated(id, TerminatedReason::UacCancel),
        );
        true
    }

    pub(super) fn transition(&self, state: DialogState) {
        // Decide under the state lock and notify only transitions that are
        // applied, while still holding it, so notifications follow the order
        // in which the state changed.
        self.transition_locked(&mut self.state.lock(), state);
    }

    /// `handle()` announcing an initial INVITE: re-enters `Calling` only while
    /// the dialog is still `Calling`. Checked under the state lock `accept()`,
    /// `ringing()` and `reject()` take, so one that ran first (`WaitAck`,
    /// `Early`, `Terminated`) is never undone. Returns whether it applied.
    pub(super) fn transition_if_calling(&self) -> bool {
        let mut state = self.state.lock();
        let id = self.id.lock().clone();
        if !matches!(&*state, DialogState::Calling(_)) {
            return false;
        }
        self.transition_locked(&mut state, DialogState::Calling(id));
        true
    }

    /// A 401/407 that ends an in-dialog request: `Terminated(ProxyAuthRequired)`,
    /// unless the session is established, which a 2xx does before its ACK
    /// (`WaitAck`, RFC 3261 §12). Decided under the state lock `accept()`
    /// takes, so an `accept()` that ran first is never undone. Returns whether
    /// the dialog has ended.
    fn terminate_unless_established(&self, state: &mut DialogState) -> bool {
        let id = self.id.lock().clone();
        if state.is_confirmed() || state.waiting_ack() {
            return false;
        }
        self.terminate_with_pending_invite(state, id, TerminatedReason::ProxyAuthRequired);
        true
    }

    pub(super) fn reject_2xx(&self) {
        let mut state = self.state.lock();
        let reason = if self.cancel_requested.load(Ordering::SeqCst) {
            TerminatedReason::UacCancel
        } else {
            TerminatedReason::UacOther(StatusCode::BadRequest)
        };
        let id = self.id.lock().clone();
        self.transition_locked(&mut state, DialogState::Terminated(id, reason));
    }

    // The caller holds state. Publish the peer and routing information together
    // so a late refresh cannot overwrite the answering target.
    pub(super) fn apply_answer(
        &self,
        response: &Response,
        tag: &str,
        contact: crate::sip::Uri,
        keep: bool,
    ) -> DialogId {
        let mut id = self.id.lock();
        self.update_peer_locked(&mut id, |id, seq| {
            if keep {
                id.settle(tag, seq)
            } else {
                id.hear(tag, seq)
            }
        });
        self.observe_peer_session_uuid(response.session_id_header().and_then(|s| s.local_uuid()));
        self.set_target_locked(contact, response.contact_header().ok().cloned());
        self.update_route_set_from_response(response);
        id.clone()
    }

    /// Return true when the ACK must be followed by a BYE. A racing cancel()
    /// is seen here or sees Confirmed. Register under the same state lock so
    /// the full key is visible before the application receives Confirmed.
    pub(super) fn confirm_unless_cancelled(
        &self,
        response: &Response,
        tag: &str,
        contact: crate::sip::Uri,
        received_at: super::lifecycle::LifecycleTime,
        register: impl FnOnce(&DialogId),
    ) -> bool {
        let mut state = self.state.lock();
        if self.cancel_requested.load(Ordering::SeqCst) {
            let cancelled =
                DialogState::Terminated(self.id.lock().clone(), TerminatedReason::UacCancel);
            self.transition_locked(&mut state, cancelled);
            return true;
        }
        if state.is_terminated() {
            return true;
        }
        let id = self.apply_answer(response, tag, contact, true);
        register(&id);
        self.lifecycle.lock().emit(
            id.clone(),
            self.role,
            received_at,
            super::lifecycle::DialogLifecycleKind::InviteAccepted {
                status: response.status_code.clone(),
            },
        );
        self.transition_locked(&mut state, DialogState::Confirmed(id, response.clone()));
        false
    }

    fn transition_locked(&self, old_state: &mut DialogState, mut state: DialogState) {
        // The peer may have answered between building this event and taking state.
        *state.id_mut() = self.id.lock().clone();
        // Late updates after termination (e.g. CANCEL's 200 arriving after
        // the INVITE's 487, or a second Terminated from a racing teardown)
        // are neither applied nor broadcast: observers already saw Terminated.
        if let DialogState::Terminated(id, _) = &*old_state {
            // A REFER subscription can outlive the call (RFC 5057 §5.5).
            if let DialogState::Notify(_, request, _) | DialogState::Updated(_, request, _) = &state
            {
                if matches!(request.method, Method::Notify | Method::Subscribe)
                    && self.initial_request.lock().method == Method::Invite
                {
                    self.state_sender.send(state).ok();
                    return;
                }
            }
            debug!(id = %id, target = %state, "dialog already terminated, ignoring late transition");
            return;
        }
        // In-dialog request events do not change the established lifecycle state.
        match state {
            DialogState::Updated(_, _, _)
            | DialogState::Notify(_, _, _)
            | DialogState::Info(_, _, _)
            | DialogState::Options(_, _, _)
            | DialogState::Refer(_, _, _)
            | DialogState::Message(_, _, _) => {
                // Try to send state update, but don't fail if channel is closed
                self.state_sender.send(state).ok();
                return;
            }
            _ => {}
        }
        if let (DialogState::Confirmed(_, _), DialogState::WaitAck(_, _)) = (&*old_state, &state) {
            warn!(target = %state, "dialog already confirmed, ignoring transition");
            return;
        }
        debug!(from = %old_state, to = %state, "transitioning state");
        if let DialogState::Terminated(id, reason) = &state {
            self.cancel_token.cancel();
            // `end_session_without_ack` announces `Timeout` before queuing its
            // own BYE behind already-queued mid-dialog requests on the ordered
            // CSeq lane, then aborts active client transactions once that BYE finishes.
            if !matches!(reason, TerminatedReason::Timeout) {
                self.abort_active_client_txs();
            }
            self.lifecycle.lock().emit(
                id.clone(),
                self.role,
                super::lifecycle::LifecycleTime::now(),
                super::lifecycle::DialogLifecycleKind::DialogTerminated {
                    reason: reason.clone(),
                },
            );
        }
        *old_state = state.clone();
        // Try to send state update, but don't fail if channel is closed
        self.state_sender.send(state).ok();
    }

    pub(super) async fn handle_subscription_request(
        &self,
        tx: &mut Transaction,
        event: impl FnOnce(DialogId, Request, TransactionHandle) -> DialogState,
    ) -> Result<()> {
        // Validate before publishing the request, including in early dialogs.
        let target = match Self::parse_target_refresh_contact(&tx.original) {
            Ok(target) => target,
            Err(_) => return tx.reply(StatusCode::BadRequest).await,
        };
        let (handle, rx) = TransactionHandle::new();
        let id = self.id.lock().clone();
        self.transition(event(id, tx.original.clone(), handle));
        self.process_transaction_commands(tx, rx, target).await
    }

    pub(super) fn unanswered_request_status(&self, method: &Method) -> StatusCode {
        if !matches!(method, Method::Notify | Method::Subscribe)
            && self.is_session_over()
            && self.initial_request.lock().method == Method::Invite
        {
            StatusCode::RequestTerminated
        } else {
            StatusCode::NotImplemented
        }
    }

    pub async fn process_transaction_handle(
        &self,
        tx: &mut Transaction,
        rx: TransactionCommandReceiver,
    ) -> Result<()> {
        let target = if Self::is_target_refresh(&tx.original.method) {
            match Self::parse_target_refresh_contact(&tx.original) {
                Ok(target) => target,
                Err(_) => {
                    drop(rx);
                    return tx.reply(StatusCode::BadRequest).await;
                }
            }
        } else {
            None
        };
        self.process_transaction_commands(tx, rx, target).await
    }

    async fn process_transaction_commands(
        &self,
        tx: &mut Transaction,
        mut rx: TransactionCommandReceiver,
        target: Option<RemoteTarget>,
    ) -> Result<()> {
        let cseq = tx.original.cseq_header()?.seq()?;
        let timeout_duration = self.endpoint_inner.option.t1x64;
        let result = crate::platform::timeout_opt(timeout_duration, async {
            while let Some(cmd) = rx.recv().await {
                match cmd {
                    TransactionCommand::Respond {
                        status,
                        headers,
                        body,
                        flushed,
                    } => {
                        let is_final = status.kind() != StatusCodeKind::Provisional;
                        let response = self.make_response(&tx.original, status, headers, body);
                        let accepts_refresh =
                            Self::accepts_target_refresh(&tx.original.method, &response);
                        if is_final {
                            // Drop queued replies and wake blocked senders before the write.
                            rx = mpsc::channel(1).1;
                        }
                        tx.respond(response).await?;

                        // Commit only once the accepting response was sent.
                        // An error (including a later 488 after reliable 183)
                        // never rolls back an already accepted refresh.
                        // Non-INVITE respond() can terminate the transaction
                        // and move last_response into the finished cache.
                        if let Some(target) = &target {
                            if accepts_refresh {
                                self.accept_target_refresh(&tx.original, cseq, target)?;
                            }
                        }
                        if let Some(flushed_tx) = flushed {
                            let _ = flushed_tx.try_send(());
                        }

                        if is_final {
                            return Ok(());
                        }
                    }
                }
            }
            Err(crate::Error::TransactionError(
                "User dropped handle without final response".into(),
                tx.key.clone(),
            ))
        })
        .await;
        drop(rx);

        match result {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) | None => {
                let id = self.id.lock().to_string();
                let status = self.unanswered_request_status(&tx.original.method);
                warn!(
                    id,
                    "{} handle dropped or timed out without final reply, returning {status}",
                    tx.original.method,
                );
                tx.reply(status).await
            }
        }
    }
}

impl core::fmt::Display for DialogState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            DialogState::Calling(id) => write!(f, "{}(Calling)", id),
            DialogState::Trying(id) => write!(f, "{}(Trying)", id),
            DialogState::Early(id, _) => write!(f, "{}(Early)", id),
            DialogState::WaitAck(id, _) => write!(f, "{}(WaitAck)", id),
            DialogState::Confirmed(id, _) => write!(f, "{}(Confirmed)", id),
            DialogState::Updated(id, _, _) => write!(f, "{}(Updated)", id),
            DialogState::Publish(id, _, _) => write!(f, "{}(Publish)", id),
            DialogState::Notify(id, _, _) => write!(f, "{}(Notify)", id),
            DialogState::Info(id, _, _) => write!(f, "{}(Info)", id),
            DialogState::Options(id, _, _) => write!(f, "{}(Options)", id),
            DialogState::Refer(id, _, _) => write!(f, "{}(Refer)", id),
            DialogState::Message(id, _, _) => write!(f, "{}(Message)", id),
            DialogState::Terminated(id, reason) => write!(f, "{}(Terminated {:?})", id, reason),
        }
    }
}

impl Dialog {
    pub(super) fn owns(&self, request: &DialogId) -> bool {
        let inner = match self {
            Dialog::Invite(d) => &d.inner,
            Dialog::ServerSubscription(d) => &d.inner,
            Dialog::ClientSubscription(d) => &d.inner,
            Dialog::ServerPublication(d) => &d.inner,
            Dialog::ClientPublication(d) => &d.inner,
        };
        inner.id.lock().owns(request)
    }

    pub fn id(&self) -> DialogId {
        match self {
            Dialog::Invite(d) => d.inner.id.lock().clone(),
            Dialog::ServerSubscription(d) => d.inner.id.lock().clone(),
            Dialog::ClientSubscription(d) => d.inner.id.lock().clone(),
            Dialog::ServerPublication(d) => d.inner.id.lock().clone(),
            Dialog::ClientPublication(d) => d.inner.id.lock().clone(),
        }
    }

    pub fn from(&self) -> &crate::sip::typed::From {
        match self {
            Dialog::Invite(d) => &d.inner.from,
            Dialog::ServerSubscription(d) => &d.inner.from,
            Dialog::ClientSubscription(d) => &d.inner.from,
            Dialog::ServerPublication(d) => &d.inner.from,
            Dialog::ClientPublication(d) => &d.inner.from,
        }
    }

    pub fn to(&self) -> crate::sip::typed::To {
        match self {
            Dialog::Invite(d) => d.inner.to(),
            Dialog::ServerSubscription(d) => d.inner.to(),
            Dialog::ClientSubscription(d) => d.inner.to(),
            Dialog::ServerPublication(d) => d.inner.to(),
            Dialog::ClientPublication(d) => d.inner.to(),
        }
    }

    pub fn from_inner(role: TransactionRole, inner: DialogInnerRef) -> Self {
        let _ = role;
        Dialog::Invite(InviteDialog::from_inner(inner))
    }
    pub fn remote_contact(&self) -> Option<crate::sip::Uri> {
        match self {
            Dialog::Invite(d) => d.inner.remote_contact.lock().as_ref().and_then(|c| {
                crate::sip::typed::Contact::parse(c.value())
                    .ok()
                    .map(|c| c.uri)
            }),
            Dialog::ServerSubscription(d) => d.inner.remote_contact.lock().as_ref().and_then(|c| {
                crate::sip::typed::Contact::parse(c.value())
                    .ok()
                    .map(|c| c.uri)
            }),
            Dialog::ClientSubscription(d) => d.inner.remote_contact.lock().as_ref().and_then(|c| {
                crate::sip::typed::Contact::parse(c.value())
                    .ok()
                    .map(|c| c.uri)
            }),
            Dialog::ServerPublication(d) => d.inner.remote_contact.lock().as_ref().and_then(|c| {
                crate::sip::typed::Contact::parse(c.value())
                    .ok()
                    .map(|c| c.uri)
            }),
            Dialog::ClientPublication(d) => d.inner.remote_contact.lock().as_ref().and_then(|c| {
                crate::sip::typed::Contact::parse(c.value())
                    .ok()
                    .map(|c| c.uri)
            }),
        }
    }

    pub async fn handle(&mut self, tx: &mut Transaction) -> Result<()> {
        match self {
            Dialog::Invite(d) => d.handle(tx).await,
            Dialog::ServerSubscription(d) => d.handle(tx).await,
            Dialog::ClientSubscription(d) => d.handle(tx).await,
            Dialog::ServerPublication(d) => d.handle(tx).await,
            Dialog::ClientPublication(d) => d.handle(tx).await,
        }
    }
    pub fn on_remove(&self) {
        match self {
            Dialog::Invite(d) => {
                d.inner.cancel_token.cancel();
            }
            Dialog::ServerSubscription(d) => {
                d.inner.cancel_token.cancel();
            }
            Dialog::ClientSubscription(d) => {
                d.inner.cancel_token.cancel();
            }
            Dialog::ServerPublication(d) => {
                d.inner.cancel_token.cancel();
            }
            Dialog::ClientPublication(d) => {
                d.inner.cancel_token.cancel();
            }
        }
    }

    pub async fn hangup(&self) -> Result<()> {
        self.hangup_with_headers(None).await
    }

    pub async fn hangup_with_headers(
        &self,
        headers: Option<Vec<crate::sip::Header>>,
    ) -> Result<()> {
        match self {
            Dialog::Invite(d) => d.hangup_with_headers(headers).await,
            Dialog::ServerSubscription(d) => d.unsubscribe_with_headers(headers).await,
            Dialog::ClientSubscription(d) => d.unsubscribe_with_headers(headers).await,
            Dialog::ServerPublication(d) => d.close_with_headers(headers).await,
            Dialog::ClientPublication(d) => d.close_with_headers(headers).await,
        }
    }

    pub fn can_cancel(&self) -> bool {
        match self {
            Dialog::Invite(d) => d.inner.can_cancel(),
            Dialog::ServerSubscription(d) => d.inner.can_cancel(),
            Dialog::ClientSubscription(d) => d.inner.can_cancel(),
            Dialog::ServerPublication(d) => d.inner.can_cancel(),
            Dialog::ClientPublication(d) => d.inner.can_cancel(),
        }
    }

    /// Expose a safe hook to refresh the remote target URI/Contact after
    /// receiving responses such as 200 OK.
    pub fn set_remote_target(
        &self,
        uri: crate::sip::Uri,
        contact: Option<crate::sip::headers::untyped::Contact>,
    ) {
        match self {
            Dialog::Invite(d) => d.inner.set_remote_target(uri, contact),
            Dialog::ServerSubscription(d) => d.inner.set_remote_target(uri, contact),
            Dialog::ClientSubscription(d) => d.inner.set_remote_target(uri, contact),
            Dialog::ServerPublication(d) => d.inner.set_remote_target(uri, contact),
            Dialog::ClientPublication(d) => d.inner.set_remote_target(uri, contact),
        }
    }

    pub async fn request(
        &self,
        method: crate::sip::Method,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<crate::sip::Response>> {
        match self {
            Dialog::Invite(d) => d.request(method, headers, body).await,
            Dialog::ServerSubscription(d) => d.request(method, headers, body).await,
            Dialog::ClientSubscription(d) => d.request(method, headers, body).await,
            Dialog::ServerPublication(d) => d.request(method, headers, body).await,
            Dialog::ClientPublication(d) => d.request(method, headers, body).await,
        }
    }

    pub async fn refer(
        &self,
        refer_to: impl Into<crate::sip::ReferTo>,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<crate::sip::Response>> {
        match self {
            Dialog::Invite(d) => d.refer(refer_to, headers, body).await,
            Dialog::ServerSubscription(d) => d.refer(refer_to, headers, body).await,
            Dialog::ClientSubscription(d) => d.refer(refer_to, headers, body).await,
            Dialog::ServerPublication(d) => d.refer(refer_to, headers, body).await,
            Dialog::ClientPublication(d) => d.refer(refer_to, headers, body).await,
        }
    }

    pub async fn message(
        &self,
        headers: Option<Vec<crate::sip::Header>>,
        body: Option<Vec<u8>>,
    ) -> Result<Option<crate::sip::Response>> {
        match self {
            Dialog::Invite(d) => d.message(headers, body).await,
            Dialog::ServerSubscription(d) => d.message(headers, body).await,
            Dialog::ClientSubscription(d) => d.message(headers, body).await,
            Dialog::ServerPublication(d) => d.message(headers, body).await,
            Dialog::ClientPublication(d) => d.message(headers, body).await,
        }
    }
}

pub(super) fn is_system_header(h: &crate::sip::Header) -> bool {
    use crate::sip::Header::*;
    matches!(
        h,
        Via(_)
            | CallId(_)
            | From(_)
            | To(_)
            | CSeq(_)
            | MaxForwards(_)
            | ContentLength(_)
            | Route(_)
    )
}

/// Generate a Session-ID UUID in the RFC 7989 wire format: 32 lowercase hex
/// chars (no dashes), derived from a version-4 UUID.
pub(crate) fn make_dialog_session_uuid() -> String {
    make_uuid_v4().replace('-', "")
}

/// Build a `Session-ID: <local>[;remote=<remote|nil>]` header.
/// Per RFC 7989 §5 the remote parameter MUST be present (nil UUID when the
/// peer's UUID is unknown), except when interworking with RFC 7329 peers.
pub(crate) fn build_session_id_header(local: &str, remote: Option<&str>) -> Option<Header> {
    let header = match remote {
        Some(remote) => crate::sip::headers::SessionId::from_pair(local, remote),
        None => crate::sip::headers::SessionId::from_local(local),
    }
    .ok()?;
    Some(Header::SessionId(header))
}

/// Build the headers and `message/sipfrag` body for a REFER progress NOTIFY
/// (RFC 3515 §2.4.4–§2.4.7).
pub(super) fn build_refer_notify(
    refer_cseq: Option<u32>,
    status: StatusCode,
    sub_state: crate::sip::SubscriptionState,
) -> (Vec<Header>, Vec<u8>) {
    let event = match refer_cseq {
        Some(id) => format!("refer;id={id}"),
        None => "refer".to_string(),
    };
    let headers = vec![
        Header::Event(event.into()),
        Header::SubscriptionState(sub_state),
        Header::ContentType("message/sipfrag".into()),
    ];
    let body = format!("SIP/2.0 {status}\r\n").into_bytes();
    (headers, body)
}
