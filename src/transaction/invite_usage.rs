//! Per-dialog INVITE admission (RFC 3261 §14). Reservations belong to actual
//! transactions, so dropping a future that borrows one cannot unlock it.
use super::{key::TransactionRole, TransactionState};
use crate::platform::{sync::Mutex, Instant};
use crate::prelude::*;

#[derive(Default)]
pub(crate) struct InviteUsage {
    client_pending: bool,
    /// When each INVITE of the peer lapses that has arrived and that no task
    /// serves yet, including one that will be refused.
    server_arrived: Vec<Instant>,
    server_pending: bool,
    first_answer: FirstAnswer,
    server_waiting_ack: usize,
}

/// Our final response to the first INVITE of the peer that we answered. In a
/// server dialog that is the initial INVITE, whose ACK can confirm the dialog
/// before its transaction takes it. `server_waiting_ack` counts later ones.
#[derive(Default, PartialEq)]
enum FirstAnswer {
    #[default]
    Unsent,
    WaitingAck,
    Acknowledged,
}

impl InviteUsage {
    /// The ACK for the initial INVITE has confirmed the dialog, so that INVITE
    /// no longer prevents one of ours.
    pub(crate) fn acknowledge_initial(&mut self) {
        self.first_answer = FirstAnswer::Acknowledged;
    }

    /// Whether an INVITE transaction in `role` may start now. The error is the
    /// role of the transaction in progress that prevents it.
    pub(crate) fn admit(&self, role: TransactionRole) -> core::result::Result<(), TransactionRole> {
        self.admit_beside_arrived(role)?;
        if self.has_arrived() {
            return Err(TransactionRole::Server);
        }
        Ok(())
    }

    fn admit_beside_arrived(
        &self,
        role: TransactionRole,
    ) -> core::result::Result<(), TransactionRole> {
        if self.client_pending {
            return Err(TransactionRole::Client);
        }
        let waiting_ack =
            self.server_waiting_ack != 0 || self.first_answer == FirstAnswer::WaitingAck;
        if self.server_pending || (role == TransactionRole::Client && waiting_ack) {
            return Err(TransactionRole::Server);
        }
        Ok(())
    }

    fn has_arrived(&self) -> bool {
        let now = Instant::now();
        self.server_arrived.iter().any(|lapse| now < *lapse)
    }

    fn remove_arrived(&mut self, lapse: Instant) {
        if let Some(index) = self.server_arrived.iter().position(|l| *l == lapse) {
            self.server_arrived.swap_remove(index);
        }
    }
}

enum Phase {
    ClientPending,
    ServerArrived(Instant),
    ServerPending,
    FirstWaitingAck,
    ServerWaitingAck,
}

pub(crate) struct InviteReservation {
    usage: Arc<Mutex<InviteUsage>>,
    phase: Option<Phase>,
}

impl InviteReservation {
    pub(crate) fn acquire(
        usage: &Arc<Mutex<InviteUsage>>,
        role: TransactionRole,
    ) -> core::result::Result<Self, TransactionRole> {
        let mut state = usage.lock();
        state.admit(role)?;
        let phase = match role {
            TransactionRole::Client => {
                state.client_pending = true;
                Phase::ClientPending
            }
            TransactionRole::Server => {
                state.server_pending = true;
                Phase::ServerPending
            }
        };
        Ok(Self {
            usage: usage.clone(),
            phase: Some(phase),
        })
    }

    /// Reserve for the authentication retry of our own INVITE. The retry
    /// continues that INVITE, so one of the peer that no task serves yet is
    /// glare and does not prevent it.
    pub(crate) fn resume(
        usage: &Arc<Mutex<InviteUsage>>,
    ) -> core::result::Result<Self, TransactionRole> {
        let mut state = usage.lock();
        state.admit_beside_arrived(TransactionRole::Client)?;
        state.client_pending = true;
        Ok(Self {
            usage: usage.clone(),
            phase: Some(Phase::ClientPending),
        })
    }

    /// Reserve for an INVITE of the peer in the order of arrival, and tell
    /// whether it overlaps an earlier one. It may be that no task ever serves
    /// it, so the reservation lapses unless [`Self::serve`] takes it over.
    pub(crate) fn arrive(usage: &Arc<Mutex<InviteUsage>>, lapse: Instant) -> (Self, bool) {
        let mut state = usage.lock();
        let overlaps = state.server_pending || state.has_arrived();
        state.server_arrived.push(lapse);
        let reservation = Self {
            usage: usage.clone(),
            phase: Some(Phase::ServerArrived(lapse)),
        };
        (reservation, overlaps)
    }

    /// Whether the INVITE may go on under this reservation, which then lasts
    /// until the final response. It may not once the reservation has lapsed, a
    /// refusal has released it, or an awaited final response failed to send and
    /// left `tx_state` as it was. The INVITE must then be admitted anew. The
    /// error is for glare: our own INVITE holds its reservation.
    pub(crate) fn serve(
        &mut self,
        usage: &Arc<Mutex<InviteUsage>>,
        tx_state: &TransactionState,
    ) -> core::result::Result<bool, TransactionRole> {
        if !Arc::ptr_eq(&self.usage, usage) {
            return Ok(false);
        }
        if let Some(Phase::ServerArrived(lapse)) = self.phase {
            let mut state = usage.lock();
            if state.client_pending {
                return Err(TransactionRole::Client);
            }
            if Instant::now() >= lapse {
                return Ok(false);
            }
            state.remove_arrived(lapse);
            state.server_pending = true;
            self.phase = Some(Phase::ServerPending);
        }
        // After a failed final write, only an awaited respond() leaves the
        // transaction in Trying or Proceeding. A queued final advances it.
        let unwritten = matches!(
            self.phase,
            Some(Phase::FirstWaitingAck | Phase::ServerWaitingAck)
        ) && matches!(
            tx_state,
            TransactionState::Trying | TransactionState::Proceeding
        );
        Ok(self.phase.is_some() && !unwritten)
    }

    pub(crate) fn transition(&mut self, state: &TransactionState) {
        match (&self.phase, state) {
            // Accepted is the RFC 6026 client retransmission window, after
            // the final 2xx. It must not prevent re-INVITEs for another 64*T1.
            // An INVITE that no dialog task took over ends with its answer.
            (
                Some(Phase::ClientPending | Phase::ServerArrived(_)),
                TransactionState::Completed | TransactionState::Accepted,
            )
            | (_, TransactionState::Confirmed | TransactionState::Terminated) => self.release(),
            (
                Some(Phase::ServerPending),
                TransactionState::Completed | TransactionState::Accepted,
            ) => {
                let mut usage = self.usage.lock();
                usage.server_pending = false;
                self.phase = Some(if usage.first_answer == FirstAnswer::Unsent {
                    usage.first_answer = FirstAnswer::WaitingAck;
                    Phase::FirstWaitingAck
                } else {
                    usage.server_waiting_ack += 1;
                    Phase::ServerWaitingAck
                });
            }
            _ => (),
        }
    }

    fn release(&mut self) {
        if let Some(phase) = self.phase.take() {
            let mut usage = self.usage.lock();
            match phase {
                Phase::ClientPending => usage.client_pending = false,
                Phase::ServerArrived(lapse) => usage.remove_arrived(lapse),
                Phase::ServerPending => usage.server_pending = false,
                Phase::FirstWaitingAck => usage.first_answer = FirstAnswer::Acknowledged,
                Phase::ServerWaitingAck => usage.server_waiting_ack -= 1,
            }
        }
    }
}

impl Drop for InviteReservation {
    fn drop(&mut self) {
        self.release();
    }
}
