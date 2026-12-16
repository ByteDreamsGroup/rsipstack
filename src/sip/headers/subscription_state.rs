/// Termination reason code for a `Subscription-State: terminated` header
/// (RFC 6665 §4.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SubscriptionTerminationReason {
    Deactivated,
    Probation,
    Rejected,
    Timeout,
    GiveUp,
    NoResource,
    Invariant,
}

impl SubscriptionTerminationReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Deactivated => "deactivated",
            Self::Probation => "probation",
            Self::Rejected => "rejected",
            Self::Timeout => "timeout",
            Self::GiveUp => "giveup",
            Self::NoResource => "noresource",
            Self::Invariant => "invariant",
        }
    }
}

impl core::fmt::Display for SubscriptionTerminationReason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Subscription state written into the `Subscription-State` header of an
/// outgoing REFER NOTIFY (RFC 3515 §2.4.7, RFC 6665 §4.1.3 & §4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReferSubscriptionState {
    /// Subscription is active with the remaining lifetime in seconds (`expires`).
    Active { expires: u32 },
    /// Subscription has ended with the given RFC 6665 §4.1.3 reason code.
    Terminated(SubscriptionTerminationReason),
}

impl core::fmt::Display for ReferSubscriptionState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Active { expires } => write!(f, "active;expires={expires}"),
            Self::Terminated(reason) => write!(f, "terminated;reason={reason}"),
        }
    }
}
