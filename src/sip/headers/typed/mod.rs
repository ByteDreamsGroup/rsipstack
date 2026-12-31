use crate::prelude::*;
use crate::sip::{Error, Header};

pub(crate) mod parse_helpers;
pub mod tokenizers;

pub trait TypedHeader<'a>:
    core::fmt::Debug
    + core::fmt::Display
    + core::cmp::PartialEq
    + core::cmp::Eq
    + core::clone::Clone
    + Into<String>
    + Into<Header>
{
}

pub trait Tokenize<'a> {
    fn tokenize(part: &'a str) -> Result<Self, Error>
    where
        Self: Sized;
}

pub use allow::Allow;
pub use allow_events::AllowEvents;
pub use authorization::Authorization;
pub use contact::Contact;
pub use cseq::CSeq;
pub use diversion::{Diversion, DiversionEntry, DiversionReason};
pub use event::{Event, EventType};
pub use expires::Expires;
pub use from::From;
pub use history_info::{HistoryInfo, HistoryInfoEntry};
pub use identity::Identity;
pub use in_reply_to::InReplyTo;
pub use max_forwards::MaxForwards;
pub use min_se::MinSE;
pub use p_asserted_identity::{PAssertedIdentity, PAssertedIdentityEntry};
pub use proxy_authenticate::ProxyAuthenticate;
pub use proxy_authorization::ProxyAuthorization;
pub use reason::{Reason, ReasonProtocol};
pub use record_route::RecordRoute;
pub use refer_to::ReferTo;
pub use replaces::Replaces;
pub use require::Require;
pub use route::Route;
pub use service_route::ServiceRoute;
pub use session_expires::{Refresher, SessionExpires};
pub use to::To;
pub use unsupported::Unsupported;
pub use via::Via;
pub use warning::Warning;
pub use www_authenticate::WwwAuthenticate;

pub mod allow;
pub mod allow_events;
pub mod authorization;
pub mod contact;
pub mod cseq;
pub mod diversion;
pub mod event;
pub mod expires;
pub mod from;
pub mod history_info;
pub mod identity;
pub mod in_reply_to;
pub mod max_forwards;
pub mod min_se;
pub mod p_asserted_identity;
pub mod proxy_authenticate;
pub mod proxy_authorization;
pub mod reason;
pub mod record_route;
pub mod refer_to;
pub mod replaces;
pub mod require;
pub mod route;
pub mod service_route;
pub mod session_expires;
pub mod to;
pub mod unsupported;
pub mod via;
pub mod warning;
pub mod www_authenticate;
