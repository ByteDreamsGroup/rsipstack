use crate::prelude::*;
use crate::sip::{prelude::HeadersExt, typed::Replaces, Request, Response};
use crate::{
    transaction::{key::TransactionRole, transaction::Transaction},
    Error, Result,
};

pub mod authenticate;
pub mod client_dialog;
pub mod dialog;
pub mod dialog_layer;
mod identity;
pub mod invitation;
pub mod invite_dialog;
pub mod lifecycle;
pub mod publication;
pub mod registration;
pub mod reinvite;
pub mod server_dialog;
pub mod subscription;

#[cfg(test)]
mod tests;

/// SIP Dialog Identifier
///
/// `DialogId` uniquely identifies a SIP dialog. According to RFC 3261, a dialog is
/// identified by the Call-ID, local tag, and remote tag.
///
/// # Fields
///
/// * `call_id` - The Call-ID header field value from SIP messages, identifying a call session
/// * `local_tag` - The local tag for this endpoint (From tag for client role, To tag for server role)
/// * `remote_tag` - The remote tag for the peer (To tag for client role, From tag for server role)
///
/// # Examples
///
/// ```rust
/// use rsipstack::dialog::DialogId;
///
/// let dialog_id = DialogId {
///     call_id: "1234567890@example.com".to_string(),
///     local_tag: "alice-tag-123".to_string(),
///     remote_tag: "bob-tag-456".to_string(),
/// };
///
/// println!("Dialog ID: {}", dialog_id);
/// ```
///
/// # Notes
///
/// - An empty `remote_tag` means an unknown tag or a peer without a tag (RFC 3261 §12).
/// - Used for managing and routing SIP messages at the dialog layer
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct DialogId {
    pub call_id: String,
    pub local_tag: String,
    pub remote_tag: String,
}

fn header_tag(message: &impl HeadersExt, from: bool) -> Result<Option<String>> {
    use crate::sip::{prelude::ToTypedHeader, Header, Param};
    let name = if from { "From" } else { "To" };
    let mut headers = message.headers().iter().filter_map(|h| match (from, h) {
        (true, Header::From(h)) => Some(h.typed().map(|h| h.params)),
        (false, Header::To(h)) => Some(h.typed().map(|h| h.params)),
        _ => None,
    });
    let params = headers
        .next()
        .ok_or_else(|| Error::Error(format!("missing {name} header")))?
        .map_err(|_| Error::Error(format!("invalid {name} header")))?;
    if headers.next().is_some() {
        return Err(Error::Error(format!("repeated {name} header")));
    }
    let mut tag = None;
    for param in params {
        match param {
            Param::Tag(t) => {
                t.check()
                    .map_err(|_| Error::Error(format!("invalid {name} tag")))?;
                if tag.replace(t.to_string()).is_some() {
                    return Err(Error::Error(format!("repeated {name} tag")));
                }
            }
            Param::Other(key, None) if key.eq_ignore_ascii_case("tag") => {
                return Err(Error::Error(format!("bare {name} tag")))
            }
            _ => {}
        }
    }
    Ok(tag)
}

fn from_tag(message: &impl HeadersExt) -> Result<Option<String>> {
    header_tag(message, true)
}
pub(crate) fn to_tag(message: &impl HeadersExt) -> Result<Option<String>> {
    header_tag(message, false)
}

impl DialogId {
    fn from_message(
        message: &impl HeadersExt,
        role: TransactionRole,
        response: bool,
    ) -> Result<Self> {
        let call_id = message.call_id_header()?.value().to_string();
        let from = from_tag(message)?;
        let to = to_tag(message)?;
        let (local, remote) = match role {
            TransactionRole::Client => (from, to),
            TransactionRole::Server => (to, from),
        };
        if local.is_none() && (response || role == TransactionRole::Client) {
            return Err(Error::Error("local tag not found".into()));
        }
        Ok(Self {
            call_id,
            local_tag: local.unwrap_or_default(),
            remote_tag: remote.unwrap_or_default(),
        })
    }

    pub(crate) fn matches_response(&self, response: &Response) -> bool {
        Self::try_from((response, TransactionRole::Client)).is_ok_and(|id| {
            self.call_id == id.call_id
                && self.local_tag == id.local_tag
                && (self.remote_tag.is_empty() || self.remote_tag == id.remote_tag)
        })
    }
}

impl TryFrom<(&Request, TransactionRole)> for DialogId {
    type Error = crate::Error;
    fn try_from((request, role): (&Request, TransactionRole)) -> Result<Self> {
        Self::from_message(request, role, false)
    }
}

impl TryFrom<(&Response, TransactionRole)> for DialogId {
    type Error = crate::Error;
    fn try_from((response, role): (&Response, TransactionRole)) -> Result<Self> {
        Self::from_message(response, role, true)
    }
}

impl TryFrom<&Transaction> for DialogId {
    type Error = crate::Error;

    fn try_from(value: &Transaction) -> core::result::Result<Self, Self::Error> {
        DialogId::try_from((&value.original, value.role()))
    }
}

/// Read the tags of a `Replaces` header literally. For a received header,
/// use [`dialog_layer::DialogLayer::match_replaces`] to handle a from-tag of 0.
///
/// Per RFC 3891 §3, the receiving UAS compares `to-tag` against its local tag
/// and `from-tag` against its remote tag.
impl From<&Replaces> for DialogId {
    fn from(replaces: &Replaces) -> Self {
        DialogId {
            call_id: replaces.call_id.clone(),
            local_tag: replaces.to_tag.value().to_string(),
            remote_tag: replaces.from_tag.value().to_string(),
        }
    }
}

impl core::fmt::Display for DialogId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}-{}-{}", self.call_id, self.local_tag, self.remote_tag)
    }
}
