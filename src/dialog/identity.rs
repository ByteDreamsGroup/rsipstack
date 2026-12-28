use super::{dialog::RemoteReliableState, DialogId};
use crate::prelude::*;
use crate::sip::{headers::untyped::Contact, Route, Uri};
use alloc::collections::BTreeMap;
use core::{fmt, ops::Deref};

/// Who a dialog is with (RFC 3261 §12). Only wire events change its identity.
pub(super) struct DialogIdentity {
    id: DialogId,
    peer: Peer,
    // The untouched record a new phone starts from.
    pub(super) first: Option<Box<EarlyDialog>>,
}

enum Peer {
    // An empty remote tag means the peer is not known yet.
    Awaited {
        others: BTreeMap<String, EarlyDialog>,
    },
    // An empty remote tag means no final tag. The peer may still use its provisional tag.
    Settled {
        early: Option<String>,
    },
}

#[derive(Clone, Default)]
pub(super) struct EarlyDialog {
    pub(super) remote_seq: u32,
    pub(super) remote_target_cseq: Option<u32>,
    pub(super) target: (Uri, Option<Contact>),
    pub(super) routes: Vec<Route>,
    pub(super) reliable: Option<RemoteReliableState>,
    pub(super) peer_uuid: Option<String>,
}

impl Deref for DialogIdentity {
    type Target = DialogId;
    fn deref(&self) -> &DialogId {
        &self.id
    }
}

impl fmt::Display for DialogIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.id.fmt(f)
    }
}

impl DialogIdentity {
    pub(super) fn awaiting(id: DialogId, first: Option<Box<EarlyDialog>>) -> Self {
        Self {
            id,
            first,
            peer: Peer::Awaited {
                others: BTreeMap::new(),
            },
        }
    }

    pub(super) fn settled(id: DialogId) -> Self {
        Self {
            id,
            first: None,
            peer: Peer::Settled { early: None },
        }
    }

    pub(super) fn is_awaited(&self) -> bool {
        matches!(self.peer, Peer::Awaited { .. })
    }

    pub(super) fn other(&self, tag: &str) -> Option<&EarlyDialog> {
        match &self.peer {
            Peer::Awaited { others } => others.get(tag),
            Peer::Settled { .. } => None,
        }
    }

    pub(super) fn other_mut(&mut self, req: &DialogId) -> Option<&mut EarlyDialog> {
        if req.local_tag != self.id.local_tag || req.call_id != self.id.call_id {
            return None;
        }
        match &mut self.peer {
            Peer::Awaited { others } => others.get_mut(&req.remote_tag),
            Peer::Settled { .. } => None,
        }
    }

    // Only an outgoing INVITE forks. Other usages learn the target before
    // adopting their first tag, so keep it along with the routes and UUID.
    fn fresh(first: Option<&EarlyDialog>, current: &EarlyDialog) -> EarlyDialog {
        first.cloned().unwrap_or_else(|| EarlyDialog {
            target: current.target.clone(),
            routes: current.routes.clone(),
            peer_uuid: current.peer_uuid.clone(),
            ..Default::default()
        })
    }

    // The flag distinguishes a new peer from a returning one.
    pub(super) fn hear(&mut self, tag: &str, current: EarlyDialog) -> (EarlyDialog, bool) {
        let Peer::Awaited { others } = &mut self.peer else {
            return (current, false);
        };
        if tag == self.id.remote_tag {
            return (current, false);
        }
        let old = core::mem::replace(&mut self.id.remote_tag, tag.to_string());
        let next = match others.remove(tag) {
            Some(previous) => (previous, false),
            None => (Self::fresh(self.first.as_deref(), &current), true),
        };
        if !old.is_empty() {
            others.insert(old, current);
        }
        next
    }

    pub(super) fn restart(&mut self, current: EarlyDialog) -> (EarlyDialog, bool) {
        if !self.is_awaited() {
            return (current, false);
        }
        self.id.remote_tag.clear();
        self.peer = Peer::Awaited {
            others: BTreeMap::new(),
        };
        (Self::fresh(self.first.as_deref(), &current), true)
    }

    pub(super) fn settle(&mut self, tag: &str, current: EarlyDialog) -> (EarlyDialog, bool) {
        let early =
            (tag.is_empty() && !self.id.remote_tag.is_empty()).then(|| self.id.remote_tag.clone());
        let answer = self.hear(tag, current);
        self.peer = Peer::Settled { early };
        self.first = None;
        answer
    }

    pub(super) fn fork_answered(&mut self, tag: &str) {
        if let Peer::Settled { early } = &mut self.peer {
            if early.as_deref() == Some(tag) {
                *early = None;
            }
        }
    }

    pub(super) fn owns(&self, request: &DialogId) -> bool {
        let tag = request.remote_tag.as_str();
        !request.local_tag.is_empty()
            && request.local_tag == self.id.local_tag
            && request.call_id == self.id.call_id
            && match &self.peer {
                Peer::Awaited { .. } => !tag.is_empty() && tag == self.id.remote_tag,
                Peer::Settled { early } => {
                    tag == self.id.remote_tag || early.as_deref() == Some(tag)
                }
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_orders() {
        let request = |tag: &str| DialogId {
            call_id: "call".into(),
            local_tag: "ours".into(),
            remote_tag: tag.into(),
        };
        for (events, accepted) in [
            ("", vec![]),
            ("t", vec!["t"]),
            ("t restart", vec![]),
            ("t =u", vec!["u"]),
            ("t restart =", vec![""]),
            ("t u =t", vec!["t"]),
            ("=u", vec!["u"]),
            ("t =", vec!["", "t"]),
            ("t = +t", vec![""]),
            ("0 =", vec!["", "0"]),
            ("t -", vec![]),
            ("=", vec![""]),
            ("= u restart", vec![""]),
            ("restored", vec![""]),
            ("server", vec!["t"]),
        ] {
            let mut id = DialogIdentity::awaiting(request(""), None);
            let mut seq = EarlyDialog::default();
            for event in events.split_whitespace() {
                match event {
                    "restart" => seq = id.restart(seq).0,
                    "restored" => id = DialogIdentity::settled(request("")),
                    "server" => id = DialogIdentity::settled(request("t")),
                    "-" => seq = id.hear("", seq).0,
                    _ if event.starts_with('=') => seq = id.settle(&event[1..], seq).0,
                    _ if event.starts_with('+') => id.fork_answered(&event[1..]),
                    _ => seq = id.hear(event, seq).0,
                }
            }
            for tag in ["", "t", "u", "0"] {
                let mut req = request(tag);
                assert_eq!(id.owns(&req), accepted.contains(&tag), "{events} / {tag}");
                for local in ["", "foreign"] {
                    req.local_tag = local.into();
                    assert!(!id.owns(&req));
                }
            }
        }
    }
}
