use super::DialogId;
use crate::prelude::*;
use alloc::collections::BTreeMap;
use core::{fmt, ops::Deref};

/// Who a dialog is with (RFC 3261 §12). Only wire events change its identity.
pub(super) struct DialogIdentity {
    id: DialogId,
    peer: Peer,
}

enum Peer {
    Awaited {
        others: BTreeMap<String, RemoteSequence>,
    },
    // A peer without a final tag may still use its provisional tag.
    Settled {
        early: Option<String>,
    },
}

#[derive(Default)]
pub(super) struct RemoteSequence {
    pub(super) remote_seq: u32,
    pub(super) remote_target_cseq: Option<u32>,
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
    pub(super) fn awaiting(id: DialogId) -> Self {
        Self {
            id,
            peer: Peer::Awaited {
                others: BTreeMap::new(),
            },
        }
    }

    pub(super) fn settled(id: DialogId) -> Self {
        Self {
            id,
            peer: Peer::Settled { early: None },
        }
    }

    pub(super) fn is_awaited(&self) -> bool {
        matches!(self.peer, Peer::Awaited { .. })
    }

    pub(super) fn hear(&mut self, tag: &str, seq: RemoteSequence) -> RemoteSequence {
        let Peer::Awaited { others } = &mut self.peer else {
            return seq;
        };
        if tag == self.id.remote_tag {
            return seq;
        }
        let old = core::mem::replace(&mut self.id.remote_tag, tag.to_string());
        if !old.is_empty() {
            others.insert(old, seq);
        }
        others.remove(tag).unwrap_or_default()
    }

    pub(super) fn restart(&mut self, seq: RemoteSequence) -> RemoteSequence {
        if !self.is_awaited() {
            return seq;
        }
        self.id.remote_tag.clear();
        self.peer = Peer::Awaited {
            others: BTreeMap::new(),
        };
        RemoteSequence::default()
    }

    pub(super) fn settle(&mut self, tag: &str, seq: RemoteSequence) -> RemoteSequence {
        let early =
            (tag.is_empty() && !self.id.remote_tag.is_empty()).then(|| self.id.remote_tag.clone());
        let seq = self.hear(tag, seq);
        self.peer = Peer::Settled { early };
        seq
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
            ("t refused", vec!["t"]),
            ("= u restart", vec![""]),
            ("t ended -", vec![]),
            ("restored", vec![""]),
            ("server", vec!["t"]),
        ] {
            let mut id = DialogIdentity::awaiting(request(""));
            let mut seq = RemoteSequence::default();
            for event in events.split_whitespace() {
                match event {
                    "restart" => seq = id.restart(seq),
                    "restored" => id = DialogIdentity::settled(request("")),
                    "server" => id = DialogIdentity::settled(request("t")),
                    "refused" | "ended" => (),
                    "-" => seq = id.hear("", seq),
                    _ if event.starts_with('=') => seq = id.settle(&event[1..], seq),
                    _ if event.starts_with('+') => id.fork_answered(&event[1..]),
                    _ => seq = id.hear(event, seq),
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
