//! Successful INVITE ACKs are distinct for every fork and INVITE CSeq.
use super::key::TransactionRole;
use crate::prelude::*;
use crate::{
    dialog::DialogId,
    sip::{HeadersExt, Request, Response},
    transport::SipAddr,
};
use alloc::collections::BTreeMap;

pub(crate) type AckKey = (DialogId, u32, Option<(String, Vec<String>)>);
pub(crate) type AckCache = BTreeMap<AckKey, CachedAck>;
#[derive(Clone)]
pub(crate) struct CachedAck {
    pub(crate) request: Request,
    pub(crate) destination: Option<SipAddr>,
}
pub(crate) fn response_key(response: &Response) -> crate::Result<AckKey> {
    let id = DialogId::try_from((response, TransactionRole::Client))?;
    let target = if id.remote_tag.is_empty() {
        Some((
            response.contact_header()?.value().to_string(),
            response
                .record_route_headers()
                .into_iter()
                .map(|r| r.value().to_string())
                .collect(),
        ))
    } else {
        None
    };
    Ok((id, response.cseq_header()?.seq()?, target))
}
