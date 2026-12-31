use super::parse_helpers::is_word;
use crate::prelude::*;
use crate::sip::{CallId, Error, Header};

/// Call identifiers in one In-Reply-To field (RFC 3261 section 20.21).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct InReplyTo {
    pub call_ids: Vec<CallId>,
}

impl InReplyTo {
    pub fn parse(value: &str) -> Result<Self, Error> {
        let call_ids = value
            .split(',')
            .map(|item| {
                let id = item.trim_matches([' ', '\t']);
                let valid = match id.split_once('@') {
                    Some((local, host)) => is_word(local) && is_word(host),
                    None => is_word(id),
                };
                if !valid {
                    return Err(Error::ParseError("invalid In-Reply-To Call-ID".into()));
                }
                Ok(CallId::from(id))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::from(call_ids))
    }
}

impl core::fmt::Display for InReplyTo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut ids = self.call_ids.iter();
        if let Some(first) = ids.next() {
            f.write_str(first.value())?;
        }
        for id in ids {
            f.write_str(", ")?;
            f.write_str(id.value())?;
        }
        Ok(())
    }
}

impl From<Vec<CallId>> for InReplyTo {
    fn from(call_ids: Vec<CallId>) -> Self {
        Self { call_ids }
    }
}

impl From<InReplyTo> for String {
    fn from(field: InReplyTo) -> Self {
        field.to_string()
    }
}

impl From<InReplyTo> for Header {
    fn from(field: InReplyTo) -> Self {
        Header::InReplyTo(field.into())
    }
}

impl<'a> super::TypedHeader<'a> for InReplyTo {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::{prelude::ToTypedHeader as _, InReplyTo as Field};

    #[test]
    fn rejects_missing_or_malformed_call_ids() {
        for value in [
            "", " ", ",a", "a,", "a, ,b", "a,,b", "bad id", "a, b\tc", "a\0b", "a\r\n", "a,\u{7f}",
            "a@@b", "@b", "a@", "a@b@c", "x;y", "a=b", "a#b", "a&b", "a@é",
        ] {
            assert!(InReplyTo::parse(value).is_err(), "{value:?}");
        }
    }

    #[test]
    fn reads_call_ids_in_order_and_preserves_case() {
        let word = r#"Ab09-.!%*_+`'~()<>:\"/[]?{}"#;
        assert_eq!(
            InReplyTo::parse(word).unwrap().call_ids,
            [CallId::from(word)]
        );
        let field = Field::new(" a@Example.org ,\tb ");
        let typed = field.typed().unwrap();
        assert_eq!(
            typed,
            InReplyTo::from(vec![CallId::from("a@Example.org"), CallId::from("b")])
        );
        assert_eq!(Header::from(typed).value(), "a@Example.org, b");
        assert_eq!(
            Field::new("single").typed().unwrap().call_ids,
            [CallId::from("single")]
        );
    }
}
