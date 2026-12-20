use super::EventType;
use crate::prelude::*;
use crate::sip::{Error, Header};

/// The event types in an `Allow-Events` header (RFC 6665 §8.2.2).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct AllowEvents {
    pub event_types: Vec<EventType>,
}

impl AllowEvents {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let event_types = s
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(EventType::parse)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(AllowEvents { event_types })
    }
}

impl core::fmt::Display for AllowEvents {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let s: Vec<String> = self.event_types.iter().map(|e| e.to_string()).collect();
        write!(f, "{}", s.join(", "))
    }
}

impl core::convert::From<Vec<EventType>> for AllowEvents {
    fn from(event_types: Vec<EventType>) -> Self {
        AllowEvents { event_types }
    }
}

impl core::convert::From<AllowEvents> for String {
    fn from(a: AllowEvents) -> String {
        a.to_string()
    }
}

impl core::convert::From<AllowEvents> for Header {
    fn from(a: AllowEvents) -> Header {
        Header::AllowEvents(crate::sip::headers::untyped::AllowEvents::new(
            a.to_string(),
        ))
    }
}

impl<'a> super::TypedHeader<'a> for AllowEvents {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::make_header;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_a_list_of_event_types() {
        let allow = AllowEvents::parse(" presence.winfo , message-summary ").unwrap();
        assert_eq!(
            allow,
            AllowEvents::from(vec![
                EventType::parse("presence.winfo").unwrap(),
                EventType::parse("message-summary").unwrap(),
            ])
        );
        assert_eq!(allow.to_string(), "presence.winfo, message-summary");
        assert_eq!(AllowEvents::parse(&allow.to_string()).unwrap(), allow);
    }

    #[test]
    fn parse_rejects_an_invalid_event_type() {
        for value in ["presence.", ".winfo", "presence, dia log"] {
            assert!(AllowEvents::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::AllowEvents::new("presence, dialog");
        let typed = untyped.typed().unwrap();
        let header = Header::from(typed.clone());
        assert_eq!(crate::sip::AllowEvents::from(typed), untyped);
        assert_eq!(header, Header::AllowEvents(untyped));
        assert_eq!(header.name(), "Allow-Events");
        assert_eq!(header.value(), "presence, dialog");
        assert_eq!(header.to_string(), "Allow-Events: presence, dialog");
        for name in ["Allow-Events", "u", "U"] {
            assert_eq!(make_header(name, "presence, dialog".into()), header);
        }
    }
}
