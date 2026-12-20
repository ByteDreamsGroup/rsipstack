use super::parse_helpers::{is_token, split_comma_entries};
use crate::prelude::*;
use crate::sip::{parse_params, Error, Header, Param};

/// An event package followed by zero or more templates (RFC 6665 §8.4).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct EventType {
    pub package: String,
    pub templates: Vec<String>,
}

impl EventType {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let mut parts = s.trim().split('.');
        let package = parts.next().unwrap_or_default();
        if !is_token(package) || !parts.clone().all(is_token) {
            return Err(Error::ParseError(format!("invalid event type: {s}")));
        }
        Ok(EventType {
            package: package.to_string(),
            templates: parts.map(str::to_string).collect(),
        })
    }
}

impl core::fmt::Display for EventType {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.package)?;
        for template in &self.templates {
            write!(f, ".{}", template)?;
        }
        Ok(())
    }
}

/// Typed `Event` header (RFC 6665 §8.2.1).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Event {
    pub event_type: EventType,
    pub id: Option<String>,
    pub params: Vec<Param>,
}

impl Event {
    /// Parse an `Event` header value. RFC 6665 §8.2.1 allows exactly one
    /// event type, so a comma-joined list is an error.
    pub fn parse(s: &str) -> Result<Self, Error> {
        if split_comma_entries(s).len() != 1 {
            return Err(Error::ParseError(format!(
                "Event must be a single value: {s}"
            )));
        }
        let (event_type, params) = match s.split_once(';') {
            Some((event_type, params)) => {
                if params.trim().is_empty() {
                    return Err(Error::ParseError(format!("Event empty parameter: {s}")));
                }
                (event_type, parse_params(params)?)
            }
            None => (s, vec![]),
        };
        let mut event = Event {
            event_type: EventType::parse(event_type)?,
            id: None,
            params: Vec::new(),
        };
        for p in params {
            match p {
                Param::Other(name, value) if name.value().eq_ignore_ascii_case("id") => {
                    let id = value
                        .filter(|v| is_token(v.value()))
                        .ok_or_else(|| Error::ParseError("Event: invalid id".into()))?;
                    if event.id.is_some() {
                        return Err(Error::ParseError("Event: repeated id".into()));
                    }
                    event.id = Some(id.into());
                }
                other => event.params.push(other),
            }
        }
        Ok(event)
    }

    /// Match a NOTIFY to a SUBSCRIBE by event type and id, byte for byte
    /// (RFC 6665 §8.2.1). Other parameters do not take part in the match.
    pub fn matches_subscription(&self, other: &Self) -> bool {
        self.event_type == other.event_type && self.id == other.id
    }
}

impl core::fmt::Display for Event {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.event_type)?;
        if let Some(id) = &self.id {
            write!(f, ";id={}", id)?;
        }
        for p in &self.params {
            write!(f, "{}", p)?;
        }
        Ok(())
    }
}

impl core::convert::From<Event> for String {
    fn from(e: Event) -> String {
        e.to_string()
    }
}

impl core::convert::From<Event> for Header {
    fn from(e: Event) -> Header {
        Header::Event(crate::sip::headers::untyped::Event::new(e.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for Event {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::make_header;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_the_package_and_templates() {
        let event = Event::parse(" Presence.Winfo.foo ").unwrap();
        assert_eq!(event.event_type.package, "Presence");
        assert_eq!(event.event_type.templates, vec!["Winfo", "foo"]);
        assert_eq!(event.id, None);
        assert!(event.params.is_empty());
        assert_eq!(event.to_string(), "Presence.Winfo.foo");
        assert_ne!(
            event.event_type,
            EventType::parse("presence.winfo.FOO").unwrap()
        );
        assert_eq!(Event::parse(&event.to_string()).unwrap(), event);
    }

    #[test]
    fn parse_reads_id_and_preserves_other_params() {
        let event = Event::parse(r#"dialog ;x-flag ;ID = Ab.1;x-note="a; b, c""#).unwrap();
        assert_eq!(event.id.as_deref(), Some("Ab.1"));
        assert_eq!(event.params.len(), 2);
        assert_eq!(
            event.to_string(),
            r#"dialog;id=Ab.1;x-flag;x-note="a; b, c""#
        );
        assert_eq!(Event::parse(&event.to_string()).unwrap(), event);
    }

    #[test]
    fn matches_subscription_compares_the_event_type_and_id_byte_for_byte() {
        let event = Event::parse("foo;id=1234").unwrap();
        assert!(event.matches_subscription(&Event::parse("foo;param=abcd;id=1234").unwrap()));
        assert!(!event.matches_subscription(&Event::parse("foo").unwrap()));
        assert!(!event.matches_subscription(&Event::parse("Foo;id=1234").unwrap()));
        let event = Event::parse("foo.bar;id=Ab").unwrap();
        assert!(!event.matches_subscription(&Event::parse("foo.bar;id=ab").unwrap()));
        assert!(!event.matches_subscription(&Event::parse("foo.Bar;id=Ab").unwrap()));
        let event = Event::parse("foo").unwrap();
        assert!(event.matches_subscription(&Event::parse("foo;param=abcd").unwrap()));
    }

    #[test]
    fn parse_rejects_an_invalid_event_type_or_id() {
        for value in [
            "",
            ";id=1",
            ".foo",
            "foo.",
            "foo..bar",
            "foo,bar",
            "foo;",
            "foo;x=1, bar",
            "foo;x=1,bar;id=2",
            "foo;id",
            "foo;id=",
            "foo;id=a;ID=b",
            r#"foo;id="a""#,
        ] {
            assert!(Event::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::Event::new("message-summary");
        assert_eq!(
            make_header("o", "message-summary".into()),
            Header::Event(untyped.clone())
        );
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.event_type.package, "message-summary");
        assert_eq!(Header::from(typed.clone()), Header::Event(untyped.clone()));
        assert_eq!(crate::sip::Event::from(typed), untyped);
    }
}
