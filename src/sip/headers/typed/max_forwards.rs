use crate::prelude::*;
use crate::sip::{Error, Header};

/// The remaining number of forwards, 0 to 255 (RFC 3261 §20.22).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct MaxForwards {
    pub hops: u8,
}

impl MaxForwards {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let hops: u8 = s
            .trim()
            .parse()
            .map_err(|_| Error::ParseError("Max-Forwards: invalid value".into()))?;
        Ok(MaxForwards { hops })
    }
}

impl core::fmt::Display for MaxForwards {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.hops)
    }
}

impl core::convert::From<u8> for MaxForwards {
    fn from(hops: u8) -> Self {
        MaxForwards { hops }
    }
}

impl core::convert::From<MaxForwards> for String {
    fn from(m: MaxForwards) -> String {
        m.to_string()
    }
}

impl core::convert::From<MaxForwards> for Header {
    fn from(m: MaxForwards) -> Header {
        Header::MaxForwards(crate::sip::headers::untyped::MaxForwards::new(
            m.to_string(),
        ))
    }
}

impl<'a> super::TypedHeader<'a> for MaxForwards {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_the_remaining_forwards() {
        assert_eq!(MaxForwards::parse("70").unwrap(), MaxForwards { hops: 70 });
        assert_eq!(MaxForwards::parse(" 0 ").unwrap(), MaxForwards { hops: 0 });
        assert_eq!(
            MaxForwards::parse("255").unwrap(),
            MaxForwards { hops: 255 }
        );
    }

    #[test]
    fn parse_rejects_a_value_outside_the_range() {
        for value in ["", "abc", "-1", "256", "70;x=1"] {
            assert!(MaxForwards::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::MaxForwards::new("69");
        let typed = untyped.typed().unwrap();
        assert_eq!(typed, MaxForwards::from(69));
        assert_eq!(
            Header::from(typed).to_string(),
            "Max-Forwards: 69".to_string()
        );
    }
}
