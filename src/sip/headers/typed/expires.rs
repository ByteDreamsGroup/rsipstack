use crate::prelude::*;
use crate::sip::{Error, Header};

/// The delta-seconds value (RFC 3261 §20.19).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Expires {
    pub seconds: u32,
}

impl Expires {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let seconds: u32 = s
            .trim()
            .parse()
            .map_err(|_| Error::ParseError("Expires: invalid value".into()))?;
        Ok(Expires { seconds })
    }
}

impl core::fmt::Display for Expires {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.seconds)
    }
}

impl core::convert::From<u32> for Expires {
    fn from(seconds: u32) -> Self {
        Expires { seconds }
    }
}

impl core::convert::From<Expires> for String {
    fn from(e: Expires) -> String {
        e.to_string()
    }
}

impl core::convert::From<Expires> for Header {
    fn from(e: Expires) -> Header {
        Header::Expires(crate::sip::headers::untyped::Expires::new(e.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for Expires {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_delta_seconds() {
        assert_eq!(Expires::parse("7200").unwrap(), Expires { seconds: 7200 });
        assert_eq!(Expires::parse(" 0 ").unwrap(), Expires { seconds: 0 });
        assert_eq!(
            Expires::parse("4294967295").unwrap(),
            Expires { seconds: u32::MAX }
        );
    }

    #[test]
    fn parse_rejects_a_value_outside_delta_seconds() {
        for value in ["", "abc", "-1", "4294967296", "60;x=1"] {
            assert!(Expires::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::Expires::new("3600");
        let typed = untyped.typed().unwrap();
        assert_eq!(typed, Expires::from(3600));
        assert_eq!(Header::from(typed).to_string(), "Expires: 3600".to_string());
    }
}
