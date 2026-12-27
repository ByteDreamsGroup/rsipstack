use super::parse_helpers::parse_delta_seconds;
use crate::prelude::*;
use crate::sip::{Error, Header, Param};

/// Typed `Min-SE` header (RFC 4028 §5).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct MinSE {
    pub seconds: u32,
    pub params: Vec<Param>,
}

impl MinSE {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (seconds, params) = parse_delta_seconds(s, "Min-SE")?;
        Ok(MinSE { seconds, params })
    }
}

impl core::fmt::Display for MinSE {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.seconds)?;
        for p in &self.params {
            write!(f, "{}", p)?;
        }
        Ok(())
    }
}

impl core::convert::From<MinSE> for String {
    fn from(m: MinSE) -> String {
        m.to_string()
    }
}

impl core::convert::From<MinSE> for Header {
    fn from(m: MinSE) -> Header {
        Header::MinSE(crate::sip::headers::untyped::MinSE::new(m.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for MinSE {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::make_header;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_delta_seconds_and_preserves_params() {
        let min = MinSE::parse(r#" 90 ;refresher=other;x-note="a; b, c""#).unwrap();
        assert_eq!(min.seconds, 90);
        assert_eq!(min.params.len(), 2);
        assert_eq!(min.to_string(), r#"90;refresher=other;x-note="a; b, c""#);
        assert_eq!(MinSE::parse(&min.to_string()).unwrap(), min);
    }

    #[test]
    fn parse_rejects_invalid_seconds_or_params() {
        for value in ["", "abc", "4294967296", "90;"] {
            assert!(MinSE::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::MinSE::new("120");
        assert_eq!(
            make_header("mIn-Se", "120".into()),
            Header::MinSE(untyped.clone())
        );
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.seconds, 120);
        assert!(typed.params.is_empty());
        assert_eq!(Header::from(typed.clone()), Header::MinSE(untyped.clone()));
        assert_eq!(crate::sip::MinSE::from(typed), untyped);
    }
}
