use super::parse_helpers::split_comma_entries;
use crate::prelude::*;
use crate::sip::{parse_params, Error, Header, Param};

/// The party responsible for refreshing the session (RFC 4028 §4).
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Refresher {
    Uac,
    Uas,
}

impl core::fmt::Display for Refresher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Uac => f.write_str("uac"),
            Self::Uas => f.write_str("uas"),
        }
    }
}

/// Typed `Session-Expires` header (RFC 4028 §4).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct SessionExpires {
    pub seconds: u32,
    pub refresher: Option<Refresher>,
    pub params: Vec<Param>,
}

// Session-Expires and Min-SE both take delta-seconds followed by parameters.
pub(super) fn parse_interval(s: &str, name: &str) -> Result<(u32, Vec<Param>), Error> {
    if split_comma_entries(s).len() != 1 {
        return Err(Error::ParseError(format!(
            "{name} must be a single value: {s}"
        )));
    }
    let (seconds, params) = match s.split_once(';') {
        Some((seconds, params)) => {
            if params.trim().is_empty() {
                return Err(Error::ParseError(format!("{name} empty parameter: {s}")));
            }
            (seconds, parse_params(params)?)
        }
        None => (s, vec![]),
    };
    let seconds = seconds
        .trim()
        .parse()
        .map_err(|_| Error::ParseError(format!("{name}: invalid value")))?;
    Ok((seconds, params))
}

impl SessionExpires {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (seconds, params) = parse_interval(s, "Session-Expires")?;
        let mut expires = SessionExpires {
            seconds,
            refresher: None,
            params: Vec::new(),
        };
        for p in params {
            match p {
                Param::Other(name, value) if name.value().eq_ignore_ascii_case("refresher") => {
                    if expires.refresher.is_some() {
                        return Err(Error::ParseError(
                            "Session-Expires: repeated refresher".into(),
                        ));
                    }
                    expires.refresher = Some(match value {
                        Some(v) if v.value().eq_ignore_ascii_case("uac") => Refresher::Uac,
                        Some(v) if v.value().eq_ignore_ascii_case("uas") => Refresher::Uas,
                        _ => {
                            return Err(Error::ParseError(
                                "Session-Expires: invalid refresher".into(),
                            ))
                        }
                    });
                }
                other => expires.params.push(other),
            }
        }
        Ok(expires)
    }
}

impl core::fmt::Display for SessionExpires {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.seconds)?;
        if let Some(refresher) = self.refresher {
            write!(f, ";refresher={}", refresher)?;
        }
        for p in &self.params {
            write!(f, "{}", p)?;
        }
        Ok(())
    }
}

impl core::convert::From<SessionExpires> for String {
    fn from(e: SessionExpires) -> String {
        e.to_string()
    }
}

impl core::convert::From<SessionExpires> for Header {
    fn from(e: SessionExpires) -> Header {
        Header::SessionExpires(crate::sip::headers::untyped::SessionExpires::new(
            e.to_string(),
        ))
    }
}

impl<'a> super::TypedHeader<'a> for SessionExpires {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::make_header;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_refresher_and_preserves_other_params() {
        let expires =
            SessionExpires::parse(r#"1800 ;x-flag ;Refresher = UaS;x-note="a; b, c""#).unwrap();
        assert_eq!(expires.seconds, 1800);
        assert_eq!(expires.refresher, Some(Refresher::Uas));
        assert_eq!(expires.params.len(), 2);
        assert_eq!(
            expires.to_string(),
            r#"1800;refresher=uas;x-flag;x-note="a; b, c""#
        );
        assert_eq!(
            SessionExpires::parse(&expires.to_string()).unwrap(),
            expires
        );
    }

    #[test]
    fn parse_reads_delta_seconds_without_a_refresher() {
        let expires = SessionExpires::parse(" 4294967295 ").unwrap();
        assert_eq!(expires.seconds, u32::MAX);
        assert_eq!(expires.refresher, None);
        assert!(expires.params.is_empty());
        assert_eq!(String::from(expires), "4294967295");
    }

    #[test]
    fn parse_rejects_invalid_seconds_or_refresher() {
        for value in [
            "-1",
            "4294967296;refresher=uac",
            "1800;x=1, 900",
            "1800;refresher",
            "1800;refresher=",
            "1800;refresher=other",
            r#"1800;refresher="uac""#,
            "1800;refresher=uac;REFRESHER=uas",
        ] {
            assert!(SessionExpires::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::SessionExpires::new("1800;refresher=uac");
        assert_eq!(
            make_header("x", "1800;refresher=uac".into()),
            Header::SessionExpires(untyped.clone())
        );
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.refresher, Some(Refresher::Uac));
        assert_eq!(
            Header::from(typed.clone()),
            Header::SessionExpires(untyped.clone())
        );
        assert_eq!(crate::sip::SessionExpires::from(typed), untyped);
    }
}
