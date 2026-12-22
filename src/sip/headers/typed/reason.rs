use super::parse_helpers::{is_token, unescape_quoted_pairs, write_quoted_escaped};
use super::tokenizers::scan_quoted;
use crate::prelude::*;
use crate::sip::{Error, Header, Param};

/// The protocol of a reason-value (RFC 3326 §2).
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ReasonProtocol {
    Sip,
    Q850,
    Other(String),
}

impl ReasonProtocol {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let s = s.trim();
        if !is_token(s) {
            return Err(Error::ParseError("Reason: invalid protocol".into()));
        }
        let lower = s.to_ascii_lowercase();
        Ok(match lower.as_str() {
            "sip" => Self::Sip,
            "q.850" => Self::Q850,
            _ => Self::Other(lower),
        })
    }

    pub fn as_str(&self) -> &str {
        match self {
            Self::Sip => "SIP",
            Self::Q850 => "Q.850",
            Self::Other(v) => v.as_str(),
        }
    }
}

impl core::fmt::Display for ReasonProtocol {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One reason-value (RFC 3326 §2).
///
/// ```text
/// Reason: Q.850;cause=44;text="No circuit available"
/// ```
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Reason {
    pub protocol: ReasonProtocol,
    pub cause: Option<u32>,
    pub text: Option<String>,
    pub ext: Vec<Param>,
}

impl Reason {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (reason, rest) = Self::parse_value(s)?;
        if !rest.is_empty() {
            return Err(Error::ParseError("Reason: expected one value".into()));
        }
        Ok(reason)
    }

    /// Every reason-value of a header that joins several with commas.
    ///
    /// A protocol can occur more than once where its registration defines
    /// that (RFC 9366 §3), so a repeat is left to the caller.
    pub fn parse_header_list(mut line: &str) -> Result<Vec<Self>, Error> {
        let mut reasons = Vec::new();
        loop {
            let (reason, rest) = Self::parse_value(line)?;
            reasons.push(reason);
            if rest.is_empty() {
                return Ok(reasons);
            }
            line = rest
                .strip_prefix(',')
                .ok_or_else(|| Error::ParseError("Reason: expected comma".into()))?;
        }
    }

    // Leave the next comma for the list parser. A quoted value consumes
    // its own delimiters, including escaped quotes.
    fn parse_value(s: &str) -> Result<(Self, &str), Error> {
        let (protocol, mut rest) = s.split_at(s.find([';', ',']).unwrap_or(s.len()));
        let mut reason = Reason {
            protocol: ReasonProtocol::parse(protocol)?,
            cause: None,
            text: None,
            ext: Vec::new(),
        };
        while let Some(param) = rest.strip_prefix(';') {
            let (name, after) = param.split_at(param.find(['=', ';', ',']).unwrap_or(param.len()));
            let name = name.trim().to_ascii_lowercase();
            if !is_token(&name) {
                return Err(Error::ParseError("Reason: invalid parameter name".into()));
            }
            let (value, tail) = match after.strip_prefix('=') {
                Some(raw) => {
                    let (v, tail) = parse_param_value(raw.trim_start())?;
                    (Some(v), tail)
                }
                None => (None, after),
            };

            rest = tail;
            match name.as_str() {
                "cause" => {
                    let invalid = || Error::ParseError("Reason: invalid or repeated cause".into());
                    let digits = value.ok_or_else(invalid)?;
                    if reason.cause.is_some() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                        return Err(invalid());
                    }
                    reason.cause = Some(digits.parse().map_err(|_| invalid())?);
                }
                "text" => {
                    let quoted = value
                        .and_then(|v| v.strip_prefix('"'))
                        .and_then(|v| v.strip_suffix('"'))
                        .filter(|_| reason.text.is_none())
                        .ok_or_else(|| {
                            Error::ParseError("Reason: invalid or repeated text".into())
                        })?;
                    reason.text = Some(unescape_quoted_pairs(quoted)?);
                }
                _ => {
                    // Extension names have no URI-specific meaning here.
                    reason
                        .ext
                        .push(Param::Other(name.into(), value.map(Into::into)));
                }
            }
        }
        Ok((reason, rest))
    }
}

// RFC 3261 generic-param values are tokens, hosts or quoted strings.
// Keep the quotes on extension values so they can be written back verbatim.
fn parse_param_value(s: &str) -> Result<(&str, &str), Error> {
    let invalid = || Error::ParseError("Reason: invalid parameter value".into());
    if let Some(inner) = s.strip_prefix('"') {
        let (quoted, tail) = scan_quoted(inner).map_err(|_| invalid())?;
        if quoted.chars().any(|c| c.is_control() && c != '\t') {
            return Err(invalid());
        }
        return Ok((&s[..s.len() - tail.len()], tail.trim_start()));
    }

    let (value, tail) = s.split_at(s.find([';', ',']).unwrap_or(s.len()));
    let value = value.trim_end();
    let ipv6 = value
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .is_some_and(|v| v.parse::<core::net::Ipv6Addr>().is_ok());
    if !is_token(value) && !ipv6 {
        return Err(invalid());
    }
    Ok((value, tail))
}

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.protocol)?;
        if let Some(cause) = self.cause {
            write!(f, ";cause={cause}")?;
        }
        if let Some(text) = &self.text {
            write!(f, ";text=")?;
            write_quoted_escaped(f, text)?;
        }
        for p in &self.ext {
            write!(f, "{p}")?;
        }
        Ok(())
    }
}

impl core::convert::From<Reason> for String {
    fn from(r: Reason) -> String {
        r.to_string()
    }
}

impl core::convert::From<Reason> for Header {
    fn from(r: Reason) -> Header {
        Header::Reason(r.into())
    }
}

impl<'a> super::TypedHeader<'a> for Reason {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_the_rfc3326_examples() {
        for (wire, protocol, cause, text) in [
            (
                r#"Q.850;cause=16;text="Terminated""#,
                ReasonProtocol::Q850,
                16,
                "Terminated",
            ),
            (
                r#"SIP;cause=200;text="Call completed elsewhere""#,
                ReasonProtocol::Sip,
                200,
                "Call completed elsewhere",
            ),
            (
                r#"SIP;cause=600;text="Busy Everywhere""#,
                ReasonProtocol::Sip,
                600,
                "Busy Everywhere",
            ),
            (
                r#"SIP;cause=580;text="Precondition Failure""#,
                ReasonProtocol::Sip,
                580,
                "Precondition Failure",
            ),
        ] {
            let reason = Reason::parse(wire).unwrap();
            assert_eq!(
                reason,
                Reason {
                    protocol,
                    cause: Some(cause),
                    text: Some(text.into()),
                    ext: vec![],
                }
            );
            assert_eq!(reason.to_string(), wire);
        }
    }

    #[test]
    fn parse_reads_a_protocol_without_parameters() {
        let reason = Reason::parse("SIP").unwrap();
        assert_eq!(
            reason,
            Reason {
                protocol: ReasonProtocol::Sip,
                cause: None,
                text: None,
                ext: vec![],
            }
        );
        assert_eq!(reason.to_string(), "SIP");
    }

    #[test]
    fn parse_preserves_extensions_and_normalizes_names() {
        let reason = Reason::parse(r#"X-Foo;Flag;X-id=AbC;note="a;b,c";host=[::1]"#).unwrap();
        assert_eq!(reason.protocol, ReasonProtocol::Other("x-foo".into()));
        assert_eq!(
            reason.to_string(),
            r#"x-foo;flag;x-id=AbC;note="a;b,c";host=[::1]"#
        );
        assert_eq!(Reason::parse(&reason.to_string()).unwrap(), reason);
    }

    #[test]
    fn display_writes_canonical_names_and_parameter_order() {
        let reason =
            Reason::parse(r#"q.850 ; X=1 ; TeXt = "No circuit available" ; CAUSE = 44"#).unwrap();
        assert_eq!(
            reason.to_string(),
            r#"Q.850;cause=44;text="No circuit available";x=1"#
        );
        assert_eq!(String::from(reason.clone()), reason.to_string());
        assert_eq!(Reason::parse(&reason.to_string()).unwrap(), reason);
    }

    #[test]
    fn parse_header_list_splits_outside_quotes() {
        let reasons = Reason::parse_header_list(
            r#"SIP;text="a \"quote\", b; c \\";cause=200, Q.850;cause=16"#,
        )
        .unwrap();
        assert_eq!(
            reasons,
            vec![
                Reason {
                    protocol: ReasonProtocol::Sip,
                    cause: Some(200),
                    text: Some(r#"a "quote", b; c \"#.into()),
                    ext: vec![],
                },
                Reason {
                    protocol: ReasonProtocol::Q850,
                    cause: Some(16),
                    text: None,
                    ext: vec![],
                },
            ]
        );
        assert_eq!(
            reasons[0].to_string(),
            r#"SIP;cause=200;text="a \"quote\", b; c \\""#
        );
    }

    #[test]
    fn parse_rejects_a_malformed_value() {
        for value in [
            "",
            ";cause=16",
            "bad protocol",
            "SIP, Q.850",
            "SIP;",
            "SIP;;cause=44",
            "SIP;cause",
            "SIP;cause=",
            "SIP;cause=+1",
            "SIP;cause=1a",
            "SIP;cause=4294967296",
            "SIP;cause=200;CAUSE=600",
            "SIP;text",
            "SIP;text=busy",
            r#"SIP;text="open"#,
            r#"SIP;text="escaped\""#,
            r#"SIP;text="a" "b""#,
            r#"SIP;text="";TEXT="busy""#,
            "SIP;bad name=1",
            "SIP;x=",
            "SIP;x=bad value",
            "SIP;x=\"\u{7}\"",
        ] {
            assert!(Reason::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn parse_header_list_keeps_a_repeated_protocol() {
        // RFC 9410 §6 reports one STIR value per verification error.
        let reasons = Reason::parse_header_list(
            r#"STIR ;cause=436 ;text="Bad Identity Info", STIR ;cause=438 ;text="Invalid Identity Header""#,
        )
        .unwrap();
        assert_eq!(
            reasons,
            vec![
                Reason {
                    protocol: ReasonProtocol::Other("stir".into()),
                    cause: Some(436),
                    text: Some("Bad Identity Info".into()),
                    ext: vec![],
                },
                Reason {
                    protocol: ReasonProtocol::Other("stir".into()),
                    cause: Some(438),
                    text: Some("Invalid Identity Header".into()),
                    ext: vec![],
                },
            ]
        );
    }

    #[test]
    fn parse_header_list_rejects_empty_values() {
        for line in ["", ",SIP", "SIP,", "SIP, ,Q.850"] {
            assert!(Reason::parse_header_list(line).is_err(), "{line}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::Reason::new("Q.850;cause=44");
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.cause, Some(44));
        assert_eq!(crate::sip::Reason::from(typed.clone()), untyped);
        let header = Header::from(typed);
        assert_eq!(header, Header::Reason(untyped));
        assert_eq!(header.to_string(), "Reason: Q.850;cause=44");
    }
}
