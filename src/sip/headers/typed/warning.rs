use super::parse_helpers::{split_comma_entries, unescape_quoted_pairs, write_quoted_escaped};
use crate::prelude::*;
use crate::sip::{Error, Header, HostWithPort};

/// One warning-value (RFC 3261 §20.43):
///
/// ```text
/// Warning: 305 voice.example.com:5061 "Incompatible media format"
/// ```
///
/// The agent is read as a host with an optional port. A pseudonym that is
/// not a valid host name does not parse.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Warning {
    pub code: u16,
    pub agent: HostWithPort,
    pub text: String,
}

impl Warning {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let invalid = || Error::ParseError(format!("Warning: invalid value: {s}"));
        let (code, rest) = s.trim().split_once(' ').ok_or_else(invalid)?;
        if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::ParseError("Warning: invalid warn-code".into()));
        }
        let code: u16 = code.parse().map_err(|_| invalid())?;
        let (agent, text) = rest.trim_start().split_once(' ').ok_or_else(invalid)?;
        let agent = HostWithPort::try_from(agent)?;
        let quoted = text
            .trim()
            .strip_prefix('"')
            .and_then(|text| text.strip_suffix('"'))
            .ok_or_else(invalid)?;
        // An odd run of backslashes escapes the closing quote.
        let escapes = quoted.bytes().rev().take_while(|b| *b == b'\\').count();
        if escapes % 2 == 1 {
            return Err(invalid());
        }
        Ok(Warning {
            code,
            agent,
            text: unescape_quoted_pairs(quoted)?,
        })
    }

    /// Every warning-value of a header that joins several with commas.
    pub fn parse_header_list(line: &str) -> Result<Vec<Self>, Error> {
        split_comma_entries(line)
            .into_iter()
            .map(|value| Self::parse(&value))
            .collect()
    }
}

impl core::fmt::Display for Warning {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{:03} {} ", self.code, self.agent)?;
        write_quoted_escaped(f, &self.text)
    }
}

impl core::convert::From<Warning> for String {
    fn from(w: Warning) -> String {
        w.to_string()
    }
}

impl core::convert::From<Warning> for Header {
    fn from(w: Warning) -> Header {
        Header::Warning(crate::sip::headers::untyped::Warning::new(w.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for Warning {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::ToTypedHeader;
    use crate::sip::{Domain, Host, Port};

    fn agent(host: &str, port: Option<u16>) -> HostWithPort {
        HostWithPort {
            host: Host::Domain(Domain::from(host)),
            port: port.map(Port::from),
        }
    }

    #[test]
    fn parse_reads_the_rfc3261_examples() {
        assert_eq!(
            Warning::parse(r#"307 isi.edu "Session parameter 'foo' not understood""#).unwrap(),
            Warning {
                code: 307,
                agent: agent("isi.edu", None),
                text: "Session parameter 'foo' not understood".into(),
            }
        );
        assert_eq!(
            Warning::parse(r#"301 isi.edu "Incompatible network address type 'E.164'""#).unwrap(),
            Warning {
                code: 301,
                agent: agent("isi.edu", None),
                text: "Incompatible network address type 'E.164'".into(),
            }
        );
    }

    #[test]
    fn parse_reads_a_port_an_ipv6_agent_and_quoted_pairs() {
        assert_eq!(
            Warning::parse(r#"305 voice.example.com:5061 "Incompatible media format""#).unwrap(),
            Warning {
                code: 305,
                agent: agent("voice.example.com", Some(5061)),
                text: "Incompatible media format".into(),
            }
        );
        let ipv6 = Warning::parse(r#"399 [2001:db8::1]:5061 "a \"b\" \\ c""#).unwrap();
        assert_eq!(ipv6.code, 399);
        assert_eq!(ipv6.agent.to_string(), "[2001:db8::1]:5061");
        assert_eq!(ipv6.text, r#"a "b" \ c"#);
    }

    #[test]
    fn parse_rejects_a_malformed_value() {
        for value in [
            "",
            "305",
            r#"305 "text""#,
            r#"30 isi.edu "text""#,
            r#"3050 isi.edu "text""#,
            r#"3x5 isi.edu "text""#,
            "305 isi.edu text",
            r#"305 isi.edu "text"#,
            r#"305 isi.edu "text\""#,
        ] {
            assert!(Warning::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn parse_header_list_splits_outside_quotes() {
        let warnings =
            Warning::parse_header_list(r#"370 a.example "one, two", 399 b.example:5060 "three""#)
                .unwrap();
        assert_eq!(
            warnings,
            vec![
                Warning {
                    code: 370,
                    agent: agent("a.example", None),
                    text: "one, two".into(),
                },
                Warning {
                    code: 399,
                    agent: agent("b.example", Some(5060)),
                    text: "three".into(),
                },
            ]
        );
    }

    #[test]
    fn display_writes_three_digits_and_escapes_the_text() {
        let warning = Warning {
            code: 305,
            agent: agent("voice.example.com", Some(5061)),
            text: r#"a "b" \ c"#.into(),
        };
        assert_eq!(
            warning.to_string(),
            r#"305 voice.example.com:5061 "a \"b\" \\ c""#
        );
        assert_eq!(Warning::parse(&warning.to_string()).unwrap(), warning);
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::Warning::new(
            r#"305 isi.edu "Incompatible media format""#,
        );
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.code, 305);
        assert_eq!(
            Header::from(typed).to_string(),
            r#"Warning: 305 isi.edu "Incompatible media format""#.to_string()
        );
    }
}
