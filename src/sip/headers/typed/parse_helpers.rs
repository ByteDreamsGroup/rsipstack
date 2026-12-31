use super::tokenizers::scan_quoted;
use crate::prelude::*;
use crate::sip::{
    uri::{parse_params, parse_uri, Param, Uri},
    Error,
};
use memchr::memchr;

/// Split a combined header value into comma-joined entries, honouring
/// quoted strings (and the quoted-pairs inside them) and angle-bracket
/// delimited name-addr forms (`<...>`).
pub fn split_comma_entries(s: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut angle_depth = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            escaped = false;
            current.push(ch);
            continue;
        }
        match ch {
            '\\' if in_quotes => {
                escaped = true;
                current.push(ch);
            }
            '"' => {
                in_quotes = !in_quotes;
                current.push(ch);
            }
            '<' if !in_quotes => {
                angle_depth += 1;
                current.push(ch);
            }
            '>' if !in_quotes => {
                angle_depth = angle_depth.saturating_sub(1);
                current.push(ch);
            }
            ',' if !in_quotes && angle_depth == 0 => {
                let v = current.trim().to_string();
                if !v.is_empty() {
                    values.push(v);
                }
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    let v = current.trim().to_string();
    if !v.is_empty() {
        values.push(v);
    }
    values
}

/// Look up a header/URI param by (ASCII-case-insensitive) name.
pub fn param_value(params: &[Param], key: &str) -> Option<String> {
    params.iter().find_map(|p| match p {
        Param::Other(n, v) if n.value().eq_ignore_ascii_case(key) => {
            v.as_ref().map(|t| t.value().to_string())
        }
        _ => None,
    })
}

pub(crate) fn find_unquoted_lt(s: &str) -> Result<Option<usize>, Error> {
    let mut in_quotes = false;
    let mut escaped = false;
    let mut lt_pos = None;
    for (i, ch) in s.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if !in_quotes && ch == '<' && lt_pos.is_none() {
            lt_pos = Some(i);
        }
    }
    if in_quotes {
        return Err(Error::ParseError("unclosed quote in display name".into()));
    }
    Ok(lt_pos)
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
        )
}

pub(super) fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(token_byte)
}

/// RFC 3261 section 25.1: word includes every token character.
pub(super) fn is_word(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            token_byte(b)
                || matches!(
                    b,
                    b'(' | b')'
                        | b'<'
                        | b'>'
                        | b':'
                        | b'\\'
                        | b'"'
                        | b'/'
                        | b'['
                        | b']'
                        | b'?'
                        | b'{'
                        | b'}'
                )
        })
}

/// Take the next `;name=value` (RFC 3261 generic-param) from the front of
/// `rest`. The name comes back in lowercase, and a quoted value keeps its
/// quotes so it can be written back verbatim. A comma ends the last parameter
/// and stays in `rest`.
pub(super) fn next_generic_param<'a>(
    rest: &mut &'a str,
) -> Result<Option<(String, Option<&'a str>)>, Error> {
    let Some(param) = rest.strip_prefix(';') else {
        return Ok(None);
    };
    let (name, after) = param.split_at(param.find(['=', ';', ',']).unwrap_or(param.len()));
    let name = name.trim().to_ascii_lowercase();
    if !is_token(&name) {
        return Err(Error::ParseError("invalid parameter name".into()));
    }
    let (value, tail) = match after.strip_prefix('=') {
        Some(raw) => {
            let (v, tail) = parse_param_value(raw.trim_start())?;
            (Some(v), tail)
        }
        None => (None, after),
    };
    *rest = tail;
    Ok(Some((name, value)))
}

// A generic-param value is a token, a host or a quoted string. A quoted
// value consumes its own delimiters, including escaped quotes.
fn parse_param_value(s: &str) -> Result<(&str, &str), Error> {
    let invalid = || Error::ParseError("invalid parameter value".into());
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

/// Read delta-seconds and the generic-params behind it, the form that
/// Session-Expires and Min-SE share (RFC 4028 §4, §5).
pub(super) fn parse_delta_seconds(s: &str, header: &str) -> Result<(u32, Vec<Param>), Error> {
    let (digits, mut rest) = s.split_at(s.find(';').unwrap_or(s.len()));
    let digits = digits.trim();
    let invalid = || Error::ParseError(format!("{header}: invalid value"));
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid());
    }
    let seconds = digits.parse().map_err(|_| invalid())?;
    let mut params = Vec::new();
    while let Some((name, value)) = next_generic_param(&mut rest)? {
        // Extension names have no URI-specific meaning here.
        params.push(Param::Other(name.into(), value.map(Into::into)));
    }
    if !rest.is_empty() {
        return Err(Error::ParseError(format!("{header}: expected one value")));
    }
    Ok((seconds, params))
}

pub(crate) fn validate_display_name(display_raw: &str) -> Result<Option<String>, Error> {
    let display_raw = display_raw.trim();
    if display_raw.is_empty() {
        return Ok(None);
    }
    if display_raw.starts_with('"') && display_raw.ends_with('"') && display_raw.len() >= 2 {
        // RFC 3261 quoted-string: unescape quoted-pairs so the stored display
        // name is the actual text; printing escapes `"` and `\` again.
        return Ok(Some(unescape_quoted_pairs(
            &display_raw[1..display_raw.len() - 1],
        )?));
    }
    if !display_raw.split_whitespace().all(is_token) {
        return Err(Error::ParseError("invalid display name".into()));
    }
    // RFC 3261 §25.1: LWS between the tokens means one space. A quoted string
    // that kept a stray CR would not parse again.
    Ok(Some(
        display_raw.split_whitespace().collect::<Vec<_>>().join(" "),
    ))
}

/// Unescape RFC 3261 quoted-pairs (`\X` → `X`) inside a quoted string.
/// A trailing lone `\` is kept verbatim; control octets are rejected.
pub(crate) fn unescape_quoted_pairs(s: &str) -> Result<String, Error> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some(next) if next == '\t' || !next.is_control() => out.push(next),
                Some(next) => {
                    return Err(Error::ParseError(format!(
                        "invalid quoted-pair escape: \\{}",
                        next
                    )))
                }
                None => out.push('\\'),
            }
        } else if c == '\t' || !c.is_control() {
            out.push(c);
        } else {
            return Err(Error::ParseError(
                "control character in quoted string".into(),
            ));
        }
    }
    Ok(out)
}

/// Write a display name as a quoted string with `"` and `\` escaped as
/// quoted-pairs, so a parsed name-addr prints back to the same text.
pub(crate) fn write_quoted_escaped(f: &mut core::fmt::Formatter<'_>, s: &str) -> core::fmt::Result {
    use core::fmt::Write;
    f.write_char('"')?;
    for c in s.chars() {
        match c {
            '"' => f.write_str("\\\"")?,
            '\\' => f.write_str("\\\\")?,
            _ => f.write_char(c)?,
        }
    }
    f.write_char('"')
}

/// Write `"<display>" <uri>` (or just `<uri>`), used by the name-addr
/// headers (To, From, Contact, Route, Record-Route, Service-Route).
pub(crate) fn write_display_name_addr(
    f: &mut core::fmt::Formatter<'_>,
    display_name: &Option<String>,
    uri: &impl core::fmt::Display,
) -> core::fmt::Result {
    match display_name {
        Some(name) => {
            write_quoted_escaped(f, name)?;
            write!(f, " <{}>", uri)
        }
        None => write!(f, "<{}>", uri),
    }
}

pub fn parse_display_uri_params_str(s: &str) -> Result<(Option<String>, Uri, Vec<Param>), Error> {
    let s = s.trim();
    if let Some(lt) = find_unquoted_lt(s)? {
        let display = validate_display_name(&s[..lt])?;
        let rest = &s[lt + 1..];
        let gt = rest
            .find('>')
            .ok_or_else(|| Error::ParseError("missing '>' in name-addr".into()))?;
        let uri_str = &rest[..gt];
        if uri_str.is_empty() || uri_str.chars().any(char::is_whitespace) {
            return Err(Error::ParseError("invalid URI in <>".into()));
        }
        let after_gt = rest[gt + 1..].trim();
        let params = if after_gt.is_empty() {
            vec![]
        } else {
            let params_str = after_gt
                .strip_prefix(';')
                .ok_or_else(|| Error::ParseError("expected ';' after '>'".into()))?;
            if params_str.trim().is_empty() {
                return Err(Error::ParseError("empty parameter".into()));
            }
            parse_params(params_str)?
        };
        let uri = parse_uri(uri_str)?;
        return Ok((display, uri, params));
    }

    let mut uri_end = None;
    let bytes = s.as_bytes();
    // Pre-locate '@' once with memchr; used below to decide whether a ':'
    // introduces a scheme/port or just a userinfo separator.
    let at_pos = memchr(b'@', bytes);
    let mut in_userinfo = false;

    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'@' => {
                in_userinfo = false;
            }
            b':' if !in_userinfo => {
                // A ':' before the '@' (or when there is no '@') means we are
                // in the userinfo section (scheme colon is already consumed by
                // the caller via parse_uri, so here it signals user:password).
                if at_pos.is_some_and(|at| i < at) {
                    in_userinfo = true;
                }
            }
            b';' if !in_userinfo => {
                uri_end = Some(i);
                break;
            }
            _ => {}
        }
    }

    let (uri, params) = if let Some(end) = uri_end {
        let uri_str = &s[..end];
        let params_str = &s[end + 1..];
        if params_str.trim().is_empty() {
            return Err(Error::ParseError("empty parameter".into()));
        }
        let uri = parse_uri(uri_str)?;
        let params = parse_params(params_str)?;
        (uri, params)
    } else {
        // No header params, entire string is URI
        let uri = parse_uri(s)?;
        (uri, vec![])
    };

    if !uri.headers.is_empty() || uri.scheme.is_none() {
        return Err(Error::ParseError("invalid unbracketed addr-spec".into()));
    }
    Ok((None, uri, params))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::typed::To;

    #[test]
    fn test_with_angle_brackets() {
        let result = parse_display_uri_params_str("<sip:user@example.com>;tag=12345").unwrap();
        assert_eq!(result.0, None);
        assert_eq!(result.1.to_string(), "sip:user@example.com");
        assert_eq!(result.2.len(), 1);
        assert!(matches!(&result.2[0], Param::Tag(t) if t.value() == "12345"));
    }

    #[test]
    fn test_with_display_name_and_angle_brackets() {
        let result =
            parse_display_uri_params_str("\"John Doe\" <sip:user@example.com>;tag=12345").unwrap();
        assert_eq!(result.0, Some("John Doe".to_string()));
        assert_eq!(result.1.to_string(), "sip:user@example.com");
        assert_eq!(result.2.len(), 1);
        assert!(matches!(&result.2[0], Param::Tag(t) if t.value() == "12345"));
    }

    #[test]
    fn test_without_angle_brackets() {
        let result = parse_display_uri_params_str("sip:user@example.com;tag=12345").unwrap();
        assert_eq!(result.0, None);
        assert_eq!(result.1.to_string(), "sip:user@example.com");
        assert_eq!(result.2.len(), 1);
        assert!(matches!(&result.2[0], Param::Tag(t) if t.value() == "12345"));
    }

    #[test]
    fn test_without_angle_brackets_multiple_params() {
        let result =
            parse_display_uri_params_str("sip:user@example.com;tag=12345;other=value").unwrap();
        assert_eq!(result.0, None);
        assert_eq!(result.1.to_string(), "sip:user@example.com");
        assert_eq!(result.2.len(), 2);
    }

    #[test]
    fn test_just_uri_no_params() {
        let result = parse_display_uri_params_str("sip:user@example.com").unwrap();
        assert_eq!(result.0, None);
        assert_eq!(result.1.to_string(), "sip:user@example.com");
        assert!(result.2.is_empty());
    }

    #[test]
    fn test_with_port() {
        let result = parse_display_uri_params_str("sip:user@example.com:5060;tag=12345").unwrap();
        assert_eq!(result.0, None);
        assert_eq!(result.1.to_string(), "sip:user@example.com:5060");
        assert_eq!(result.2.len(), 1);
        assert!(matches!(&result.2[0], Param::Tag(t) if t.value() == "12345"));
    }

    #[test]
    fn test_no_userinfo_with_port_and_params() {
        // sip:host:5060;transport=tcp — ':' before ';' but no '@', so
        // in_userinfo must remain false and ';' triggers uri_end.
        let result = parse_display_uri_params_str("sip:example.com:5060;transport=tcp").unwrap();
        assert_eq!(result.1.host_with_port.to_string(), "example.com:5060");
        assert_eq!(result.2.len(), 1);
    }

    #[test]
    fn test_userinfo_password_no_brackets() {
        let result = parse_display_uri_params_str("sip:alice:secret@example.com;tag=abc").unwrap();
        let auth = result.1.auth.unwrap();
        assert_eq!(auth.user, "alice");
        assert_eq!(auth.password, Some("secret".into()));
        assert_eq!(result.2.len(), 1);
    }

    // ── no brackets, bare host (no scheme, no @, no ';') ──────────────────────────

    #[test]
    fn test_no_brackets_no_params_host_only() {
        let result = parse_display_uri_params_str("sip:example.com").unwrap();
        assert!(result.1.auth.is_none());
        assert_eq!(result.1.host_with_port.to_string(), "example.com");
        assert!(result.2.is_empty());
    }

    #[test]
    fn test_display_name_with_quotes() {
        let result =
            parse_display_uri_params_str("\"Alice Smith\" <sip:alice@example.com>").unwrap();
        assert_eq!(result.0, Some("Alice Smith".to_string()));
        assert_eq!(result.1.to_string(), "sip:alice@example.com");
        assert!(result.2.is_empty());
    }

    #[test]
    fn test_empty_display_name_with_brackets() {
        let result = parse_display_uri_params_str("<sip:alice@example.com>;tag=xyz").unwrap();
        assert!(result.0.is_none());
        assert_eq!(result.2.len(), 1);
    }

    #[test]
    fn test_no_brackets_multiple_params_with_at() {
        let result =
            parse_display_uri_params_str("sip:bob@example.com;tag=1;expires=60;lr").unwrap();
        assert_eq!(result.1.auth.as_ref().unwrap().user, "bob");
        assert_eq!(result.2.len(), 3);
    }

    #[test]
    fn split_comma_entries_honours_quoted_pairs() {
        // An escaped quote stays inside the quoted string.
        assert_eq!(
            split_comma_entries(r#""a\"b, c" <sip:x@y>, <sip:z@w>"#),
            vec![r#""a\"b, c" <sip:x@y>"#, "<sip:z@w>"]
        );
        // An escaped backslash ends the escape, so the next quote closes
        // the string.
        assert_eq!(
            split_comma_entries(r#""a\\" <sip:x@y>, <sip:z@w>"#),
            vec![r#""a\\" <sip:x@y>"#, "<sip:z@w>"]
        );
        // A backslash outside a quoted string is an ordinary character.
        assert_eq!(split_comma_entries(r"a\,b"), vec![r"a\", "b"]);
    }

    // ── issue #258: quoted-pairs in display names round-trip ──────────────────────

    #[test]
    fn unescape_quoted_pairs_resolves_escapes_and_rejects_control_octets() {
        assert_eq!(unescape_quoted_pairs(r#"a\"b\\c"#).unwrap(), "a\"b\\c");
        assert_eq!(unescape_quoted_pairs("a\\ b").unwrap(), "a b");
        assert_eq!(
            unescape_quoted_pairs("lone trailing \\").unwrap(),
            "lone trailing \\"
        );
        assert!(unescape_quoted_pairs("a\u{7}b").is_err());
        assert!(unescape_quoted_pairs("a\\\u{7}").is_err());
    }

    #[test]
    fn quoted_display_name_unescapes_and_prints_escaped() {
        let result =
            parse_display_uri_params_str("\"He said \\\"hi\\\"\" <sip:bob@example.com>").unwrap();
        assert_eq!(result.0.as_deref(), Some("He said \"hi\""));
        let to = To::parse("\"He said \\\"hi\\\"\" <sip:bob@example.com>").unwrap();
        assert_eq!(
            to.to_string(),
            "\"He said \\\"hi\\\"\" <sip:bob@example.com>"
        );
    }

    #[test]
    fn display_name_rejects_control_characters() {
        assert!(parse_display_uri_params_str("\"a\u{7}b\" <sip:bob@example.com>").is_err());
    }
}
