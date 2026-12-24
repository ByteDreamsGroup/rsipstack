use super::parse_helpers::{
    find_unquoted_lt, parse_display_uri_params_str, split_comma_entries, write_display_name_addr,
};
use crate::prelude::*;
use crate::sip::{uri::parse_uri, Error, Header, Uri};

/// A single identity of the P-Asserted-Identity header (RFC 3325 §9.1).
///
/// ```text
/// P-Asserted-Identity: "Alice" <sip:alice@example.com>
/// P-Asserted-Identity: tel:+15551234567
/// ```
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct PAssertedIdentityEntry {
    pub display_name: Option<String>,
    pub uri: Uri,
}

/// Typed P-Asserted-Identity header: one or more identities (RFC 3325).
///
/// Entries may arrive comma-joined inside a single header line or spread over
/// multiple header lines; [`crate::sip::prelude::HeadersExt::p_asserted_identity_headers`]
/// exposes every header line and [`Self::parse`] splits comma-joined entries.
///
/// RFC 3325 §9.1 allows one `sip` or `sips` URI and one `tel` URI. The number
/// of entries is left to the caller, and so is the scheme of a URI that the
/// parser reads. A value whose URI cannot be parsed makes the whole header an
/// error.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct PAssertedIdentity {
    pub entries: Vec<PAssertedIdentityEntry>,
}

impl PAssertedIdentityEntry {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (display_name, mut uri, _) = parse_display_uri_params_str(s)?;
        // The header has no parameters of its own (RFC 3325 §9.1): those after
        // '>' are dropped, and a bare addr-spec is a URI with its parameters.
        if find_unquoted_lt(s)?.is_none() {
            uri = parse_uri(s)?;
            if !uri.headers.is_empty() {
                return Err(Error::ParseError("invalid unbracketed addr-spec".into()));
            }
        }
        Ok(PAssertedIdentityEntry { display_name, uri })
    }
}

impl PAssertedIdentity {
    /// Parse a (possibly comma-joined) P-Asserted-Identity header value.
    pub fn parse(s: &str) -> Result<Self, Error> {
        let entries = split_comma_entries(s)
            .into_iter()
            .map(|v| PAssertedIdentityEntry::parse(&v))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { entries })
    }

    /// Build from entries.
    pub fn from_entries(entries: Vec<PAssertedIdentityEntry>) -> Self {
        Self { entries }
    }
}

impl core::fmt::Display for PAssertedIdentityEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_display_name_addr(f, &self.display_name, &self.uri)
    }
}

impl core::fmt::Display for PAssertedIdentity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let items = self
            .entries
            .iter()
            .map(|e| e.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        write!(f, "{}", items)
    }
}

impl core::convert::From<Uri> for PAssertedIdentityEntry {
    fn from(uri: Uri) -> Self {
        Self {
            display_name: None,
            uri,
        }
    }
}

impl core::convert::From<PAssertedIdentity> for String {
    fn from(p: PAssertedIdentity) -> String {
        p.to_string()
    }
}

impl core::convert::From<PAssertedIdentity> for Header {
    fn from(p: PAssertedIdentity) -> Header {
        Header::PAssertedIdentity(crate::sip::headers::untyped::PAssertedIdentity::new(
            p.to_string(),
        ))
    }
}

impl<'a> super::TypedHeader<'a> for PAssertedIdentity {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::{HeadersExt, ToTypedHeader};
    use crate::sip::{Request, Response};

    #[test]
    fn parse_display_name_with_quoted_comma() {
        let raw = r#""Smith, \"Al\"" <sip:alice@example.com;user=phone>"#;
        let h = PAssertedIdentity::parse(raw).unwrap();
        assert_eq!(h.entries.len(), 1);
        assert_eq!(h.entries[0].display_name.as_deref(), Some(r#"Smith, "Al""#));
        assert_eq!(
            h.entries[0].uri.to_string(),
            "sip:alice@example.com;user=phone"
        );
        assert_eq!(h.to_string(), raw);
    }

    #[test]
    fn parse_bare_addr_spec() {
        let h = PAssertedIdentity::parse("sip:alice@example.com").unwrap();
        assert_eq!(h.entries[0].display_name, None);
        assert_eq!(h.entries[0].uri.to_string(), "sip:alice@example.com");
        assert_eq!(h.to_string(), "<sip:alice@example.com>");
    }

    #[test]
    fn params_of_a_bare_addr_spec_belong_to_the_uri() {
        for uri in [
            "sip:+15551234567@example.com;user=phone",
            "tel:1234;phone-context=example.com",
            "tel:1234;phone-context=example.com;x=a@b",
        ] {
            let bare = PAssertedIdentity::parse(uri).unwrap();
            assert_eq!(bare.entries[0].uri, parse_uri(uri).unwrap());
            assert_eq!(bare.to_string(), format!("<{uri}>"));
            assert_eq!(PAssertedIdentity::parse(&bare.to_string()).unwrap(), bare);
        }
    }

    #[test]
    fn params_after_a_name_addr_are_dropped() {
        let h = PAssertedIdentity::parse("<sip:alice@example.com;user=phone>;x=1").unwrap();
        assert_eq!(h.to_string(), "<sip:alice@example.com;user=phone>");
    }

    #[test]
    fn parse_comma_joined_entries() {
        let h =
            PAssertedIdentity::parse(r#""Smith, Alice" <sip:alice@example.com>,tel:+15551234567"#)
                .unwrap();
        assert_eq!(h.entries.len(), 2);
        assert_eq!(h.entries[0].display_name.as_deref(), Some("Smith, Alice"));
        assert_eq!(h.entries[0].uri.to_string(), "sip:alice@example.com");
        assert_eq!(h.entries[1].display_name, None);
        assert_eq!(h.entries[1].uri.to_string(), "tel:+15551234567");
    }

    #[test]
    fn display_roundtrip() {
        let h = PAssertedIdentity::from_entries(vec![
            PAssertedIdentityEntry {
                display_name: Some(r#"a "b", \ c"#.into()),
                uri: parse_uri("sips:alice@example.com:5061").unwrap(),
            },
            parse_uri("tel:+15551234567").unwrap().into(),
        ]);
        assert_eq!(
            h.to_string(),
            r#""a \"b\", \\ c" <sips:alice@example.com:5061>, <tel:+15551234567>"#
        );
        assert_eq!(PAssertedIdentity::parse(&h.to_string()).unwrap(), h);
    }

    #[test]
    fn rejects_malformed_inputs() {
        for value in [
            // Missing '>'
            "<sip:alice@example.com",
            // Text after '>' that is not a parameter
            "<sip:alice@example.com>extra",
            // Unclosed quoted string
            r#""Alice <sip:alice@example.com>"#,
            // Unbracketed URI with '?' headers
            "sip:alice@example.com?Subject=x",
            "sip:alice@example.com;user=phone?Subject=x",
            // No scheme
            "alice@example.com",
            // The second of two values
            "<sip:alice@example.com>, <>",
        ] {
            assert!(PAssertedIdentity::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn request_and_response_header_typed_and_conversions() {
        let headers = concat!(
            "Via: SIP/2.0/UDP ua.example.com;branch=z9hG4bKtest\r\n",
            "From: <sip:alice@example.com>;tag=abc\r\n",
            "To: <sip:bob@example.com>;tag=def\r\n",
            "Call-ID: identity@ua.example.com\r\n",
            "CSeq: 1 INVITE\r\n",
            "P-Asserted-Identity: \"Alice\" <sip:alice@example.com>\r\n",
            "P-Asserted-Identity: tel:+15551234567\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        );
        let request = format!("INVITE sip:bob@example.com SIP/2.0\r\n{headers}");
        let request = Request::try_from(request.as_str()).unwrap();
        let response = format!("SIP/2.0 200 OK\r\n{headers}");
        let response = Response::try_from(response.as_str()).unwrap();

        let entries = request.p_asserted_identity_entries().unwrap();
        assert_eq!(response.p_asserted_identity_entries().unwrap(), entries);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].display_name.as_deref(), Some("Alice"));
        assert_eq!(entries[1].uri.to_string(), "tel:+15551234567");

        let first = request.p_asserted_identity_header().unwrap();
        assert_eq!(first.typed().unwrap().entries, entries[..1]);

        let typed = PAssertedIdentity::from_entries(entries);
        let printed = r#""Alice" <sip:alice@example.com>, <tel:+15551234567>"#;
        assert_eq!(String::from(typed.clone()), printed);

        let untyped: crate::sip::headers::untyped::PAssertedIdentity = typed.clone().into();
        assert_eq!(untyped.value(), printed);
        assert_eq!(untyped.typed().unwrap(), typed);
        assert_eq!(Header::from(typed), Header::PAssertedIdentity(untyped));
    }
}
