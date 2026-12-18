use super::parse_helpers::{
    parse_display_uri_params_str, split_comma_entries, write_display_name_addr,
};
use super::replaces::Replaces;
use crate::prelude::*;
use crate::sip::{event_packages::percent_decode, uri::Param, Error, Header, Uri};

/// Typed `Refer-To` header (RFC 3515 §2.1).
///
/// ```text
/// Refer-To: sip:alice@atlanta.example.com
/// Refer-To: <sip:dave@denver.example.org?Replaces=12345%40192.168.118.3%3Bto-tag%3D12345%3Bfrom-tag%3D5FFE-3994>
/// Refer-To: <sip:carol@cleveland.example.org;method=SUBSCRIBE>
/// ```
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct ReferTo {
    pub display_name: Option<String>,
    /// The referred-to URI. Its headers (`?Replaces=...`) are kept in
    /// `uri.headers`.
    pub uri: Uri,
    pub params: Vec<Param>,
}

impl ReferTo {
    /// Parse a `Refer-To` header value. RFC 3515 §2.4.1 allows exactly one
    /// value, so a comma-joined list is an error.
    pub fn parse(s: &str) -> Result<Self, Error> {
        if split_comma_entries(s).len() != 1 {
            return Err(Error::ParseError(format!(
                "Refer-To must be a single value: {s}"
            )));
        }
        let (display_name, uri, params) = parse_display_uri_params_str(s)?;
        Ok(ReferTo {
            display_name,
            uri,
            params,
        })
    }

    /// Return the parsed `Replaces` header from `self.uri.headers`, if present.
    ///
    /// Header names are percent-decoded once before ASCII case-insensitive
    /// comparison. The matching value is percent-decoded once and parsed with
    /// [`Replaces::parse`]. Returns `Ok(None)` if the URI carries no `Replaces`
    /// header, and `Err` if it is empty, repeated, or malformed.
    pub fn replaces(&self) -> Result<Option<Replaces>, Error> {
        let mut found: Option<&str> = None;
        for (name, value) in &self.uri.headers {
            if percent_decode(name).eq_ignore_ascii_case("replaces") {
                if found.is_some() {
                    return Err(Error::ParseError(
                        "repeated Replaces header in Refer-To URI".into(),
                    ));
                }
                found = Some(value.as_str());
            }
        }
        let Some(raw) = found else {
            return Ok(None);
        };
        if raw.trim().is_empty() {
            return Err(Error::ParseError(
                "empty Replaces header in Refer-To URI".into(),
            ));
        }
        let decoded = percent_decode(raw);
        Replaces::parse(&decoded).map(Some)
    }
}

impl core::fmt::Display for ReferTo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write_display_name_addr(f, &self.display_name, &self.uri)?;
        for p in &self.params {
            write!(f, "{}", p)?;
        }
        Ok(())
    }
}

impl core::convert::From<Uri> for ReferTo {
    fn from(uri: Uri) -> Self {
        Self {
            display_name: None,
            uri,
            params: vec![],
        }
    }
}

impl core::convert::From<ReferTo> for String {
    fn from(r: ReferTo) -> String {
        r.to_string()
    }
}

impl core::convert::From<ReferTo> for Header {
    fn from(r: ReferTo) -> Header {
        Header::ReferTo(crate::sip::headers::untyped::ReferTo::new(r.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for ReferTo {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::{HeadersExt, ToTypedHeader};
    use crate::sip::uri::{parse_uri, Tag};
    use crate::sip::{Method, Request};

    #[test]
    fn parse_bracketed_unbracketed_and_display_name() {
        let plain = ReferTo::parse("sip:alice@atlanta.example.com").unwrap();
        assert_eq!(plain.display_name, None);
        assert_eq!(plain.uri.to_string(), "sip:alice@atlanta.example.com");
        assert!(plain.params.is_empty());
        assert_eq!(plain.to_string(), "<sip:alice@atlanta.example.com>");

        let bracketed = ReferTo::parse("<sip:alice@atlanta.example.com>").unwrap();
        assert_eq!(bracketed, plain);

        let named = ReferTo::parse("\"Alice, Smith\" <sip:alice@atlanta.example.com>").unwrap();
        assert_eq!(named.display_name.as_deref(), Some("Alice, Smith"));
        assert_eq!(named.uri.to_string(), "sip:alice@atlanta.example.com");
        assert_eq!(
            named.to_string(),
            "\"Alice, Smith\" <sip:alice@atlanta.example.com>"
        );
        assert_eq!(ReferTo::parse(&named.to_string()).unwrap(), named);

        let token_named = ReferTo::parse("Alice Smith <sip:alice@atlanta.example.com>").unwrap();
        assert_eq!(token_named.display_name.as_deref(), Some("Alice Smith"));
        assert_eq!(
            token_named.to_string(),
            "\"Alice Smith\" <sip:alice@atlanta.example.com>"
        );
    }

    #[test]
    fn uri_headers_are_kept_including_repeated_and_empty() {
        let raw = "<sip:bob@biloxi.example.net?Subject=hello&X-Empty=&X-Dup=1&X-Dup=2>";
        let rt = ReferTo::parse(raw).unwrap();
        assert_eq!(
            rt.uri.headers,
            vec![
                ("Subject".into(), "hello".into()),
                ("X-Empty".into(), "".into()),
                ("X-Dup".into(), "1".into()),
                ("X-Dup".into(), "2".into()),
            ]
        );
        assert_eq!(rt.to_string(), raw);
        assert_eq!(ReferTo::parse(&rt.to_string()).unwrap(), rt);
    }

    #[test]
    fn method_param_in_bracketed_uri_and_unbracketed_header_param() {
        // Bracketed: `;method=...` is a URI parameter parsed as Param::Method.
        let invite = ReferTo::parse("<sip:carol@cleveland.example.org;method=INVITE>").unwrap();
        assert_eq!(invite.uri.params, vec![Param::Method(Method::Invite)]);
        assert!(invite.params.is_empty());

        let subscribe =
            ReferTo::parse("\"Carol\" <sip:carol@cleveland.example.org;method=SUBSCRIBE>").unwrap();
        assert_eq!(subscribe.display_name.as_deref(), Some("Carol"));
        assert_eq!(subscribe.uri.params, vec![Param::Method(Method::Subscribe)]);
        assert!(subscribe.params.is_empty());

        // Without angle brackets the parameter belongs to the header, as
        // in To, From and Contact.
        let unbracketed = ReferTo::parse("sip:a@b;method=INVITE").unwrap();
        assert!(unbracketed.uri.params.is_empty());
        assert_eq!(unbracketed.params, vec![Param::Method(Method::Invite)]);
    }

    #[test]
    fn header_params_preserved() {
        let raw = r#"<sip:alice@example.com>;x-note="a; b, c";x-flag"#;
        let rt = ReferTo::parse(raw).unwrap();
        assert_eq!(rt.params.len(), 2);
        assert_eq!(rt.to_string(), raw);
        assert_eq!(ReferTo::parse(&rt.to_string()).unwrap(), rt);
    }

    #[test]
    fn rejects_malformed_inputs() {
        assert!(ReferTo::parse("").is_err());

        // Missing '>'
        assert!(ReferTo::parse("<sip:alice@example.com").is_err());

        // Text after '>' that is not a parameter
        assert!(ReferTo::parse("<sip:alice@example.com>extra").is_err());

        // Unbracketed URI with '?' headers (RFC 3261 §20)
        assert!(ReferTo::parse("sip:a@b?Replaces=x").is_err());
    }

    #[test]
    fn rejects_a_list_of_values() {
        assert!(ReferTo::parse("<sip:a@b>, <sip:c@d>").is_err());
        assert!(ReferTo::parse("<sip:a@b>;x=1, <sip:c@d>").is_err());
        assert!(ReferTo::parse("sip:a@b, sip:c@d").is_err());
        assert!(ReferTo::parse("tel:+1234,tel:+5678").is_err());

        // A quoted-pair does not end the quoted string, so the comma after
        // it still separates two values.
        assert!(ReferTo::parse(r#""a\"" <sip:a@b>;x=1, <sip:c@d>"#).is_err());

        // A comma inside a quoted string is part of one value.
        let named = ReferTo::parse(r#""a\"b, c" <sip:x@y>"#).unwrap();
        assert_eq!(named.display_name.as_deref(), Some(r#"a"b, c"#));
        assert_eq!(ReferTo::parse(&named.to_string()).unwrap(), named);
    }

    #[test]
    fn request_refer_to_header_typed_and_conversions() {
        let req: Request = concat!(
            "REFER sip:bob@biloxi.example.com SIP/2.0\r\n",
            "Via: SIP/2.0/UDP agenta.atlanta.example.com;branch=z9hG4bK2293940223\r\n",
            "To: <sip:bob@biloxi.example.com>;tag=193402342\r\n",
            "From: <sip:alice@atlanta.example.com>;tag=4992881234\r\n",
            "Call-ID: 898234234@agenta.atlanta.example.com\r\n",
            "CSeq: 93809823 REFER\r\n",
            "Max-Forwards: 70\r\n",
            "Refer-To: \"Carol\" <sip:carol@cleveland.example.org;method=INVITE>;x-ref=1\r\n",
            "Contact: <sip:alice@agenta.atlanta.example.com>\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .try_into()
        .unwrap();

        let rt = req.refer_to_header().unwrap().typed().unwrap();
        assert_eq!(rt.display_name.as_deref(), Some("Carol"));
        assert_eq!(
            rt.uri.to_string(),
            "sip:carol@cleveland.example.org;method=INVITE"
        );
        assert_eq!(rt.uri.params, vec![Param::Method(Method::Invite)]);
        assert!(matches!(
            rt.params.as_slice(),
            [Param::Other(n, Some(v))] if n.value() == "x-ref" && v.value() == "1"
        ));

        let printed = rt.to_string();
        let as_string: String = rt.clone().into();
        assert_eq!(as_string, printed);

        let untyped: crate::sip::headers::untyped::ReferTo = rt.clone().into();
        assert_eq!(untyped.value(), printed);
        assert_eq!(untyped.typed().unwrap(), rt);

        let header: Header = rt.clone().into();
        assert_eq!(header, Header::ReferTo(untyped));

        let from_uri = ReferTo::from(parse_uri("sip:carol@example.org").unwrap());
        assert_eq!(from_uri.to_string(), "<sip:carol@example.org>");
    }

    #[test]
    fn replaces_extracts_and_decodes_once() {
        // RFC 3515 §2.1 example
        let rt = ReferTo::parse(
            "<sip:dave@denver.example.org?Replaces=12345%40192.168.118.3%3Bto-tag%3D12345%3Bfrom-tag%3D5FFE-3994>",
        )
        .unwrap();
        let rep = rt.replaces().unwrap().unwrap();
        assert_eq!(rep.call_id, "12345@192.168.118.3");
        assert_eq!(rep.to_tag, Tag::new("12345"));
        assert_eq!(rep.from_tag, Tag::new("5FFE-3994"));
        assert!(!rep.early_only);

        // Case-insensitive header name and single percent-decoding:
        // `%2520` decodes once to `%20` (valid word chars), not twice to a space.
        let once = ReferTo::parse(
            "<sip:dave@denver.example.org?replaces=id%2520%40host%3Bto-tag%3D1%3Bfrom-tag%3D2>",
        )
        .unwrap();
        let rep_once = once.replaces().unwrap().unwrap();
        assert_eq!(rep_once.call_id, "id%20@host");
        assert_eq!(rep_once.to_tag, Tag::new("1"));
        assert_eq!(rep_once.from_tag, Tag::new("2"));

        // Absent Replaces header returns Ok(None).
        let none = ReferTo::parse("<sip:dave@denver.example.org?Subject=hi>").unwrap();
        assert_eq!(none.replaces().unwrap(), None);
        let plain = ReferTo::parse("sip:dave@denver.example.org").unwrap();
        assert_eq!(plain.replaces().unwrap(), None);
    }

    #[test]
    fn replaces_decodes_escaped_name_once() {
        let rt = ReferTo::parse("<sip:a@b?%52eplaces=id%40h%3Bto-tag%3D1%3Bfrom-tag%3D2>").unwrap();
        assert_eq!(rt.replaces().unwrap().unwrap().call_id, "id@h");

        let twice = ReferTo::parse("<sip:a@b?%2552eplaces=hi>").unwrap();
        assert_eq!(twice.replaces().unwrap(), None);
    }

    #[test]
    fn replaces_matches_escaped_name_case_insensitively() {
        let rt = ReferTo::parse("<sip:a@b?%72EPLACES=id%40h%3Bto-tag%3D1%3Bfrom-tag%3D2>").unwrap();
        assert_eq!(rt.replaces().unwrap().unwrap().call_id, "id@h");
    }

    #[test]
    fn replaces_rejects_plain_and_escaped_names_together() {
        let repeated = ReferTo::parse(
            "<sip:a@b?Replaces=a%40h%3Bto-tag%3D1%3Bfrom-tag%3D2&%52eplaces=b%40h%3Bto-tag%3D3%3Bfrom-tag%3D4>",
        )
        .unwrap();
        assert!(repeated.replaces().is_err());
    }

    #[test]
    fn replaces_ignores_other_escaped_name() {
        let rt = ReferTo::parse("<sip:a@b?%53ubject=hi>").unwrap();
        assert_eq!(rt.replaces().unwrap(), None);
    }

    #[test]
    fn replaces_ignores_incomplete_escape_in_name() {
        let rt = ReferTo::parse("<sip:a@b?Replaces%5=hi>").unwrap();
        assert_eq!(rt.replaces().unwrap(), None);
    }

    #[test]
    fn replaces_rejects_empty_repeated_and_malformed() {
        // Empty
        let empty = ReferTo::parse("<sip:dave@denver.example.org?Replaces=>").unwrap();
        assert!(empty.replaces().is_err());

        let bare = ReferTo::parse("<sip:dave@denver.example.org?Replaces>").unwrap();
        assert!(bare.replaces().is_err());

        let encoded_space = ReferTo::parse("<sip:dave@denver.example.org?Replaces=%20>").unwrap();
        assert!(encoded_space.replaces().is_err());

        // Repeated (including differing case)
        let repeated = ReferTo::parse(
            "<sip:dave@denver.example.org?Replaces=a%40h%3Bto-tag%3D1%3Bfrom-tag%3D2&replaces=b%40h%3Bto-tag%3D3%3Bfrom-tag%3D4>",
        )
        .unwrap();
        assert!(repeated.replaces().is_err());

        // Malformed (missing required tags)
        let malformed =
            ReferTo::parse("<sip:dave@denver.example.org?Replaces=12345%40host>").unwrap();
        assert!(malformed.replaces().is_err());
    }
}
