use super::parse_helpers::param_value;
use crate::prelude::*;
use crate::sip::{
    uri::{parse_params, Param, Tag},
    Error, Header,
};

/// Typed `Replaces` header (RFC 3891 §6.1).
///
/// ```text
/// Replaces: 98732@sip.example.com;from-tag=r33th4x0r;to-tag=ff87ff
/// Replaces: 12adf2f34456gs5;to-tag=12345;from-tag=54321;early-only
/// ```
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Replaces {
    /// `Call-ID` of the dialog to replace.
    pub call_id: String,
    /// `to-tag` — the local tag of that dialog at the receiving UA.
    pub to_tag: Tag,
    /// `from-tag` — the remote tag of that dialog at the receiving UA. A
    /// tag of `0` (RFC 2543 peers, RFC 3891 §6.1) is kept as written.
    pub from_tag: Tag,
    /// `early-only` — replace the dialog only while it is early.
    pub early_only: bool,
    /// Any other (future) params.
    pub ext: Vec<Param>,
}

impl Replaces {
    /// Parse a `Replaces` header value (`callid *(SEMI replaces-param)`).
    pub fn parse(s: &str) -> Result<Self, Error> {
        let (call_id, params) = match s.split_once(';') {
            Some((call_id, params)) => {
                if params.trim().is_empty() {
                    return Err(Error::ParseError(format!("Replaces empty parameter: {s}")));
                }
                (call_id.trim(), parse_params(params)?)
            }
            None => (s.trim(), vec![]),
        };
        if call_id.is_empty() || call_id.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(Error::ParseError(format!("Replaces invalid Call-ID: {s}")));
        }
        let tag = |name: &str| {
            let same_name = params.iter().filter(
                |p| matches!(p, Param::Other(n, _) if n.value().eq_ignore_ascii_case(name)),
            );
            if same_name.count() > 1 {
                return Err(Error::ParseError(format!("Replaces repeated {name}")));
            }
            let tag = param_value(&params, name)
                .filter(|v| !v.is_empty())
                .map(Tag::new)
                .ok_or_else(|| Error::ParseError(format!("Replaces missing {name}")))?;
            tag.check()?;
            Ok::<_, Error>(tag)
        };
        let mut replaces = Replaces {
            call_id: call_id.to_string(),
            to_tag: tag("to-tag")?,
            from_tag: tag("from-tag")?,
            early_only: false,
            ext: Vec::new(),
        };
        for p in params {
            if let Param::Other(n, v) = &p {
                let name = n.value();
                if name.eq_ignore_ascii_case("to-tag") || name.eq_ignore_ascii_case("from-tag") {
                    continue;
                }
                if name.eq_ignore_ascii_case("early-only") && v.is_none() {
                    replaces.early_only = true;
                    continue;
                }
            }
            replaces.ext.push(p);
        }
        Ok(replaces)
    }
}

impl core::fmt::Display for Replaces {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{};to-tag={};from-tag={}",
            self.call_id, self.to_tag, self.from_tag
        )?;
        if self.early_only {
            write!(f, ";early-only")?;
        }
        for p in &self.ext {
            write!(f, "{}", p)?;
        }
        Ok(())
    }
}

impl core::convert::From<Replaces> for String {
    fn from(r: Replaces) -> String {
        r.to_string()
    }
}

impl core::convert::From<Replaces> for Header {
    fn from(r: Replaces) -> Header {
        Header::Replaces(crate::sip::headers::Replaces::new(r.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for Replaces {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::prelude::{HeadersExt, ToTypedHeader};
    use crate::sip::Request;

    #[test]
    fn parse_rfc3891_examples() {
        let h = Replaces::parse("98732@sip.example.com;from-tag=r33th4x0r;to-tag=ff87ff").unwrap();
        assert_eq!(h.call_id, "98732@sip.example.com");
        assert_eq!(h.to_tag, Tag::new("ff87ff"));
        assert_eq!(h.from_tag, Tag::new("r33th4x0r"));
        assert!(!h.early_only);
        assert!(h.ext.is_empty());

        let h = Replaces::parse("12adf2f34456gs5;to-tag=12345;from-tag=54321;early-only").unwrap();
        assert_eq!(h.call_id, "12adf2f34456gs5");
        assert!(h.early_only);

        // RFC 2543 peer: a tag of 0 is kept as written.
        let h = Replaces::parse("87134@171.161.34.23;to-tag=24796;from-tag=0").unwrap();
        assert_eq!(h.to_tag, Tag::new("24796"));
        assert_eq!(h.from_tag, Tag::new("0"));
    }

    #[test]
    fn params_in_any_order_and_case() {
        let a =
            Replaces::parse("call-1@example.com;To-Tag=AbC-1;FROM-TAG=XyZ-2;Early-Only").unwrap();
        let b = Replaces::parse("call-1@example.com ;EARLY-ONLY ;from-tag=XyZ-2 ;to-tag=AbC-1")
            .unwrap();
        assert_eq!(a, b);
        assert_eq!(a.to_tag.value(), "AbC-1");
        assert_eq!(a.from_tag.value(), "XyZ-2");
        assert!(a.early_only);
    }

    #[test]
    fn ext_params_preserved() {
        let raw = r#"12adf2f34456gs5;to-tag=12345;from-tag=54321;early-only;custom="a;b=c";x-flag"#;
        let h = Replaces::parse(raw).unwrap();
        assert!(h.early_only);
        assert_eq!(h.ext.len(), 2);
        assert_eq!(h.to_string(), raw);

        // `early-only` is a flag: a valued form is not the flag.
        let raw = "12adf2f34456gs5;to-tag=12345;from-tag=54321;early-only=false";
        let h = Replaces::parse(raw).unwrap();
        assert!(!h.early_only);
        assert_eq!(h.ext.len(), 1);
        assert_eq!(h.to_string(), raw);
    }

    #[test]
    fn rejects_missing_call_id_or_tags() {
        assert!(Replaces::parse("").is_err());
        assert!(Replaces::parse(";to-tag=1;from-tag=2").is_err());
        assert!(Replaces::parse("bad id@host;to-tag=1;from-tag=2").is_err());
        assert!(Replaces::parse("bad\u{7}id@host;to-tag=1;from-tag=2").is_err());
        assert!(Replaces::parse("id@host").is_err());
        assert!(Replaces::parse("id@host;").is_err());
        assert!(Replaces::parse("id@host;to-tag=1").is_err());
        assert!(Replaces::parse("id@host;from-tag=2").is_err());
        assert!(Replaces::parse("id@host;to-tag;from-tag=2").is_err());
        assert!(Replaces::parse("id@host;to-tag=;from-tag=2").is_err());
        assert!(Replaces::parse("id@host;to-tag=1;;from-tag=2").is_err());
    }

    #[test]
    fn rejects_repeated_tags() {
        for raw in [
            "id@host;to-tag=1;from-tag=2;to-tag=3",
            "id@host;to-tag=1;from-tag=2;TO-TAG=1",
            "id@host;To-Tag=1;to-tag=3;from-tag=2",
            "id@host;to-tag=1;from-tag=2;to-tag",
            "id@host;to-tag=1;from-tag=2;to-tag=",
            "id@host;to-tag;to-tag=1;from-tag=2",
        ] {
            let err = Replaces::parse(raw).unwrap_err().to_string();
            assert!(err.contains("repeated to-tag"), "{raw}: {err}");
        }
        for raw in [
            "id@host;to-tag=1;from-tag=2;from-tag=3",
            "id@host;to-tag=1;from-tag=2;FROM-TAG=2",
            "id@host;From-Tag=2;from-tag=3;to-tag=1",
            "id@host;to-tag=1;from-tag=2;from-tag",
            "id@host;to-tag=1;from-tag=2;from-tag=",
        ] {
            let err = Replaces::parse(raw).unwrap_err().to_string();
            assert!(err.contains("repeated from-tag"), "{raw}: {err}");
        }

        // Only a param of exactly that name repeats the tag.
        let raw = r#"id@host;to-tag=1;from-tag=1;x-to-tag=3;note="a;to-tag=4;from-tag=5""#;
        assert_eq!(Replaces::parse(raw).unwrap().to_string(), raw);
    }

    #[test]
    fn display_roundtrip() {
        for raw in [
            "98732@sip.example.com;from-tag=r33th4x0r;to-tag=ff87ff",
            "12adf2f34456gs5;to-tag=12345;from-tag=54321;early-only",
            r#"87134@171.161.34.23;to-tag=24796;from-tag=0;x-note="hello; world""#,
        ] {
            let h = Replaces::parse(raw).unwrap();
            let h2 = Replaces::parse(&h.to_string()).unwrap();
            assert_eq!(h, h2);

            let untyped: crate::sip::headers::untyped::Replaces = h.clone().into();
            assert_eq!(untyped.typed().unwrap(), h);
            assert_eq!(Header::from(h), Header::Replaces(untyped));
        }
    }

    #[test]
    fn request_replaces_header_typed() {
        let req: Request = concat!(
            "INVITE sip:bob@bobster.example.org SIP/2.0\r\n",
            "Via: SIP/2.0/UDP phone2.example.org;branch=z9hG4bK776asdhds\r\n",
            "To: <sip:bob@example.org>\r\n",
            "From: <sip:alice@phone2.example.org>;tag=8983\r\n",
            "Call-ID: 09870@phone2.example.org\r\n",
            "CSeq: 1 INVITE\r\n",
            "Contact: <sip:alice@phone2.example.org>\r\n",
            "Require: replaces\r\n",
            "Replaces: 425928@bobster.example.org\r\n",
            " ;to-tag=7743;from-tag=6472;early-only\r\n",
            "Content-Length: 0\r\n",
            "\r\n",
        )
        .try_into()
        .unwrap();

        let h = req.replaces_header().unwrap().typed().unwrap();
        assert_eq!(h.call_id, "425928@bobster.example.org");
        assert_eq!(h.to_tag, Tag::new("7743"));
        assert_eq!(h.from_tag, Tag::new("6472"));
        assert!(h.early_only);
    }
}
