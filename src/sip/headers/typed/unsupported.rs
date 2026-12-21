use super::parse_helpers::is_token;
use super::Require;
use crate::prelude::*;
use crate::sip::{Error, Header};

/// The option tags in an `Unsupported` header (RFC 3261 §20.40).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Unsupported {
    pub option_tags: Vec<String>,
}

impl Unsupported {
    pub fn parse(s: &str) -> Result<Self, Error> {
        let option_tags = s
            .split(',')
            .map(str::trim)
            .map(|tag| {
                if !is_token(tag) {
                    return Err(Error::ParseError(format!("invalid option tag: {tag}")));
                }
                Ok(tag.to_string())
            })
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Unsupported { option_tags })
    }
}

impl core::fmt::Display for Unsupported {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.option_tags.join(", "))
    }
}

impl core::convert::From<Vec<String>> for Unsupported {
    fn from(option_tags: Vec<String>) -> Self {
        Unsupported { option_tags }
    }
}

impl core::convert::From<Require> for Unsupported {
    fn from(r: Require) -> Self {
        Unsupported::from(r.option_tags)
    }
}

impl core::convert::From<Unsupported> for String {
    fn from(u: Unsupported) -> String {
        u.to_string()
    }
}

impl core::convert::From<Unsupported> for Header {
    fn from(u: Unsupported) -> Header {
        Header::Unsupported(crate::sip::headers::untyped::Unsupported::new(
            u.to_string(),
        ))
    }
}

impl<'a> super::TypedHeader<'a> for Unsupported {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::make_header;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_a_list_of_option_tags() {
        let unsupported = Unsupported::parse(" 100rel , Timer ").unwrap();
        assert_eq!(
            unsupported,
            Unsupported::from(vec!["100rel".into(), "Timer".into()])
        );
        assert_eq!(unsupported.to_string(), "100rel, Timer");
        assert_eq!(
            Unsupported::parse(&unsupported.to_string()).unwrap(),
            unsupported
        );
    }

    #[test]
    fn parse_reads_a_single_option_tag() {
        let unsupported = Unsupported::parse("replaces").unwrap();
        assert_eq!(unsupported.option_tags, vec!["replaces"]);
    }

    #[test]
    fn parse_rejects_an_invalid_option_tag() {
        for value in ["", "timer,", "timer,,replaces", "timer, bad tag", "foo/bar"] {
            assert!(Unsupported::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn converts_all_option_tags_from_require() {
        let require = Require::parse("100rel, timer").unwrap();
        let unsupported = Unsupported::from(require);
        assert_eq!(unsupported.option_tags, vec!["100rel", "timer"]);
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::Unsupported::new("100rel, timer");
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.option_tags, vec!["100rel", "timer"]);
        let header = Header::from(typed.clone());
        assert_eq!(crate::sip::Unsupported::from(typed), untyped);
        assert_eq!(header, Header::Unsupported(untyped));
        assert_eq!(header.name(), "Unsupported");
        assert_eq!(header.value(), "100rel, timer");
        assert_eq!(header.to_string(), "Unsupported: 100rel, timer");
        assert_eq!(make_header("Unsupported", "100rel, timer".into()), header);
    }
}
