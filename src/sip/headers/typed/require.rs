use super::parse_helpers::is_token;
use crate::prelude::*;
use crate::sip::{Error, Header};

/// The option tags in a `Require` header (RFC 3261 §20.32).
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Require {
    pub option_tags: Vec<String>,
}

impl Require {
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
        Ok(Require { option_tags })
    }
}

impl core::fmt::Display for Require {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}", self.option_tags.join(", "))
    }
}

impl core::convert::From<Vec<String>> for Require {
    fn from(option_tags: Vec<String>) -> Self {
        Require { option_tags }
    }
}

impl core::convert::From<Require> for String {
    fn from(r: Require) -> String {
        r.to_string()
    }
}

impl core::convert::From<Require> for Header {
    fn from(r: Require) -> Header {
        Header::Require(crate::sip::headers::untyped::Require::new(r.to_string()))
    }
}

impl<'a> super::TypedHeader<'a> for Require {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sip::headers::make_header;
    use crate::sip::prelude::ToTypedHeader;

    #[test]
    fn parse_reads_a_list_of_option_tags() {
        let require = Require::parse(" 100rel , Timer ").unwrap();
        assert_eq!(
            require,
            Require::from(vec!["100rel".into(), "Timer".into()])
        );
        assert_eq!(require.to_string(), "100rel, Timer");
        assert_eq!(Require::parse(&require.to_string()).unwrap(), require);
    }

    #[test]
    fn parse_reads_a_single_option_tag() {
        let require = Require::parse("replaces").unwrap();
        assert_eq!(require.option_tags, vec!["replaces"]);
    }

    #[test]
    fn parse_rejects_an_invalid_option_tag() {
        for value in ["", "timer,", "timer,,replaces", "timer, bad tag", "foo/bar"] {
            assert!(Require::parse(value).is_err(), "{value}");
        }
    }

    #[test]
    fn untyped_header_converts_both_ways() {
        let untyped = crate::sip::headers::untyped::Require::new("100rel, timer");
        let typed = untyped.typed().unwrap();
        assert_eq!(typed.option_tags, vec!["100rel", "timer"]);
        let header = Header::from(typed.clone());
        assert_eq!(crate::sip::Require::from(typed), untyped);
        assert_eq!(header, Header::Require(untyped));
        assert_eq!(header.name(), "Require");
        assert_eq!(header.value(), "100rel, timer");
        assert_eq!(header.to_string(), "Require: 100rel, timer");
        assert_eq!(make_header("Require", "100rel, timer".into()), header);
    }
}
