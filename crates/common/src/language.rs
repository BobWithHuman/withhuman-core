//! The language the engine writes to people and their agents in (`WITHHUMAN_LANGUAGE`): the
//! reason of a denied or held Call, and the request for the turn's intent. What the engine
//! records, and what it asks Jev, is the same in both, so the language changes no judgment.

use std::{env, io};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    Korean,
    English,
}

impl Language {
    /// `WITHHUMAN_LANGUAGE`: `ko` or unset, else `en`.
    pub fn from_env() -> io::Result<Self> {
        Self::parse(env::var("WITHHUMAN_LANGUAGE").ok().as_deref())
            .map_err(|message| io::Error::new(io::ErrorKind::InvalidInput, message))
    }

    pub fn parse(value: Option<&str>) -> Result<Self, String> {
        match value.map(str::trim) {
            None | Some("" | "ko") => Ok(Self::Korean),
            Some("en") => Ok(Self::English),
            Some(other) => Err(format!("invalid WITHHUMAN_LANGUAGE {other:?}: ko or en")),
        }
    }
}

/// One message in every language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Text {
    pub ko: &'static str,
    pub en: &'static str,
}

impl Text {
    pub fn get(self, language: Language) -> &'static str {
        match language {
            Language::Korean => self.ko,
            Language::English => self.en,
        }
    }

    pub fn to(self, language: Language) -> String {
        self.get(language).to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn korean_is_the_default_and_nothing_else_is_guessed() {
        assert_eq!(Language::parse(None), Ok(Language::Korean));
        assert_eq!(Language::parse(Some("")), Ok(Language::Korean));
        assert_eq!(Language::parse(Some("ko")), Ok(Language::Korean));
        assert_eq!(Language::parse(Some(" en ")), Ok(Language::English));
        assert!(Language::parse(Some("fr")).is_err());
    }
}
