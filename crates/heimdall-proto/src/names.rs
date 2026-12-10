//! How names are written and compared, with PRECIS (RFC 8264), so that two
//! spellings of one name are one name everywhere: on the server, in
//! addresses, and in the room ids public channels get from their names.
//!
//! * Account names follow the username profiles of RFC 8265: letters and
//!   digits of any script and the usual ASCII punctuation, no spaces. A
//!   name is kept as it was typed (`UsernameCasePreserved`) and compared
//!   in lower case (`UsernameCaseMapped`), both normalized (NFC, wide and
//!   narrow forms made the same).
//! * Channel names follow the nickname profile of RFC 8266: nearly any
//!   text, with spaces. A name is kept with its spaces tidied, and
//!   compared in lower case after compatibility normalization (NFKC).

use precis_core::profile::{Profile, Rules, stabilize};
use precis_profiles::{Nickname, UsernameCaseMapped, UsernameCasePreserved};

use crate::MAX_NAME_CHARS;

/// Checks an account name and returns it as it is stored: as typed, in
/// normal form. Names are 1 to [`MAX_NAME_CHARS`] characters.
pub fn validate_username(raw: &str) -> Result<String, String> {
    let name = raw.trim();
    if name.is_empty() {
        return Err("name is empty".into());
    }
    if name.contains('@') {
        // Reserved for addresses: name@domain.
        return Err("name cannot contain @".into());
    }
    let name = UsernameCasePreserved::new()
        .enforce(name)
        .map_err(|_| "name has characters that account names cannot have (such as spaces)")?;
    // Whatever is stored must also have a form to compare by.
    if UsernameCaseMapped::new().enforce(name.as_ref()).is_err() {
        return Err("name has characters that account names cannot have".into());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("name is longer than {MAX_NAME_CHARS} characters"));
    }
    Ok(name.into_owned())
}

/// Checks a channel name and returns it as it is stored: as typed, with
/// spaces at the ends dropped and runs of spaces made one.
pub fn validate_channel_name(raw: &str) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("name is empty".into());
    }
    if raw.contains('@') {
        return Err("name cannot contain @".into());
    }
    let name = Nickname::new()
        .enforce(raw)
        .map_err(|_| "name has characters that channel names cannot have")?;
    if channel_compare_form(&name).is_none() {
        return Err("name has characters that channel names cannot have".into());
    }
    if name.chars().count() > MAX_NAME_CHARS {
        return Err(format!("name is longer than {MAX_NAME_CHARS} characters"));
    }
    Ok(name.into_owned())
}

/// The key account names are compared by: two names are the same account
/// when their keys are equal. For text that is no valid account name the
/// key is its lower case, which no valid name's key equals unless the two
/// are spelled the same anyway.
pub fn user_key(name: &str) -> String {
    let name = name.trim();
    match UsernameCaseMapped::new().enforce(name) {
        Ok(key) => key.into_owned(),
        Err(_) => name.to_lowercase(),
    }
}

/// A channel name as RFC 8266 compares nicknames: spaces tidied, lower
/// case, NFKC, repeated until it no longer changes.
fn channel_compare_form(name: &str) -> Option<String> {
    let profile = Nickname::new();
    stabilize(name, |s| {
        let s = profile.prepare(s)?;
        let s = profile.additional_mapping_rule(s)?;
        let s = profile.case_mapping_rule(s)?;
        profile.normalization_rule(s)
    })
    .ok()
    .map(|key| key.into_owned())
}

/// The key channel names are compared by, and that a public channel's room
/// comes from. As [`user_key`], with the channel name rules.
pub fn channel_key(name: &str) -> String {
    channel_compare_form(name).unwrap_or_else(|| name.trim().to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_names() {
        assert_eq!(validate_username("  Kim ").unwrap(), "Kim");
        assert_eq!(user_key("Kim"), "kim");
        assert_eq!(user_key(" KIM "), "kim");
        // Composed and decomposed spellings are one name.
        let composed = "\u{c5}sa";
        let decomposed = "A\u{30a}sa";
        assert_eq!(validate_username(decomposed).unwrap(), composed);
        assert_eq!(user_key(composed), user_key(decomposed));
        assert_eq!(user_key(composed), "\u{e5}sa");
        // Wide letters are the usual ones.
        assert_eq!(user_key("\u{ff2b}im"), "kim");
        // No spaces, no @, not empty, not too long, no control characters.
        assert!(validate_username("kim lee").is_err());
        assert!(validate_username("kim@example.org").is_err());
        assert!(validate_username("   ").is_err());
        assert!(validate_username(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
        assert!(validate_username("a\u{7}b").is_err());
        assert!(validate_username("kim.lee-2_x").is_ok());
        // Text that is no name still has a key, of its own.
        assert_eq!(user_key("Kim Lee"), "kim lee");
    }

    #[test]
    fn channel_names() {
        assert_eq!(
            validate_channel_name("  Book   club ").unwrap(),
            "Book club"
        );
        assert_eq!(channel_key("Book   Club "), "book club");
        assert_eq!(channel_key("book club"), "book club");
        assert_eq!(channel_key("General"), channel_key(" general "));
        // Compatibility forms are the same channel: a ligature, wide letters.
        assert_eq!(channel_key("o\u{fb03}ce"), "office");
        assert_eq!(channel_key("\u{ff27}eneral"), "general");
        assert_ne!(channel_key("general"), channel_key("generals"));
        assert!(validate_channel_name("a@b").is_err());
        assert!(validate_channel_name(" ").is_err());
        assert!(validate_channel_name("a\u{7}b").is_err());
        assert!(validate_channel_name(&"x".repeat(MAX_NAME_CHARS + 1)).is_err());
    }
}
