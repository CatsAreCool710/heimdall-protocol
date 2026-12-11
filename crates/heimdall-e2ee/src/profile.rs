//! Profiles: the name a person is shown by and their status message,
//! sealed so the server, which keeps and hands them out, learns nothing
//! but that the account has one, when it changes, and its size rounded up
//! to 512 bytes.
//!
//! Each account has a **profile key** (32 random bytes), kept in its vault
//! so all its devices have it. The profile is sealed with XChaCha20-Poly1305
//! under a key derived from it (HKDF-SHA256, `"heimdall profile v1"`), bound
//! to the account's address, and signed inside the seal by the account's
//! identity key, so only someone given the key can read it and nobody who
//! holds the key can pass off a profile of their own as the account's.
//! The account gives the key, with the profile's version ([`ProfileShare`]),
//! to its contacts in invitations and to the members of its conversations
//! in the presence notes sealed for each group.
//!
//! A newer version always wins: devices remember the newest they opened
//! and refuse an older one, so the server cannot hand an old profile back.
//! To shut out someone who has the key (a contact taken off the list), the
//! account makes a new key and shares it again with those who remain.

use anyhow::{anyhow, bail};
use ed25519_dalek::Signer;
use heimdall_proto::keys::{signed, verify};
use heimdall_proto::{MAX_DISPLAY_NAME, MAX_PROFILE, MAX_STATUS_MESSAGE, from_b64, to_b64};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::account::{AccountSecret, address_form, derive, open, random32, seal};

/// Profiles are padded to a multiple of this many bytes before sealing.
const PROFILE_STEP: usize = 512;

/// What a profile says. Both on one line; empty for none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// The name to show instead of the address, such as "Sam Jones".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub display_name: String,
    /// A short status message, such as "driving".
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
}

impl Profile {
    /// Whether it fits: each part on one line and not too long.
    pub fn check(&self) -> anyhow::Result<()> {
        let fits = |text: &str, max: usize| {
            text.chars().count() <= max && !text.chars().any(char::is_control)
        };
        if !fits(&self.display_name, MAX_DISPLAY_NAME) {
            bail!("a display name is one line of at most {MAX_DISPLAY_NAME} characters");
        }
        if !fits(&self.status, MAX_STATUS_MESSAGE) {
            bail!("a status message is one line of at most {MAX_STATUS_MESSAGE} characters");
        }
        Ok(())
    }
}

/// An account's profile key and the version of its profile now: what the
/// account gives those who may read its profile. Its `Debug` leaves the
/// key out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileShare {
    key: String,
    /// Goes up with every change to the profile, and when the key changes.
    pub version: u64,
}

impl std::fmt::Debug for ProfileShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileShare")
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

impl ProfileShare {
    /// A new, random profile key, at `version`.
    pub fn generate(version: u64) -> ProfileShare {
        let key = Zeroizing::new(random32());
        ProfileShare {
            key: to_b64(&*key),
            version,
        }
    }

    /// The key, if it is well formed.
    fn key(&self) -> Option<Zeroizing<[u8; 32]>> {
        let bytes = Zeroizing::new(from_b64(&self.key)?);
        Some(Zeroizing::new(bytes.as_slice().try_into().ok()?))
    }

    /// Whether the key is well formed.
    pub fn is_valid(&self) -> bool {
        self.key().is_some()
    }

    /// The same key at another version.
    pub fn at(&self, version: u64) -> ProfileShare {
        ProfileShare {
            key: self.key.clone(),
            version,
        }
    }

    /// Whether the two hold the same key, whatever their versions.
    #[cfg(test)]
    pub fn same_key(&self, other: &ProfileShare) -> bool {
        self.key == other.key
    }

    /// The bytes an invitation signs for it: the key, then the version.
    pub(crate) fn signed_bytes(&self) -> Vec<u8> {
        let mut out = from_b64(&self.key).unwrap_or_default();
        out.extend_from_slice(&self.version.to_be_bytes());
        out
    }

    fn seal_key(&self) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        let key = self
            .key()
            .ok_or_else(|| anyhow!("a profile key of the wrong size"))?;
        Ok(derive(&*key, "heimdall profile v1"))
    }
}

/// What is sealed: the profile as JSON, its version, and the identity
/// key's signature over both and the address.
#[derive(Serialize, Deserialize)]
struct SignedProfile {
    version: u64,
    profile: String,
    signature: String,
}

fn profile_message(address: &str, version: u64, profile: &[u8]) -> Vec<u8> {
    signed(
        "profile",
        &[
            address_form(address).as_bytes(),
            &version.to_be_bytes(),
            profile,
        ],
    )
}

fn profile_aad(address: &str) -> Vec<u8> {
    signed("profile seal", &[address_form(address).as_bytes()])
}

impl AccountSecret {
    /// Seals the profile of this account (`address`) with `share`'s key,
    /// as version `share.version`, for the server to keep.
    pub fn seal_profile(
        &self,
        address: &str,
        share: &ProfileShare,
        profile: &Profile,
    ) -> anyhow::Result<Vec<u8>> {
        profile.check()?;
        let body = serde_json::to_string(profile)?;
        let signature = self
            .identity()
            .sign(&profile_message(address, share.version, body.as_bytes()))
            .to_bytes();
        let mut plain = serde_json::to_vec(&SignedProfile {
            version: share.version,
            profile: body,
            signature: to_b64(&signature),
        })?;
        // Padded with spaces, which JSON allows after a value, so the
        // server cannot tell a long name from a short one, or see a
        // status message come and go, from the size.
        plain.resize(plain.len().next_multiple_of(PROFILE_STEP), b' ');
        let sealed = seal(&*share.seal_key()?, &profile_aad(address), &plain);
        if sealed.len() > MAX_PROFILE {
            bail!("the profile is too large");
        }
        Ok(sealed)
    }
}

/// Opens the sealed profile of `address`, whose identity key is
/// `identity_key`, with the profile key in `share`: its version and what it
/// says. Fails unless it opens, is that account's, was signed by its
/// identity key and fits the limits. Whether the version is newer than
/// one seen before is the caller's to check.
pub fn open_profile(
    address: &str,
    identity_key: &[u8],
    share: &ProfileShare,
    sealed: &[u8],
) -> anyhow::Result<(u64, Profile)> {
    if sealed.len() > MAX_PROFILE {
        bail!("the profile is too large");
    }
    let plain = Zeroizing::new(
        open(&*share.seal_key()?, &profile_aad(address), sealed)
            .map_err(|_| anyhow!("the profile does not open with this key"))?,
    );
    let signed: SignedProfile = serde_json::from_slice(&plain)?;
    let signature = from_b64(&signed.signature).unwrap_or_default();
    if !verify(
        identity_key,
        &profile_message(address, signed.version, signed.profile.as_bytes()),
        &signature,
    ) {
        bail!("the profile is not signed by the account");
    }
    let profile: Profile = serde_json::from_str(&signed.profile)?;
    profile.check()?;
    Ok((signed.version, profile))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sam() -> Profile {
        Profile {
            display_name: "Sam Jones".into(),
            status: "driving".into(),
        }
    }

    #[test]
    fn profiles_open_only_with_the_key_for_the_account_that_signed_them() {
        let kim = AccountSecret::generate();
        let share = ProfileShare::generate(3);
        let sealed = kim.seal_profile("kim@a.example", &share, &sam()).unwrap();
        // What the server keeps says nothing in the clear.
        let text = String::from_utf8_lossy(&sealed);
        assert!(!text.contains("Sam") && !text.contains("driving"));
        let (version, profile) =
            open_profile("Kim@A.Example", &kim.identity_key(), &share, &sealed).unwrap();
        assert_eq!((version, profile), (3, sam()));

        // Another key does not open it.
        let other = ProfileShare::generate(3);
        assert!(open_profile("kim@a.example", &kim.identity_key(), &other, &sealed).is_err());
        // Nor does it pass for another account's, even with the key.
        assert!(open_profile("bo@a.example", &kim.identity_key(), &share, &sealed).is_err());
        // Someone holding the key cannot sign a profile as Kim.
        let mallory = AccountSecret::generate();
        let forged = mallory
            .seal_profile("kim@a.example", &share, &sam())
            .unwrap();
        assert!(open_profile("kim@a.example", &kim.identity_key(), &share, &forged).is_err());
        // A changed byte does not open.
        let mut broken = sealed.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert!(open_profile("kim@a.example", &kim.identity_key(), &share, &broken).is_err());
    }

    #[test]
    fn profiles_keep_to_one_short_line() {
        let kim = AccountSecret::generate();
        let share = ProfileShare::generate(1);
        let long = Profile {
            display_name: "x".repeat(MAX_DISPLAY_NAME + 1),
            status: String::new(),
        };
        assert!(kim.seal_profile("kim@a.example", &share, &long).is_err());
        let two_lines = Profile {
            display_name: "Sam\nJones".into(),
            status: String::new(),
        };
        assert!(
            kim.seal_profile("kim@a.example", &share, &two_lines)
                .is_err()
        );
        let longest = Profile {
            display_name: "é".repeat(MAX_DISPLAY_NAME),
            status: "s".repeat(MAX_STATUS_MESSAGE),
        };
        let sealed = kim.seal_profile("kim@a.example", &share, &longest).unwrap();
        assert!(sealed.len() <= MAX_PROFILE);
        assert_eq!(
            open_profile("kim@a.example", &kim.identity_key(), &share, &sealed)
                .unwrap()
                .1,
            longest
        );
        // Padded: a short name, a longer one and a status message all
        // seal to the same size.
        let size = |name: &str, status: &str| {
            let profile = Profile {
                display_name: name.into(),
                status: status.into(),
            };
            kim.seal_profile("kim@a.example", &share, &profile)
                .unwrap()
                .len()
        };
        assert_eq!(size("", ""), size("Sam Jones", "driving until six"));
    }

    #[test]
    fn shares_keep_their_key_out_of_logs() {
        let share = ProfileShare::generate(9);
        let shown = format!("{share:?}");
        assert!(!shown.contains(&share.key), "{shown}");
        assert!(shown.contains('9'));
        assert!(share.at(10).same_key(&share));
        assert!(!ProfileShare::generate(9).same_key(&share));
        let bad = ProfileShare {
            key: "short".into(),
            version: 1,
        };
        assert!(!bad.is_valid());
    }
}
