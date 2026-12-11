//! An account's own secrets, shared by its devices and nobody else.
//!
//! Everything comes from one 32-byte **account secret**: the identity key
//! that signs the account's devices, the inbox key invitations are sealed
//! to, and the key that seals the vault. A new device gets the secret from
//! one the account already has, by [linking](Link) with a short code.

use anyhow::{anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use crypto_box::{PublicKey as BoxPublic, SecretKey as BoxSecret};
use ed25519_dalek::{Signer, SigningKey};
use heimdall_proto::keys::{DeviceEntry, DeviceList, SignedDeviceList, signed};
use heimdall_proto::moderation::{Policy, Roster, SignedPolicy, SignedRoster};
use heimdall_proto::{DeviceCert, IdentityInfo, from_b64, to_b64};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

use crate::profile::ProfileShare;

/// A key derived from a secret, wiped from memory when dropped.
pub(crate) fn derive(secret: &[u8], label: &str) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, secret)
        .expand(label.as_bytes(), out.as_mut())
        .expect("32 bytes is a valid length");
    out
}

/// A secret of 32 bytes from opened plaintext, which is wiped.
fn secret_from(plain: Zeroizing<Vec<u8>>) -> anyhow::Result<AccountSecret> {
    let bytes: &[u8; 32] = plain
        .as_slice()
        .try_into()
        .map_err(|_| anyhow!("the account secret has the wrong size"))?;
    Ok(AccountSecret(*bytes))
}

/// 32 random bytes.
pub fn random32() -> [u8; 32] {
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// Seals with XChaCha20-Poly1305 under a random nonce, which goes in front.
pub(crate) fn seal(key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let sealed = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("sealing cannot fail");
    [nonce.as_slice(), &sealed].concat()
}

pub(crate) fn open(key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
    if sealed.len() < 24 {
        bail!("too short");
    }
    let (nonce, body) = sealed.split_at(24);
    XChaCha20Poly1305::new(key.into())
        .decrypt(XNonce::from_slice(nonce), Payload { msg: body, aad })
        .map_err(|_| anyhow!("does not open with this key"))
}

/// The account secret. Kept by each of the account's devices.
/// Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct AccountSecret([u8; 32]);

impl std::fmt::Debug for AccountSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("AccountSecret(..)")
    }
}

impl AccountSecret {
    /// A new account secret, for an account's first device or to start over.
    pub fn generate() -> AccountSecret {
        AccountSecret(random32())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> AccountSecret {
        AccountSecret(bytes)
    }

    /// A copy of the secret, for keeping it. The copy is the caller's to
    /// wipe (`zeroize`).
    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// The secret, without copying it.
    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub(crate) fn identity(&self) -> SigningKey {
        SigningKey::from_bytes(&derive(&self.0, "heimdall identity key v1"))
    }

    fn inbox(&self) -> BoxSecret {
        // crypto_box wipes its secret key when dropped.
        BoxSecret::from_bytes(*derive(&self.0, "heimdall inbox key v1"))
    }

    fn vault_key(&self) -> Zeroizing<[u8; 32]> {
        derive(&self.0, "heimdall vault key v1")
    }

    /// The public identity key.
    pub fn identity_key(&self) -> Vec<u8> {
        self.identity().verifying_key().to_bytes().to_vec()
    }

    /// The account's published keys.
    pub fn identity_info(&self) -> IdentityInfo {
        let inbox_key = self.inbox().public_key().as_bytes().to_vec();
        let signature = self
            .identity()
            .sign(&IdentityInfo::signed_message(&inbox_key))
            .to_bytes()
            .to_vec();
        IdentityInfo {
            identity_key: self.identity_key(),
            inbox_key,
            signature,
        }
    }

    /// Certifies that the device `device`, with signing key `key`, is this
    /// account's (`address`, `name@domain` in lower case).
    pub fn certify(&self, address: &str, device: &str, key: &[u8]) -> DeviceCert {
        let signature = self
            .identity()
            .sign(&DeviceCert::signed_message(address, device, key))
            .to_bytes()
            .to_vec();
        DeviceCert {
            address: address.to_string(),
            device: device.to_string(),
            key: key.to_vec(),
            signature,
        }
    }

    /// Signs the account's list of its devices, as version `version`.
    pub fn sign_device_list(
        &self,
        address: &str,
        version: u64,
        devices: Vec<DeviceEntry>,
    ) -> SignedDeviceList {
        let list = DeviceList {
            address: address.to_string(),
            version,
            devices,
        };
        let list = serde_json::to_vec(&list).expect("a device list always serializes");
        let signature = self
            .identity()
            .sign(&SignedDeviceList::signed_message(&list))
            .to_bytes()
            .to_vec();
        SignedDeviceList { list, signature }
    }

    /// As a channel admin, signs `action` on a connection whose challenge
    /// is `challenge` ([`heimdall_proto::keys::channel_admin_message`]).
    pub fn sign_admin_action(&self, challenge: &[u8], room: &str, action: &str) -> Vec<u8> {
        let message = heimdall_proto::keys::channel_admin_message(challenge, room, action);
        self.identity().sign(&message).to_bytes().to_vec()
    }

    /// As a channel admin, signs moving the channel from room `from` to
    /// room `to`, with `version` the version of its rules there, for
    /// members to check against the admins they know.
    pub fn sign_move(&self, from: &str, to: &str, version: u64) -> Vec<u8> {
        let message = heimdall_proto::keys::channel_move_message(from, to, version);
        self.identity().sign(&message).to_bytes().to_vec()
    }

    /// As a channel admin, signs the channel's rules.
    pub fn sign_policy(&self, policy: &Policy) -> SignedPolicy {
        let bytes = serde_json::to_vec(policy).expect("rules always serialize");
        let signature = self
            .identity()
            .sign(&SignedPolicy::signed_message(&bytes))
            .to_bytes()
            .to_vec();
        SignedPolicy {
            policy: bytes,
            by: self.identity_key(),
            signature,
        }
    }

    /// Signs a roster of a channel's admins: as its creator the first, as
    /// one of its admins the next.
    pub fn sign_roster(&self, roster: &Roster) -> SignedRoster {
        let bytes = serde_json::to_vec(roster).expect("a roster always serializes");
        let signature = self
            .identity()
            .sign(&SignedRoster::signed_message(&bytes))
            .to_bytes()
            .to_vec();
        SignedRoster {
            roster: bytes,
            by: self.identity_key(),
            signature,
        }
    }

    /// Seals this secret with a recovery key, for the server to keep for
    /// account `address`. Only the key opens it.
    pub fn seal_for_recovery(&self, address: &str, key: &str) -> anyhow::Result<Vec<u8>> {
        let wrap = derive(&recovery_entropy(key)?, "heimdall recovery key v1");
        Ok(seal(&wrap, &recovery_aad(address), &self.0))
    }

    /// Opens the server's sealed copy with the recovery key.
    pub fn recover(address: &str, key: &str, sealed: &[u8]) -> anyhow::Result<AccountSecret> {
        let wrap = derive(&recovery_entropy(key)?, "heimdall recovery key v1");
        let plain = open(&wrap, &recovery_aad(address), sealed)
            .map_err(|_| anyhow!("that recovery key does not open this account's keys"))?;
        secret_from(Zeroizing::new(plain))
    }

    /// Seals the vault for the account's devices.
    pub fn seal_vault(&self, plaintext: &[u8]) -> Vec<u8> {
        seal(&self.vault_key(), b"heimdall vault v1", plaintext)
    }

    pub fn open_vault(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        open(&self.vault_key(), b"heimdall vault v1", sealed)
            .map_err(|_| anyhow!("the vault does not open with this account's key"))
    }

    /// Writes an invitation from this account (`from`) to `to`, whose keys
    /// are `their_keys`, to the room with key `room_key`, sealed so that only
    /// `to`'s devices can read it and nobody can tell who sent it. With
    /// `profile`, it also gives `to` this account's profile key.
    pub fn invite(
        &self,
        from: &str,
        to: &str,
        their_keys: &IdentityInfo,
        room_key: &[u8; 32],
        channel: Option<&str>,
        profile: Option<&ProfileShare>,
    ) -> anyhow::Result<Vec<u8>> {
        if !their_keys.verify() {
            bail!("{to}'s published keys do not check out");
        }
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let signature = self
            .identity()
            .sign(&Invite::signed_message(
                from, to, time, room_key, channel, profile,
            ))
            .to_bytes()
            .to_vec();
        let invite = Invite {
            from: from.into(),
            to: to.into(),
            time,
            identity: self.identity_info(),
            room_key: to_b64(room_key),
            channel: channel.map(str::to_string),
            profile: profile.cloned(),
            signature: to_b64(&signature),
        };
        let key =
            BoxPublic::from_slice(&their_keys.inbox_key).map_err(|_| anyhow!("bad inbox key"))?;
        key.seal(&mut rand::rngs::OsRng, &serde_json::to_vec(&invite)?)
            .map_err(|_| anyhow!("could not seal the invitation"))
    }

    /// Opens an invitation from the inbox, for this account (`me`). Checks
    /// that it was meant for us and that the identity key it carries
    /// signed it. Whether that key really is the sender's (`from`) is for
    /// the caller to check, against the directory or the key it knows for
    /// that contact.
    pub fn open_invite(&self, me: &str, sealed: &[u8]) -> anyhow::Result<Invite> {
        let plain = Zeroizing::new(
            self.inbox()
                .unseal(sealed)
                .map_err(|_| anyhow!("not sealed to this account"))?,
        );
        let invite: Invite = serde_json::from_slice(&plain)?;
        if !heimdall_proto::same_address(&invite.to, me) {
            bail!("an invitation for someone else");
        }
        let room_key = Zeroizing::new(invite.room_key().ok_or_else(|| anyhow!("bad room key"))?);
        let signature = from_b64(&invite.signature).unwrap_or_default();
        if !invite.identity.verify()
            || !heimdall_proto::keys::verify(
                &invite.identity.identity_key,
                &Invite::signed_message(
                    &invite.from,
                    &invite.to,
                    invite.time,
                    &*room_key,
                    invite.channel.as_deref(),
                    invite.profile.as_ref(),
                ),
                &signature,
            )
        {
            bail!("an invitation whose signature does not check out");
        }
        Ok(invite)
    }
}

/// An invitation to talk, left sealed in someone's inbox. Its `Debug`
/// leaves out the room key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Invite {
    /// The sender's address, `name@domain`.
    pub from: String,
    pub to: String,
    /// When it was written, in seconds since 1970, so an old invitation
    /// played again can be told from a new one.
    pub time: u64,
    /// The sender's published keys, as they say.
    pub identity: IdentityInfo,
    room_key: String,
    /// For an invite-only channel: its name. The room key is then the
    /// channel's; otherwise it is a contact conversation's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The sender's profile key and the version of their profile, so
    /// `to` can read their display name and status message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<ProfileShare>,
    signature: String,
}

impl Invite {
    fn signed_message(
        from: &str,
        to: &str,
        time: u64,
        room_key: &[u8],
        channel: Option<&str>,
        profile: Option<&ProfileShare>,
    ) -> Vec<u8> {
        // Always the same fields, each with its length: an empty channel is
        // none (a channel's name is never empty), so an invitation to talk
        // is never taken for one to a channel; an empty profile is none.
        let (from, to) = (address_form(from), address_form(to));
        let time = time.to_be_bytes();
        let profile = profile.map(ProfileShare::signed_bytes).unwrap_or_default();
        signed(
            "invitation",
            &[
                from.as_bytes(),
                to.as_bytes(),
                &time,
                room_key,
                channel.unwrap_or_default().as_bytes(),
                &profile,
            ],
        )
    }

    pub fn room_key(&self) -> Option<[u8; 32]> {
        from_b64(&self.room_key)?.try_into().ok()
    }
}

impl std::fmt::Debug for Invite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Invite")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("time", &self.time)
            .field("identity", &self.identity)
            .field("channel", &self.channel)
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

/// A new recovery key: twelve words (BIP39, 128 random bits), for the
/// user to write down. With it, a device can get the account secret back
/// from the server's sealed copy, with no other device at hand.
pub fn recovery_key() -> Vec<String> {
    let mut entropy = Zeroizing::new([0u8; 16]);
    rand::rngs::OsRng.fill_bytes(entropy.as_mut());
    bip39::Mnemonic::from_entropy(entropy.as_ref())
        .expect("16 bytes is a valid length")
        .words()
        .map(str::to_string)
        .collect()
}

/// Reads a recovery key as typed: case, numbering, commas and extra
/// spaces do not matter.
fn recovery_entropy(typed: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let words: Zeroizing<Vec<String>> = Zeroizing::new(
        typed
            .split(|c: char| !c.is_ascii_alphabetic())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect(),
    );
    let mnemonic = bip39::Mnemonic::parse_normalized(&Zeroizing::new(words.join(" ")))
        .map_err(|e| anyhow!("that is not a recovery key: {e}"))?;
    Ok(Zeroizing::new(mnemonic.to_entropy()))
}

fn recovery_aad(address: &str) -> Vec<u8> {
    signed("recovery", &[address_form(address).as_bytes()])
}

/// Words in each person's half of the safety words: 128 bits written as
/// a BIP39 phrase.
pub const SAFETY_WORDS_EACH: usize = 12;

/// An address as it is signed, hashed and compared: the name in its
/// PRECIS comparison form, the domain in lower case.
pub(crate) fn address_form(address: &str) -> String {
    let (name, domain) = heimdall_proto::split_address(address);
    heimdall_proto::address_key(name, domain.unwrap_or(""))
}

/// Times the hash is repeated for one person's safety words, as Signal
/// does for its safety numbers: it makes searching for a key whose words
/// look alike that much slower.
const SAFETY_ROUNDS: usize = 5200;

/// One person's half of the safety words two contacts compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyWords {
    /// Whose words these are, `name@domain` in lower case.
    pub address: String,
    /// [`SAFETY_WORDS_EACH`] words from the BIP39 English list: 128 bits
    /// and BIP39's four check bits.
    pub words: Vec<&'static str>,
}

/// One account's safety words: a fingerprint of its identity key and
/// address, made the way Signal makes its safety numbers. The key and the
/// address are hashed with SHA-512, again and again with the key, and the
/// first 128 bits are written as twelve words by BIP39 (the `bip39`
/// crate), as a recovery key's bits are.
fn safety_half(address: &str, key: &[u8]) -> SafetyWords {
    let address = address_form(address);
    let mut hash = Sha512::digest(signed("safety words", &[key, address.as_bytes()]));
    for _ in 1..SAFETY_ROUNDS {
        hash = Sha512::new()
            .chain_update(hash)
            .chain_update(key)
            .finalize();
    }
    let words = bip39::Mnemonic::from_entropy(&hash[..16])
        .expect("16 bytes make a BIP39 phrase")
        .words()
        .collect();
    SafetyWords { address, words }
}

/// The words two contacts compare to verify each other: each person's own
/// half, twelve words made from their identity key and address alone, in
/// the same order on both sides (by address). A person's half changes
/// only if their own key does, so it can be read out, printed or posted
/// once and compared by every contact.
pub fn safety_words(a: &str, a_key: &[u8], b: &str, b_key: &[u8]) -> [SafetyWords; 2] {
    let mut halves = [safety_half(a, a_key), safety_half(b, b_key)];
    halves.sort_by(|x, y| x.address.cmp(&y.address));
    halves
}

/// Digits in a linking code.
pub const LINK_CODE_DIGITS: usize = 8;

/// A new linking code: eight random digits.
pub fn link_code() -> String {
    use rand::Rng;
    let digits = rand::distributions::Uniform::from(b'0'..=b'9');
    rand::rngs::OsRng
        .sample_iter(digits)
        .take(LINK_CODE_DIGITS)
        .map(char::from)
        .collect()
}

/// Spaces and dashes typed in a code do not count.
pub fn clean_code(code: &str) -> String {
    code.chars().filter(char::is_ascii_digit).collect()
}

/// One side of linking a device: SPAKE2 with the code, over the server.
pub struct Link {
    state: Spake2<Ed25519Group>,
    /// The message to send the other side.
    pub message: Vec<u8>,
}

impl Link {
    /// Starts linking for the account `address` with `code`.
    pub fn start(address: &str, code: &str) -> Link {
        let (state, message) = Spake2::<Ed25519Group>::start_symmetric(
            &Password::new(Zeroizing::new(clean_code(code)).as_bytes()),
            &Identity::new(format!("heimdall link v1 {}", address_form(address)).as_bytes()),
        );
        Link { state, message }
    }

    fn key(self, theirs: &[u8]) -> anyhow::Result<Zeroizing<[u8; 32]>> {
        let shared = Zeroizing::new(
            self.state
                .finish(theirs)
                .map_err(|_| anyhow!("the other device's linking message is not valid"))?,
        );
        Ok(derive(&shared, "heimdall link key v1"))
    }

    /// The device that has the secret: seals it for the new device.
    pub fn send(self, theirs: &[u8], secret: &AccountSecret) -> anyhow::Result<Vec<u8>> {
        Ok(seal(
            &*self.key(theirs)?,
            b"heimdall link secret v1",
            &secret.0,
        ))
    }

    /// The new device: opens the secret. Fails if the codes did not match.
    pub fn receive(self, theirs: &[u8], sealed: &[u8]) -> anyhow::Result<AccountSecret> {
        let plain = open(&*self.key(theirs)?, b"heimdall link secret v1", sealed)
            .map_err(|_| anyhow!("the code did not match"))?;
        secret_from(Zeroizing::new(plain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invitations_are_sealed_signed_and_addressed() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                None,
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.from, "kim@a.example");
        assert_eq!(invite.room_key(), Some(room));
        assert_eq!(invite.identity.identity_key, kim.identity_key());
        // Not for anyone else, and not openable by anyone else.
        assert!(sam.open_invite("bo@a.example", &sealed).is_err());
        assert!(kim.open_invite("sam@a.example", &sealed).is_err());

        // An invitation to an invite-only channel names it, signed: the
        // name cannot be changed on the way.
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                Some("Book club"),
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.channel.as_deref(), Some("Book club"));
        assert_eq!(invite.room_key(), Some(room));
        assert_eq!(invite.profile, None);

        // One that gives Kim's profile key carries it, signed.
        let share = ProfileShare::generate(4);
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                None,
                Some(&share),
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        assert_eq!(invite.profile, Some(share.clone()));
        let shown = format!("{invite:?}");
        assert!(shown.contains("version: 4"), "{shown}");
    }

    #[test]
    fn a_profile_key_cannot_be_swapped_into_an_invitation() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        let sealed = kim
            .invite(
                "kim@a.example",
                "sam@a.example",
                &sam.identity_info(),
                &room,
                None,
                Some(&ProfileShare::generate(1)),
            )
            .unwrap();
        let mut invite = sam.open_invite("sam@a.example", &sealed).unwrap();
        invite.profile = Some(ProfileShare::generate(2));
        let sealed = BoxPublic::from_slice(&sam.identity_info().inbox_key)
            .unwrap()
            .seal(
                &mut rand::rngs::OsRng,
                &serde_json::to_vec(&invite).unwrap(),
            )
            .unwrap();
        assert!(sam.open_invite("sam@a.example", &sealed).is_err());
    }

    #[test]
    fn an_invitation_to_talk_is_not_one_to_a_channel() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        // Signed as an invitation to talk, then given a channel's name.
        let time = 1;
        let signature = kim
            .identity()
            .sign(&Invite::signed_message(
                "kim@a.example",
                "sam@a.example",
                time,
                &room,
                None,
                None,
            ))
            .to_bytes();
        let invite = Invite {
            from: "kim@a.example".into(),
            to: "sam@a.example".into(),
            time,
            identity: kim.identity_info(),
            room_key: to_b64(&room),
            channel: Some("Lobby".into()),
            profile: None,
            signature: to_b64(&signature),
        };
        let sealed = BoxPublic::from_slice(&sam.identity_info().inbox_key)
            .unwrap()
            .seal(
                &mut rand::rngs::OsRng,
                &serde_json::to_vec(&invite).unwrap(),
            )
            .unwrap();
        assert!(sam.open_invite("sam@a.example", &sealed).is_err());
        // And its Debug gives no key away.
        let shown = format!("{invite:?}");
        assert!(!shown.contains(&to_b64(&room)), "{shown}");
    }

    #[test]
    fn linking_passes_the_secret_only_with_the_same_code() {
        let secret = AccountSecret::generate();
        let code = link_code();
        assert_eq!(code.len(), LINK_CODE_DIGITS);
        let new = Link::start("kim@a.example", &code);
        let old = Link::start("kim@a.example", &format!("{} {}", &code[..4], &code[4..]));
        let (new_msg, old_msg) = (new.message.clone(), old.message.clone());
        let sealed = old.send(&new_msg, &secret).unwrap();
        assert_eq!(new.receive(&old_msg, &sealed).unwrap(), secret);

        let new = Link::start("kim@a.example", &code);
        let wrong = Link::start("kim@a.example", "00000000");
        let (new_msg, wrong_msg) = (new.message.clone(), wrong.message.clone());
        let sealed = wrong.send(&new_msg, &secret).unwrap();
        assert!(new.receive(&wrong_msg, &sealed).is_err());
    }

    #[test]
    fn recovery_keys_open_only_their_account() {
        let secret = AccountSecret::generate();
        let words = recovery_key();
        assert_eq!(words.len(), 12);
        let key = words.join(" ");
        let sealed = secret.seal_for_recovery("kim@a.example", &key).unwrap();
        // Typed loosely: numbered, upper case, commas.
        let typed: String = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {}, ", i + 1, w.to_uppercase()))
            .collect();
        assert_eq!(
            AccountSecret::recover("Kim@a.example", &typed, &sealed).unwrap(),
            secret
        );
        assert!(AccountSecret::recover("bo@a.example", &key, &sealed).is_err());
        let other = recovery_key().join(" ");
        assert!(AccountSecret::recover("kim@a.example", &other, &sealed).is_err());
        assert!(AccountSecret::recover("kim@a.example", "not words at all", &sealed).is_err());
    }

    #[test]
    fn safety_words_match_on_both_sides() {
        let (kim, sam) = (AccountSecret::generate(), AccountSecret::generate());
        let one = safety_words(
            "kim@a.example",
            &kim.identity_key(),
            "Sam@a.example",
            &sam.identity_key(),
        );
        let two = safety_words(
            "sam@a.example",
            &sam.identity_key(),
            "kim@a.example",
            &kim.identity_key(),
        );
        assert_eq!(one, two);
        // In the same order on both sides, each half twelve words long.
        assert_eq!(one[0].address, "kim@a.example");
        assert_eq!(one[1].address, "sam@a.example");
        assert!(one.iter().all(|h| h.words.len() == SAFETY_WORDS_EACH));
        // A person's half is theirs alone: it stays when the other
        // person's key changes, and changes with their own.
        let other = AccountSecret::generate();
        let changed = safety_words(
            "kim@a.example",
            &other.identity_key(),
            "sam@a.example",
            &sam.identity_key(),
        );
        assert_ne!(changed[0], one[0]);
        assert_eq!(changed[1], one[1]);
        // The same key under another address gives other words.
        let moved = safety_words(
            "kim@b.example",
            &kim.identity_key(),
            "sam@a.example",
            &sam.identity_key(),
        );
        assert_ne!(moved[0].words, one[0].words);
    }

    #[test]
    fn admins_sign_with_their_identity_key() {
        use heimdall_proto::moderation::{Admin, ChannelState, NextRoster};
        let (kim, bo) = (AccountSecret::generate(), AccountSecret::generate());
        let admin = |name: &str, s: &AccountSecret| Admin {
            address: format!("{name}@a.example"),
            key: s.identity_key(),
        };
        let first = NextRoster::first("r").roster(vec![admin("kim", &kim)]);
        let mut state = ChannelState::start("r", kim.sign_roster(&first)).unwrap();
        // Someone else cannot start the channel in Kim's name.
        assert!(ChannelState::start("r", bo.sign_roster(&first)).is_none());
        let rules = Policy {
            room: "r".into(),
            version: 1,
            roster: 1,
            ..Default::default()
        };
        state.policy = Some(kim.sign_policy(&rules));
        assert_eq!(state.rules_for("r", None), Some(rules.clone()));
        state.policy = Some(bo.sign_policy(&rules));
        assert_eq!(state.rules_for("r", None), None);
        // Kim makes Bo an admin, and Bo's rules count.
        let next = state.admins(None).unwrap().next().unwrap();
        let both = next.roster(vec![admin("kim", &kim), admin("bo", &bo)]);
        assert!(state.extend(kim.sign_roster(&both)));
        let rules = Policy {
            version: 2,
            roster: 2,
            ..rules
        };
        state.policy = Some(bo.sign_policy(&rules));
        assert_eq!(state.rules_for("r", None), Some(rules));
        // What an admin signs on a connection checks out with their key.
        let action = kim.sign_admin_action(&[4; 32], "r", "talk");
        assert!(heimdall_proto::keys::verify(
            &kim.identity_key(),
            &heimdall_proto::keys::channel_admin_message(&[4; 32], "r", "talk"),
            &action
        ));
        // A signed device list opens with the account's key only.
        let list = kim.sign_device_list(
            "kim@a.example",
            1,
            vec![DeviceEntry {
                device: "device01".into(),
                key: vec![3; 32],
            }],
        );
        assert!(
            list.open(&kim.identity_key())
                .unwrap()
                .has("device01", &[3; 32])
        );
        assert!(list.open(&bo.identity_key()).is_none());
    }

    #[test]
    fn certificates_and_vaults() {
        let kim = AccountSecret::generate();
        let cert = kim.certify("kim@a.example", "device01", &[3; 32]);
        assert!(cert.verify(&kim.identity_key()));
        assert!(kim.identity_info().verify());
        let sealed = kim.seal_vault(b"contacts");
        assert_eq!(kim.open_vault(&sealed).unwrap(), b"contacts");
        assert!(AccountSecret::generate().open_vault(&sealed).is_err());
    }
}
