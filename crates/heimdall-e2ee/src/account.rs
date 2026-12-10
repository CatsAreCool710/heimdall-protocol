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
use heimdall_proto::{DeviceCert, IdentityInfo, from_b64, to_b64};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};
use zeroize::Zeroizing;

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

    fn identity(&self) -> SigningKey {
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
    /// `to`'s devices can read it and nobody can tell who sent it.
    pub fn invite(
        &self,
        from: &str,
        to: &str,
        their_keys: &IdentityInfo,
        room_key: &[u8; 32],
        admin: Option<(&str, &[u8; 32])>,
        channel: Option<&str>,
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
                from,
                to,
                time,
                room_key,
                admin.map(|(c, k)| (c, k.as_slice())),
                channel,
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
            admin: admin.map(|(channel, key)| AdminGrant {
                channel: channel.to_string(),
                key: to_b64(key),
            }),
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
        // An admin key that does not read is refused, not left out of what
        // is checked.
        let admin_key = match &invite.admin {
            Some(_) => Some(Zeroizing::new(
                invite.admin_key().ok_or_else(|| anyhow!("bad admin key"))?,
            )),
            None => None,
        };
        let signature = from_b64(&invite.signature).unwrap_or_default();
        if !invite.identity.verify()
            || !heimdall_proto::keys::verify(
                &invite.identity.identity_key,
                &Invite::signed_message(
                    &invite.from,
                    &invite.to,
                    invite.time,
                    &*room_key,
                    invite
                        .admin
                        .as_ref()
                        .zip(admin_key.as_ref())
                        .map(|(g, k)| (g.channel.as_str(), k.as_slice())),
                    invite.channel.as_deref(),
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
/// leaves out the room key and any admin key.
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
    /// channel's; otherwise it is a contact conversation's, or with
    /// `admin` a public channel's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// For a channel: its admin key, making the reader an admin of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin: Option<AdminGrant>,
    signature: String,
}

impl Invite {
    fn signed_message(
        from: &str,
        to: &str,
        time: u64,
        room_key: &[u8],
        admin: Option<(&str, &[u8])>,
        channel: Option<&str>,
    ) -> Vec<u8> {
        let mut message = [
            b"heimdall invite v3\0".as_slice(),
            from.to_lowercase().as_bytes(),
            b"\0",
            to.to_lowercase().as_bytes(),
            b"\0",
            &time.to_be_bytes(),
            room_key,
        ]
        .concat();
        if let Some((channel, key)) = admin {
            message.extend_from_slice(b"\0admin\0");
            message.extend_from_slice(heimdall_proto::name_key(channel).as_bytes());
            message.extend_from_slice(b"\0");
            message.extend_from_slice(key);
        }
        if let Some(channel) = channel {
            message.extend_from_slice(b"\0channel\0");
            message.extend_from_slice(channel.as_bytes());
        }
        message
    }

    /// The channel admin key this hands over, if it does.
    pub fn admin_key(&self) -> Option<[u8; 32]> {
        from_b64(&self.admin.as_ref()?.key)?.try_into().ok()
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
            .field("admin", &self.admin)
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// A channel's admin key, handed to a new admin in an invitation whose
/// room key is the channel's. Its `Debug` leaves the key out.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminGrant {
    pub channel: String,
    key: String,
}

impl std::fmt::Debug for AdminGrant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdminGrant")
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// A new recovery key: twelve words (BIP39, 128 random bits), for the
/// user to write down. With it, a device can get the account secret back
/// from the server's sealed copy, with no other device at hand.
pub fn recovery_key() -> Vec<String> {
    let mut entropy = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut entropy);
    bip39::Mnemonic::from_entropy(&entropy)
        .expect("16 bytes is a valid length")
        .words()
        .map(str::to_string)
        .collect()
}

/// Reads a recovery key as typed: case, numbering, commas and extra
/// spaces do not matter.
fn recovery_entropy(typed: &str) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let words: Vec<String> = typed
        .split(|c: char| !c.is_ascii_alphabetic())
        .filter(|w| !w.is_empty())
        .map(str::to_lowercase)
        .collect();
    let mnemonic = bip39::Mnemonic::parse_normalized(&words.join(" "))
        .map_err(|e| anyhow!("that is not a recovery key: {e}"))?;
    Ok(Zeroizing::new(mnemonic.to_entropy()))
}

fn recovery_aad(address: &str) -> Vec<u8> {
    [
        b"heimdall recovery v1\0".as_slice(),
        address.to_lowercase().as_bytes(),
    ]
    .concat()
}

/// The twelve words two contacts compare to verify each other. The same on
/// both sides; they change if either identity key does.
pub fn safety_words(a: &str, a_key: &[u8], b: &str, b_key: &[u8]) -> Vec<&'static str> {
    let mut sides = [(a.to_lowercase(), a_key), (b.to_lowercase(), b_key)];
    sides.sort();
    let mut hash = Sha256::new();
    hash.update(b"heimdall safety number v1");
    for (address, key) in &sides {
        hash.update((address.len() as u32).to_be_bytes());
        hash.update(address.as_bytes());
        hash.update(key);
    }
    hash.finalize()
        .iter()
        .take(12)
        .map(|b| crate::words::WORDS[*b as usize])
        .collect()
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
            &Password::new(clean_code(code).as_bytes()),
            &Identity::new(format!("heimdall link v1 {}", address.to_lowercase()).as_bytes()),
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
                "kim@a.org",
                "sam@a.org",
                &sam.identity_info(),
                &room,
                None,
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.org", &sealed).unwrap();
        assert_eq!(invite.from, "kim@a.org");
        assert_eq!(invite.room_key(), Some(room));
        assert_eq!(invite.identity.identity_key, kim.identity_key());
        // Not for anyone else, and not openable by anyone else.
        assert!(sam.open_invite("bo@a.org", &sealed).is_err());
        assert!(kim.open_invite("sam@a.org", &sealed).is_err());

        // Handing over a channel's admin key.
        let admin = random32();
        let sealed = kim
            .invite(
                "kim@a.org",
                "sam@a.org",
                &sam.identity_info(),
                &room,
                Some(("Lobby", &admin)),
                None,
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.org", &sealed).unwrap();
        assert_eq!(invite.admin.as_ref().unwrap().channel, "Lobby");
        assert_eq!(invite.admin_key(), Some(admin));

        // An invitation to an invite-only channel names it, signed: the
        // name cannot be changed on the way.
        let sealed = kim
            .invite(
                "kim@a.org",
                "sam@a.org",
                &sam.identity_info(),
                &room,
                None,
                Some("Book club"),
            )
            .unwrap();
        let invite = sam.open_invite("sam@a.org", &sealed).unwrap();
        assert_eq!(invite.channel.as_deref(), Some("Book club"));
        assert_eq!(invite.room_key(), Some(room));
    }

    #[test]
    fn an_invitation_with_an_unreadable_admin_key_is_refused() {
        let kim = AccountSecret::generate();
        let sam = AccountSecret::generate();
        let room = random32();
        // Signed as if it carried no admin key, with one that does not read.
        let time = 1;
        let signature = kim
            .identity()
            .sign(&Invite::signed_message(
                "kim@a.org",
                "sam@a.org",
                time,
                &room,
                None,
                None,
            ))
            .to_bytes();
        let invite = Invite {
            from: "kim@a.org".into(),
            to: "sam@a.org".into(),
            time,
            identity: kim.identity_info(),
            room_key: to_b64(&room),
            channel: None,
            admin: Some(AdminGrant {
                channel: "Lobby".into(),
                key: "not a key".into(),
            }),
            signature: to_b64(&signature),
        };
        let sealed = BoxPublic::from_slice(&sam.identity_info().inbox_key)
            .unwrap()
            .seal(
                &mut rand::rngs::OsRng,
                &serde_json::to_vec(&invite).unwrap(),
            )
            .unwrap();
        let err = sam.open_invite("sam@a.org", &sealed).unwrap_err();
        assert!(err.to_string().contains("admin key"), "{err}");
        // And its Debug gives no key away.
        let shown = format!("{invite:?}");
        assert!(
            !shown.contains(&to_b64(&room)) && !shown.contains("not a key"),
            "{shown}"
        );
    }

    #[test]
    fn linking_passes_the_secret_only_with_the_same_code() {
        let secret = AccountSecret::generate();
        let code = link_code();
        assert_eq!(code.len(), LINK_CODE_DIGITS);
        let new = Link::start("kim@a.org", &code);
        let old = Link::start("kim@a.org", &format!("{} {}", &code[..4], &code[4..]));
        let (new_msg, old_msg) = (new.message.clone(), old.message.clone());
        let sealed = old.send(&new_msg, &secret).unwrap();
        assert_eq!(new.receive(&old_msg, &sealed).unwrap(), secret);

        let new = Link::start("kim@a.org", &code);
        let wrong = Link::start("kim@a.org", "00000000");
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
        let sealed = secret.seal_for_recovery("kim@a.org", &key).unwrap();
        // Typed loosely: numbered, upper case, commas.
        let typed: String = words
            .iter()
            .enumerate()
            .map(|(i, w)| format!("{}. {}, ", i + 1, w.to_uppercase()))
            .collect();
        assert_eq!(
            AccountSecret::recover("Kim@a.org", &typed, &sealed).unwrap(),
            secret
        );
        assert!(AccountSecret::recover("bo@a.org", &key, &sealed).is_err());
        let other = recovery_key().join(" ");
        assert!(AccountSecret::recover("kim@a.org", &other, &sealed).is_err());
        assert!(AccountSecret::recover("kim@a.org", "not words at all", &sealed).is_err());
    }

    #[test]
    fn safety_words_match_on_both_sides() {
        let (kim, sam) = (AccountSecret::generate(), AccountSecret::generate());
        let one = safety_words(
            "kim@a.org",
            &kim.identity_key(),
            "Sam@a.org",
            &sam.identity_key(),
        );
        let two = safety_words(
            "sam@a.org",
            &sam.identity_key(),
            "kim@a.org",
            &kim.identity_key(),
        );
        assert_eq!(one, two);
        assert_eq!(one.len(), 12);
        let other = AccountSecret::generate();
        assert_ne!(
            one,
            safety_words(
                "kim@a.org",
                &other.identity_key(),
                "sam@a.org",
                &sam.identity_key()
            )
        );
    }

    #[test]
    fn certificates_and_vaults() {
        let kim = AccountSecret::generate();
        let cert = kim.certify("kim@a.org", "device01", &[3; 32]);
        assert!(cert.verify(&kim.identity_key()));
        assert!(kim.identity_info().verify());
        let sealed = kim.seal_vault(b"contacts");
        assert_eq!(kim.open_vault(&sealed).unwrap(), b"contacts");
        assert!(AccountSecret::generate().open_vault(&sealed).is_err());
    }
}
