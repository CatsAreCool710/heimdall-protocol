//! Public keys the server keeps and passes on, and the signatures that tie
//! them together. Making them is for clients (`heimdall-e2ee`); checking
//! them is here so the server can refuse what does not check out.

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

/// An account's published keys: the identity key (Ed25519), which signs its
/// devices, and the inbox key (X25519), which invitations are sealed to,
/// signed by the identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityInfo {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub identity_key: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub inbox_key: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl IdentityInfo {
    /// What the identity key signs to vouch for the inbox key.
    pub fn signed_message(inbox_key: &[u8]) -> Vec<u8> {
        [b"heimdall inbox key v1\0".as_slice(), inbox_key].concat()
    }

    /// Whether the inbox key is signed by the identity key.
    pub fn verify(&self) -> bool {
        self.inbox_key.len() == 32
            && verify(
                &self.identity_key,
                &Self::signed_message(&self.inbox_key),
                &self.signature,
            )
    }
}

/// A device's certificate: "device `device`, with signing key `key`,
/// belongs to `address`", signed by the account's identity key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceCert {
    /// `name@domain`, lower case.
    pub address: String,
    pub device: String,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl DeviceCert {
    /// What the identity key signs.
    pub fn signed_message(address: &str, device: &str, key: &[u8]) -> Vec<u8> {
        [
            b"heimdall device v1\0".as_slice(),
            address.as_bytes(),
            b"\0",
            device.as_bytes(),
            b"\0",
            key,
        ]
        .concat()
    }

    /// Whether `identity_key` signed this certificate.
    pub fn verify(&self, identity_key: &[u8]) -> bool {
        self.key.len() == 32
            && verify(
                identity_key,
                &Self::signed_message(&self.address, &self.device, &self.key),
                &self.signature,
            )
    }
}

/// What a connection signs with a room's auth key to open it.
pub fn room_proof_message(challenge: &[u8], room: &str) -> Vec<u8> {
    [
        b"heimdall open room v1\0".as_slice(),
        challenge,
        b"\0",
        room.as_bytes(),
    ]
    .concat()
}

/// Whether `signature` proves knowledge of the room key behind `auth_key`.
pub fn verify_room_proof(auth_key: &[u8], challenge: &[u8], room: &str, signature: &[u8]) -> bool {
    verify(auth_key, &room_proof_message(challenge, room), signature)
}

/// A fresh random challenge for a connection to sign.
pub fn random_challenge() -> [u8; 32] {
    use rand::RngCore;
    let mut out = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut out);
    out
}

/// Checks an Ed25519 signature, refusing malformed keys and signatures.
pub fn verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = <[u8; 32]>::try_from(key) else {
        return false;
    };
    let Ok(key) = VerifyingKey::from_bytes(&key) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}

/// The id of the room with this auth key: a hash of it, so nobody can
/// claim a room's id with a key of their own.
pub fn room_id(auth_key: &[u8]) -> String {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update(b"heimdall room id v1\0");
    hash.update(auth_key);
    crate::to_b64(&hash.finalize())
}

/// A public channel's room key: anyone who knows the name can work it out,
/// the server included, so it can tell a channel's room from others.
pub fn channel_room_key(name: &str, domain: &str) -> [u8; 32] {
    let label = format!(
        "heimdall public channel v1\0{}\0{}",
        crate::name_key(name),
        domain.trim().to_lowercase()
    );
    derive(label.as_bytes(), "heimdall channel room key v1")
}

/// The room auth key belonging to room key `key`: what the server keeps.
pub fn room_auth_key(key: &[u8; 32]) -> Vec<u8> {
    ed25519_dalek::SigningKey::from_bytes(&derive(key, "heimdall room auth v1"))
        .verifying_key()
        .to_bytes()
        .to_vec()
}

/// The id of a public channel's room.
pub fn channel_room_id(name: &str, domain: &str) -> String {
    room_id(&room_auth_key(&channel_room_key(name, domain)))
}

/// What a channel admin signs with the channel's admin key: the
/// connection's challenge (sent with `Ready` after login), so it cannot be
/// replayed on another connection, the room, and the action (`talk` to
/// take the floor, or `kick <sub>`).
pub fn channel_admin_message(challenge: &[u8], room: &str, action: &str) -> Vec<u8> {
    [
        b"heimdall channel admin v1\0".as_slice(),
        challenge,
        b"\0",
        room.as_bytes(),
        b"\0",
        action.as_bytes(),
    ]
    .concat()
}

/// What a channel admin signs to delete a message or turn for everyone,
/// for members to check: the room and the item's own id (a message's id or
/// a turn's id), with no connection challenge, since members check it
/// later, wherever it reaches them.
pub fn item_removal_message(room: &str, uid: &str) -> Vec<u8> {
    [
        b"heimdall channel removal v1\0".as_slice(),
        room.as_bytes(),
        b"\0",
        uid.as_bytes(),
    ]
    .concat()
}

/// What a channel's admin key signs to move the channel from room `from`
/// to room `to`, for members to check wherever it reaches them. `version`
/// is the version of the channel's rules in the new room: a member takes
/// a move only if it is newer than the rules they have seen, so an old
/// move cannot be played again.
pub fn channel_move_message(from: &str, to: &str, version: u64) -> Vec<u8> {
    [
        b"heimdall channel move v1\0".as_slice(),
        from.as_bytes(),
        b"\0",
        to.as_bytes(),
        b"\0",
        &version.to_be_bytes(),
    ]
    .concat()
}

/// HKDF-SHA256 with no salt.
pub fn derive(secret: &[u8], label: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    hkdf::Hkdf::<sha2::Sha256>::new(None, secret)
        .expand(label.as_bytes(), &mut out)
        .expect("32 bytes is a valid length");
    out
}

/// Whether a room id looks like one: 32 bytes in base64url, 43 characters.
pub fn valid_room(id: &str) -> bool {
    id.len() == 43
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}
