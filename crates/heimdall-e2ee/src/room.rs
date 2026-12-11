//! Room keys: what a conversation's members share and the server does not.

use ed25519_dalek::{Signer, SigningKey};
use heimdall_proto::keys::room_proof_message;
use zeroize::Zeroizing;

use crate::account::{derive, open, random32, seal};

/// A room's key. Its id, its auth key and its wrapping key all come from it.
/// Wiped from memory when dropped.
#[derive(Clone, PartialEq, Eq, zeroize::Zeroize, zeroize::ZeroizeOnDrop)]
pub struct RoomKey([u8; 32]);

impl std::fmt::Debug for RoomKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "RoomKey({})", self.id())
    }
}

impl RoomKey {
    /// A fresh room, for two contacts.
    pub fn random() -> RoomKey {
        RoomKey(random32())
    }

    pub fn from_bytes(bytes: [u8; 32]) -> RoomKey {
        RoomKey(bytes)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    /// A public channel's room key: anyone who knows the name can work it out.
    pub fn for_channel(name: &str, domain: &str) -> RoomKey {
        RoomKey(heimdall_proto::channel_room_key(name, domain))
    }

    fn part(&self, label: &str) -> Zeroizing<[u8; 32]> {
        derive(&self.0, label)
    }

    /// The id the server knows the room by: a hash of its auth key.
    pub fn id(&self) -> String {
        heimdall_proto::room_id(&self.auth_key())
    }

    fn auth(&self) -> SigningKey {
        SigningKey::from_bytes(&self.part("heimdall room auth v1"))
    }

    /// The public auth key, kept by the server.
    pub fn auth_key(&self) -> Vec<u8> {
        self.auth().verifying_key().to_bytes().to_vec()
    }

    /// Signs the server's challenge, to open the room.
    pub fn prove(&self, challenge: &[u8]) -> Vec<u8> {
        self.auth()
            .sign(&room_proof_message(challenge, &self.id()))
            .to_bytes()
            .to_vec()
    }

    /// Seals an MLS message or GroupInfo the server will keep or pass on.
    pub fn wrap(&self, plaintext: &[u8]) -> Vec<u8> {
        seal(
            &self.part("heimdall room wrap v1"),
            self.id().as_bytes(),
            plaintext,
        )
    }

    /// Seals a GroupInfo together with the epoch it is for, so the server
    /// cannot pass an old one off under a newer epoch. It can still offer
    /// an old one along with its own older epoch; [`crate::Device::join`]
    /// refuses epochs older than the device has seen.
    pub fn wrap_info(&self, epoch: u64, info: &[u8]) -> Vec<u8> {
        seal(
            &self.part("heimdall room wrap v1"),
            &self.info_aad(epoch),
            info,
        )
    }

    pub fn unwrap_info(&self, epoch: u64, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        open(
            &self.part("heimdall room wrap v1"),
            &self.info_aad(epoch),
            sealed,
        )
    }

    fn info_aad(&self, epoch: u64) -> Vec<u8> {
        heimdall_proto::keys::signed("group info", &[self.id().as_bytes(), &epoch.to_be_bytes()])
    }

    pub fn unwrap(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        open(
            &self.part("heimdall room wrap v1"),
            self.id().as_bytes(),
            sealed,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_keys() {
        let general = RoomKey::for_channel(" General ", "Example.org");
        assert_eq!(general, RoomKey::for_channel("general", "example.org"));
        assert_ne!(general, RoomKey::for_channel("general", "other.example"));
        // The server works the id out the same way.
        assert_eq!(
            general.id(),
            heimdall_proto::channel_room_id("General", "example.org")
        );
        assert_eq!(
            general.auth_key(),
            heimdall_proto::keys::room_auth_key(&general.to_bytes())
        );
        assert!(heimdall_proto::valid_room(&general.id()));
        assert_eq!(general.id(), heimdall_proto::room_id(&general.auth_key()));
        let challenge = [4; 32];
        assert!(heimdall_proto::verify_room_proof(
            &general.auth_key(),
            &challenge,
            &general.id(),
            &general.prove(&challenge)
        ));
        let other = RoomKey::random();
        assert!(!heimdall_proto::verify_room_proof(
            &general.auth_key(),
            &challenge,
            &general.id(),
            &other.prove(&challenge)
        ));
        let info = general.wrap_info(3, b"info");
        assert_eq!(general.unwrap_info(3, &info).unwrap(), b"info");
        assert!(general.unwrap_info(2, &info).is_err());
        assert!(general.unwrap(&info).is_err());
        let sealed = general.wrap(b"commit");
        assert_eq!(general.unwrap(&sealed).unwrap(), b"commit");
        assert!(other.unwrap(&sealed).is_err());
    }
}
