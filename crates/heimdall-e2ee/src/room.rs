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
        [
            self.id().as_bytes(),
            b"\0group info\0",
            &epoch.to_be_bytes(),
        ]
        .concat()
    }

    pub fn unwrap(&self, sealed: &[u8]) -> anyhow::Result<Vec<u8>> {
        open(
            &self.part("heimdall room wrap v1"),
            self.id().as_bytes(),
            sealed,
        )
    }
}

/// A channel's admin key: whoever holds it is an admin. Its creator makes
/// it and hands it to other admins sealed in their inbox.
#[derive(Clone)]
pub struct ChannelAdmin(SigningKey);

impl ChannelAdmin {
    pub fn generate() -> ChannelAdmin {
        ChannelAdmin(SigningKey::from_bytes(&Zeroizing::new(random32())))
    }

    pub fn from_bytes(bytes: &[u8; 32]) -> ChannelAdmin {
        ChannelAdmin(SigningKey::from_bytes(bytes))
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// The public half, kept by the server.
    pub fn public(&self) -> Vec<u8> {
        self.0.verifying_key().to_bytes().to_vec()
    }

    /// Signs `action` on a connection whose challenge is `challenge`.
    pub fn sign_action(&self, challenge: &[u8], room: &str, action: &str) -> Vec<u8> {
        let message = heimdall_proto::keys::channel_admin_message(challenge, room, action);
        self.0.sign(&message).to_bytes().to_vec()
    }

    /// Signs the deletion of a message or turn (`uid`, its own id) for
    /// everyone, for members to check with the channel's admin key.
    pub fn sign_removal(&self, room: &str, uid: &str) -> Vec<u8> {
        let message = heimdall_proto::keys::item_removal_message(room, uid);
        self.0.sign(&message).to_bytes().to_vec()
    }

    /// Signs moving the channel from room `from` to room `to`, with
    /// `version` the version of its rules there, for members to check with
    /// the channel's admin key.
    pub fn sign_move(&self, from: &str, to: &str, version: u64) -> Vec<u8> {
        let message = heimdall_proto::keys::channel_move_message(from, to, version);
        self.0.sign(&message).to_bytes().to_vec()
    }

    /// Hands the channel to `next`, as its handover `at`
    /// ([`heimdall_proto::moderation::ChannelState::next_handover`] of the
    /// channel's current state).
    pub fn hand_over(
        &self,
        room: &str,
        at: &heimdall_proto::moderation::NextHandover,
        next: &ChannelAdmin,
    ) -> Vec<u8> {
        let message =
            heimdall_proto::moderation::handover_message(room, at.index, &at.prev, &next.public());
        self.0.sign(&message).to_bytes().to_vec()
    }

    /// Signs a channel's rules.
    pub fn sign_policy(
        &self,
        policy: &heimdall_proto::moderation::Policy,
    ) -> heimdall_proto::moderation::SignedPolicy {
        use heimdall_proto::moderation::SignedPolicy;
        let bytes = serde_json::to_vec(policy).expect("rules always serialize");
        let signature = self
            .0
            .sign(&SignedPolicy::signed_message(&bytes))
            .to_bytes()
            .to_vec();
        SignedPolicy {
            policy: bytes,
            signature,
        }
    }
}

impl std::fmt::Debug for ChannelAdmin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChannelAdmin(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_keys() {
        let general = RoomKey::for_channel(" General ", "Example.org");
        assert_eq!(general, RoomKey::for_channel("general", "example.org"));
        assert_ne!(general, RoomKey::for_channel("general", "other.org"));
        // Admin keys sign rules and hand over to the next key.
        let a = ChannelAdmin::generate();
        let b = ChannelAdmin::generate();
        let rules = heimdall_proto::moderation::Policy {
            room: general.id(),
            version: 1,
            ..Default::default()
        };
        assert_eq!(a.sign_policy(&rules).open(&a.public()), Some(rules.clone()));
        assert_eq!(a.sign_policy(&rules).open(&b.public()), None);
        let mut state = heimdall_proto::moderation::ChannelState {
            admin_key: Some(a.public()),
            handovers: Vec::new(),
            policy: None,
        };
        let at = state.next_handover(&general.id()).unwrap();
        assert!(state.hand_over(
            &general.id(),
            b.public(),
            a.hand_over(&general.id(), &at, &b)
        ));
        assert!(state.follows_from(&general.id(), &a.public()));
        assert!(state.follows_from(&general.id(), &b.public()));
        assert!(!state.follows_from(&general.id(), &ChannelAdmin::generate().public()));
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
