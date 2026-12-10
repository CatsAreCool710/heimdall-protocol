//! A channel's rules, made so any server can check them: they are signed
//! with the channel's admin key, not vouched for by the server that keeps
//! them, and they name people by full address (`name@domain`). So when
//! channels span servers, each server and member checks the same signed
//! rules.
//!
//! The server enforces what it can see: the longest turn, an admin taking
//! the floor, and putting a connection out of a room. Bans and which
//! servers' accounts may join are enforced by the members: each takes
//! anyone they rule out out of the encrypted group, so they hear nothing
//! more, and holds audio while such a member is in it.

use serde::{Deserialize, Serialize};

/// Which servers' accounts may be in a channel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", content = "domains", rename_all = "snake_case")]
pub enum Domains {
    /// Anyone.
    #[default]
    Open,
    /// Only accounts of these domains.
    Allow(Vec<String>),
    /// Everyone but accounts of these domains.
    Block(Vec<String>),
}

impl Domains {
    /// Whether an account at `address` may be in the channel.
    pub fn allows(&self, address: &str) -> bool {
        let domain = crate::split_address(address).1.unwrap_or("");
        match self {
            Domains::Open => true,
            Domains::Allow(list) => list.iter().any(|d| d.eq_ignore_ascii_case(domain)),
            Domains::Block(list) => !list.iter().any(|d| d.eq_ignore_ascii_case(domain)),
        }
    }
}

/// A channel's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// The channel's room id, so rules cannot be moved to another channel.
    pub room: String,
    /// Goes up with every change, so older rules cannot be put back.
    pub version: u64,
    /// The longest turn, in seconds; 0 for the server's.
    #[serde(default)]
    pub talk_limit: u32,
    /// The admins, by address, for showing; holding the admin key is what
    /// makes one.
    #[serde(default)]
    pub admins: Vec<String>,
    /// Banned addresses.
    #[serde(default)]
    pub banned: Vec<String>,
    #[serde(default)]
    pub domains: Domains,
}

impl Policy {
    /// Whether `address` may be in the channel.
    pub fn allows(&self, address: &str) -> bool {
        !self.banned.iter().any(|b| crate::same_address(b, address)) && self.domains.allows(address)
    }

    pub fn is_admin(&self, address: &str) -> bool {
        self.admins.iter().any(|a| crate::same_address(a, address))
    }
}

/// [`Policy`] as signed: the JSON bytes exactly as signed, and the
/// signature by the admin key over them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicy {
    #[serde(with = "crate::b64")]
    pub policy: Vec<u8>,
    #[serde(with = "crate::b64")]
    pub signature: Vec<u8>,
}

impl SignedPolicy {
    pub fn signed_message(policy: &[u8]) -> Vec<u8> {
        [b"heimdall channel policy v1\0".as_slice(), policy].concat()
    }

    /// The rules, if `admin_key` signed them.
    pub fn open(&self, admin_key: &[u8]) -> Option<Policy> {
        if !crate::keys::verify(
            admin_key,
            &Self::signed_message(&self.policy),
            &self.signature,
        ) {
            return None;
        }
        serde_json::from_slice(&self.policy).ok()
    }
}

/// What the server keeps for a channel's room.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelState {
    /// The current admin key, if the channel has admins.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "crate::b64_opt"
    )]
    pub admin_key: Option<Vec<u8>>,
    /// The latest handovers from one admin key to the next, oldest first,
    /// so a member who knew an older key can follow the chain to this one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub handovers: Vec<Handover>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SignedPolicy>,
}

/// One admin key handing a channel to the next.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handover {
    #[serde(with = "crate::b64")]
    pub from: Vec<u8>,
    #[serde(with = "crate::b64")]
    pub to: Vec<u8>,
    /// By `from`, over [`handover_message`].
    #[serde(with = "crate::b64")]
    pub signature: Vec<u8>,
}

/// What an admin key signs to hand the channel in `room` to `to`.
pub fn handover_message(room: &str, to: &[u8]) -> Vec<u8> {
    [
        b"heimdall channel handover v1\0".as_slice(),
        room.as_bytes(),
        b"\0",
        to,
    ]
    .concat()
}

impl ChannelState {
    /// The rules, signed by the current admin key or one it was handed on
    /// from. For the server, which checked each handover as it came.
    pub fn rules(&self) -> Option<Policy> {
        let policy = self.policy.as_ref()?;
        std::iter::once(self.admin_key.as_ref()?)
            .chain(self.handovers.iter().rev().map(|h| &h.from))
            .find_map(|key| policy.open(key))
    }

    /// Whether the account at `address` may be in the channel.
    pub fn allows(&self, address: &str) -> bool {
        self.rules().is_none_or(|p| p.allows(address))
    }

    /// Follows the handovers from `known`, an admin key trusted before, to
    /// the current one. False if they do not lead there.
    pub fn follows_from(&self, room: &str, known: &[u8]) -> bool {
        let Some(current) = &self.admin_key else {
            return false;
        };
        let mut key = known.to_vec();
        for h in &self.handovers {
            if h.from == key
                && crate::keys::verify(&h.from, &handover_message(room, &h.to), &h.signature)
            {
                key = h.to.clone();
            }
        }
        key == *current
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_outlast_an_admin_key_handover() {
        use ed25519_dalek::Signer;
        let old = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let new = ed25519_dalek::SigningKey::from_bytes(&[2; 32]);
        let public = |k: &ed25519_dalek::SigningKey| k.verifying_key().to_bytes().to_vec();
        let sign = |k: &ed25519_dalek::SigningKey, m: &[u8]| k.sign(m).to_bytes().to_vec();
        let rules = Policy {
            room: "r".into(),
            version: 1,
            banned: vec!["eve@a.org".into()],
            ..Policy::default()
        };
        let bytes = serde_json::to_vec(&rules).unwrap();
        let signature = sign(&old, &SignedPolicy::signed_message(&bytes));
        let to = public(&new);
        let state = ChannelState {
            admin_key: Some(to.clone()),
            handovers: vec![Handover {
                from: public(&old),
                signature: sign(&old, &handover_message("r", &to)),
                to,
            }],
            policy: Some(SignedPolicy {
                policy: bytes,
                signature,
            }),
        };
        assert_eq!(state.rules(), Some(rules));
        assert!(!state.allows("eve@a.org"));
        assert!(state.allows("kim@a.org"));
    }

    #[test]
    fn bans_and_domains() {
        let mut p = Policy {
            banned: vec!["Eve@a.org".into()],
            ..Policy::default()
        };
        assert!(!p.allows("eve@a.org"));
        assert!(!p.allows("EVE@A.ORG"));
        assert!(p.allows("kim@b.org"));
        p.banned.push("Åsa@a.org".into());
        assert!(!p.allows("åsa@a.org"));
        p.domains = Domains::Allow(vec!["a.org".into()]);
        assert!(p.allows("kim@A.org"));
        assert!(!p.allows("kim@b.org"));
        p.domains = Domains::Block(vec!["b.org".into()]);
        assert!(p.allows("kim@a.org"));
        assert!(!p.allows("kim@b.org"));
    }
}
