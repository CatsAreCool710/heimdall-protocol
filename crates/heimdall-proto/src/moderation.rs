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
    /// How much of the channel's history is kept, below the server's
    /// limits; `None` for the server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub history: Option<crate::Retention>,
    /// The SHA-256 of the channel's welcome message as sealed for members
    /// ([`crate::WelcomeNote`]), if it has one. The message itself is
    /// sealed with the channel's keys and kept by the server
    /// ([`crate::RoomRequest::SetWelcome`]); this pins which one an admin
    /// wrote, so the server cannot hand back another or an older one.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "serde_with::As::<Option<crate::B64>>"
    )]
    pub welcome: Option<Vec<u8>>,
    /// Invite-only: the channel's key is random, not made from its name,
    /// so only those invited can join, and the server does not know its
    /// name. Set when the channel is made, never changed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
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
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub policy: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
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
        with = "serde_with::As::<Option<crate::B64>>"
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
///
/// Handovers form a chain: each names its place in it (`index`, 1 for the
/// first) and the hash of the one before (`prev`), and the old key signs
/// all of that. So a key can sign only one next step at each place, a
/// handover cannot be moved to another place in the chain, and the chain a
/// server keeps cannot mix two branches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Handover {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub from: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub to: Vec<u8>,
    /// Its place in the channel's chain of handovers, from 1.
    pub index: u64,
    /// [`Handover::hash`] of the handover before, or [`first_link`] for
    /// the first.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub prev: Vec<u8>,
    /// By `from`, over [`handover_message`].
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

/// Where the next handover of a channel goes in its chain: what the
/// current admin key signs along with the new key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NextHandover {
    pub index: u64,
    pub prev: [u8; 32],
}

/// What an admin key signs to hand the channel in `room` to `to`, as
/// handover number `index` of the channel, after the one whose hash is
/// `prev`.
pub fn handover_message(room: &str, index: u64, prev: &[u8], to: &[u8]) -> Vec<u8> {
    [
        b"heimdall channel handover v2\0".as_slice(),
        room.as_bytes(),
        b"\0",
        &index.to_be_bytes(),
        prev,
        to,
    ]
    .concat()
}

/// What the first handover of a channel names as the one before: the
/// channel's first admin key, as its room id says.
pub fn first_link(room: &str, first_key: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(b"heimdall channel first admin key v1\0")
        .chain_update(room.as_bytes())
        .chain_update(b"\0")
        .chain_update(first_key)
        .finalize()
        .into()
}

impl Handover {
    /// What the next handover names as the one before it.
    pub fn hash(&self, room: &str) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::new()
            .chain_update(b"heimdall channel handover hash v1\0")
            .chain_update(&self.from)
            .chain_update(handover_message(room, self.index, &self.prev, &self.to))
            .finalize()
            .into()
    }

    /// Whether `from` signed this handover for `room`, and its keys and
    /// link have the right sizes.
    fn checks_out(&self, room: &str) -> bool {
        self.to.len() == 32
            && self.prev.len() == 32
            && crate::keys::verify(
                &self.from,
                &handover_message(room, self.index, &self.prev, &self.to),
                &self.signature,
            )
    }
}

impl ChannelState {
    /// The rules for the channel whose room id is `room`, as seen by
    /// someone who trusts the admin key `trusted`: signed by that key or
    /// by one it was handed on to, through handovers that check out for
    /// this room up to the current key, and naming this room.
    ///
    /// Nothing the server hands over is taken on trust: `trusted` must
    /// come from somewhere else. A member passes the admin key it pinned
    /// before (or the current one, the first time it sees the channel); the
    /// server passes the oldest key of the chain it kept, since it checked
    /// every handover itself as it came ([`ChannelState::hand_over`]).
    pub fn rules_for(&self, room: &str, trusted: &[u8]) -> Option<Policy> {
        let policy = self.policy.as_ref()?;
        let chain = self.chain(room)?;
        let from = chain.iter().position(|k| *k == trusted)?;
        chain[from..]
            .iter()
            .rev()
            .find_map(|key| policy.open(key))
            .filter(|p| p.room == room)
    }

    /// The admin keys from the oldest kept to the current one, if the
    /// handovers kept form one unbroken chain for `room` that ends at the
    /// current key: each signed by the key before, at the next place, with
    /// the hash of the one before, and no key twice. `None` otherwise: a
    /// chain that does not check out is not followed at all, not even in
    /// part.
    fn chain(&self, room: &str) -> Option<Vec<&[u8]>> {
        let current = self.admin_key.as_deref()?;
        let Some(first) = self.handovers.first() else {
            return Some(vec![current]);
        };
        // A chain kept from its start links to the channel's first key; a
        // server may drop the oldest handovers, and then the first kept
        // one's link cannot be checked, only the rest.
        if first.index == 0 || (first.index == 1 && first.prev != first_link(room, &first.from)) {
            return None;
        }
        let mut keys: Vec<&[u8]> = vec![&first.from];
        let mut before: Option<&Handover> = None;
        for h in &self.handovers {
            if let Some(b) = before
                && (h.index != b.index.checked_add(1)? || h.prev != b.hash(room))
            {
                return None;
            }
            if keys.last() != Some(&h.from.as_slice())
                || keys.contains(&h.to.as_slice())
                || !h.checks_out(room)
            {
                return None;
            }
            keys.push(&h.to);
            before = Some(h);
        }
        (keys.last() == Some(&current)).then_some(keys)
    }

    /// Follows the handovers from `known`, an admin key trusted before, to
    /// the current one. False if they do not lead there, or do not form
    /// one unbroken chain.
    pub fn follows_from(&self, room: &str, known: &[u8]) -> bool {
        self.chain(room).is_some_and(|keys| keys.contains(&known))
    }

    /// Where the next handover goes, for the current admin key to sign
    /// ([`handover_message`]). `None` if the channel has no admin key or
    /// its handovers do not form one chain.
    pub fn next_handover(&self, room: &str) -> Option<NextHandover> {
        self.chain(room)?;
        Some(match self.handovers.last() {
            Some(last) => NextHandover {
                index: last.index.checked_add(1)?,
                prev: last.hash(room),
            },
            None => NextHandover {
                index: 1,
                prev: first_link(room, self.admin_key.as_deref()?),
            },
        })
    }

    /// Hands the channel to the admin key `to`, if `signature` is the
    /// current admin key's over the next handover. Returns whether it did;
    /// if not, nothing changed.
    pub fn hand_over(&mut self, room: &str, to: Vec<u8>, signature: Vec<u8>) -> bool {
        let (Some(next), Some(from)) = (self.next_handover(room), self.admin_key.clone()) else {
            return false;
        };
        let handover = Handover {
            from,
            to,
            index: next.index,
            prev: next.prev.to_vec(),
            signature,
        };
        if !handover.checks_out(room) || handover.to == handover.from {
            return false;
        }
        self.admin_key = Some(handover.to.clone());
        self.handovers.push(handover);
        if self.chain(room).is_none() {
            // The new key was one of the chain's before.
            let handover = self.handovers.pop().expect("just pushed");
            self.admin_key = Some(handover.from);
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_bytes().to_vec()
    }

    fn signed(k: &SigningKey, rules: &Policy) -> SignedPolicy {
        let bytes = serde_json::to_vec(rules).unwrap();
        SignedPolicy {
            signature: k
                .sign(&SignedPolicy::signed_message(&bytes))
                .to_bytes()
                .to_vec(),
            policy: bytes,
        }
    }

    /// `from` signs the next handover of `state` to `to`.
    fn sign_next(state: &ChannelState, room: &str, from: &SigningKey, to: &SigningKey) -> Vec<u8> {
        let next = state.next_handover(room).unwrap();
        from.sign(&handover_message(room, next.index, &next.prev, &public(to)))
            .to_bytes()
            .to_vec()
    }

    fn channel(first: &SigningKey) -> ChannelState {
        ChannelState {
            admin_key: Some(public(first)),
            handovers: Vec::new(),
            policy: None,
        }
    }

    #[test]
    fn rules_outlast_an_admin_key_handover() {
        let (old, new) = (key(1), key(2));
        let rules = Policy {
            room: "r".into(),
            version: 1,
            banned: vec!["eve@a.org".into()],
            ..Policy::default()
        };
        let mut state = channel(&old);
        state.policy = Some(signed(&old, &rules));
        let signature = sign_next(&state, "r", &old, &new);
        assert!(state.hand_over("r", public(&new), signature.clone()));
        assert_eq!(state.admin_key, Some(public(&new)));
        assert_eq!(state.handovers[0].index, 1);

        // Trusting the old key, the rules it signed hold; trusting only the
        // new one, they do not: they were signed by a key before it.
        assert_eq!(state.rules_for("r", &public(&old)), Some(rules.clone()));
        assert_eq!(state.rules_for("r", &public(&new)), None);
        assert!(state.follows_from("r", &public(&old)));
        assert!(state.follows_from("r", &public(&new)));
        // Rules for another channel do not count here.
        assert_eq!(state.rules_for("other", &public(&old)), None);
        // Nor does a key the chain never had.
        assert_eq!(state.rules_for("r", &public(&key(9))), None);
        assert!(!state.follows_from("r", &public(&key(9))));

        // The same signature does not hand over twice, nor at another place.
        let mut again = state.clone();
        assert!(!again.hand_over("r", public(&key(3)), signature));
        assert_eq!(again, state);
        // Only the current key hands over.
        let wrong = sign_next(&state, "r", &old, &key(3));
        assert!(!again.hand_over("r", public(&key(3)), wrong));
        // And never back to a key the chain had.
        let back = sign_next(&state, "r", &new, &old);
        assert!(!again.hand_over("r", public(&old), back));
        assert_eq!(again, state);
    }

    #[test]
    fn a_forged_chain_from_an_attackers_key_is_not_trusted() {
        // Eve, with the server, makes up a chain from a key of her own to
        // the current admin key's place, and rules signed with her key.
        let (admin, eve, eves_next) = (key(1), key(3), key(4));
        let rules = Policy {
            room: "r".into(),
            version: 9,
            banned: vec!["kim@a.org".into()],
            ..Policy::default()
        };
        let mut forged = channel(&eve);
        forged.policy = Some(signed(&eve, &rules));
        let signature = sign_next(&forged, "r", &eve, &eves_next);
        assert!(forged.hand_over("r", public(&eves_next), signature));
        // The chain checks out in itself...
        assert!(forged.follows_from("r", &public(&eve)));
        // ...but not from the key a member trusts.
        assert_eq!(forged.rules_for("r", &public(&admin)), None);
        assert!(!forged.follows_from("r", &public(&admin)));

        // Nor does it help to claim a handover from the trusted key that
        // it never signed.
        let mut claimed = forged.clone();
        claimed.handovers.insert(
            0,
            Handover {
                from: public(&admin),
                to: public(&eve),
                index: 1,
                prev: first_link("r", &public(&admin)).to_vec(),
                signature: vec![0; 64],
            },
        );
        claimed.handovers[1].index = 2;
        assert_eq!(claimed.rules_for("r", &public(&admin)), None);
    }

    #[test]
    fn a_removed_admin_cannot_fork_the_chain() {
        // Kim's key hands to Bo's, which hands to Sam's. Kim, removed,
        // signs a second handover from her key, to a key of her own.
        let (kim, bo, sam, kims_own) = (key(1), key(2), key(3), key(4));
        let mut state = channel(&kim);
        let first = sign_next(&state, "r", &kim, &bo);
        assert!(state.hand_over("r", public(&bo), first));
        let second = sign_next(&state, "r", &bo, &sam);
        assert!(state.hand_over("r", public(&sam), second));
        assert!(state.follows_from("r", &public(&kim)));
        assert_eq!(state.handovers[1].index, 2);

        // Kim's fork, at the first place again.
        let fork_of = channel(&kim);
        let fork = Handover {
            from: public(&kim),
            to: public(&kims_own),
            index: 1,
            prev: first_link("r", &public(&kim)).to_vec(),
            signature: sign_next(&fork_of, "r", &kim, &kims_own),
        };
        // Put in the kept chain, in any place, it breaks the chain: nothing
        // follows from it, and the server's own check turns it away.
        for at in 0..=2 {
            let mut mixed = state.clone();
            mixed.handovers.insert(at, fork.clone());
            assert!(!mixed.follows_from("r", &public(&kim)), "at {at}");
            assert!(!mixed.follows_from("r", &public(&sam)), "at {at}");
        }
        // Moved to the next place, her old signature does not check out.
        let mut moved = fork.clone();
        moved.index = 3;
        moved.prev = state.handovers[1].hash("r").to_vec();
        let mut extended = state.clone();
        extended.handovers.push(moved);
        extended.admin_key = Some(public(&kims_own));
        assert!(!extended.follows_from("r", &public(&kim)));
        // And she cannot sign the next handover: only Sam's key can.
        let mut next = state.clone();
        let hers = sign_next(&state, "r", &kim, &kims_own);
        assert!(!next.hand_over("r", public(&kims_own), hers));

        // A server that kept only the newest handover still has a chain to
        // follow, from the oldest key it kept.
        let mut trimmed = state.clone();
        trimmed.handovers.remove(0);
        assert!(trimmed.follows_from("r", &public(&bo)));
        assert!(!trimmed.follows_from("r", &public(&kim)));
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
