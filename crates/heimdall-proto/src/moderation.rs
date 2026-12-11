//! A channel's admins and rules, made so any server and any member can
//! check them: they are signed by the admins' own identity keys, not
//! vouched for by the server that keeps them, and they name people by full
//! address (`name@domain`).
//!
//! * The **roster** says who the channel's admins are: their addresses and
//!   identity keys. The channel's creator signs the first one, naming
//!   themselves; every later one is signed by an admin of the one before,
//!   and carries its number and the hash of the one before. So the rosters
//!   form one chain from the creator on, what an admin did is signed with
//!   that admin's own key, and taking an admin off is one more roster:
//!   there is no shared admin key to replace.
//! * The **rules** ([`Policy`]) are signed by any admin of the newest
//!   roster, and say which roster that is. Their version goes up with
//!   every change.
//!
//! Each admin on a roster has a [`Level`]: owners do everything, admins
//! run the channel's settings and its moderators, moderators keep order.
//! The chain enforces it: a roster signed by an admin changes only
//! moderators, one signed by a moderator is not taken at all, and every
//! roster names at least one owner. Rules ([`Policy`]) are signed by an
//! admin or an owner, and never ban anyone above their signer.
//!
//! A member remembers the newest roster it accepted ([`RosterPin`]) and
//! follows the chain from there, so a server cannot put admins of its own
//! in. The first time a member sees a channel it takes the chain it is
//! given, as it takes a contact's key the first time.
//!
//! The server enforces what it can see: the talk time limit, a staff
//! member interrupting whoever is talking, and putting a connection out of a room. Bans are enforced by
//! the members: each takes anyone banned out of the encrypted group, so
//! they hear nothing more, and holds audio while such a member is in it.

use serde::{Deserialize, Serialize};

use crate::keys::{hashed, signed, verify};

/// A channel's rules.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// The channel's room id, so rules cannot be moved to another channel.
    pub room: String,
    /// Goes up with every change, so older rules cannot be put back.
    pub version: u64,
    /// The number of the roster these rules were signed under: the
    /// channel's newest. Rules signed under an older roster no longer
    /// count, so an admin who was taken off cannot sign new ones.
    #[serde(default)]
    pub roster: u64,
    /// The talk time limit, in seconds; 0 for the server's.
    #[serde(default)]
    pub talk_limit: u32,
    /// Banned addresses.
    #[serde(default)]
    pub banned: Vec<String>,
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
    /// The least and most voice quality members send at here; `None`
    /// for any. Kept to by the members' apps: the server cannot see the
    /// audio.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quality: Option<QualityRange>,
    /// Invite-only: the channel's key is random, not made from its name,
    /// so only those invited can join, and the server does not know its
    /// name. Set when the channel is made, never changed.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub private: bool,
}

/// How clearly voice is sent, from least data to most. Every quality is
/// a constant bitrate, so the size of what is sent does not follow the
/// words.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum VoiceQuality {
    /// Codec2 at 1,600 bit/s, in 120 ms packets.
    UltraLow,
    /// Opus at 8 kbit/s, narrow band, in 60 ms packets.
    VeryLow,
    /// Opus at 12 kbit/s, in 60 ms packets.
    Low,
    /// Opus at 16 kbit/s, wide band, in 40 ms packets.
    Medium,
    /// Opus at 24 kbit/s, in 20 ms packets.
    #[default]
    Standard,
    /// Opus at 48 kbit/s, full band, in 20 ms packets.
    High,
}

impl VoiceQuality {
    pub const ALL: [VoiceQuality; 6] = [
        VoiceQuality::UltraLow,
        VoiceQuality::VeryLow,
        VoiceQuality::Low,
        VoiceQuality::Medium,
        VoiceQuality::Standard,
        VoiceQuality::High,
    ];

    /// Its name, as written: `ultra-low`, `very-low`, `low`, `medium`,
    /// `standard` or `high`.
    pub fn name(self) -> &'static str {
        match self {
            VoiceQuality::UltraLow => "ultra-low",
            VoiceQuality::VeryLow => "very-low",
            VoiceQuality::Low => "low",
            VoiceQuality::Medium => "medium",
            VoiceQuality::Standard => "standard",
            VoiceQuality::High => "high",
        }
    }

    /// The quality of a name, with any case, and a space or a dash.
    pub fn named(word: &str) -> Option<Self> {
        let word = word.trim().replace(' ', "-");
        Self::ALL
            .into_iter()
            .find(|q| q.name().eq_ignore_ascii_case(&word))
    }

    /// One step less data, if there is one.
    pub fn lower(self) -> Option<Self> {
        let i = Self::ALL.iter().position(|q| *q == self)?;
        i.checked_sub(1).map(|i| Self::ALL[i])
    }

    /// One step more, if there is one.
    pub fn higher(self) -> Option<Self> {
        let i = Self::ALL.iter().position(|q| *q == self)?;
        Self::ALL.get(i + 1).copied()
    }
}

/// The voice quality a channel allows ([`Policy::quality`]): from
/// `lowest` to `highest`, both included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct QualityRange {
    pub lowest: VoiceQuality,
    pub highest: VoiceQuality,
}

impl QualityRange {
    /// `quality`, brought within the range. A range upside down allows
    /// only its `lowest`.
    pub fn keep(self, quality: VoiceQuality) -> VoiceQuality {
        quality.min(self.highest).max(self.lowest)
    }
}

impl Policy {
    /// The quality to send at here, for one wanted.
    pub fn voice_quality(&self, wanted: VoiceQuality) -> VoiceQuality {
        self.quality.map_or(wanted, |r| r.keep(wanted))
    }

    /// Whether `address` may be in the channel.
    pub fn allows(&self, address: &str) -> bool {
        !self.banned.iter().any(|b| crate::same_address(b, address))
    }
}

/// [`Policy`] as signed: the JSON bytes exactly as signed, the identity
/// key of the admin who signed them, and that key's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPolicy {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub policy: Vec<u8>,
    /// The identity key of the admin who signed.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub by: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedPolicy {
    pub fn signed_message(policy: &[u8]) -> Vec<u8> {
        signed("channel rules", &[policy])
    }

    /// The rules, if one of `admins` at the level of admin or owner signed
    /// them, as rules under roster number `roster`, banning nobody above
    /// their signer.
    pub fn open(&self, admins: &[Admin], roster: u64) -> Option<Policy> {
        let signer = admins
            .iter()
            .find(|a| a.key == self.by)
            .filter(|a| a.level >= Level::Admin)?;
        if !verify(
            &self.by,
            &Self::signed_message(&self.policy),
            &self.signature,
        ) {
            return None;
        }
        serde_json::from_slice::<Policy>(&self.policy)
            .ok()
            .filter(|p| p.roster == roster)
            .filter(|p| {
                !p.banned.iter().any(|banned| {
                    admins
                        .iter()
                        .any(|a| a.level > signer.level && crate::same_address(&a.address, banned))
                })
            })
    }

    /// The version these rules say they are, signed or not.
    pub fn version(&self) -> u64 {
        serde_json::from_slice::<Policy>(&self.policy).map_or(0, |p| p.version)
    }
}

/// What one of a channel's staff may do, from least to most. Nobody acts
/// on someone above them.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// Puts a connection out of the room, deletes a message or turn, and
    /// talks over someone.
    Moderator,
    /// That, and bans, the channel's settings (talk time limit, history,
    /// voice quality, welcome), and choosing its moderators.
    Admin,
    /// Everything: choosing its admins and owners, moving it (to make it
    /// invite-only or public), and closing it. Those on a roster without
    /// a level, from before levels, are owners.
    #[default]
    Owner,
}

impl Level {
    pub const ALL: [Level; 3] = [Level::Moderator, Level::Admin, Level::Owner];

    /// Its name, as written and as typed.
    pub fn name(self) -> &'static str {
        match self {
            Level::Moderator => "moderator",
            Level::Admin => "admin",
            Level::Owner => "owner",
        }
    }

    /// The level of a name, in any case.
    pub fn named(word: &str) -> Option<Level> {
        let word = word.trim();
        Self::ALL
            .into_iter()
            .find(|l| l.name().eq_ignore_ascii_case(word))
    }
}

/// One of a channel's staff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Admin {
    /// `name@domain`.
    pub address: String,
    /// Their account's identity key: what they sign as staff with.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub key: Vec<u8>,
    #[serde(default)]
    pub level: Level,
}

/// Most admins a channel may have.
pub const MAX_ADMINS: usize = 64;

/// Most rosters a server keeps of a channel's chain, the newest ones.
pub const MAX_ROSTERS: usize = 128;

/// Who a channel's admins are, at one place in its chain of rosters.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    /// The id of the room the channel was made in. It stays the same when
    /// the channel moves to another room, and keeps one channel's rosters
    /// from being used for another.
    pub origin: String,
    /// Its place in the chain, from 1.
    pub index: u64,
    /// The hash of the roster before it ([`SignedRoster::hash`]), or
    /// [`first_link`] for the first.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub prev: Vec<u8>,
    pub admins: Vec<Admin>,
}

impl Roster {
    /// The admin with identity key `key`, if there is one.
    pub fn admin(&self, key: &[u8]) -> Option<&Admin> {
        self.admins.iter().find(|a| a.key == key)
    }

    /// The level of the account at `address` here, if it is on the roster.
    pub fn level_of(&self, address: &str) -> Option<Level> {
        self.admins
            .iter()
            .find(|a| crate::same_address(&a.address, address))
            .map(|a| a.level)
    }

    /// Whether someone at `level` may sign `next`, the roster after this
    /// one: an owner any, an admin one that adds, takes off or changes
    /// only moderators, and a moderator none.
    pub fn may_become(&self, next: &Roster, level: Level) -> bool {
        match level {
            Level::Owner => true,
            Level::Moderator => false,
            Level::Admin => {
                let changed =
                    |a: &Admin, other: &Roster| other.admin(&a.key).is_none_or(|b| b != a);
                self.admins
                    .iter()
                    .filter(|a| changed(a, next))
                    .chain(next.admins.iter().filter(|a| changed(a, self)))
                    .all(|a| a.level == Level::Moderator)
            }
        }
    }

    /// At least one owner and not too many staff, each key and address
    /// once.
    fn well_formed(&self) -> bool {
        let mut keys = std::collections::HashSet::new();
        let mut addresses = std::collections::HashSet::new();
        self.prev.len() == 32
            && self.admins.iter().any(|a| a.level == Level::Owner)
            && self.admins.len() <= MAX_ADMINS
            && self.admins.iter().all(|a| {
                let (name, domain) = crate::split_address(&a.address);
                a.key.len() == 32
                    && keys.insert(a.key.as_slice())
                    && addresses.insert(crate::address_key(name, domain.unwrap_or("")))
            })
    }
}

/// What the first roster of a channel names as the one before it.
pub fn first_link(origin: &str) -> [u8; 32] {
    hashed("channel roster start", &[origin.as_bytes()])
}

/// A [`Roster`] as signed: the JSON bytes exactly as signed, the identity
/// key of the admin who signed them, and that key's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRoster {
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub roster: Vec<u8>,
    /// The identity key that signed: an admin of the roster before, or for
    /// the first roster the channel's creator, who is on it.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub by: Vec<u8>,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub signature: Vec<u8>,
}

impl SignedRoster {
    pub fn signed_message(roster: &[u8]) -> Vec<u8> {
        signed("channel roster", &[roster])
    }

    /// What the next roster names as the one before it: the signed bytes
    /// and who signed them.
    pub fn hash(&self) -> [u8; 32] {
        hashed("channel roster link", &[&self.roster, &self.by])
    }

    /// The roster, if `by` signed it and it is well formed.
    fn read(&self) -> Option<Roster> {
        if !verify(
            &self.by,
            &Self::signed_message(&self.roster),
            &self.signature,
        ) {
            return None;
        }
        serde_json::from_slice::<Roster>(&self.roster)
            .ok()
            .filter(Roster::well_formed)
    }
}

/// The newest roster a member accepted for a channel: enough to follow the
/// chain on from it. Kept in the account's vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterPin {
    pub origin: String,
    pub index: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub hash: Vec<u8>,
}

/// Where the next roster of a channel goes in its chain: what an admin
/// puts in it and signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextRoster {
    pub origin: String,
    pub index: u64,
    pub prev: [u8; 32],
}

impl NextRoster {
    /// The first roster of a channel made in room `origin`.
    pub fn first(origin: &str) -> NextRoster {
        NextRoster {
            origin: origin.to_string(),
            index: 1,
            prev: first_link(origin),
        }
    }

    /// The roster at this place with `admins`.
    pub fn roster(&self, admins: Vec<Admin>) -> Roster {
        Roster {
            origin: self.origin.clone(),
            index: self.index,
            prev: self.prev.to_vec(),
            admins,
        }
    }
}

/// A channel's admins as someone who checked its chain of rosters takes
/// them: the newest roster, and what to remember of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admins {
    pub roster: Roster,
    pub pin: RosterPin,
}

impl Admins {
    /// Where the roster after this one goes.
    pub fn next(&self) -> Option<NextRoster> {
        Some(NextRoster {
            origin: self.roster.origin.clone(),
            index: self.roster.index.checked_add(1)?,
            prev: self.pin.hash.as_slice().try_into().ok()?,
        })
    }
}

/// What the server keeps for a channel's room.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelState {
    /// The channel's chain of rosters, oldest first: all of them, or the
    /// newest [`MAX_ROSTERS`]. Empty for a channel with no admins.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rosters: Vec<SignedRoster>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<SignedPolicy>,
}

impl ChannelState {
    /// A new channel's state, from its first roster. `None` unless it is
    /// a first roster for `origin`, signed by an admin it names.
    pub fn start(origin: &str, first: SignedRoster) -> Option<ChannelState> {
        let roster = first.read()?;
        if roster.origin != origin || roster.index != 1 {
            return None;
        }
        let state = ChannelState {
            rosters: vec![first],
            policy: None,
        };
        state.chain().map(|_| state)
    }

    /// A new channel's state, from its first roster and the first rules
    /// it was made with, if any: signed by an admin on that roster, under
    /// it, for `origin`, and invite-only or not as the channel is. `None`
    /// if the roster or the rules do not check out.
    pub fn start_with(
        origin: &str,
        first: SignedRoster,
        rules: Option<SignedPolicy>,
        private: bool,
    ) -> Option<ChannelState> {
        let mut state = Self::start(origin, first)?;
        if let Some(rules) = rules {
            let admins = state.admins(None)?;
            let policy = rules.open(&admins.roster.admins, admins.roster.index)?;
            if policy.room != origin || policy.private != private {
                return None;
            }
            state.policy = Some(rules);
        }
        Some(state)
    }

    /// The rosters kept, read and checked as one unbroken chain: each
    /// signed by an admin of the one before, at the next place, with the
    /// hash of the one before, all for one channel. A chain kept from its
    /// start begins with a roster its signer is on. `None` if anything
    /// does not check out: a broken chain is not followed at all, not even
    /// in part.
    ///
    /// Whether the oldest roster kept is to be trusted is not said here:
    /// see [`ChannelState::admins`].
    fn chain(&self) -> Option<Vec<(Roster, [u8; 32])>> {
        let mut chain: Vec<(Roster, [u8; 32])> = Vec::with_capacity(self.rosters.len());
        for signed in &self.rosters {
            let roster = signed.read()?;
            match chain.last() {
                Some((before, hash)) => {
                    if roster.origin != before.origin
                        || roster.index != before.index.checked_add(1)?
                        || roster.prev != hash
                        || !before
                            .admin(&signed.by)
                            .is_some_and(|a| before.may_become(&roster, a.level))
                    {
                        return None;
                    }
                }
                None => {
                    if roster.index == 0
                        || (roster.index == 1
                            && (roster.prev != first_link(&roster.origin)
                                || roster.admin(&signed.by).map(|a| a.level) != Some(Level::Owner)))
                    {
                        return None;
                    }
                }
            }
            chain.push((roster, signed.hash()));
        }
        Some(chain)
    }

    /// The channel's admins, as seen by someone who accepted the roster
    /// `pin` before: the newest roster, if the chain kept leads to it from
    /// the pinned one. `None` if it does not: the chain is broken, it is
    /// for another channel, it ends before the pinned roster (an old state
    /// handed back), or it starts after it (too many rosters since).
    ///
    /// With no pin the chain is taken as it stands: by a member seeing the
    /// channel for the first time, and by the server, which checked every
    /// roster itself as it came ([`ChannelState::extend`]).
    pub fn admins(&self, pin: Option<&RosterPin>) -> Option<Admins> {
        let chain = self.chain()?;
        if let Some(pin) = pin {
            let (known, hash) = chain.iter().find(|(r, _)| r.index == pin.index)?;
            if known.origin != pin.origin || hash.as_slice() != pin.hash.as_slice() {
                return None;
            }
        }
        let (roster, hash) = chain.into_iter().next_back()?;
        Some(Admins {
            pin: RosterPin {
                origin: roster.origin.clone(),
                index: roster.index,
                hash: hash.to_vec(),
            },
            roster,
        })
    }

    /// The rules for the channel in `room`, as seen by someone who
    /// accepted the roster `pin` before (see [`ChannelState::admins`]):
    /// signed by an admin of the newest roster, under that roster, and
    /// naming this room.
    pub fn rules_for(&self, room: &str, pin: Option<&RosterPin>) -> Option<Policy> {
        let admins = self.admins(pin)?;
        self.policy
            .as_ref()?
            .open(&admins.roster.admins, admins.roster.index)
            .filter(|p| p.room == room)
    }

    /// Adds the next roster to the chain, if it is the next: signed by one
    /// of the current admins, at the next place, with the hash of the
    /// current one. Returns whether it did; if not, nothing changed.
    pub fn extend(&mut self, next: SignedRoster) -> bool {
        if self.rosters.is_empty() {
            return false;
        }
        self.rosters.push(next);
        if self.chain().is_none() {
            self.rosters.pop();
            return false;
        }
        true
    }

    /// Drops the oldest rosters beyond [`MAX_ROSTERS`].
    pub fn trim(&mut self) {
        let excess = self.rosters.len().saturating_sub(MAX_ROSTERS);
        self.rosters.drain(..excess);
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn every_voice_quality_is_listed_in_order_and_reads_back_from_its_name() {
        use super::VoiceQuality;
        // Naming every one here: a new one does not build until it is
        // listed in its place, from least data to most.
        let place = |q: VoiceQuality| match q {
            VoiceQuality::UltraLow => 0,
            VoiceQuality::VeryLow => 1,
            VoiceQuality::Low => 2,
            VoiceQuality::Medium => 3,
            VoiceQuality::Standard => 4,
            VoiceQuality::High => 5,
        };
        assert_eq!(VoiceQuality::ALL.len(), 6);
        for q in VoiceQuality::ALL {
            assert_eq!(VoiceQuality::ALL[place(q)], q);
            assert_eq!(VoiceQuality::named(q.name()), Some(q), "{}", q.name());
            // As typed, with a space and capitals.
            let typed = q.name().replace('-', " ").to_uppercase();
            assert_eq!(VoiceQuality::named(&typed), Some(q), "{typed}");
            // The words go over the network as serde's names too.
            let json = serde_json::to_string(&q).unwrap();
            assert_eq!(serde_json::from_str::<VoiceQuality>(&json).unwrap(), q);
        }
    }

    #[test]
    fn a_channel_keeps_voice_quality_within_its_range() {
        let mut policy = Policy::default();
        assert_eq!(policy.voice_quality(VoiceQuality::High), VoiceQuality::High);
        policy.quality = Some(QualityRange {
            lowest: VoiceQuality::Low,
            highest: VoiceQuality::Standard,
        });
        assert_eq!(
            policy.voice_quality(VoiceQuality::High),
            VoiceQuality::Standard
        );
        assert_eq!(
            policy.voice_quality(VoiceQuality::VeryLow),
            VoiceQuality::Low
        );
        assert_eq!(policy.voice_quality(VoiceQuality::Low), VoiceQuality::Low);
        let json = serde_json::to_string(&policy).unwrap();
        assert!(json.contains(r#""quality":{"lowest":"low","highest":"standard"}"#));
        assert_eq!(VoiceQuality::named("Very low"), Some(VoiceQuality::VeryLow));
        assert_eq!(VoiceQuality::High.higher(), None);
        assert_eq!(VoiceQuality::Low.lower(), Some(VoiceQuality::VeryLow));
        assert_eq!(VoiceQuality::UltraLow.lower(), None);
        assert_eq!(VoiceQuality::Medium.higher(), Some(VoiceQuality::Standard));
        assert_eq!(
            VoiceQuality::named("ultra low"),
            Some(VoiceQuality::UltraLow)
        );
    }
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(k: &SigningKey) -> Vec<u8> {
        k.verifying_key().to_bytes().to_vec()
    }

    /// An owner, as every admin was before levels.
    fn admin(name: &str, k: &SigningKey) -> Admin {
        staff(name, k, Level::Owner)
    }

    fn staff(name: &str, k: &SigningKey, level: Level) -> Admin {
        Admin {
            address: format!("{name}@a.example"),
            key: public(k),
            level,
        }
    }

    #[test]
    fn every_level_is_listed_in_order_and_reads_back_from_its_name() {
        let place = |l: Level| match l {
            Level::Moderator => 0,
            Level::Admin => 1,
            Level::Owner => 2,
        };
        for l in Level::ALL {
            assert_eq!(Level::ALL[place(l)], l);
            assert_eq!(Level::named(&l.name().to_uppercase()), Some(l));
            let json = serde_json::to_string(&l).unwrap();
            assert_eq!(serde_json::from_str::<Level>(&json).unwrap(), l);
        }
        assert!(Level::Moderator < Level::Admin && Level::Admin < Level::Owner);
    }

    #[test]
    fn staff_from_before_levels_are_owners() {
        let read: Admin =
            serde_json::from_str(r#"{"address":"kim@a.example","key":"AAAA"}"#).unwrap();
        assert_eq!(read.level, Level::Owner);
    }

    #[test]
    fn owners_change_anyone_admins_only_moderators_and_moderators_nobody() {
        let (kim, bo, mo, eve) = (key(1), key(2), key(3), key(4));
        let mut state = channel(&kim);
        // The owner makes Bo an admin and Mo a moderator.
        let team = vec![
            admin("kim", &kim),
            staff("bo", &bo, Level::Admin),
            staff("mo", &mo, Level::Moderator),
        ];
        assert!(state.extend(next(&state, &kim, team.clone())));

        // An admin adds a moderator, and takes one off.
        let mut more = team.clone();
        more.push(staff("eve", &eve, Level::Moderator));
        assert!(state.extend(next(&state, &bo, more)));
        assert!(state.extend(next(&state, &bo, team.clone())));
        // But never makes an admin or an owner, raises a moderator, or
        // takes off or lowers anyone above a moderator.
        let mut as_admin = team.clone();
        as_admin.push(staff("eve", &eve, Level::Admin));
        assert!(!state.extend(next(&state, &bo, as_admin)));
        let mut raised = team.clone();
        raised[2].level = Level::Admin;
        assert!(!state.extend(next(&state, &bo, raised)));
        assert!(!state.extend(next(&state, &bo, vec![team[0].clone(), team[2].clone()])));
        let mut lowered = team.clone();
        lowered[0].level = Level::Admin;
        assert!(!state.extend(next(&state, &bo, lowered)));

        // A moderator signs no roster at all, not even one taking
        // themselves off.
        assert!(!state.extend(next(&state, &mo, team[..2].to_vec())));

        // An owner takes an admin off.
        assert!(state.extend(next(&state, &kim, vec![team[0].clone(), team[2].clone()])));
        assert_eq!(
            state.admins(None).unwrap().roster.level_of("MO@a.example"),
            Some(Level::Moderator)
        );
    }

    #[test]
    fn a_channel_always_has_an_owner() {
        let (kim, bo) = (key(1), key(2));
        let mut state = channel(&kim);
        // The last owner cannot step down to admin, or leave only an admin.
        assert!(!state.extend(next(&state, &kim, vec![staff("kim", &kim, Level::Admin)])));
        assert!(!state.extend(next(&state, &kim, vec![staff("bo", &bo, Level::Admin)])));
        // With another owner first, they can.
        assert!(state.extend(next(
            &state,
            &kim,
            vec![admin("kim", &kim), admin("bo", &bo)]
        )));
        assert!(state.extend(next(&state, &kim, vec![admin("bo", &bo)])));
        // A channel cannot start without its creator as owner.
        let first = NextRoster::first("r").roster(vec![staff("kim", &kim, Level::Admin)]);
        assert!(ChannelState::start("r", sign_roster(&kim, &first)).is_none());
    }

    #[test]
    fn rules_are_signed_by_an_admin_or_owner_and_ban_nobody_above_them() {
        let (kim, bo, mo) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        let team = vec![
            admin("kim", &kim),
            staff("bo", &bo, Level::Admin),
            staff("mo", &mo, Level::Moderator),
        ];
        assert!(state.extend(next(&state, &kim, team)));
        let rules = |banned: &[&str]| Policy {
            room: "r".into(),
            version: 1,
            roster: 2,
            banned: banned.iter().map(|b| format!("{b}@a.example")).collect(),
            ..Policy::default()
        };
        // An admin bans a member, or a moderator.
        state.policy = Some(sign_rules(&bo, &rules(&["eve", "mo"])));
        assert!(state.rules_for("r", None).is_some());
        // Not an owner.
        state.policy = Some(sign_rules(&bo, &rules(&["kim"])));
        assert_eq!(state.rules_for("r", None), None);
        // A moderator signs no rules.
        state.policy = Some(sign_rules(&mo, &rules(&[])));
        assert_eq!(state.rules_for("r", None), None);
        // An owner may ban an admin.
        state.policy = Some(sign_rules(&kim, &rules(&["bo"])));
        assert!(state.rules_for("r", None).is_some());
    }

    fn sign_roster(k: &SigningKey, roster: &Roster) -> SignedRoster {
        let bytes = serde_json::to_vec(roster).unwrap();
        SignedRoster {
            signature: k
                .sign(&SignedRoster::signed_message(&bytes))
                .to_bytes()
                .to_vec(),
            by: public(k),
            roster: bytes,
        }
    }

    fn sign_rules(k: &SigningKey, rules: &Policy) -> SignedPolicy {
        let bytes = serde_json::to_vec(rules).unwrap();
        SignedPolicy {
            signature: k
                .sign(&SignedPolicy::signed_message(&bytes))
                .to_bytes()
                .to_vec(),
            by: public(k),
            policy: bytes,
        }
    }

    /// A channel made in room "r" by Kim.
    fn channel(kim: &SigningKey) -> ChannelState {
        let first = NextRoster::first("r").roster(vec![admin("kim", kim)]);
        ChannelState::start("r", sign_roster(kim, &first)).unwrap()
    }

    /// `by` signs the next roster of `state`, with `admins`.
    fn next(state: &ChannelState, by: &SigningKey, admins: Vec<Admin>) -> SignedRoster {
        let at = state.admins(None).unwrap().next().unwrap();
        sign_roster(by, &at.roster(admins))
    }

    #[test]
    fn rules_are_signed_by_an_admin_of_the_newest_roster() {
        let (kim, bo, eve) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        let rules = Policy {
            room: "r".into(),
            version: 1,
            roster: 1,
            banned: vec!["eve@a.example".into()],
            ..Policy::default()
        };
        state.policy = Some(sign_rules(&kim, &rules));
        assert_eq!(state.rules_for("r", None), Some(rules.clone()));
        // Rules for another channel do not count here.
        assert_eq!(state.rules_for("other", None), None);
        // Nor rules someone who is no admin signed.
        let mut forged = state.clone();
        forged.policy = Some(sign_rules(&eve, &rules));
        assert_eq!(forged.rules_for("r", None), None);

        // Kim makes Bo an admin: either may sign rules now, under the new
        // roster. Rules signed under the old one no longer count.
        let pin = state.admins(None).unwrap().pin;
        let both = vec![admin("kim", &kim), admin("bo", &bo)];
        assert!(state.extend(next(&state, &kim, both.clone())));
        assert_eq!(state.rules_for("r", Some(&pin)), None);
        let newer = Policy {
            version: 2,
            roster: 2,
            ..rules.clone()
        };
        state.policy = Some(sign_rules(&bo, &newer));
        assert_eq!(state.rules_for("r", Some(&pin)), Some(newer.clone()));
        let admins = state.admins(Some(&pin)).unwrap();
        assert_eq!(admins.roster.admins, both);
        assert_eq!(admins.pin.index, 2);

        // Bo takes Kim off. What Kim signs after that counts for nothing:
        // not rules under the new roster, nor under the old one.
        let pin = admins.pin;
        assert!(state.extend(next(&state, &bo, vec![admin("bo", &bo)])));
        let by_kim = Policy {
            version: 3,
            roster: 3,
            ..rules.clone()
        };
        state.policy = Some(sign_rules(&kim, &by_kim));
        assert_eq!(state.rules_for("r", Some(&pin)), None);
        state.policy = Some(sign_rules(
            &kim,
            &Policy {
                version: 3,
                roster: 2,
                ..rules
            },
        ));
        assert_eq!(state.rules_for("r", Some(&pin)), None);
        state.policy = Some(sign_rules(&bo, &by_kim));
        assert_eq!(state.rules_for("r", Some(&pin)), Some(by_kim));
    }

    #[test]
    fn only_an_admin_adds_the_next_roster() {
        let (kim, bo, eve) = (key(1), key(2), key(3));
        let mut state = channel(&kim);
        // Someone who is no admin cannot add one, not even naming Kim.
        let by_eve = next(&state, &eve, vec![admin("kim", &kim), admin("eve", &eve)]);
        assert!(!state.extend(by_eve));
        assert_eq!(state.rosters.len(), 1);
        // The same roster does not go in twice, nor at another place.
        let second = next(&state, &kim, vec![admin("kim", &kim), admin("bo", &bo)]);
        assert!(state.extend(second.clone()));
        assert!(!state.extend(second));
        // A roster with nobody on it, or the same person twice, is none.
        assert!(!state.clone().extend(next(&state, &bo, Vec::new())));
        let twice = next(&state, &bo, vec![admin("bo", &bo), admin("BO", &key(4))]);
        assert!(!state.clone().extend(twice));
        // A first roster must be signed by someone on it, for that room.
        let first = NextRoster::first("r").roster(vec![admin("kim", &kim)]);
        assert!(ChannelState::start("r", sign_roster(&eve, &first)).is_none());
        assert!(ChannelState::start("other", sign_roster(&kim, &first)).is_none());
    }

    #[test]
    fn a_channel_starts_with_first_rules_only_its_admin_signed_for_it() {
        let (kim, eve) = (key(1), key(3));
        let first = NextRoster::first("r").roster(vec![admin("kim", &kim)]);
        let rules = |room: &str, private: bool| Policy {
            room: room.into(),
            version: 1,
            roster: 1,
            talk_limit: 30,
            private,
            ..Policy::default()
        };
        let start = |rules: SignedPolicy, private: bool| {
            ChannelState::start_with("r", sign_roster(&kim, &first), Some(rules), private)
        };
        let made = start(sign_rules(&kim, &rules("r", true)), true).unwrap();
        let admins = made.admins(None).unwrap();
        let taken = made
            .policy
            .unwrap()
            .open(&admins.roster.admins, admins.roster.index)
            .unwrap();
        assert_eq!(taken.talk_limit, 30);
        // Not by someone off the roster, nor for another room, nor public
        // rules for an invite-only channel.
        assert!(start(sign_rules(&eve, &rules("r", true)), true).is_none());
        assert!(start(sign_rules(&kim, &rules("other", true)), true).is_none());
        assert!(start(sign_rules(&kim, &rules("r", false)), true).is_none());
        // Without rules, as before.
        let plain = ChannelState::start_with("r", sign_roster(&kim, &first), None, false);
        assert!(plain.is_some_and(|s| s.policy.is_none()));
    }

    #[test]
    fn a_forged_chain_is_not_followed_from_a_pinned_roster() {
        // Eve, with the server, makes up a chain of her own for the
        // channel, with rules signed by her.
        let (kim, eve) = (key(1), key(3));
        let real = channel(&kim);
        let pin = real.admins(None).unwrap().pin;
        let first = NextRoster::first("r").roster(vec![admin("eve", &eve)]);
        let mut forged = ChannelState::start("r", sign_roster(&eve, &first)).unwrap();
        forged.policy = Some(sign_rules(
            &eve,
            &Policy {
                room: "r".into(),
                version: 9,
                roster: 1,
                banned: vec!["kim@a.example".into()],
                ..Policy::default()
            },
        ));
        // It checks out in itself, for someone who has never seen the
        // channel, but not for a member who pinned the real roster.
        assert!(forged.rules_for("r", None).is_some());
        assert_eq!(forged.admins(Some(&pin)), None);
        assert_eq!(forged.rules_for("r", Some(&pin)), None);
        // Nor does it help to put Eve's roster after the real one: Kim
        // did not sign it.
        let mut claimed = real.clone();
        let at = real.admins(None).unwrap().next().unwrap();
        claimed
            .rosters
            .push(sign_roster(&eve, &at.roster(vec![admin("eve", &eve)])));
        assert_eq!(claimed.admins(Some(&pin)), None);
        assert_eq!(claimed.admins(None), None);
    }

    #[test]
    fn a_removed_admin_cannot_fork_the_chain_for_those_who_moved_on() {
        // Kim makes Bo an admin, and Bo takes Kim off. Kim, removed, signs
        // a second roster at the place after the first.
        let (kim, bo) = (key(1), key(2));
        let mut state = channel(&kim);
        let fork_at = state.clone();
        assert!(state.extend(next(
            &state,
            &kim,
            vec![admin("kim", &kim), admin("bo", &bo)]
        )));
        assert!(state.extend(next(&state, &bo, vec![admin("bo", &bo)])));
        let seen = state.admins(None).unwrap().pin;
        assert_eq!(seen.index, 3);
        let mut fork = fork_at.clone();
        assert!(fork.extend(next(&fork_at, &kim, vec![admin("kim", &kim)])));
        // A member who saw the real chain does not follow the fork: it
        // ends before the roster they pinned, or has another one there.
        assert_eq!(fork.admins(Some(&seen)), None);
        let second = state.admins(None).map(|_| RosterPin {
            origin: "r".into(),
            index: 2,
            hash: state.rosters[1].hash().to_vec(),
        });
        assert_eq!(fork.admins(second.as_ref()), None);
        // Mixed into the kept chain it breaks it.
        let mut mixed = state.clone();
        mixed.rosters.insert(1, fork.rosters[1].clone());
        assert_eq!(mixed.admins(None), None);
        // A server that kept only the newest rosters still has a chain to
        // follow from a roster it kept, but not from one it dropped.
        let mut trimmed = state.clone();
        trimmed.rosters.remove(0);
        assert!(trimmed.admins(second.as_ref()).is_some());
        let first = fork_at.admins(None).unwrap().pin;
        assert_eq!(trimmed.admins(Some(&first)), None);
        assert!(state.admins(Some(&first)).is_some());
    }

    #[test]
    fn bans() {
        let mut p = Policy {
            banned: vec!["Eve@a.example".into()],
            ..Policy::default()
        };
        assert!(!p.allows("eve@a.example"));
        assert!(!p.allows("EVE@A.EXAMPLE"));
        assert!(p.allows("kim@b.example"));
        p.banned.push("Åsa@a.example".into());
        assert!(!p.allows("åsa@a.example"));
    }
}
