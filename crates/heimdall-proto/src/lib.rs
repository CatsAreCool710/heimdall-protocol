//! Heimdall wire protocol, version 1.
//!
//! Each device keeps one connection to its server: QUIC first, a WebSocket
//! when UDP does not get through (see [Transports](#transports)). It logs in
//! ([`ClientMessage::LoginStart`], an OPAQUE password login, or
//! [`ClientMessage::TokenLogin`]) and then carries everything: the account's
//! encrypted vault, its inbox of sealed invitations, linking new devices,
//! device certificates, admin requests, the Echo test contact, and
//! conversations. Room requests and events travel wrapped in
//! [`ClientMessage::Room`] and [`ServerMessage::Room`]; right after login
//! the server sends [`RoomEvent::Ready`] with the challenge that opens
//! rooms. The server knows whose connection it is, and so who is in which
//! room; what is said stays end-to-end encrypted.
//!
//! Control messages are JSON, and audio is binary ([`AudioUp`],
//! [`AudioDown`]): one 20 ms Opus frame sealed with SFrame (RFC 9605) each.
//!
//! # Transports
//!
//! **QUIC** (RFC 9000), the first choice, on the UDP port the discovery
//! document gives (`quic.port`, by default [`DEFAULT_PORT`]), ALPN
//! [`QUIC_ALPN`]. The server's certificate is either one from a certificate
//! authority (Let's Encrypt, say), which clients check like any HTTPS
//! site's, or one the server made itself: then the discovery document,
//! fetched over HTTPS, gives its SHA-256 (`quic.cert_sha256`, hex) and
//! clients accept exactly that certificate.
//! The client opens one bidirectional stream and sends everything on it as
//! frames: a 4-byte big-endian length, then a kind byte
//! ([`FRAME_TEXT`] or [`FRAME_BINARY`]) and the message. Audio goes as QUIC
//! datagrams (RFC 9221) instead, both ways, so a lost frame is skipped, not
//! waited for; audio too large for a datagram goes on the stream. Datagrams
//! may arrive before the stream message that starts their turn, so keep
//! them a moment. A sender holds a stream message until 60 ms after its last
//! datagram, so the message ending a turn does not overtake its audio.
//!
//! **WebSocket**, the fallback, at the discovery document's `websocket`:
//! JSON in text frames, audio in binary frames.
//!
//! See `docs/privacy.md` for the design.
//!
//! # Rooms
//!
//! A room is one conversation: a channel, or two contacts. Its id, its auth
//! key and its wrapping key all come from a room key only its members know
//! (for public channels, from the channel's name). Each room holds an MLS
//! group (RFC 9420) of its members' devices. The server keeps each group's
//! epoch, the commits that got it there and its latest GroupInfo, all sealed
//! with the wrapping key, and accepts the first commit made in each epoch.
//!
//! # Talk turns
//!
//! 1. Send [`RoomRequest::TalkStart`] with a sealed note of who is talking.
//! 2. The server answers [`RoomEvent::TalkGranted`] or [`RoomEvent::Busy`]
//!    and tells the room's other connections [`RoomEvent::TalkStarted`].
//! 3. Stream [`AudioUp`] frames; listeners receive [`AudioDown`].
//! 4. Send [`RoomRequest::TalkEnd`]; listeners get [`RoomEvent::TalkEnded`].
//!    The server also ends a turn past the talk limit, and tells the talker.
//!
//! Talk to the [`ECHO`] contact ([`ClientMessage::EchoStart`]) is played
//! back by the server; its streams have [`ECHO_STREAM`] set.
//!
//! Binary keys, MLS messages and sealed notes travel as base64url without
//! padding.

pub mod keys;
pub mod moderation;
pub mod names;
pub mod security;

pub use security::{PasskeyInfo, SecurityEvent, SecurityRequest, SecurityStatus};

pub use keys::{
    DeviceCert, DeviceList, IdentityInfo, SignedDeviceList, channel_room_id, channel_room_key,
    room_id, valid_room, verify_room_proof,
};
pub use names::{channel_key, user_key, validate_channel_name, validate_username};
use serde::{Deserialize, Serialize};

/// Bumped whenever the wire format changes incompatibly.
pub const PROTOCOL_VERSION: u32 = 1;

/// Default port for the server: TCP for the WebSocket and web pages, UDP
/// for QUIC.
pub const DEFAULT_PORT: u16 = 7373;

/// The ALPN protocol id of Heimdall over QUIC.
pub const QUIC_ALPN: &[u8] = b"heimdall/1";
/// A QUIC stream frame holding a JSON message.
pub const FRAME_TEXT: u8 = 0;
/// A QUIC stream frame holding audio.
pub const FRAME_BINARY: u8 = 1;
/// Largest QUIC stream frame: room for MLS GroupInfos of large channels.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Opus is always coded at 48 kHz mono.
pub const SAMPLE_RATE: u32 = 48_000;
/// Length of the shortest audio frame the apps send. An Opus packet says
/// its own length, from 20 to 120 ms: at low and very low quality the
/// apps send 60 ms ones, a third as many, and at ultra low quality 120 ms
/// Codec2 packets (the codec is named in the turn's sealed note). The server cannot
/// tell, as audio is sealed, so it counts frames as the shortest and caps
/// bytes too.
pub const FRAME_MS: u32 = 20;
/// Samples in one 20 ms mono frame at 48 kHz.
pub const FRAME_SAMPLES: usize = (SAMPLE_RATE / 1000 * FRAME_MS) as usize;
/// Largest payload accepted in one audio message. Opus never produces more
/// than 1275 bytes per frame; the rest is room for the SFrame header and tag.
pub const MAX_AUDIO_PAYLOAD: usize = 1500;
/// The server ends a talk turn after this long by default.
pub const DEFAULT_TALK_SECONDS: u64 = 60;
/// The longest talk time limit a server's owners may allow: ten minutes.
pub const MOST_TALK_SECONDS: u64 = 600;

/// Longest name a server's owners may give it, in characters.
pub const MAX_SERVER_NAME: usize = 64;

/// A server name as owners typed it: trimmed, on one line, and short
/// enough; `None` for none. An error says what is wrong.
pub fn server_name(typed: &str) -> Result<Option<String>, String> {
    let name = typed.split_whitespace().collect::<Vec<_>>().join(" ");
    if name.is_empty() {
        return Ok(None);
    }
    if name.chars().count() > MAX_SERVER_NAME {
        return Err(format!(
            "a server's name can be at most {MAX_SERVER_NAME} characters"
        ));
    }
    if name.chars().any(char::is_control) {
        return Err("a server's name cannot hold control characters".into());
    }
    Ok(Some(name))
}

/// Longest allowed user or channel name, in characters.
pub const MAX_NAME_CHARS: usize = 32;

/// Largest GroupInfo or commit the server keeps, in bytes.
pub const MAX_GROUP_MESSAGE: usize = 256 * 1024;
/// Largest vault, in bytes.
pub const MAX_VAULT: usize = 512 * 1024;
/// Largest sealed note in an inbox, a room post or a talk note, in bytes.
pub const MAX_NOTE: usize = 4096;

/// The built-in echo test contact. Talk to it and, once you let go, it
/// plays you back. The name is reserved, so no account can take it.
pub const ECHO: &str = "Echo";

/// Set in the stream number of Echo's turns, so they never clash with
/// rooms' streams on the one connection.
pub const ECHO_STREAM: u32 = 1 << 31;

/// Who a talk turn is for, or where it came from.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum Target {
    Channel(String),
    Contact(String),
}

/// How the lists are ordered, after the pinned conversations, which come
/// first. The test contact Echo is always first of all.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortOrder {
    /// In the order they were added.
    #[default]
    Added,
    /// By name: a contact's display name, or else their name.
    Name,
    /// Those online first, then by name. A channel is online when anyone
    /// else in it is.
    OnlineFirst,
    /// The latest message or turn first, as this device's history has it.
    Recent,
}

impl SortOrder {
    pub const ALL: [SortOrder; 4] = [
        SortOrder::Added,
        SortOrder::Name,
        SortOrder::OnlineFirst,
        SortOrder::Recent,
    ];

    /// The word to type for it.
    pub fn name(self) -> &'static str {
        match self {
            SortOrder::Added => "added",
            SortOrder::Name => "name",
            SortOrder::OnlineFirst => "online",
            SortOrder::Recent => "recent",
        }
    }

    /// Says it, after "sorted".
    pub fn describe(self) -> &'static str {
        match self {
            SortOrder::Added => "in the order added",
            SortOrder::Name => "by name",
            SortOrder::OnlineFirst => "online first, then by name",
            SortOrder::Recent => "most recent first",
        }
    }

    /// One by the word for it, or the start of its description.
    pub fn named(word: &str) -> Option<SortOrder> {
        let word = word.trim().to_lowercase();
        match word.as_str() {
            "added" | "order" | "default" => Some(SortOrder::Added),
            "name" | "names" | "alphabetical" | "abc" => Some(SortOrder::Name),
            "online" | "online-first" | "presence" => Some(SortOrder::OnlineFirst),
            "recent" | "recent-activity" | "activity" | "latest" => Some(SortOrder::Recent),
            _ => None,
        }
    }
}

/// A channel in your list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelInfo {
    pub name: String,
    /// Other members who said they are online here right now, not counting
    /// you: a hint, since it rests on who the server says has the room
    /// open, and leaves out anyone invisible.
    pub online: u32,
    /// Other accounts that can hear what is said here, not counting you:
    /// those whose devices are in the channel's encrypted group and pass
    /// the membership checks, counted on this device from the group itself,
    /// not from anything the server says. Invisible members count.
    #[serde(default)]
    pub can_hear: u32,
    /// This account's place on the channel's staff, if it has one: what it
    /// may do there, signing with its own identity key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<moderation::Level>,
    /// Invite-only: its members invite others; it is not in the directory.
    #[serde(default)]
    pub private: bool,
    /// Muted on this account: its messages and nudges are kept but make
    /// no sound and are not spoken.
    #[serde(default)]
    pub muted: bool,
    /// Whether its messages are read aloud as they come: `None` follows
    /// the app's own setting for every conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_aloud: Option<bool>,
    /// How loud its voices play, in percent, on this account: `None` is
    /// as they come (100). For a contact it is their voice everywhere,
    /// channels included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<u16>,
    /// This device's own volume for it, in percent, which counts
    /// instead of `volume` when set; `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_volume: Option<u16>,
    /// Its voices are not played on this account: turns there are dropped
    /// unheard. For a contact it is their voice everywhere.
    #[serde(default)]
    pub voice_muted: bool,
    /// Pinned to the top of the list on every device of the account.
    #[serde(default)]
    pub pinned: bool,
    /// This device's own pin, which counts instead of `pinned` when set;
    /// `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pinned: Option<bool>,
}

impl ChannelInfo {
    /// Whether it is pinned here: this device's own pin, or else the
    /// account's.
    pub fn is_pinned(&self) -> bool {
        self.local_pinned.unwrap_or(self.pinned)
    }
}

/// A person in your contact list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContactInfo {
    pub name: String,
    /// Their full address, name@domain, as shown to people; `name` is how
    /// commands name them.
    #[serde(default)]
    pub address: String,
    /// The name they chose to be shown by, from their encrypted profile,
    /// once they shared it. Their address stays how they are reached.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// Whether they are online: never while they are invisible.
    pub online: bool,
    /// Whether they have added you back. You can only talk if they have.
    pub mutual: bool,
    /// What they set, while online.
    #[serde(default)]
    pub status: Status,
    /// Their profile says the account is a bot: a program, such as a
    /// bridge or a voice model, not a person.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bot: bool,
    /// You compared safety words with them and marked them verified.
    #[serde(default)]
    pub verified: bool,
    /// Whether they can hear what you say to them: a device of theirs is
    /// in your conversation's encrypted group and checks out.
    #[serde(default)]
    pub can_hear: bool,
    /// Accounts other than the two of you whose devices are in your
    /// conversation's encrypted group, by address. There should be none:
    /// the app takes them out, and sends nothing while they are there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub strangers: Vec<String>,
    /// Muted on this account: its messages and nudges are kept but make
    /// no sound and are not spoken.
    #[serde(default)]
    pub muted: bool,
    /// Whether its messages are read aloud as they come: `None` follows
    /// the app's own setting for every conversation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_aloud: Option<bool>,
    /// How loud its voices play, in percent, on this account: `None` is
    /// as they come (100). For a contact it is their voice everywhere,
    /// channels included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volume: Option<u16>,
    /// This device's own volume for it, in percent, which counts
    /// instead of `volume` when set; `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_volume: Option<u16>,
    /// Its voices are not played on this account: turns there are dropped
    /// unheard. For a contact it is their voice everywhere.
    #[serde(default)]
    pub voice_muted: bool,
    /// Pinned to the top of the list on every device of the account.
    #[serde(default)]
    pub pinned: bool,
    /// This device's own pin, which counts instead of `pinned` when set;
    /// `None` follows the account's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pinned: Option<bool>,
}

impl ContactInfo {
    /// Whether it is pinned here: this device's own pin, or else the
    /// account's.
    pub fn is_pinned(&self) -> bool {
        self.local_pinned.unwrap_or(self.pinned)
    }
}

/// How available someone is. Set by the person (or their app, say after
/// a while idle) and shown to their contacts while they are online.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    #[default]
    Available,
    Away,
    /// Do not disturb.
    Busy,
    /// Connected, but shown to contacts as offline: no presence note, no
    /// status message, no "came online". The device still listens, and
    /// counts among those who can hear in its conversations; talking or
    /// writing shows who it is for that moment. The server still knows it
    /// is connected, and members of a group still see its devices in it.
    Invisible,
}

impl Availability {
    pub fn label(self) -> &'static str {
        match self {
            Availability::Available => "available",
            Availability::Away => "away",
            Availability::Busy => "busy",
            Availability::Invisible => "invisible",
        }
    }
}

/// Someone's status: availability plus an optional short message. The
/// availability travels in presence notes sealed for each conversation's
/// group; the message is part of the person's encrypted profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Status {
    #[serde(default)]
    pub availability: Availability,
    /// Free text on one line, such as "driving". Empty for none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub message: String,
}

/// Longest status message, in characters.
pub const MAX_STATUS_MESSAGE: usize = 100;

/// Longest display name, in characters.
pub const MAX_DISPLAY_NAME: usize = 64;

/// Largest sealed profile the server keeps ([`ClientMessage::SetProfile`]),
/// in bytes.
pub const MAX_PROFILE: usize = 2048;

/// How much history is kept: text messages and voice turns, each as a
/// number per conversation and an age, whichever is reached first. Zero
/// keeps none: only what arrives live, as on IRC. Set at four levels (the
/// server, the conversation, the person, the device), each of which can
/// only lower what the one above allows ([`Retention::min`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retention {
    /// Days text messages are kept.
    pub text_days: u32,
    /// Most text messages kept per conversation.
    pub text_count: u32,
    /// Hours voice turns are kept.
    pub voice_hours: u32,
    /// Most voice messages kept per conversation.
    pub voice_count: u32,
}

fn no_history() -> Retention {
    Retention::NONE
}

impl Retention {
    /// Nothing kept: live only.
    pub const NONE: Retention = Retention {
        text_days: 0,
        text_count: 0,
        voice_hours: 0,
        voice_count: 0,
    };

    /// No limit of its own: whatever the level above allows.
    pub const ANY: Retention = Retention {
        text_days: u32::MAX,
        text_count: u32::MAX,
        voice_hours: u32::MAX,
        voice_count: u32::MAX,
    };

    /// The lower of each limit: what both allow.
    pub fn min(self, other: Retention) -> Retention {
        Retention {
            text_days: self.text_days.min(other.text_days),
            text_count: self.text_count.min(other.text_count),
            voice_hours: self.voice_hours.min(other.voice_hours),
            voice_count: self.voice_count.min(other.voice_count),
        }
    }

    /// Whether text is kept at all.
    pub fn keeps_text(self) -> bool {
        self.text_days > 0 && self.text_count > 0
    }

    /// Whether voice is kept at all.
    pub fn keeps_voice(self) -> bool {
        self.voice_hours > 0 && self.voice_count > 0
    }
}

impl Default for Retention {
    fn default() -> Retention {
        Retention::ANY
    }
}

/// Longest text message, in characters.
pub const MAX_TEXT_CHARS: usize = 2000;

/// Longest id of a message or turn, in bytes. The sender makes the id (a
/// UUID, version 7, for a message), and it travels only inside sealed
/// notes: in the message itself, in the note that deletes it, and in a
/// reply, which names the message it answers. The server never sees one.
pub const MAX_ITEM_ID: usize = 64;

/// Whether `id` can be a message's or turn's id: not empty, at most
/// [`MAX_ITEM_ID`] bytes, and printable ASCII without spaces, so an id
/// that came from someone else is safe to keep, compare and log.
pub fn is_item_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ITEM_ID && id.bytes().all(|b| b.is_ascii_graphic())
}

/// Longest announcement or message of the day, in characters.
pub const MAX_ANNOUNCEMENT_CHARS: usize = 2000;

/// The loudest a conversation or a person can be set to play, in percent.
pub const MAX_VOLUME: u16 = 200;

/// Longest reason given for a planned restart, in characters.
pub const MAX_RESTART_REASON_CHARS: usize = 200;

/// Furthest ahead a restart can be planned, in seconds: a week.
pub const MAX_RESTART_PLAN_SECONDS: u32 = 7 * 86_400;

/// How long `seconds` is, in words, for people: "10 seconds", "1 minute",
/// "1 hour 30 minutes", "2 days 3 hours". The largest unit and the one
/// below it, the rest left off, so a countdown read aloud stays short.
pub fn duration_words(seconds: u32) -> String {
    const UNITS: [(u32, &str); 4] = [
        (86_400, "day"),
        (3_600, "hour"),
        (60, "minute"),
        (1, "second"),
    ];
    let words = |n: u32, name: &str| format!("{n} {name}{}", if n == 1 { "" } else { "s" });
    let Some(first) = UNITS.iter().position(|&(size, _)| seconds >= size) else {
        return "0 seconds".into();
    };
    let (size, name) = UNITS[first];
    let mut said = words(seconds / size, name);
    if let Some(&(smaller, small_name)) = UNITS.get(first + 1) {
        let n = seconds % size / smaller;
        if n > 0 {
            said = format!("{said} {}", words(n, small_name));
        }
    }
    said
}

/// Most stored items one `History` or `Missed` answer holds.
pub const MAX_HISTORY_BATCH: u32 = 200;

/// Most bytes of stored items one `History` or `Missed` answer holds, so
/// it fits one frame of the connection with room to spare; the server ends
/// the batch early (with `more`) rather than go past it.
pub const MAX_HISTORY_BYTES: usize = 512 * 1024;

/// Most bytes of sealed frames the server keeps of one turn, so a stored
/// turn fits one `Turn` answer: minutes of speech at the bitrates the apps
/// use. Frames past it are relayed live but not kept.
pub const MAX_STORED_TURN: usize = 640 * 1024;

/// Longest channel welcome message, in characters.
pub const MAX_WELCOME_CHARS: usize = 2000;

/// Largest sealed welcome message the server keeps, in bytes.
pub const MAX_SEALED_WELCOME: usize = 12 * 1024;

/// Largest sealed move note ([`MoveNote`]), in bytes.
pub const MAX_MOVE_NOTE: usize = 2048;

/// How long the server keeps a room a channel moved away from, in days, so
/// members who were away can still learn where it went.
pub const MOVED_ROOM_DAYS: u64 = 90;

/// The new room's key when a channel moves, sealed with the old room's
/// keys for the members of the epoch it was sealed in
/// ([`RoomRequest::MoveChannel`]). The move itself is signed by one of
/// the channel's admins outside the note ([`keys::channel_move_message`]),
/// so a member who cannot open the note can still tell that the admins
/// moved the channel; a member who can checks that the key is the new
/// room's.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MoveNote {
    #[serde(with = "serde_with::As::<B64>")]
    pub key: Vec<u8>,
}

impl std::fmt::Debug for MoveNote {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MoveNote").finish_non_exhaustive()
    }
}

/// A link that adds a channel: its server's domain, its name, and for an
/// invite-only channel its key. Anyone holding a link to an invite-only
/// channel can join it until the channel moves to a new key.
///
/// Written `heimdall://channel/DOMAIN/NAME`, with `#KEY` (base64url) for an
/// invite-only channel. The key is in the fragment, which browsers and
/// servers do not send on.
#[derive(Clone, PartialEq, Eq)]
pub struct ChannelLink {
    pub domain: String,
    pub name: String,
    pub key: Option<[u8; 32]>,
}

impl std::fmt::Debug for ChannelLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ChannelLink")
            .field("domain", &self.domain)
            .field("name", &self.name)
            .field("private", &self.key.is_some())
            .finish()
    }
}

/// What is percent-encoded in a channel link's path segments: everything
/// but letters, digits and `-._~`, so a name reads back exactly as it was.
const LINK_SEGMENT: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

impl std::fmt::Display for ChannelLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let segment = |s: &str| percent_encoding::utf8_percent_encode(s, LINK_SEGMENT).to_string();
        write!(
            f,
            "heimdall://channel/{}/{}",
            segment(&self.domain),
            segment(&self.name)
        )?;
        if let Some(key) = &self.key {
            write!(f, "#{}", to_b64(key))?;
        }
        Ok(())
    }
}

impl std::str::FromStr for ChannelLink {
    type Err = String;

    fn from_str(s: &str) -> Result<ChannelLink, String> {
        let bad = || "That is not a Heimdall channel link.".to_string();
        let url = url::Url::parse(s.trim()).map_err(|_| bad())?;
        if url.scheme() != "heimdall" || url.host_str() != Some("channel") {
            return Err(bad());
        }
        let parts = url
            .path_segments()
            .ok_or_else(bad)?
            .map(|p| {
                percent_encoding::percent_decode_str(p)
                    .decode_utf8()
                    .map(|s| s.into_owned())
                    .map_err(|_| bad())
            })
            .collect::<Result<Vec<String>, String>>()?;
        let [domain, name] = parts.as_slice() else {
            return Err(bad());
        };
        let (domain, name) = (domain.trim().to_lowercase(), name.trim().to_string());
        if domain.is_empty() || name.is_empty() {
            return Err(bad());
        }
        let key = match url.fragment() {
            None | Some("") => None,
            Some(f) => Some(
                from_b64(f)
                    .and_then(|k| <[u8; 32]>::try_from(k).ok())
                    .ok_or_else(bad)?,
            ),
        };
        Ok(ChannelLink { domain, name, key })
    }
}

/// A channel's welcome message, as its admins wrote it: sealed with the
/// channel's keys for members ([`RoomRequest::SetWelcome`]), and pinned by
/// the SHA-256 of its JSON in the channel's signed rules. The nonce keeps
/// a short message from being guessed from its hash.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WelcomeNote {
    pub text: String,
    #[serde(with = "serde_with::As::<B64>")]
    pub nonce: Vec<u8>,
}

/// Largest sealed text message, in bytes: the text, its padding, the
/// signature and the sealing.
pub const MAX_MESSAGE: usize = 16 * 1024;

/// A stored text message, in a [`RoomEvent::History`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredMessage {
    pub seq: u64,
    /// When the server took it, in seconds since 1970. Only a hint: the
    /// sealed note carries the sender's own time.
    pub at: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub data: Vec<u8>,
}

/// A stored voice turn, as listed in [`RoomEvent::Missed`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TurnInfo {
    pub seq: u64,
    /// When it started, in seconds since 1970, by the server's clock.
    pub at: i64,
    /// How long it lasted.
    pub millis: u32,
    /// Its size in bytes, to judge the download.
    pub size: u32,
    /// The group epoch when it started, to find its keys.
    pub epoch: u64,
    /// Its sealed talk note: who talked, signed, and when by their clock.
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub note: Vec<u8>,
}

/// What a push notification says. Sent encrypted to the device (RFC 8291),
/// so the push service in between only sees that something arrived. It
/// names no one, so the notification itself gives nobody away.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PushEvent {
    /// Someone started talking in a room this device watches.
    Talk { room: String },
    /// Something arrived in your inbox, such as a contact invitation.
    Inbox,
}

/// A sealed note in an inbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InboxItem {
    pub id: i64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub data: Vec<u8>,
}

/// Messages a client sends on its connection. Its `Debug` leaves out
/// passwords, tokens and other secrets, so logging one gives none away.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ClientMessage {
    /// Log in with a password: the first step of an OPAQUE login (RFC
    /// 9807, through the `heimdall-opaque` crate), so the password itself
    /// never leaves the device. `request` is the client's first OPAQUE
    /// message. This, `TokenLogin` or `SignupStart` must be the first
    /// message on a connection, only over TLS (`wss://`). Answered with
    /// `LoginChallenge`, or an `Error`. With `device` set, the server also
    /// returns a device token in `Welcome`, so this device can log in again
    /// without the password.
    LoginStart {
        username: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        request: Vec<u8>,
        protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        /// This install's encryption device id ([`valid_key_device`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_device: Option<String>,
    },
    /// The last step of a password login: the client's last OPAQUE
    /// message, which proves it knows the password. Answered with
    /// `Welcome`; with `SecondFactorNeeded` when the account has a second
    /// factor turned on; or with an `Error` (a wrong password, as an
    /// unknown account, is "wrong username or password").
    LoginFinish {
        #[serde(with = "serde_with::As::<crate::B64>")]
        finalization: Vec<u8>,
    },
    /// After `SecondFactorNeeded`: the 6-digit code from the person's
    /// authenticator app, or one of their backup codes. Answered with
    /// `Welcome`, with `SecondFactorNeeded` again (and a `problem`) to try
    /// once more, or with an `Error`.
    LoginCode { code: String },
    /// Log in with a device token, or with a one-time link token from the
    /// account web page. A link token is used up, and with `device` set the
    /// server returns a device token in `Welcome` in its place.
    TokenLogin {
        token: String,
        protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_device: Option<String>,
    },
    /// Ask for an account and, once it is made, log in with it, as
    /// `LoginStart` does: the first message on a connection, only over
    /// TLS. `request` starts setting the password with OPAQUE. The
    /// server's sign-up setting ([`SignupMode`]) decides, unless `invite`
    /// holds a valid server invitation ([`InviteRequest`]), which lets the
    /// account in even when sign-ups are closed or need approval. Answered
    /// with `SignupChallenge`, or an `Error` saying why not (such as a
    /// name that is taken). Nothing is made until `SignupFinish`.
    SignupStart {
        username: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        request: Vec<u8>,
        protocol: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        invite: Option<String>,
        /// For the admins who approve sign-ups: who this is.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        note: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_device: Option<String>,
    },
    /// The last step of a sign-up: the OPAQUE registration record, which
    /// the server keeps in place of a password. The account is made and
    /// logged in: answered with `Welcome`; with `SignupPending` when an
    /// admin must approve it first (then the connection closes); or with
    /// an `Error`.
    SignupFinish {
        #[serde(with = "serde_with::As::<crate::B64>")]
        record: Vec<u8>,
    },
    /// Log a device out for good: its device token and certificate go.
    /// Without `device`, this one; with it, another of the account's
    /// devices, by its id in [`ServerMessage::DeviceList`], which is then
    /// sent again.
    ForgetDevice {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<i64>,
    },
    /// End this connection's own login: its device token stops working
    /// and the server closes the connection. The device's certificate
    /// stays, unlike with `ForgetDevice`, so messages are still sealed to
    /// it. For a login that was only kept while an app was open, when
    /// the app closes. Nothing happens on a connection that did not log
    /// in with a device token and was not given one.
    EndLogin,
    /// Ask which devices stay logged in to this account; answered with
    /// `DeviceList`.
    ListDevices,
    /// Ask for a one-time login for another device of this account, such
    /// as a phone that scans it from this one: answered with
    /// `LoginToken`. Only from the person's own Heimdall apps.
    LoginLink,
    /// Change the account's password: an OPAQUE login with the current
    /// password (`login`) and the start of setting the new one
    /// (`registration`), together. Answered with `PasswordChallenge`, or an
    /// `Error`.
    ChangePasswordStart {
        #[serde(with = "serde_with::As::<crate::B64>")]
        login: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        registration: Vec<u8>,
    },
    /// The last step of a password change: the login's last message,
    /// proving the current password, and the new password's registration
    /// record. As on the account web page, every other device and browser
    /// is logged out; this connection stays, and its device token (if it
    /// has one) is replaced: the answer is `PasswordChanged`, or an `Error`.
    ChangePasswordFinish {
        #[serde(with = "serde_with::As::<crate::B64>")]
        login: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        record: Vec<u8>,
    },
    /// The account's second factors (an authenticator app, passkeys,
    /// backup codes) and approving a browser's login from here.
    Security { request: SecurityRequest },
    /// Server invitations: codes that let someone sign up.
    Invite { request: InviteRequest },
    /// Get push notifications about the inbox on this device while it is
    /// not connected. Needs a device token. `endpoint` is the UnifiedPush
    /// or Web Push endpoint; `p256dh` and `auth` are base64url, as in Web Push.
    PushSubscribe {
        endpoint: String,
        p256dh: String,
        auth: String,
    },
    /// Stop push notifications to this device.
    PushUnsubscribe,
    /// Server administration. Only for admins; others get an error.
    Admin(AdminRequest),
    /// Publish the account's keys: by its first device, or to start over
    /// with `replace`. Starting over drops every other device's
    /// certificate. Without `replace`, keys the account has already are
    /// kept, and the answer is `IdentityChanged` with them: two new devices
    /// racing to set the account up cannot undo each other.
    SetIdentity {
        identity: IdentityInfo,
        #[serde(default)]
        replace: bool,
        /// This device's certificate under the new keys, and the
        /// account's device list signed with them. Kept together with the
        /// keys, so nobody ever sees the new keys without the devices they
        /// sign: a member who looked the account up in between would
        /// otherwise find none of its devices listed and take them out.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device: Option<DeviceCert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
    },
    /// Publish this device's certificate, signed by the identity key.
    SetDevice { cert: DeviceCert },
    /// Publish the account's list of its devices, signed by the identity
    /// key ([`keys::DeviceList`]). The server checks the signature and
    /// that the version is newer than the one it has, keeps the list as
    /// it is, and hands it on with the account's keys. Answered with
    /// `Devices`.
    SetDeviceList { list: SignedDeviceList },
    /// Ask for the vault; answered with `Vault`.
    VaultGet,
    /// Keep the account secret sealed with a recovery key, replacing any
    /// copy before. The server cannot open it.
    RecoveryPut {
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Ask for the sealed copy; answered with `Recovery`.
    RecoveryGet,
    /// Replace the vault. `version` is the one this change was made from;
    /// if another device saved since, the answer is `VaultConflict`.
    VaultPut {
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// An inbox item was dealt with; delete it.
    InboxAck { id: i64 },
    /// New device: wait to be linked, with this device's SPAKE2 message.
    LinkStart {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
    },
    /// Linking device: get the waiting device's SPAKE2 message.
    LinkFetch,
    /// Linking device: answer with its own SPAKE2 message and the sealed
    /// account secret.
    LinkAnswer {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        sealed: Vec<u8>,
    },
    /// How much of its conversations' history this account wants its
    /// server to keep for it: the person's level of [`Retention`]. Kept with
    /// the account; answered with `Keep`.
    SetKeep { keep: Retention },
    /// Publish the account's profile (its display name and status
    /// message), sealed with the account's profile key, which only its
    /// devices, contacts and fellow members hold, and signed inside the
    /// seal by its identity key. The server keeps it as it came, replacing
    /// the last, and hands it out with the account's directory entry
    /// ([`RoomEvent::DirectoryEntry`]); it cannot open it. At most
    /// [`MAX_PROFILE`] bytes. Answered with `ProfileSaved`.
    SetProfile {
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Ask to have the account marked as a bot (`bot` true), for a
    /// program built on Heimdall such as a bridge or a voice model:
    /// `about` tells the admins what it does and who runs it (at most
    /// [`MAX_BOT_ABOUT`] characters), and the request waits for one to
    /// approve it ([`AdminRequest::ApproveBot`]). `false` takes the mark,
    /// or the request, away at once. Answered with `BotState`.
    BotRequest {
        bot: bool,
        #[serde(default)]
        about: String,
    },
    /// Tell the server's moderators about someone. `about` is their full
    /// address; `room` the conversation it happened in, if any; `reason`
    /// what the reporter says (at most [`MAX_REPORT_TEXT`] characters).
    /// `quoted` is what was said, copied out by the reporter as plain
    /// text, never the signed message: a report cannot prove who said
    /// what, so it cannot be used against someone outside the server.
    /// Answered with `Reported`.
    Report {
        about: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room: Option<String>,
        reason: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        quoted: Option<String>,
    },
    /// Talk to Echo.
    EchoStart,
    /// Stop talking to Echo; the playback follows.
    EchoEnd,
    /// A request about rooms: conversations.
    Room { request: RoomRequest },
}

/// Messages the server sends on a connection. Its `Debug` leaves out the
/// device token and sealed secrets, so logging one gives none away.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMessage {
    /// Reply to a successful login. `name` is the account name as stored,
    /// which may differ in case from what was typed. `address` is the full
    /// `name@domain` others use to reach you. `admin` says whether this
    /// account may send `Admin` requests. `device_token` is set when one was
    /// asked for: keep it secret, as it logs in as you. `identity` is the
    /// account's published keys, `None` before its first device sets them,
    /// `devices` its devices' certificates, and `device_list` the list of
    /// them the account itself signed.
    Welcome {
        name: String,
        address: String,
        domain: String,
        server: String,
        /// The account's place on the server's staff, if it has one
        /// ([`AdminRequest::needs`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ServerRole>,
        /// Public channels the server's owners have everyone join. A
        /// device joins each it was never offered before, once.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        auto_join: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_token: Option<String>,
        /// The server's VAPID public key (base64url), when push is on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        push_key: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<IdentityInfo>,
        #[serde(default)]
        devices: Vec<DeviceCert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
        /// The server's message of the day, if it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        motd: Option<String>,
        /// The most history the server keeps. Devices keep past epochs'
        /// keys this long at most, so a server that does not say keeps none.
        #[serde(default = "no_history")]
        history: Retention,
        /// What this account asked its server to keep for it
        /// ([`ClientMessage::SetKeep`]).
        #[serde(default)]
        keep: Retention,
        /// The server's clock as it sent this, in seconds since 1970. A
        /// device compares its own to it, to say when one of them is off:
        /// others' signed notes are only believed within minutes of the
        /// device's own clock. Never used in place of the device's clock,
        /// so a server cannot make old notes look new.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        now: Option<i64>,
        /// What the server's owners call it, if they named it
        /// ([`AdminRequest::SetServerName`]).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_name: Option<String>,
    },
    /// The account's keys changed: another device started over.
    IdentityChanged {
        identity: IdentityInfo,
    },
    /// The account's devices changed.
    Devices {
        devices: Vec<DeviceCert>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
    },
    /// The account secret sealed with a recovery key, if one was set up.
    Recovery {
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// The vault. `data` is `None` before anything was saved.
    Vault {
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// Your `VaultPut` was saved as `version`.
    VaultSaved {
        version: u64,
    },
    /// Your `VaultPut` lost to another device's: here is the current vault.
    /// Merge and try again.
    VaultConflict {
        version: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        data: Option<Vec<u8>>,
    },
    /// Another of your devices saved the vault.
    VaultChanged {
        version: u64,
    },
    /// Items in your inbox: all of them after login, then each new one.
    Inbox {
        items: Vec<InboxItem>,
    },
    /// A new device is waiting to be linked.
    LinkWaiting,
    /// Answer to `LinkFetch`.
    LinkPending {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
    },
    /// The linking device's answer, for the new device.
    LinkAnswered {
        #[serde(with = "serde_with::As::<crate::B64>")]
        message: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        sealed: Vec<u8>,
    },
    /// You may talk to Echo; start sending audio.
    EchoGranted {
        stream: u32,
    },
    /// Echo plays your last turn back on `stream`.
    EchoStarted {
        stream: u32,
    },
    /// A turn to or from Echo ended. With `reason`, the server ended it.
    EchoEnded {
        stream: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Something worth telling the user that is not an error.
    Notice {
        message: String,
    },
    /// The server is stopping, to be restarted or updated: it closes the
    /// connection right after (the WebSocket with code 1001, going away).
    /// `seconds` is its guess at how long until it is back. Apps keep the
    /// session, wait that long, then connect and log in again with the
    /// device's kept login.
    Restarting {
        seconds: u32,
    },
    /// The server's admins plan to restart it in about `seconds`: sent
    /// when they plan it, again as it comes closer (ten minutes, one
    /// minute and ten seconds before), and at login while one is planned.
    /// `reason` is what the admins said, if anything; it comes from the
    /// server, not end-to-end encrypted. When the time comes the server
    /// stops as usual, with [`ServerMessage::Restarting`].
    RestartPlanned {
        seconds: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// The planned restart was called off.
    RestartCancelled,
    /// This account's place on the server's staff changed while it was
    /// logged in. Offer what it may do now, or stop.
    AdminChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ServerRole>,
    },
    /// Answer to `Report`: the moderators have it.
    Reported,
    /// For server staff: the server's channels, answer to
    /// [`AdminRequest::Channels`].
    ServerChannels {
        channels: Vec<ServerChannel>,
    },
    /// A message from the server's admins to every user. Not end-to-end
    /// encrypted: the server is its sender. Sent live, and at login for
    /// those who missed it, until it expires. `id` goes up.
    Announcement {
        id: i64,
        at: i64,
        text: String,
    },
    /// The server's owners renamed it while logged in, or took its name
    /// away (`None`).
    ServerName {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
    },
    /// The message of the day changed while logged in.
    Motd {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        motd: Option<String>,
    },
    /// Answer to `SetKeep`: what the server keeps for this account now.
    Keep {
        keep: Retention,
    },
    /// Answer to `SetProfile`: the sealed profile is kept.
    ProfileSaved,
    /// Whether the account is marked as a bot, and whether it asked to
    /// be and waits for an admin: after login, after `BotRequest`, and
    /// when an admin decides.
    BotState {
        bot: bool,
        pending: bool,
    },
    Error {
        message: String,
    },
    /// For server staff: what their role lets them see. Accounts, sign-ups
    /// and bot requests for admins and owners; reports for every role.
    /// Holds nothing anyone said, beyond what a reporter copied out.
    AdminState {
        pending: Vec<PendingSignup>,
        accounts: Vec<AccountInfo>,
        /// Requests to be marked as a bot, waiting.
        #[serde(default)]
        bots: Vec<PendingBot>,
        /// What the owners set from the apps.
        settings: ServerSettings,
        /// Reports waiting for a moderator, oldest first.
        #[serde(default)]
        reports: Vec<Report>,
        /// Public channel names nobody may make.
        #[serde(default)]
        blocked_names: Vec<String>,
    },
    /// Answer to `SignupFinish`: the account `address` is made, and waits
    /// for an admin to approve it. The connection closes after this.
    SignupPending {
        address: String,
    },
    /// Answer to `LoginStart`: the server's OPAQUE message. An account
    /// that does not exist gets one too, made up, so nobody learns which
    /// accounts exist.
    LoginChallenge {
        #[serde(with = "serde_with::As::<crate::B64>")]
        response: Vec<u8>,
    },
    /// After `LoginFinish`: the password was right, and the account has a
    /// second factor turned on. Send `LoginCode`. `totp` says whether it
    /// has an authenticator app; without one (passkeys only), apps log in
    /// through the browser instead, or with a backup code. `problem` says
    /// why a code just sent was not taken.
    SecondFactorNeeded {
        totp: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        problem: Option<String>,
    },
    /// Answer to `SignupStart`: the server's OPAQUE registration message.
    SignupChallenge {
        #[serde(with = "serde_with::As::<crate::B64>")]
        response: Vec<u8>,
    },
    /// Answer to `ChangePasswordStart`: the server's OPAQUE messages for the
    /// login with the current password and for setting the new one.
    PasswordChallenge {
        #[serde(with = "serde_with::As::<crate::B64>")]
        login: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        registration: Vec<u8>,
    },
    /// About the account's second factors: answers to `Security`.
    Security {
        event: SecurityEvent,
    },
    /// Answer to `ChangePasswordFinish`: the new password is set, and every other
    /// device and browser logged out. `device_token`, when this connection
    /// logged in with one, replaces it: keep it as the old one was.
    PasswordChanged {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_token: Option<String>,
    },
    /// Answer to `LoginLink`: a token that logs another device in as this
    /// account, once, within `seconds`. The app makes it a
    /// `heimdall://login?address=…&server=…&token=…` link, as the account
    /// page does. Anyone who has it can log in as the account.
    LoginToken {
        token: String,
        seconds: u32,
    },
    /// Answer to `ListDevices`, and after another device is forgotten.
    DeviceList {
        devices: Vec<DeviceInfo>,
    },
    /// Answer to [`InviteRequest::Create`]. `code` is shown once: the
    /// server keeps only its hash. `link` is the [`InviteLink`] holding it.
    InviteCreated {
        invite: InviteInfo,
        code: String,
        link: String,
    },
    /// Answer to [`InviteRequest::List`] and `Revoke`: the invitations
    /// this account may see (an admin, all of the server's).
    Invites {
        invites: Vec<InviteInfo>,
    },
    /// Something about rooms: conversations.
    Room {
        event: RoomEvent,
    },
}

/// Stands in for a secret in `Debug` output.
struct Redacted;

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// `Some(<redacted>)` or `None`, for an optional secret.
fn redacted<T>(value: &Option<T>) -> Option<Redacted> {
    value.as_ref().map(|_| Redacted)
}

impl std::fmt::Debug for ClientMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientMessage::LoginStart {
                username,
                request,
                protocol,
                device,
                key_device,
            } => f
                .debug_struct("LoginStart")
                .field("username", username)
                .field("request", &request.len())
                .field("protocol", protocol)
                .field("device", device)
                .field("key_device", key_device)
                .finish(),
            ClientMessage::LoginFinish { finalization } => f
                .debug_struct("LoginFinish")
                .field("finalization", &finalization.len())
                .finish(),
            ClientMessage::LoginCode { code: _ } => f
                .debug_struct("LoginCode")
                .field("code", &Redacted)
                .finish(),
            ClientMessage::SignupFinish { record } => f
                .debug_struct("SignupFinish")
                .field("record", &record.len())
                .finish(),
            ClientMessage::ChangePasswordStart {
                login,
                registration,
            } => f
                .debug_struct("ChangePasswordStart")
                .field("login", &login.len())
                .field("registration", &registration.len())
                .finish(),
            ClientMessage::ChangePasswordFinish { login, record } => f
                .debug_struct("ChangePasswordFinish")
                .field("login", &login.len())
                .field("record", &record.len())
                .finish(),
            ClientMessage::Security { request } => f
                .debug_struct("Security")
                .field("request", request)
                .finish(),
            ClientMessage::TokenLogin {
                token: _,
                protocol,
                device,
                key_device,
            } => f
                .debug_struct("TokenLogin")
                .field("token", &Redacted)
                .field("protocol", protocol)
                .field("device", device)
                .field("key_device", key_device)
                .finish(),
            ClientMessage::SignupStart {
                username,
                request,
                protocol,
                invite,
                note,
                device,
                key_device,
            } => f
                .debug_struct("SignupStart")
                .field("username", username)
                .field("request", &request.len())
                .field("protocol", protocol)
                .field("invite", &redacted(invite))
                .field("note", note)
                .field("device", device)
                .field("key_device", key_device)
                .finish(),
            ClientMessage::ForgetDevice { device } => f
                .debug_struct("ForgetDevice")
                .field("device", device)
                .finish(),
            ClientMessage::EndLogin => f.write_str("EndLogin"),
            ClientMessage::ListDevices => f.write_str("ListDevices"),
            ClientMessage::LoginLink => f.write_str("LoginLink"),
            ClientMessage::Invite { request } => {
                f.debug_struct("Invite").field("request", request).finish()
            }
            ClientMessage::PushSubscribe {
                endpoint,
                p256dh,
                auth: _,
            } => f
                .debug_struct("PushSubscribe")
                .field("endpoint", endpoint)
                .field("p256dh", p256dh)
                .field("auth", &Redacted)
                .finish(),
            ClientMessage::PushUnsubscribe => f.write_str("PushUnsubscribe"),
            ClientMessage::Admin(request) => f.debug_tuple("Admin").field(request).finish(),
            ClientMessage::SetIdentity {
                identity,
                replace,
                device,
                device_list,
            } => f
                .debug_struct("SetIdentity")
                .field("identity", identity)
                .field("replace", replace)
                .field("device", device)
                .field("device_list", &device_list.is_some())
                .finish(),
            ClientMessage::SetDevice { cert } => {
                f.debug_struct("SetDevice").field("cert", cert).finish()
            }
            ClientMessage::SetDeviceList { list } => f
                .debug_struct("SetDeviceList")
                .field("list", &list.list.len())
                .finish(),
            ClientMessage::VaultGet => f.write_str("VaultGet"),
            ClientMessage::RecoveryPut { data: _ } => f
                .debug_struct("RecoveryPut")
                .field("data", &Redacted)
                .finish(),
            ClientMessage::RecoveryGet => f.write_str("RecoveryGet"),
            ClientMessage::VaultPut { version, data } => f
                .debug_struct("VaultPut")
                .field("version", version)
                .field("data", &data.len())
                .finish(),
            ClientMessage::InboxAck { id } => f.debug_struct("InboxAck").field("id", id).finish(),
            ClientMessage::LinkStart { message } => f
                .debug_struct("LinkStart")
                .field("message", message)
                .finish(),
            ClientMessage::LinkFetch => f.write_str("LinkFetch"),
            ClientMessage::LinkAnswer { message, sealed: _ } => f
                .debug_struct("LinkAnswer")
                .field("message", message)
                .field("sealed", &Redacted)
                .finish(),
            ClientMessage::SetKeep { keep } => {
                f.debug_struct("SetKeep").field("keep", keep).finish()
            }
            ClientMessage::SetProfile { data } => f
                .debug_struct("SetProfile")
                .field("data", &data.len())
                .finish(),
            // What was reported stays out of logs: only its size.
            ClientMessage::Report {
                about,
                room,
                reason,
                quoted,
            } => f
                .debug_struct("Report")
                .field("about", about)
                .field("room", room)
                .field("reason", &reason.len())
                .field("quoted", &quoted.as_ref().map(String::len))
                .finish(),
            ClientMessage::BotRequest { bot, about } => f
                .debug_struct("BotRequest")
                .field("bot", bot)
                .field("about", about)
                .finish(),
            ClientMessage::EchoStart => f.write_str("EchoStart"),
            ClientMessage::EchoEnd => f.write_str("EchoEnd"),
            ClientMessage::Room { request } => {
                f.debug_struct("Room").field("request", request).finish()
            }
        }
    }
}

impl std::fmt::Debug for ServerMessage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServerMessage::Welcome {
                name,
                address,
                domain,
                server,
                role,
                auto_join,
                device_token,
                push_key,
                identity,
                devices,
                device_list,
                motd,
                history,
                keep,
                now,
                server_name,
            } => f
                .debug_struct("Welcome")
                .field("name", name)
                .field("address", address)
                .field("domain", domain)
                .field("server", server)
                .field("role", role)
                .field("auto_join", auto_join)
                .field("device_token", &redacted(device_token))
                .field("push_key", push_key)
                .field("identity", identity)
                .field("devices", devices)
                .field("device_list", &device_list.is_some())
                .field("motd", motd)
                .field("history", history)
                .field("keep", keep)
                .field("now", now)
                .field("server_name", server_name)
                .finish(),
            ServerMessage::IdentityChanged { identity } => f
                .debug_struct("IdentityChanged")
                .field("identity", identity)
                .finish(),
            ServerMessage::Devices {
                devices,
                device_list,
            } => f
                .debug_struct("Devices")
                .field("devices", devices)
                .field("device_list", &device_list.is_some())
                .finish(),
            ServerMessage::Recovery { data } => f
                .debug_struct("Recovery")
                .field("data", &redacted(data))
                .finish(),
            ServerMessage::Vault { version, data } => f
                .debug_struct("Vault")
                .field("version", version)
                .field("data", &data.as_ref().map(Vec::len))
                .finish(),
            ServerMessage::VaultSaved { version } => f
                .debug_struct("VaultSaved")
                .field("version", version)
                .finish(),
            ServerMessage::VaultConflict { version, data } => f
                .debug_struct("VaultConflict")
                .field("version", version)
                .field("data", &data.as_ref().map(Vec::len))
                .finish(),
            ServerMessage::VaultChanged { version } => f
                .debug_struct("VaultChanged")
                .field("version", version)
                .finish(),
            ServerMessage::Inbox { items } => {
                f.debug_struct("Inbox").field("items", items).finish()
            }
            ServerMessage::LinkWaiting => f.write_str("LinkWaiting"),
            ServerMessage::LinkPending { message } => f
                .debug_struct("LinkPending")
                .field("message", message)
                .finish(),
            ServerMessage::LinkAnswered { message, sealed: _ } => f
                .debug_struct("LinkAnswered")
                .field("message", message)
                .field("sealed", &Redacted)
                .finish(),
            ServerMessage::EchoGranted { stream } => f
                .debug_struct("EchoGranted")
                .field("stream", stream)
                .finish(),
            ServerMessage::EchoStarted { stream } => f
                .debug_struct("EchoStarted")
                .field("stream", stream)
                .finish(),
            ServerMessage::EchoEnded { stream, reason } => f
                .debug_struct("EchoEnded")
                .field("stream", stream)
                .field("reason", reason)
                .finish(),
            ServerMessage::Notice { message } => {
                f.debug_struct("Notice").field("message", message).finish()
            }
            ServerMessage::Restarting { seconds } => f
                .debug_struct("Restarting")
                .field("seconds", seconds)
                .finish(),
            ServerMessage::RestartPlanned { seconds, reason } => f
                .debug_struct("RestartPlanned")
                .field("seconds", seconds)
                .field("reason", reason)
                .finish(),
            ServerMessage::RestartCancelled => f.write_str("RestartCancelled"),
            ServerMessage::AdminChanged { role } => {
                f.debug_struct("AdminChanged").field("role", role).finish()
            }
            ServerMessage::Reported => f.write_str("Reported"),
            ServerMessage::ServerChannels { channels } => f
                .debug_struct("ServerChannels")
                .field("channels", channels)
                .finish(),
            ServerMessage::Announcement { id, at, text } => f
                .debug_struct("Announcement")
                .field("id", id)
                .field("at", at)
                .field("text", text)
                .finish(),
            ServerMessage::Motd { motd } => f.debug_struct("Motd").field("motd", motd).finish(),
            ServerMessage::ServerName { name } => {
                f.debug_struct("ServerName").field("name", name).finish()
            }
            ServerMessage::Keep { keep } => f.debug_struct("Keep").field("keep", keep).finish(),
            ServerMessage::ProfileSaved => f.write_str("ProfileSaved"),
            ServerMessage::BotState { bot, pending } => f
                .debug_struct("BotState")
                .field("bot", bot)
                .field("pending", pending)
                .finish(),
            ServerMessage::Error { message } => {
                f.debug_struct("Error").field("message", message).finish()
            }
            ServerMessage::AdminState {
                pending,
                accounts,
                bots,
                settings,
                reports,
                blocked_names,
            } => f
                .debug_struct("AdminState")
                .field("pending", pending)
                .field("accounts", accounts)
                .field("bots", bots)
                .field("settings", settings)
                .field("reports", reports)
                .field("blocked_names", blocked_names)
                .finish(),
            ServerMessage::SignupPending { address } => f
                .debug_struct("SignupPending")
                .field("address", address)
                .finish(),
            ServerMessage::LoginChallenge { response } => f
                .debug_struct("LoginChallenge")
                .field("response", &response.len())
                .finish(),
            ServerMessage::SecondFactorNeeded { totp, problem } => f
                .debug_struct("SecondFactorNeeded")
                .field("totp", totp)
                .field("problem", problem)
                .finish(),
            ServerMessage::SignupChallenge { response } => f
                .debug_struct("SignupChallenge")
                .field("response", &response.len())
                .finish(),
            ServerMessage::PasswordChallenge {
                login,
                registration,
            } => f
                .debug_struct("PasswordChallenge")
                .field("login", &login.len())
                .field("registration", &registration.len())
                .finish(),
            ServerMessage::Security { event } => {
                f.debug_struct("Security").field("event", event).finish()
            }
            ServerMessage::PasswordChanged { device_token } => f
                .debug_struct("PasswordChanged")
                .field("device_token", &redacted(device_token))
                .finish(),
            ServerMessage::LoginToken { token: _, seconds } => f
                .debug_struct("LoginToken")
                .field("token", &Redacted)
                .field("seconds", seconds)
                .finish(),
            ServerMessage::DeviceList { devices } => f
                .debug_struct("DeviceList")
                .field("devices", devices)
                .finish(),
            ServerMessage::InviteCreated {
                invite,
                code: _,
                link: _,
            } => f
                .debug_struct("InviteCreated")
                .field("invite", invite)
                .field("code", &Redacted)
                .field("link", &Redacted)
                .finish(),
            ServerMessage::Invites { invites } => {
                f.debug_struct("Invites").field("invites", invites).finish()
            }
            ServerMessage::Room { event } => f.debug_struct("Room").field("event", event).finish(),
        }
    }
}

/// Requests about rooms, sent in [`ClientMessage::Room`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoomRequest {
    /// Look up an account's published keys and devices.
    Directory { name: String },
    /// Look up a channel in the directory.
    ChannelFind { name: String },
    /// Put a new channel in the directory. `roster` is its first roster
    /// of admins ([`moderation::Roster`]), naming its creator and signed
    /// with the creator's identity key, for the room the name gives.
    ChannelCreate {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        roster: Option<moderation::SignedRoster>,
        /// Its first rules, signed by the creator under that roster, so
        /// it starts with them: its talk time limit, history and welcome.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<moderation::SignedPolicy>,
    },
    /// Make `room` an invite-only channel with first roster `roster`: a
    /// room not made yet, whose key is random. The server keeps it as a
    /// channel (its admins, rules and bans) but never knows its name, and
    /// lists it nowhere. Answered with `PrivateChannel`.
    PrivateChannelCreate {
        room: String,
        roster: moderation::SignedRoster,
        /// Its first rules, as for [`RoomRequest::ChannelCreate`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rules: Option<moderation::SignedPolicy>,
    },
    /// Keep a channel's welcome message, sealed with the room's keys of
    /// `epoch`, the room's current one. Members seal it again as the group
    /// changes, so the server keeps up to 3 copies for the newest epoch,
    /// one per account: a member's copy for a newer epoch replaces the
    /// older ones, and one for the same epoch replaces only that
    /// account's. A copy with `admin`, signed by a channel admin
    /// ([`keys::channel_admin_message`], action `welcome`), replaces them all. The server cannot read any
    /// of them, so members check each against the hash the signed rules
    /// pin. Sent on to the room as [`RoomEvent::Welcome`].
    SetWelcome {
        room: String,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
    },
    /// Move a channel from `room` to `new_room`, a room not made yet whose
    /// key is new: to shut out someone banned who still holds the old key,
    /// or to make the channel invite-only (`name` none) or public (`name`
    /// its name, `new_room` the room that name gives). `auth_key` is the new
    /// room's; `policy` the channel's rules for it, signed by an admin;
    /// `signature` that admin's over action `move NEW_ROOM`
    /// ([`keys::channel_admin_message`]). `version` is `policy`'s version
    /// and `move_signature` the admin's identity key's signature over
    /// [`keys::channel_move_message`] of `room`, `new_room` and `version`:
    /// members check it against the admins they know before they act on
    /// the move. `data` is a [`MoveNote`] sealed with `room`'s keys of
    /// `epoch`, its current one, so only members of the group then can
    /// read it. The server checks `version` and `move_signature`, moves
    /// the channel (its rosters, rules and bans) to the new room, keeps the old one for
    /// [`MOVED_ROOM_DAYS`] only to say where it went, and sends
    /// [`RoomEvent::Moved`] to it. A refusal is an `Error` naming `room`
    /// and `move_channel`.
    MoveChannel {
        room: String,
        new_room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        auth_key: Vec<u8>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        policy: moderation::SignedPolicy,
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        move_signature: Vec<u8>,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// Leave a sealed note in an account's inbox.
    Deliver {
        to: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Open a room: `proof` is the server's challenge signed with the room's
    /// auth key (see [`keys::room_proof_message`]).
    Open {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        auth_key: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        proof: Vec<u8>,
        /// This device's push watch on the room, if it has one, so it is
        /// not woken while it listens.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        watch: Option<String>,
    },
    /// Stop following a room.
    Leave { room: String },
    /// Show this connection to the others in its rooms, or hide it: for
    /// an account that is invisible. While hidden, opening or leaving a
    /// room sends no `Joined` or `Left` to the room's other connections,
    /// and `Opened` leaves this connection out of `others`; hiding sends
    /// `Left` for it to each room it has open, and showing it again
    /// `Joined`. Its posts, turns and messages still say which connection
    /// sent them, so talking or writing shows it for that moment. The
    /// server itself still knows it is connected and in which rooms.
    Visibility { hidden: bool },
    /// Delete a closable room for everyone, as when a contact is removed.
    Close { room: String },
    /// Ask for the group's state: the commits since `from_epoch` if they are
    /// all still kept, otherwise the GroupInfo to join with.
    Fetch {
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_epoch: Option<u64>,
    },
    /// Start the group of an open room that has none yet, at epoch 0.
    /// A `closable` room may be deleted by anyone in it (two contacts);
    /// channels' rooms are not.
    Create {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        group_info: Vec<u8>,
        #[serde(default)]
        closable: bool,
    },
    /// A commit made in `epoch`, with the GroupInfo of the epoch after it.
    Commit {
        room: String,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        commit: Vec<u8>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        group_info: Vec<u8>,
    },
    /// A sealed note for the room's other connections, or only for `to`.
    Post {
        room: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to: Option<u32>,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Ask for the floor in a room; `note` says who, sealed. In a channel,
    /// `admin`, signed by one of its admins with their identity key
    /// ([`keys::channel_admin_message`], action `talk`), takes the floor
    /// from whoever has it.
    TalkStart {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
        /// For a turn the server records: the SHA-256 of a token only the
        /// talker's device can make, which deletes it ([`RoomRequest::Remove`]).
        /// The server stores this rather than who talked.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        owner: Option<Vec<u8>>,
    },
    /// A channel admin publishes the channel's rules, signed with their
    /// identity key under the channel's newest roster. The version must
    /// go up.
    SetPolicy {
        room: String,
        policy: moderation::SignedPolicy,
    },
    /// A channel admin changes who the channel's admins are: `roster` is
    /// the next one in the channel's chain, signed by a current admin
    /// ([`moderation::ChannelState::extend`]), and `policy` the channel's
    /// rules signed again under it, by an admin it names, with the next
    /// version. The server checks both and keeps them together.
    SetAdmins {
        room: String,
        roster: moderation::SignedRoster,
        policy: moderation::SignedPolicy,
    },
    /// One of the channel's owners closes it for everyone (action
    /// `close`, [`keys::channel_admin_message`]): its room, history and
    /// rules are deleted, and those in it told ([`RoomEvent::Closed`]).
    CloseChannel {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// One of the channel's staff puts connection `sub` out of the room
    /// (action `kick <sub>`), unless it is someone above them.
    Kick {
        room: String,
        sub: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
    },
    /// Give the floor back.
    TalkEnd,
    /// Get the attention of the others in a room, live: `data` is a sealed
    /// nudge note. Not stored. In a channel only its admins may, with
    /// `admin` signed by one of them (action `nudge`), and at most one
    /// a minute goes to it.
    Nudge {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
    },
    /// Post a sealed text message. The server stores it as the room's
    /// history settings allow and sends it to the room's connections,
    /// this one included, as [`RoomEvent::Message`].
    Message {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
        /// As for [`RoomRequest::TalkStart`]: the hash of the token that
        /// deletes it, stored instead of who sent it.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        owner: Option<Vec<u8>>,
    },
    /// Ask for stored text messages after `after` (a sequence number, 0
    /// for all), oldest first, at most `limit` ([`MAX_HISTORY_BATCH`]).
    History {
        room: String,
        after: u64,
        limit: u32,
    },
    /// Ask which stored voice turns came after `after`.
    Missed { room: String, after: u64 },
    /// Download one stored voice turn.
    FetchTurn { room: String, seq: u64 },
    /// Delete a stored message or turn: its sender with `token`, whose
    /// SHA-256 is the `owner` it was sent with; a channel admin any, with
    /// `admin` signed by that admin (action `remove <seq>`).
    Remove {
        room: String,
        seq: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        admin: Option<Vec<u8>>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        token: Option<Vec<u8>>,
    },
    /// How much of a contact conversation's history to keep. Either person
    /// may set it, and the lower of the two settings holds for both.
    /// Channels' history is set in their signed rules instead.
    SetRetention { room: String, retention: Retention },
    /// Get a push notification when someone talks in this room while this
    /// device is not connected. `watch` is a random id this device also
    /// gives in `Open`, so it is not woken while it listens.
    Watch {
        room: String,
        watch: String,
        endpoint: String,
        p256dh: String,
        auth: String,
    },
    /// Stop push notifications for a room.
    Unwatch { room: String, watch: String },
}

/// Events about rooms, sent in [`ServerMessage::Room`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RoomEvent {
    /// Sent once, right after login. Sign `challenge` to open rooms.
    Ready {
        #[serde(with = "serde_with::As::<crate::B64>")]
        challenge: Vec<u8>,
    },
    /// Answer to `Directory`. `identity` is `None` if there is no such
    /// account (or it is disabled).
    DirectoryEntry {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        identity: Option<IdentityInfo>,
        #[serde(default)]
        devices: Vec<DeviceCert>,
        /// The account's own signed list of its devices, if it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        device_list: Option<SignedDeviceList>,
        /// The account's sealed profile ([`ClientMessage::SetProfile`]),
        /// if it published one: only those given its profile key open it.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        profile: Option<Vec<u8>>,
        /// An admin approved the account as a bot: a program, not a
        /// person.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        bot: bool,
    },
    /// Answer to `ChannelFind` and `ChannelCreate`: `name` is the channel as
    /// stored, `None` if there is none (or, for create, it was taken).
    Channel {
        query: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default)]
        created: bool,
    },
    /// The note was left.
    Delivered { to: String },
    /// The room is open. `sub` is this connection's number in it, `others`
    /// those of the room's other connections, and `exists` whether it has a
    /// group yet.
    Opened {
        room: String,
        sub: u32,
        exists: bool,
        others: Vec<u32>,
        /// The talk time limit here, in seconds.
        #[serde(default)]
        talk_limit: u32,
        /// For a channel: its admins and rules.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channel: Option<moderation::ChannelState>,
        /// How much of this room's history the server keeps: its own
        /// limits and the conversation's together.
        #[serde(default)]
        retention: Retention,
        /// The newest stored item's sequence number, 0 for none: compare
        /// with the last one this device has to know whether to catch up.
        #[serde(default)]
        last: u64,
    },
    /// A channel's admins or rules changed.
    ChannelChanged {
        room: String,
        state: moderation::ChannelState,
        talk_limit: u32,
    },
    /// Rules this connection sent were not newer than the channel's, most
    /// likely because another admin changed them first. Here is what the
    /// channel has now, to make the change again on top of.
    RulesOutdated {
        room: String,
        state: moderation::ChannelState,
        talk_limit: u32,
    },
    /// The channel's rules do not allow this account: it is banned, or its
    /// server is not allowed. Sent instead of `Opened`, or when new rules
    /// rule it out; the room is then closed for this connection.
    Banned { room: String },
    /// A channel admin put this connection out of the room.
    Kicked { room: String },
    /// Another connection opened the room.
    Joined { room: String, sub: u32 },
    /// Another connection left the room.
    Left { room: String, sub: u32 },
    /// The room was deleted, or does not exist any more.
    Closed { room: String },
    /// Answer to `Fetch`; `epoch` is `None` when the group does not exist.
    State {
        room: String,
        epoch: Option<u64>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        commits: Vec<RoomCommit>,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            with = "serde_with::As::<Option<crate::B64>>"
        )]
        group_info: Option<Vec<u8>>,
    },
    /// Your `Create` or `Commit` was accepted: the group is now in `epoch`.
    Accepted { room: String, epoch: u64 },
    /// Your `Create` or `Commit` was turned away, usually because another
    /// came first. Fetch and try again.
    Rejected { room: String, reason: String },
    /// Someone else's commit was accepted.
    Committed {
        room: String,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        commit: Vec<u8>,
    },
    /// A note posted in the room by connection `from`.
    Posted {
        room: String,
        from: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// You hold the floor; start sending audio.
    TalkGranted { room: String, stream: u32 },
    /// The floor is taken; `note` is the talker's.
    Busy {
        room: String,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
    },
    /// Connection `from` started talking.
    TalkStarted {
        room: String,
        stream: u32,
        from: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
    },
    /// A talk turn ended. With `reason` set, the server ended it.
    TalkEnded {
        room: String,
        stream: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Connection `from` nudged the room.
    Nudged {
        room: String,
        from: u32,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// A text message, live. `seq` is 0 when it was not stored.
    Message {
        room: String,
        seq: u64,
        at: i64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Answer to `History`: stored messages, oldest first. `more` says
    /// there are others after the last.
    History {
        room: String,
        messages: Vec<StoredMessage>,
        more: bool,
    },
    /// Answer to `Missed`: stored voice turns, oldest first. `more` says
    /// there are others after the last.
    Missed {
        room: String,
        turns: Vec<TurnInfo>,
        #[serde(default)]
        more: bool,
    },
    /// Answer to `FetchTurn`: the turn's sealed talk note and its sealed
    /// frames in order, and the group epoch it was recorded in. Sent on the
    /// connection's reliable stream, never as datagrams.
    Turn {
        room: String,
        seq: u64,
        at: i64,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        note: Vec<u8>,
        #[serde(with = "serde_with::As::<Vec<crate::B64>>")]
        frames: Vec<Vec<u8>>,
    },
    /// A voice turn was stored: it is in the room's history now.
    TurnStored { room: String, turn: TurnInfo },
    /// The channel in `room` moved to `new_room`: `version` and
    /// `signature` are an admin's signed word for it
    /// ([`keys::channel_move_message`]), and `data` its [`MoveNote`],
    /// sealed with the room's keys of `epoch`. Sent to the room when it
    /// moves, and after `Opened` to anyone who opens it later.
    Moved {
        room: String,
        new_room: String,
        version: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        signature: Vec<u8>,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// Answer to `PrivateChannelCreate`: the invite-only channel is made.
    PrivateChannel { room: String },
    /// A copy of a channel's welcome message, sealed with the room's keys
    /// of `epoch`: every copy kept, after `Opened`, and each new one as it
    /// is kept. Several may come for one room.
    Welcome {
        room: String,
        epoch: u64,
        #[serde(with = "serde_with::As::<crate::B64>")]
        data: Vec<u8>,
    },
    /// A stored message or turn was deleted from the server. Devices stop
    /// offering to fetch it, but keep their own copy unless its sender or
    /// a channel admin also says so in a signed note: the server alone
    /// cannot delete what a device kept.
    Removed { room: String, seq: u64 },
    /// How much of the room's history is kept changed: the conversation's
    /// setting, or the server's.
    RetentionChanged { room: String, retention: Retention },
    /// A request was refused. `room` and `request` (its `type`, such as
    /// `move_channel`) say which one, where the request named a room, so
    /// a device can tell its own background requests from what the user
    /// asked for.
    Error {
        message: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        room: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request: Option<String>,
    },
}

/// One commit in [`RoomEvent::State`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoomCommit {
    pub epoch: u64,
    #[serde(with = "serde_with::As::<crate::B64>")]
    pub commit: Vec<u8>,
}

/// Bytes as base64url without padding, in JSON; padding is accepted when
/// reading. Use as `#[serde(with = "serde_with::As::<B64>")]`, with
/// `Option<B64>` or `Vec<B64>` for optional bytes and lists.
pub type B64 =
    serde_with::base64::Base64<serde_with::base64::UrlSafe, serde_with::formats::Unpadded>;

/// base64url, written without padding, read with or without.
const BASE64URL: base64::engine::GeneralPurpose = base64::engine::GeneralPurpose::new(
    &base64::alphabet::URL_SAFE,
    base64::engine::GeneralPurposeConfig::new()
        .with_encode_padding(false)
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
);

/// Encodes bytes as base64url without padding.
pub fn to_b64(bytes: &[u8]) -> String {
    use base64::Engine;
    BASE64URL.encode(bytes)
}

/// Decodes base64url, with or without padding.
pub fn from_b64(text: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    BASE64URL.decode(text).ok()
}

/// An account's address as identities spell it: lower case.
pub fn address_key(name: &str, domain: &str) -> String {
    format!("{}@{}", user_key(name), domain.trim().to_ascii_lowercase())
}

/// Whether two addresses are the same account: names compare as
/// [`user_key`] does (any letter case, not just ASCII), domains ignoring
/// ASCII case.
pub fn same_address(a: &str, b: &str) -> bool {
    let key = |address: &str| {
        let (name, domain) = split_address(address);
        address_key(name, domain.unwrap_or(""))
    };
    key(a) == key(b)
}

/// Whether a device id is acceptable: 8 to 64 letters, digits, `-` or `_`.
pub fn valid_key_device(id: &str) -> bool {
    url_safe_of_length(id, 8..=64)
}

/// Whether `text` is `len` letters, digits, `-` or `_` (the base64url
/// alphabet).
fn url_safe_of_length(text: &str, len: std::ops::RangeInclusive<usize>) -> bool {
    len.contains(&text.len())
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Who may create an account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    /// Only admins make accounts, from the server's command line.
    #[default]
    Closed,
    /// Anyone may ask; an admin approves each request.
    Approval,
    /// Anyone may sign up and use the account at once.
    Open,
}

impl SignupMode {
    pub fn as_str(self) -> &'static str {
        match self {
            SignupMode::Closed => "closed",
            SignupMode::Approval => "approval",
            SignupMode::Open => "open",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "closed" => Some(SignupMode::Closed),
            "approval" => Some(SignupMode::Approval),
            "open" => Some(SignupMode::Open),
            _ => None,
        }
    }
}

/// Server administration requests. Each is answered with `AdminState`
/// (`Channels` with `ServerChannels`) or an `Error`. Each role may ask what
/// it and the roles below it may ([`AdminRequest::needs`]): moderators
/// handle reports and channels, admins accounts and announcements, owners
/// the server itself and its staff. Server staff never act as a channel's
/// staff: what a channel says, and its rules, stay its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum AdminRequest {
    /// Just send the current state.
    State,
    /// Change some of the server's settings ([`ServerSettings`]); what
    /// the change leaves out stays. Owners only.
    SetSettings {
        change: SettingsChange,
    },
    /// Make an account a moderator or an admin of the server, or take its
    /// role (`None`). Owners only; owners themselves are made on the
    /// server, never from the apps, and no owner's role is changed here.
    SetRole {
        name: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        role: Option<ServerRole>,
    },
    /// Let a waiting sign-up in.
    Approve {
        name: String,
    },
    /// Turn a waiting sign-up away; the request is deleted.
    Reject {
        name: String,
    },
    /// Mark an account that asked as a bot ([`ClientMessage::BotRequest`]).
    ApproveBot {
        name: String,
    },
    /// Turn down an account's request to be a bot, or take its mark away.
    RejectBot {
        name: String,
    },
    /// Stop an account from logging in, and end its sessions.
    Disable {
        name: String,
    },
    Enable {
        name: String,
    },
    /// Send an announcement to every user ([`ServerMessage::Announcement`]).
    Announce {
        text: String,
    },
    /// Set the message of the day, or clear it with `None`.
    SetMotd {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        motd: Option<String>,
    },
    /// Restart the server in `seconds` (at least ten, at most
    /// [`MAX_RESTART_PLAN_SECONDS`]), telling everyone now and as it comes
    /// closer ([`ServerMessage::RestartPlanned`]). Replaces a restart
    /// already planned. Owners only.
    PlanRestart {
        seconds: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Call off the planned restart. Owners only.
    CancelRestart,
    /// List the server's channels.
    Channels,
    /// Close a channel for everyone: its room, history and rules are
    /// deleted, and those in it told ([`RoomEvent::Closed`]). A public
    /// channel's name may be made again unless it is blocked.
    CloseChannel {
        room: String,
    },
    /// Keep an account out of a channel: its connections are put out of
    /// the room, and it cannot open it again until `AllowInChannel`. The
    /// channel's own members still hold it in their encrypted group until
    /// one of the channel's staff bans it.
    RemoveFromChannel {
        room: String,
        name: String,
    },
    AllowInChannel {
        room: String,
        name: String,
    },
    /// Stop anyone making a public channel with this name. A channel that
    /// has it already stays until it is closed.
    BlockName {
        name: String,
    },
    UnblockName {
        name: String,
    },
    /// A report was dealt with: it is deleted.
    DismissReport {
        id: i64,
    },
}

/// A place on the server's staff, from least to most. Each role may do
/// what the roles below it may.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServerRole {
    /// Reports, closing channels, and keeping someone out of one.
    Moderator,
    /// That, and accounts (sign-ups, bots, disabling), blocking channel
    /// names, announcements and the message of the day.
    Admin,
    /// Everything: the server's settings, its staff, and restarts.
    Owner,
}

impl ServerRole {
    pub const ALL: [ServerRole; 3] = [ServerRole::Moderator, ServerRole::Admin, ServerRole::Owner];

    pub fn name(self) -> &'static str {
        match self {
            ServerRole::Moderator => "moderator",
            ServerRole::Admin => "admin",
            ServerRole::Owner => "owner",
        }
    }

    pub fn named(word: &str) -> Option<ServerRole> {
        let word = word.trim();
        Self::ALL
            .into_iter()
            .find(|r| r.name().eq_ignore_ascii_case(word))
    }
}

/// A channel as server staff see it: never what is said in it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerChannel {
    pub room: String,
    /// A public channel's name; invite-only ones have none the server
    /// knows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Unix time it was made.
    pub created_at: i64,
    /// Its owners, from its newest roster.
    #[serde(default)]
    pub owners: Vec<String>,
    /// Accounts that opened it in the last [`ACTIVE_MEMBER_DAYS`] days.
    pub members: u32,
    /// Connections in it now, not counting anyone invisible.
    pub online: u32,
    /// Accounts the server keeps out of it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub removed: Vec<String>,
}

/// Days an account that opened a channel counts as one of its members,
/// for [`ChannelRules::members`].
pub const ACTIVE_MEMBER_DAYS: u32 = 30;

/// Most characters in a report's reason, and in what it quotes.
pub const MAX_REPORT_TEXT: usize = 2000;

/// What someone told the server's moderators.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub id: i64,
    /// The reporter's full address.
    pub from: String,
    /// Whom it is about.
    pub about: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub room: Option<String>,
    /// The channel's name, if it is a public one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    pub reason: String,
    /// What was said, as the reporter copied it: not proof of anything.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quoted: Option<String>,
    /// Unix time.
    pub at: i64,
}

/// Who may make a kind of channel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChannelMakers {
    #[default]
    Everyone,
    /// The server's moderators, admins and owners.
    Staff,
    Nobody,
}

impl ChannelMakers {
    pub const ALL: [ChannelMakers; 3] = [
        ChannelMakers::Everyone,
        ChannelMakers::Staff,
        ChannelMakers::Nobody,
    ];

    pub fn name(self) -> &'static str {
        match self {
            ChannelMakers::Everyone => "everyone",
            ChannelMakers::Staff => "staff",
            ChannelMakers::Nobody => "nobody",
        }
    }

    pub fn named(word: &str) -> Option<ChannelMakers> {
        let word = word.trim();
        Self::ALL
            .into_iter()
            .find(|m| m.name().eq_ignore_ascii_case(word))
    }

    /// Whether an account with `role` may.
    pub fn allow(self, role: Option<ServerRole>) -> bool {
        match self {
            ChannelMakers::Everyone => true,
            ChannelMakers::Staff => role.is_some(),
            ChannelMakers::Nobody => false,
        }
    }
}

/// The server's rules for channels, set by its owners.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelRules {
    #[serde(default)]
    pub public: ChannelMakers,
    #[serde(default)]
    pub private: ChannelMakers,
    /// Most channels one account may have made and still have; 0 for no
    /// limit. Server staff are not limited.
    #[serde(default)]
    pub per_account: u32,
    /// Most members of one channel ([`ServerChannel::members`]); 0 for no
    /// limit.
    #[serde(default)]
    pub members: u32,
    /// Public channels everyone joins once ([`ServerMessage::Welcome`]).
    /// None unless the owners name some.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auto_join: Vec<String>,
}

/// Most channels a server may have everyone join.
pub const MAX_AUTO_JOIN: usize = 20;

/// Most channels per account or members per channel a server may set.
pub const MOST_CHANNEL_LIMIT: u32 = 100_000;

impl AdminRequest {
    /// The least role that may ask this.
    pub fn needs(&self) -> ServerRole {
        match self {
            AdminRequest::SetSettings { .. }
            | AdminRequest::SetRole { .. }
            | AdminRequest::PlanRestart { .. }
            | AdminRequest::CancelRestart => ServerRole::Owner,
            AdminRequest::Approve { .. }
            | AdminRequest::Reject { .. }
            | AdminRequest::ApproveBot { .. }
            | AdminRequest::RejectBot { .. }
            | AdminRequest::Disable { .. }
            | AdminRequest::Enable { .. }
            | AdminRequest::Announce { .. }
            | AdminRequest::SetMotd { .. }
            | AdminRequest::BlockName { .. }
            | AdminRequest::UnblockName { .. } => ServerRole::Admin,
            AdminRequest::State
            | AdminRequest::Channels
            | AdminRequest::CloseChannel { .. }
            | AdminRequest::RemoveFromChannel { .. }
            | AdminRequest::AllowInChannel { .. }
            | AdminRequest::DismissReport { .. } => ServerRole::Moderator,
        }
    }
}

/// What a server's owners set from the apps, kept in its database. The
/// config file gives the first values. What could break the server or
/// expose it (its domain, addresses, certificates, storage, limits,
/// logging, push) is set only in the config file, on the server itself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSettings {
    /// What everyone sees it called, if anything ([`server_name`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Who may create an account.
    pub signups: SignupMode,
    /// The talk time limit for the whole server, in seconds, from 1 to
    /// [`MOST_TALK_SECONDS`]. Channels may set shorter ones.
    pub talk_seconds: u32,
    /// The most history kept for those who were away. Lowering it
    /// deletes what is past the new limit at the next sweep.
    pub history: Retention,
    /// Who may make server invitations, and for how long.
    pub invites: InviteRules,
    /// Days an announcement waits for those not logged in, 1 to 365.
    pub announcement_days: u32,
    /// Who makes channels, how many, how big, and which everyone joins.
    #[serde(default)]
    pub channels: ChannelRules,
}

/// Server invitations: codes that let someone sign up from the apps even
/// when sign-ups are closed or need approval. Admins may always make them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteRules {
    /// Every account may invite, one person per invitation.
    pub members: bool,
    /// Days an invitation lasts unless its maker says otherwise, and the
    /// most a member's may; 1 to [`MAX_INVITE_DAYS`].
    pub days: u32,
    /// Invitations one member may have waiting at once, at most 1000.
    pub per_member: u32,
}

/// Most days of text history a server may keep: ten years.
pub const MOST_TEXT_DAYS: u32 = 3650;
/// Most hours of voice history: a year.
pub const MOST_VOICE_HOURS: u32 = 8760;
/// Most text messages kept per conversation.
pub const MOST_TEXT_COUNT: u32 = 1_000_000;
/// Most voice messages kept per conversation.
pub const MOST_VOICE_COUNT: u32 = 100_000;

impl ServerSettings {
    /// Whether every value is within its bounds; if not, which is not.
    pub fn check(&self) -> Result<(), String> {
        if !(1..=MOST_TALK_SECONDS as u32).contains(&self.talk_seconds) {
            return Err(format!(
                "the talk time limit can be from 1 second to {}",
                duration_words(MOST_TALK_SECONDS as u32)
            ));
        }
        let h = &self.history;
        if h.text_days > MOST_TEXT_DAYS
            || h.voice_hours > MOST_VOICE_HOURS
            || h.text_count > MOST_TEXT_COUNT
            || h.voice_count > MOST_VOICE_COUNT
        {
            return Err(format!(
                "history can be kept at most {MOST_TEXT_DAYS} days and {MOST_TEXT_COUNT} messages a conversation for text, {MOST_VOICE_HOURS} hours and {MOST_VOICE_COUNT} voice messages a conversation for voice"
            ));
        }
        if !(1..=MAX_INVITE_DAYS).contains(&self.invites.days) {
            return Err(format!(
                "an invite can last from 1 to {MAX_INVITE_DAYS} days"
            ));
        }
        if self.invites.per_member > 1000 {
            return Err("a member can have at most 1000 unused invites".into());
        }
        if !(1..=365).contains(&self.announcement_days) {
            return Err("announcements can be kept from 1 to 365 days".into());
        }
        if let Some(name) = &self.name
            && server_name(name)? != Some(name.clone())
        {
            return Err("a server's name is one line, trimmed".into());
        }
        let c = &self.channels;
        if c.per_account > MOST_CHANNEL_LIMIT || c.members > MOST_CHANNEL_LIMIT {
            return Err(format!(
                "channel limits can be at most {MOST_CHANNEL_LIMIT}, or 0 for none"
            ));
        }
        if c.auto_join.len() > MAX_AUTO_JOIN {
            return Err(format!(
                "at most {MAX_AUTO_JOIN} channels can be joined by everyone"
            ));
        }
        for name in &c.auto_join {
            validate_channel_name(name).map_err(|e| format!("{name}: {e}"))?;
        }
        Ok(())
    }

    /// These settings with `change` made, if the result is within bounds.
    pub fn changed(&self, change: &SettingsChange) -> Result<ServerSettings, String> {
        let mut next = self.clone();
        if let Some(name) = &change.name {
            next.name = server_name(name)?;
        }
        if let Some(v) = change.signups {
            next.signups = v;
        }
        if let Some(v) = change.talk_seconds {
            next.talk_seconds = v;
        }
        let h = &mut next.history;
        for (to, v) in [
            (&mut h.text_days, change.text_days),
            (&mut h.text_count, change.text_count),
            (&mut h.voice_hours, change.voice_hours),
            (&mut h.voice_count, change.voice_count),
        ] {
            if let Some(v) = v {
                *to = v;
            }
        }
        if let Some(v) = change.members_invite {
            next.invites.members = v;
        }
        if let Some(v) = change.invite_days {
            next.invites.days = v;
        }
        if let Some(v) = change.invites_per_member {
            next.invites.per_member = v;
        }
        if let Some(v) = change.announcement_days {
            next.announcement_days = v;
        }
        let c = &mut next.channels;
        if let Some(v) = change.public_channels {
            c.public = v;
        }
        if let Some(v) = change.private_channels {
            c.private = v;
        }
        if let Some(v) = change.channels_per_account {
            c.per_account = v;
        }
        if let Some(v) = change.members_per_channel {
            c.members = v;
        }
        if let Some(v) = &change.auto_join {
            c.auto_join = v.clone();
        }
        next.check()?;
        Ok(next)
    }
}

/// Some of [`ServerSettings`]: what is left out stays as it is. An empty
/// `name` takes the server's name away.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsChange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signups: Option<SignupMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub talk_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_hours: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voice_count: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_invite: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invites_per_member: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub announcement_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_channels: Option<ChannelMakers>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub private_channels: Option<ChannelMakers>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channels_per_account: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub members_per_channel: Option<u32>,
    /// The whole list, replacing the one before; empty for none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_join: Option<Vec<String>>,
}

impl SettingsChange {
    /// Whether it changes any of the history kept.
    pub fn history(&self) -> bool {
        self.text_days.is_some()
            || self.text_count.is_some()
            || self.voice_hours.is_some()
            || self.voice_count.is_some()
    }

    /// Whether it changes any of the channel rules.
    pub fn channels(&self) -> bool {
        self.public_channels.is_some()
            || self.private_channels.is_some()
            || self.channels_per_account.is_some()
            || self.members_per_channel.is_some()
            || self.auto_join.is_some()
    }

    /// Whether it changes any of the invitation rules.
    pub fn invites(&self) -> bool {
        self.members_invite.is_some()
            || self.invite_days.is_some()
            || self.invites_per_member.is_some()
    }
}

/// A sign-up waiting for approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingSignup {
    pub name: String,
    /// What the person wrote to the admins, if anything.
    #[serde(default)]
    pub note: String,
    /// Unix time of the request.
    pub requested_at: i64,
}

/// An account as admins see it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    pub name: String,
    /// Its place on the server's staff, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<ServerRole>,
    pub disabled: bool,
    /// Marked as a bot.
    #[serde(default)]
    pub bot: bool,
}

/// An account's request to be marked as a bot, waiting for an admin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingBot {
    pub name: String,
    /// What the bot does and who runs it, as the request said.
    #[serde(default)]
    pub about: String,
    /// Unix time of the request.
    pub requested_at: i64,
}

/// Longest description a bot request may carry, in characters.
pub const MAX_BOT_ABOUT: usize = 500;

/// A device that stays logged in to the account, in
/// [`ServerMessage::DeviceList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceInfo {
    /// What to forget it by ([`ClientMessage::ForgetDevice`]).
    pub id: i64,
    /// The name it gave when it logged in, such as "Kim's laptop".
    pub name: String,
    /// When it logged in, in seconds since 1970.
    pub created_at: i64,
    /// When it last logged in again, if it has.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen: Option<i64>,
    /// The device this list was asked from.
    #[serde(default)]
    pub this_device: bool,
}

/// Most people one server invitation lets in.
pub const MAX_INVITE_USES: u32 = 1000;
/// Longest a server invitation lasts, in days.
pub const MAX_INVITE_DAYS: u32 = 365;

/// Server invitations: codes that let someone sign up even when sign-ups
/// are closed or need approval. Admins may always make them; other people
/// only if the server allows it, and then for one person each. Answered
/// with `InviteCreated` or `Invites`, or an `Error`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum InviteRequest {
    /// Make one, for `uses` people (1 if not given; only admins may give
    /// more), lasting `days` (the server's default if not given).
    Create {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        uses: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        days: Option<u32>,
    },
    /// List the invitations still usable: one's own, or for an admin, all.
    List,
    /// Withdraw one, by its id: one's own, or for an admin, any.
    Revoke { id: i64 },
}

/// A server invitation, as listed. Its code is not kept, so not shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteInfo {
    pub id: i64,
    /// How many more people it lets in.
    pub uses_left: u32,
    /// How many it has let in.
    pub used: u32,
    /// When it was made and when it stops working, in seconds since 1970.
    pub created_at: i64,
    pub expires_at: i64,
    /// Who made it; `None` for the server's command line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

/// Whether text is shaped like an invitation code: 16 to 64 base64url
/// characters. Whether it is a valid one only the server can tell.
pub fn valid_invite_code(code: &str) -> bool {
    url_safe_of_length(code, 16..=64)
}

/// A link that opens an app's sign-up with a server invitation: the
/// server's domain, where to connect if not found from the domain, and the
/// code. Written `heimdall://invite?domain=DOMAIN&server=URL&code=CODE`,
/// like the account page's `heimdall://login?...` links.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteLink {
    pub domain: String,
    /// The WebSocket URL (`wss://...`), when the server does not live at
    /// its domain's discovery document.
    pub server: Option<String>,
    pub code: String,
}

impl std::fmt::Debug for InviteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InviteLink")
            .field("domain", &self.domain)
            .field("server", &self.server)
            .field("code", &Redacted)
            .finish()
    }
}

impl std::fmt::Display for InviteLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut url = url::Url::parse("heimdall://invite").expect("a valid URL");
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("domain", &self.domain);
            if let Some(server) = &self.server {
                query.append_pair("server", server);
            }
            query.append_pair("code", &self.code);
        }
        f.write_str(url.as_str())
    }
}

impl std::str::FromStr for InviteLink {
    type Err = String;

    fn from_str(s: &str) -> Result<InviteLink, String> {
        let bad = || "That is not a Heimdall invitation link.".to_string();
        let url = url::Url::parse(s.trim()).map_err(|_| bad())?;
        if url.scheme() != "heimdall" || url.host_str() != Some("invite") {
            return Err(bad());
        }
        let get = |key: &str| {
            url.query_pairs()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v.trim().to_string())
        };
        let domain = validate_domain(&get("domain").ok_or_else(bad)?).map_err(|_| bad())?;
        let server = get("server").filter(|s| !s.is_empty());
        if server
            .as_deref()
            .is_some_and(|s| !s.starts_with("wss://") && !s.starts_with("ws://"))
        {
            return Err(bad());
        }
        let code = get("code").ok_or_else(bad)?;
        if !valid_invite_code(&code) {
            return Err(bad());
        }
        Ok(InviteLink {
            domain,
            server,
            code,
        })
    }
}

impl ClientMessage {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("client message always serializes")
    }

    pub fn from_json(text: &str) -> Result<Self, ProtoError> {
        Ok(serde_json::from_str(text)?)
    }
}

impl ServerMessage {
    pub fn to_json(&self) -> String {
        serde_json::to_string(self).expect("server message always serializes")
    }

    pub fn from_json(text: &str) -> Result<Self, ProtoError> {
        Ok(serde_json::from_str(text)?)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("bad JSON: {0}")]
    Json(String),
    #[error("audio message too short")]
    Truncated,
    #[error("unknown audio message kind {0:#04x}")]
    UnknownKind(u8),
    #[error("audio payload is {0} bytes, limit is {MAX_AUDIO_PAYLOAD}")]
    PayloadTooLarge(usize),
}

impl From<serde_json::Error> for ProtoError {
    fn from(e: serde_json::Error) -> Self {
        ProtoError::Json(e.to_string())
    }
}

const KIND_AUDIO_UP: u8 = 0x01;
const KIND_AUDIO_DOWN: u8 = 0x02;

/// One audio frame from the talker to the server.
///
/// Layout: `[0x01][seq: u32 BE][payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioUp {
    /// Frame number within the talk turn, starting at 0. Not
    /// authenticated; see [`AudioDown::seq`].
    pub seq: u32,
    pub payload: Vec<u8>,
}

/// One audio frame from the server to a listener.
///
/// Layout: `[0x02][stream: u32 BE][seq: u32 BE][payload]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AudioDown {
    pub stream: u32,
    /// The server's frame number. Not authenticated: the server, or anyone
    /// on the way, can change it. Order frames and find gaps by the sealed
    /// frame's own counter instead (`heimdall_e2ee::Opened::counter`).
    pub seq: u32,
    pub payload: Vec<u8>,
}

impl AudioUp {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(5 + self.payload.len());
        out.push(KIND_AUDIO_UP);
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let (&kind, rest) = bytes.split_first().ok_or(ProtoError::Truncated)?;
        if kind != KIND_AUDIO_UP {
            return Err(ProtoError::UnknownKind(kind));
        }
        let (seq, payload) = take_u32(rest)?;
        check_payload(payload)?;
        Ok(AudioUp {
            seq,
            payload: payload.to_vec(),
        })
    }
}

impl AudioDown {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(9 + self.payload.len());
        out.push(KIND_AUDIO_DOWN);
        out.extend_from_slice(&self.stream.to_be_bytes());
        out.extend_from_slice(&self.seq.to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let (&kind, rest) = bytes.split_first().ok_or(ProtoError::Truncated)?;
        if kind != KIND_AUDIO_DOWN {
            return Err(ProtoError::UnknownKind(kind));
        }
        let (stream, rest) = take_u32(rest)?;
        let (seq, payload) = take_u32(rest)?;
        check_payload(payload)?;
        Ok(AudioDown {
            stream,
            seq,
            payload: payload.to_vec(),
        })
    }
}

fn take_u32(bytes: &[u8]) -> Result<(u32, &[u8]), ProtoError> {
    if bytes.len() < 4 {
        return Err(ProtoError::Truncated);
    }
    let (head, rest) = bytes.split_at(4);
    Ok((u32::from_be_bytes(head.try_into().unwrap()), rest))
}

fn check_payload(payload: &[u8]) -> Result<(), ProtoError> {
    if payload.len() > MAX_AUDIO_PAYLOAD {
        Err(ProtoError::PayloadTooLarge(payload.len()))
    } else {
        Ok(())
    }
}

/// Splits an address like `kim@example.org` into the name and the domain.
/// A bare name has no domain and means "on my own server".
///
/// The domain is part of who someone is: `kim@example.org` and
/// `kim@other.example` are different people.
pub fn split_address(address: &str) -> (&str, Option<&str>) {
    let address = address.trim();
    match address.rsplit_once('@') {
        Some((name, domain)) if !domain.is_empty() => (name.trim(), Some(domain.trim())),
        _ => (address, None),
    }
}

/// Checks a server domain name: letters, digits, dots and hyphens, with an
/// optional `:port`. Returned in lower case.
pub fn validate_domain(raw: &str) -> Result<String, String> {
    let domain = raw.trim().to_ascii_lowercase();
    let (host, port) = match domain.rsplit_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (domain.as_str(), None),
    };
    if host.is_empty() || host.len() > 253 {
        return Err("domain is empty or too long".into());
    }
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    if !host.split('.').all(label_ok) {
        return Err(format!("{raw} is not a valid domain name"));
    }
    if let Some(port) = port
        && port.parse::<u16>().is_err()
    {
        return Err(format!("{port} is not a valid port"));
    }
    Ok(domain)
}

/// Whether a name means the built-in [`ECHO`] contact.
pub fn is_echo(name: &str) -> bool {
    user_key(name) == user_key(ECHO)
}

#[cfg(test)]
mod settings_tests {
    use super::*;

    #[test]
    fn channel_rules_change_within_bounds() {
        let next = settings()
            .changed(&SettingsChange {
                private_channels: Some(ChannelMakers::Staff),
                channels_per_account: Some(5),
                auto_join: Some(vec!["Lobby".into()]),
                ..SettingsChange::default()
            })
            .unwrap();
        assert_eq!(next.channels.private, ChannelMakers::Staff);
        assert_eq!(next.channels.public, ChannelMakers::Everyone);
        assert_eq!(next.channels.per_account, 5);
        assert_eq!(next.channels.auto_join, ["Lobby"]);
        // None to join by default.
        assert!(settings().channels.auto_join.is_empty());
        let too_many = SettingsChange {
            auto_join: Some((0..=MAX_AUTO_JOIN).map(|i| format!("c{i}")).collect()),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&too_many).is_err());
        let too_big = SettingsChange {
            members_per_channel: Some(MOST_CHANNEL_LIMIT + 1),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&too_big).is_err());
        let bad_name = SettingsChange {
            auto_join: Some(vec!["".into()]),
            ..SettingsChange::default()
        };
        assert!(settings().changed(&bad_name).is_err());
    }

    fn settings() -> ServerSettings {
        ServerSettings {
            name: None,
            signups: SignupMode::Closed,
            talk_seconds: 60,
            history: Retention::NONE,
            invites: InviteRules {
                members: false,
                days: 7,
                per_member: 5,
            },
            announcement_days: 7,
            channels: ChannelRules::default(),
        }
    }

    #[test]
    fn a_change_keeps_what_it_leaves_out_and_stays_in_bounds() {
        let now = settings();
        let named = now
            .changed(&SettingsChange {
                name: Some("  The  Hilltop ".into()),
                talk_seconds: Some(600),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(named.name.as_deref(), Some("The Hilltop"));
        assert_eq!(named.talk_seconds, 600);
        assert_eq!(named.invites, now.invites);
        let unnamed = named
            .changed(&SettingsChange {
                name: Some(String::new()),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(unnamed.name, None);
        let voice = now
            .changed(&SettingsChange {
                voice_hours: Some(48),
                ..Default::default()
            })
            .unwrap();
        assert_eq!(voice.history.voice_hours, 48);
        assert_eq!(voice.history.text_days, now.history.text_days);
        for bad in [
            SettingsChange {
                talk_seconds: Some(601),
                ..Default::default()
            },
            SettingsChange {
                talk_seconds: Some(0),
                ..Default::default()
            },
            SettingsChange {
                announcement_days: Some(0),
                ..Default::default()
            },
            SettingsChange {
                voice_hours: Some(MOST_VOICE_HOURS + 1),
                ..Default::default()
            },
        ] {
            assert!(now.changed(&bad).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn every_server_role_and_channel_maker_reads_back_from_its_word() {
        for role in ServerRole::ALL {
            match role {
                ServerRole::Moderator | ServerRole::Admin | ServerRole::Owner => {}
            }
            assert_eq!(ServerRole::named(&role.name().to_uppercase()), Some(role));
            let json = serde_json::to_string(&role).unwrap();
            assert_eq!(json, format!("\"{}\"", role.name()));
        }
        for makers in ChannelMakers::ALL {
            match makers {
                ChannelMakers::Everyone | ChannelMakers::Staff | ChannelMakers::Nobody => {}
            }
            assert_eq!(ChannelMakers::named(makers.name()), Some(makers));
            let json = serde_json::to_string(&makers).unwrap();
            assert_eq!(json, format!("\"{}\"", makers.name()));
        }
        assert!(ChannelMakers::Staff.allow(Some(ServerRole::Moderator)));
        assert!(!ChannelMakers::Staff.allow(None));
        assert!(!ChannelMakers::Nobody.allow(Some(ServerRole::Owner)));
    }

    #[test]
    fn every_sort_order_is_listed_and_reads_back_from_its_word() {
        use super::SortOrder;
        // Naming every one here: a new one does not build until it is
        // listed, has a word, and reads back from it.
        let place = |s: SortOrder| match s {
            SortOrder::Added => 0,
            SortOrder::Name => 1,
            SortOrder::OnlineFirst => 2,
            SortOrder::Recent => 3,
        };
        assert_eq!(SortOrder::ALL.len(), 4);
        for s in SortOrder::ALL {
            assert_eq!(SortOrder::ALL[place(s)], s);
            assert_eq!(SortOrder::named(s.name()), Some(s), "{}", s.name());
            assert_eq!(SortOrder::named(&s.name().to_uppercase()), Some(s));
        }
    }

    #[test]
    fn every_signup_mode_reads_back_from_its_word() {
        use super::SignupMode;
        for mode in [SignupMode::Closed, SignupMode::Approval, SignupMode::Open] {
            // Every one is here, or this does not build.
            match mode {
                SignupMode::Closed | SignupMode::Approval | SignupMode::Open => {}
            }
            assert_eq!(SignupMode::parse(mode.as_str()), Some(mode));
        }
        assert_eq!(SignupMode::parse("sometimes"), None);
    }

    #[test]
    fn pins_and_sort_orders_read_back() {
        let mut c = ChannelInfo::default();
        assert!(!c.is_pinned());
        c.pinned = true;
        assert!(c.is_pinned());
        c.local_pinned = Some(false);
        assert!(!c.is_pinned());
        // Older entries, without them, read as not pinned.
        let old: ContactInfo = serde_json::from_str(r#"{"name":"kim","address":"kim@example.org","online":true,"mutual":true,"verified":false,"can_hear":true,"strangers":[]}"#).unwrap();
        assert!(!old.pinned && old.local_pinned.is_none());
        for order in SortOrder::ALL {
            assert_eq!(SortOrder::named(order.name()), Some(order));
        }
        assert_eq!(SortOrder::default(), SortOrder::Added);
        assert_eq!(
            serde_json::to_string(&SortOrder::OnlineFirst).unwrap(),
            r#""online_first""#
        );
    }

    #[test]
    fn channel_links_round_trip() {
        let public = ChannelLink {
            domain: "example.org".into(),
            name: "Book club / news".into(),
            key: None,
        };
        let text = public.to_string();
        assert!(
            text.starts_with("heimdall://channel/example.org/"),
            "{text}"
        );
        assert_eq!(text.parse::<ChannelLink>().unwrap(), public);

        let private = ChannelLink {
            key: Some([7; 32]),
            ..public
        };
        let text = private.to_string();
        assert!(text.contains('#'), "{text}");
        assert_eq!(text.parse::<ChannelLink>().unwrap(), private);
        // The key is not shown in logs.
        assert!(!format!("{private:?}").contains(&to_b64(&[7; 32])));

        // Names with characters that mean something in URLs or forms, a
        // line break, and a long name all read back exactly.
        for name in [
            "Tom & Jerry",
            "C++ fans",
            "100% + more",
            "a/b?c#d",
            "two\nlines",
            "Caf\u{e9} \u{130}stanbul \u{1f600}",
            &"long name ".repeat(40),
        ] {
            let link = ChannelLink {
                domain: "example.org".into(),
                name: name.trim().to_string(),
                key: Some([3; 32]),
            };
            let text = link.to_string();
            assert!(!text.contains(['\n', ' ', '&', '+']), "{text}");
            assert_eq!(text.parse::<ChannelLink>().unwrap(), link, "{text}");
        }
        // A plus sign written into a link by hand stays a plus sign.
        let typed: ChannelLink = "heimdall://channel/example.org/a+b%26c".parse().unwrap();
        assert_eq!(typed.name, "a+b&c");

        for bad in [
            "https://example.org/x",
            "heimdall://channel/example.org/%FF",
            "heimdall://channel/example.org",
            "heimdall://channel/example.org/x#short",
            "heimdall://contact/example.org/x",
        ] {
            assert!(bad.parse::<ChannelLink>().is_err(), "{bad}");
        }
    }

    use super::*;

    #[test]
    fn retention_levels_only_lower() {
        let server = Retention {
            text_days: 30,
            text_count: 10_000,
            voice_hours: 24,
            voice_count: 50,
        };
        let channel = Retention {
            text_days: 7,
            voice_hours: 0,
            ..Retention::ANY
        };
        let both = server.min(channel);
        assert_eq!(both.text_days, 7);
        assert_eq!(both.text_count, 10_000);
        assert!(both.keeps_text());
        assert!(!both.keeps_voice());
        assert_eq!(Retention::ANY.min(server), server);
        assert!(!Retention::NONE.keeps_text());
        // Missing from an older message: no limit of its own.
        let opened: RoomEvent = serde_json::from_str(
            r#"{"type":"opened","room":"r","sub":1,"exists":true,"others":[]}"#,
        )
        .unwrap();
        let RoomEvent::Opened {
            retention, last, ..
        } = opened
        else {
            panic!()
        };
        assert_eq!((retention, last), (Retention::ANY, 0));
    }

    #[test]
    fn stored_turns_roundtrip() {
        let turn = RoomEvent::Turn {
            room: "r".into(),
            seq: 7,
            at: 1_700_000_000,
            epoch: 3,
            note: vec![1, 2],
            frames: vec![vec![0xfb], vec![], vec![0xff, 0]],
        };
        let json = serde_json::to_string(&turn).unwrap();
        assert!(json.contains(r#""frames":["-w","","_wA"]"#), "{json}");
        assert_eq!(serde_json::from_str::<RoomEvent>(&json).unwrap(), turn);
        let history = ServerMessage::Room {
            event: RoomEvent::History {
                room: "r".into(),
                messages: vec![StoredMessage {
                    seq: 1,
                    at: 2,
                    data: vec![3],
                }],
                more: false,
            },
        };
        assert_eq!(
            ServerMessage::from_json(&history.to_json()).unwrap(),
            history
        );
        let announce = ServerMessage::Announcement {
            id: 1,
            at: 2,
            text: "maintenance tonight".into(),
        };
        assert_eq!(
            ServerMessage::from_json(&announce.to_json()).unwrap(),
            announce
        );
    }

    #[test]
    fn client_message_json_shape() {
        assert_eq!(
            ClientMessage::EchoStart.to_json(),
            r#"{"type":"echo_start"}"#
        );
        let put = ClientMessage::VaultPut {
            version: 3,
            data: vec![0xfb, 0xff],
        };
        assert_eq!(
            put.to_json(),
            r#"{"type":"vault_put","version":3,"data":"-_8"}"#
        );
        assert_eq!(ClientMessage::from_json(&put.to_json()).unwrap(), put);
    }

    #[test]
    fn room_messages_roundtrip() {
        let leave = ClientMessage::Room {
            request: RoomRequest::Leave { room: "r".into() },
        };
        assert_eq!(
            leave.to_json(),
            r#"{"type":"room","request":{"type":"leave","room":"r"}}"#
        );
        assert_eq!(ClientMessage::from_json(&leave.to_json()).unwrap(), leave);
        let ready = ServerMessage::Room {
            event: RoomEvent::Ready { challenge: vec![1] },
        };
        assert_eq!(ServerMessage::from_json(&ready.to_json()).unwrap(), ready);

        let events = [
            RoomEvent::State {
                room: "r".into(),
                epoch: None,
                commits: vec![],
                group_info: Some(vec![1, 2, 3]),
            },
            RoomEvent::State {
                room: "r".into(),
                epoch: Some(2),
                commits: vec![RoomCommit {
                    epoch: 1,
                    commit: vec![9],
                }],
                group_info: None,
            },
            RoomEvent::TalkEnded {
                room: "r".into(),
                stream: 7,
                reason: None,
            },
            RoomEvent::Opened {
                room: "r".into(),
                sub: 1,
                exists: false,
                others: vec![2],
                talk_limit: 60,
                channel: Some(moderation::ChannelState {
                    rosters: vec![moderation::SignedRoster {
                        roster: vec![1; 8],
                        by: vec![2; 32],
                        signature: vec![3; 64],
                    }],
                    policy: None,
                }),
                retention: Retention::NONE,
                last: 4,
            },
        ];
        let wrap = |event| ServerMessage::Room { event };
        for e in events {
            let msg = wrap(e);
            assert_eq!(ServerMessage::from_json(&msg.to_json()).unwrap(), msg);
        }
        let bare = wrap(RoomEvent::State {
            room: "r".into(),
            epoch: Some(1),
            commits: vec![],
            group_info: None,
        });
        assert!(!bare.to_json().contains("group_info"));
        assert!(
            !wrap(RoomEvent::TalkEnded {
                room: "r".into(),
                stream: 1,
                reason: None
            })
            .to_json()
            .contains("reason")
        );
        assert!(same_address("Äsa@Example.org", "äsa@example.org"));
        assert!(!same_address("asa@example.org", "asa@example.net"));
        assert!(valid_room(&to_b64(&[7; 32])));
        assert!(!valid_room("short"));
        assert!(valid_key_device("0123456789abcdef"));
        assert!(!valid_key_device("has space in it"));
    }

    #[test]
    fn restarting_json_shape() {
        let msg = ServerMessage::Restarting { seconds: 10 };
        assert_eq!(msg.to_json(), r#"{"type":"restarting","seconds":10}"#);
        assert_eq!(ServerMessage::from_json(&msg.to_json()).unwrap(), msg);
        assert_eq!(format!("{msg:?}"), "Restarting { seconds: 10 }");
    }

    #[test]
    fn durations_in_words() {
        assert_eq!(duration_words(0), "0 seconds");
        assert_eq!(duration_words(1), "1 second");
        assert_eq!(duration_words(10), "10 seconds");
        assert_eq!(duration_words(60), "1 minute");
        assert_eq!(duration_words(300), "5 minutes");
        assert_eq!(duration_words(90), "1 minute 30 seconds");
        assert_eq!(duration_words(5_400), "1 hour 30 minutes");
        assert_eq!(duration_words(3_601), "1 hour");
        assert_eq!(duration_words(183_600), "2 days 3 hours");
    }

    #[test]
    fn planned_restart_json_shape() {
        let msg = ServerMessage::RestartPlanned {
            seconds: 300,
            reason: Some("updating".into()),
        };
        assert_eq!(
            msg.to_json(),
            r#"{"type":"restart_planned","seconds":300,"reason":"updating"}"#
        );
        assert_eq!(ServerMessage::from_json(&msg.to_json()).unwrap(), msg);
        let bare = ServerMessage::RestartPlanned {
            seconds: 60,
            reason: None,
        };
        assert_eq!(bare.to_json(), r#"{"type":"restart_planned","seconds":60}"#);
        assert_eq!(
            ServerMessage::RestartCancelled.to_json(),
            r#"{"type":"restart_cancelled"}"#
        );
        let plan = ClientMessage::Admin(AdminRequest::PlanRestart {
            seconds: 300,
            reason: None,
        });
        assert_eq!(ClientMessage::from_json(&plan.to_json()).unwrap(), plan);
        let cancel = ClientMessage::Admin(AdminRequest::CancelRestart);
        assert_eq!(ClientMessage::from_json(&cancel.to_json()).unwrap(), cancel);
    }

    #[test]
    fn admin_and_login_json_shape() {
        let msg = ClientMessage::Admin(AdminRequest::SetSettings {
            change: SettingsChange {
                signups: Some(SignupMode::Approval),
                ..Default::default()
            },
        });
        assert_eq!(
            msg.to_json(),
            r#"{"type":"admin","action":"set_settings","change":{"signups":"approval"}}"#
        );
        assert_eq!(ClientMessage::from_json(&msg.to_json()).unwrap(), msg);
        let login = ClientMessage::LoginStart {
            username: "kim".into(),
            request: vec![1, 2, 3],
            protocol: 6,
            device: None,
            key_device: None,
        };
        assert!(!login.to_json().contains("device"));
        assert!(login.to_json().contains(r#""request":"AQID""#));
        assert_eq!(ClientMessage::from_json(&login.to_json()).unwrap(), login);
        // Logging a message gives no secret away.
        let secret = "hunter2-secret";
        let shown = [
            ClientMessage::LoginCode {
                code: secret.into(),
            },
            ClientMessage::TokenLogin {
                token: secret.into(),
                protocol: 1,
                device: None,
                key_device: None,
            },
            ClientMessage::LinkAnswer {
                message: vec![1],
                sealed: secret.as_bytes().to_vec(),
            },
        ]
        .map(|m| format!("{m:?}"));
        for text in shown {
            assert!(
                text.contains("<redacted>") && !text.contains(secret),
                "{text}"
            );
            assert!(
                !text.contains(&format!("{:?}", secret.as_bytes())),
                "{text}"
            );
        }
        let login_token = format!(
            "{:?}",
            ServerMessage::LoginToken {
                token: secret.into(),
                seconds: 600,
            }
        );
        assert!(
            login_token.contains("<redacted>") && !login_token.contains(secret),
            "{login_token}"
        );
        let welcome = ServerMessage::Welcome {
            name: "kim".into(),
            address: "kim@a.example".into(),
            domain: "a.example".into(),
            server: "x".into(),
            role: None,
            auto_join: Vec::new(),
            device_token: Some(secret.into()),
            push_key: None,
            identity: None,
            devices: Vec::new(),
            device_list: None,
            motd: None,
            history: Retention::ANY,
            keep: Retention::ANY,
            now: Some(1_800_000_000),
            server_name: Some("Hilltop".into()),
        };
        let text = format!("{welcome:?}");
        assert!(
            text.contains("kim@a.example") && !text.contains(secret),
            "{text}"
        );
        let welcome =
            ServerMessage::from_json(r#"{"type":"welcome","name":"Kim","address":"Kim@a.example","domain":"a.example","server":"x"}"#)
                .unwrap();
        assert!(matches!(
            welcome,
            ServerMessage::Welcome {
                role: None,
                device_token: None,
                identity: None,
                ..
            }
        ));
        assert_eq!(SignupMode::parse("open"), Some(SignupMode::Open));
        // Owners: the server itself and who its staff are.
        assert_eq!(
            AdminRequest::SetSettings {
                change: SettingsChange::default()
            }
            .needs(),
            ServerRole::Owner
        );
        assert_eq!(AdminRequest::CancelRestart.needs(), ServerRole::Owner);
        assert_eq!(
            server_name("  The   Hilltop \n"),
            Ok(Some("The Hilltop".into()))
        );
        assert_eq!(server_name("   "), Ok(None));
        assert!(server_name(&"x".repeat(MAX_SERVER_NAME + 1)).is_err());
        assert_eq!(
            AdminRequest::SetRole {
                name: "Sam".into(),
                role: Some(ServerRole::Admin)
            }
            .needs(),
            ServerRole::Owner
        );
        assert_eq!(
            AdminRequest::Disable { name: "Sam".into() }.needs(),
            ServerRole::Admin
        );
        assert_eq!(
            AdminRequest::Announce { text: "hi".into() }.needs(),
            ServerRole::Admin
        );
        assert_eq!(
            AdminRequest::CloseChannel { room: "r".into() }.needs(),
            ServerRole::Moderator
        );
        assert!(ServerRole::Moderator < ServerRole::Admin && ServerRole::Admin < ServerRole::Owner);
        let request: AdminRequest =
            serde_json::from_str(r#"{"action":"set_settings","change":{"talk_seconds":600}}"#)
                .unwrap();
        assert_eq!(
            request,
            AdminRequest::SetSettings {
                change: SettingsChange {
                    talk_seconds: Some(600),
                    ..Default::default()
                }
            }
        );
        assert_eq!(SignupMode::Open.as_str(), "open");
    }

    #[test]
    fn signatures_are_checked() {
        use ed25519_dalek::{Signer, SigningKey};
        let identity = SigningKey::from_bytes(&[1; 32]);
        let device = SigningKey::from_bytes(&[2; 32]);
        let key = device.verifying_key().to_bytes().to_vec();
        let signature = identity
            .sign(&DeviceCert::signed_message(
                "kim@a.example",
                "dev12345",
                &key,
            ))
            .to_bytes()
            .to_vec();
        let cert = DeviceCert {
            address: "kim@a.example".into(),
            device: "dev12345".into(),
            key,
            signature,
        };
        let identity_key = identity.verifying_key().to_bytes();
        assert!(cert.verify(&identity_key));
        assert!(!cert.verify(&device.verifying_key().to_bytes()));
        let mut moved = cert.clone();
        moved.address = "sam@a.example".into();
        assert!(!moved.verify(&identity_key));

        let challenge = [5u8; 32];
        let proof = device
            .sign(&keys::room_proof_message(&challenge, "room"))
            .to_bytes();
        assert!(verify_room_proof(
            &device.verifying_key().to_bytes(),
            &challenge,
            "room",
            &proof
        ));
        assert!(!verify_room_proof(
            &device.verifying_key().to_bytes(),
            &challenge,
            "other",
            &proof
        ));
    }

    #[test]
    fn account_messages() {
        let secret = "hunter2-secret-code";
        // Old shape: a bare forget_device is this device.
        assert_eq!(
            ClientMessage::from_json(r#"{"type":"forget_device"}"#).unwrap(),
            ClientMessage::ForgetDevice { device: None }
        );
        assert_eq!(ClientMessage::EndLogin.to_json(), r#"{"type":"end_login"}"#);
        let forget = ClientMessage::ForgetDevice { device: Some(4) };
        assert_eq!(forget.to_json(), r#"{"type":"forget_device","device":4}"#);
        let invite = ClientMessage::Invite {
            request: InviteRequest::Create {
                uses: None,
                days: Some(3),
            },
        };
        assert_eq!(
            invite.to_json(),
            r#"{"type":"invite","request":{"action":"create","days":3}}"#
        );
        assert_eq!(ClientMessage::from_json(&invite.to_json()).unwrap(), invite);
        let shown = [
            ClientMessage::SignupStart {
                username: "kim".into(),
                request: vec![1],
                protocol: 1,
                invite: Some(secret.into()),
                note: String::new(),
                device: None,
                key_device: None,
            },
            ClientMessage::Security {
                request: SecurityRequest::TotpOff {
                    code: secret.into(),
                },
            },
        ]
        .map(|m| format!("{m:?}"));
        let answers = [
            ServerMessage::PasswordChanged {
                device_token: Some(secret.into()),
            },
            ServerMessage::InviteCreated {
                invite: InviteInfo {
                    id: 1,
                    uses_left: 1,
                    used: 0,
                    created_at: 1,
                    expires_at: 2,
                    by: None,
                },
                code: secret.into(),
                link: secret.into(),
            },
        ];
        for text in shown
            .iter()
            .chain(&answers.clone().map(|m| format!("{m:?}")))
        {
            assert!(!text.contains(secret), "{text}");
        }
        for m in answers {
            assert_eq!(ServerMessage::from_json(&m.to_json()).unwrap(), m);
        }
    }

    #[test]
    fn item_ids_are_short_and_printable() {
        assert!(is_item_id("0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d0e"));
        assert!(is_item_id("q83vEjRWeJA="));
        assert!(is_item_id(&"x".repeat(MAX_ITEM_ID)));
        assert!(!is_item_id(""));
        assert!(!is_item_id(&"x".repeat(MAX_ITEM_ID + 1)));
        assert!(!is_item_id("two words"));
        assert!(!is_item_id("line\nbreak"));
        assert!(!is_item_id("caf\u{e9}"));
        assert!(!is_item_id("\u{202e}abc"));
    }

    #[test]
    fn profiles_visibility_and_invisible() {
        let set = ClientMessage::SetProfile { data: vec![7; 40] };
        assert_eq!(ClientMessage::from_json(&set.to_json()).unwrap(), set);
        // Logs show how big a profile is, never what it holds.
        assert_eq!(format!("{set:?}"), "SetProfile { data: 40 }");
        let saved = ServerMessage::ProfileSaved;
        assert_eq!(saved.to_json(), r#"{"type":"profile_saved"}"#);
        let entry = RoomEvent::DirectoryEntry {
            name: "kim".into(),
            identity: None,
            devices: vec![],
            device_list: None,
            profile: Some(vec![1, 2, 3]),
            bot: false,
        };
        let wrapped = ServerMessage::Room { event: entry };
        assert_eq!(
            ServerMessage::from_json(&wrapped.to_json()).unwrap(),
            wrapped
        );
        // No profile: the field is left out, and reads back as none.
        let bare = ServerMessage::Room {
            event: RoomEvent::DirectoryEntry {
                name: "kim".into(),
                identity: None,
                devices: vec![],
                device_list: None,
                profile: None,
                bot: false,
            },
        };
        assert!(!bare.to_json().contains("profile"));
        assert!(!bare.to_json().contains("bot"));
        let hide = ClientMessage::Room {
            request: RoomRequest::Visibility { hidden: true },
        };
        assert_eq!(
            hide.to_json(),
            r#"{"type":"room","request":{"type":"visibility","hidden":true}}"#
        );
        assert_eq!(ClientMessage::from_json(&hide.to_json()).unwrap(), hide);
        let invisible = Status {
            availability: Availability::Invisible,
            message: String::new(),
        };
        assert_eq!(
            serde_json::to_string(&invisible).unwrap(),
            r#"{"availability":"invisible"}"#
        );
        assert_eq!(Availability::Invisible.label(), "invisible");
        // Lists written before can_hear and display names still read.
        let contact: ContactInfo =
            serde_json::from_str(r#"{"name":"kim","online":true,"mutual":true}"#).unwrap();
        assert_eq!(contact.display_name, None);
        assert!(!contact.can_hear && contact.strangers.is_empty());
    }

    #[test]
    fn invite_links_round_trip() {
        let link = InviteLink {
            domain: "example.org".into(),
            server: Some("wss://ptt.example.org/ws".into()),
            code: "abcdefghijklmnop_-12".into(),
        };
        let text = link.to_string();
        assert!(
            text.starts_with("heimdall://invite?domain=example.org&server=wss%3A%2F%2F"),
            "{text}"
        );
        assert_eq!(text.parse::<InviteLink>().unwrap(), link);
        assert!(!format!("{link:?}").contains(&link.code));
        let bare = InviteLink {
            server: None,
            ..link
        };
        assert_eq!(bare.to_string().parse::<InviteLink>().unwrap(), bare);
        for bad in [
            "heimdall://login?domain=example.org&code=abcdefghijklmnop",
            "heimdall://invite?domain=example.org",
            "heimdall://invite?domain=example.org&code=short",
            "heimdall://invite?domain=bad%20domain&code=abcdefghijklmnop",
            "heimdall://invite?domain=example.org&server=https%3A%2F%2Fx&code=abcdefghijklmnop",
            "https://example.org/invite",
        ] {
            assert!(bad.parse::<InviteLink>().is_err(), "{bad}");
        }
        assert!(valid_invite_code("abcdefghijklmnop"));
        assert!(!valid_invite_code("abcdefghijklmno p"));
    }

    #[test]
    fn bad_json_is_an_error() {
        assert!(ClientMessage::from_json("{\"type\":\"fly\"}").is_err());
        assert!(ClientMessage::from_json("not json").is_err());
    }

    #[test]
    fn audio_up_roundtrip() {
        let a = AudioUp {
            seq: 0x0102_0304,
            payload: vec![9, 8, 7],
        };
        let bytes = a.encode();
        assert_eq!(bytes, [1, 1, 2, 3, 4, 9, 8, 7]);
        assert_eq!(AudioUp::decode(&bytes).unwrap(), a);
    }

    #[test]
    fn audio_down_roundtrip() {
        let a = AudioDown {
            stream: 5,
            seq: 6,
            payload: vec![1; 100],
        };
        assert_eq!(AudioDown::decode(&a.encode()).unwrap(), a);
        let empty = AudioDown {
            stream: 1,
            seq: 2,
            payload: vec![],
        };
        assert_eq!(AudioDown::decode(&empty.encode()).unwrap(), empty);
    }

    #[test]
    fn audio_decode_rejects_garbage() {
        assert_eq!(AudioUp::decode(&[]), Err(ProtoError::Truncated));
        assert_eq!(AudioUp::decode(&[1, 0, 0]), Err(ProtoError::Truncated));
        assert_eq!(
            AudioUp::decode(&[2, 0, 0, 0, 0]),
            Err(ProtoError::UnknownKind(2))
        );
        assert_eq!(
            AudioDown::decode(&[2, 0, 0, 0, 0, 0]),
            Err(ProtoError::Truncated)
        );
        let big = AudioUp {
            seq: 0,
            payload: vec![0; MAX_AUDIO_PAYLOAD + 1],
        }
        .encode();
        assert_eq!(
            AudioUp::decode(&big),
            Err(ProtoError::PayloadTooLarge(MAX_AUDIO_PAYLOAD + 1))
        );
    }

    #[test]
    fn names() {
        assert_eq!(validate_username("  Kim ").unwrap(), "Kim");
        assert!(validate_username("a\nb").is_err());
        assert_eq!(channel_key(" General "), "general");
        assert_eq!(address_key(" KIM ", "Example.ORG"), "kim@example.org");
        assert!(is_echo(" echo"));
        assert!(!is_echo("echoes"));
    }

    #[test]
    fn addresses() {
        assert_eq!(split_address("kim"), ("kim", None));
        assert_eq!(
            split_address(" kim@example.org "),
            ("kim", Some("example.org"))
        );
        assert_eq!(split_address("kim@"), ("kim@", None));
        assert_eq!(
            validate_domain("PTT.Example.org").unwrap(),
            "ptt.example.org"
        );
        assert_eq!(validate_domain("localhost:7373").unwrap(), "localhost:7373");
        assert!(validate_domain("bad domain").is_err());
        assert!(validate_domain("-x.example").is_err());
        assert!(validate_domain("x.example:99999").is_err());
        assert!(validate_domain("").is_err());
    }

    #[test]
    fn frame_size() {
        assert_eq!(FRAME_SAMPLES, 960);
    }
}
