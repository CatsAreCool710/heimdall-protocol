//! Several devices and a stand-in for the server's ordering.

use std::collections::HashMap;

use super::*;

fn lobby() -> RoomKey {
    RoomKey::for_channel("Lobby", "example.org")
}

/// What the server keeps for a room, and the order it accepts things in.
/// It only ever sees sealed bytes.
#[derive(Default)]
struct Server {
    epoch: Option<u64>,
    group_info: Vec<u8>,
    log: Vec<(u64, Vec<u8>)>,
}

impl Server {
    fn create(&mut self, info: Vec<u8>) -> bool {
        if self.epoch.is_some() {
            return false;
        }
        self.epoch = Some(0);
        self.group_info = info;
        true
    }

    /// Accepts the first commit for the current epoch. Returns the new epoch.
    fn commit(&mut self, c: &Commit) -> Option<u64> {
        if self.epoch != Some(c.epoch) {
            return None;
        }
        self.log.push((c.epoch, c.commit.clone()));
        self.group_info = c.group_info.clone();
        self.epoch = Some(c.epoch + 1);
        self.epoch
    }

    /// Brings a device up to date, as fetching from the server does.
    fn catch_up(&self, device: &mut Device) {
        let from = device.epoch(&lobby().id()).unwrap();
        for (epoch, commit) in self.log.iter().filter(|(e, _)| *e >= from) {
            assert_eq!(
                device.apply(&lobby(), *epoch, commit).unwrap(),
                Applied::Merged,
                "epoch {epoch}"
            );
        }
    }
}

/// Account secrets by address, so devices of one account share theirs.
#[derive(Default)]
struct Accounts(HashMap<String, AccountSecret>);

impl Accounts {
    fn secret(&mut self, address: &str) -> AccountSecret {
        self.0
            .entry(address.to_lowercase())
            .or_insert_with(AccountSecret::generate)
            .clone()
    }

    async fn device(&mut self, address: &str) -> Device {
        self.open(None, address).await
    }

    async fn open(&mut self, path: Option<&Path>, address: &str) -> Device {
        let mut device = Device::open(path).await.unwrap();
        device.bind(address).await.unwrap();
        device.set_secret(self.secret(address)).await.unwrap();
        device
    }

    /// What an app would keep: devices whose identity key is the one it
    /// knows for their address.
    fn keep<'a>(&'a mut self) -> impl Fn(&Member) -> bool + 'a {
        let known: HashMap<String, Vec<u8>> = self
            .0
            .iter()
            .map(|(a, s)| (a.clone(), s.identity_key()))
            .collect();
        move |m: &Member| known.get(&m.address) == Some(&m.identity_key)
    }
}

/// The SFrame key id inside a wrapped frame.
fn inner_key_id(wrap: &[u8], frame: &[u8]) -> u64 {
    let inner = unwrap_frame(wrap, frame).unwrap();
    EncryptedFrame::try_new(&inner[..])
        .unwrap()
        .header()
        .key_id()
}

fn room() -> String {
    lobby().id()
}

/// `device` joins and the server accepts it.
fn join(server: &mut Server, device: &mut Device) -> Commit {
    let c = device
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap();
    let epoch = server.commit(&c).expect("accepted");
    device.accepted(&room(), epoch).unwrap();
    c
}

/// A GroupInfo for group `group` of the lobby that `maker` makes alone,
/// `updates` epochs on, with a credential vouching for `credential_room`,
/// sealed with the lobby's key as anyone who knows it can. Returns its
/// epoch and the sealed bytes.
fn forged_info(
    maker: &mut Device,
    group: GroupId,
    credential_room: &str,
    updates: usize,
) -> (u64, Vec<u8>) {
    let (signer, credential) = maker.new_signer(credential_room).unwrap();
    let provider = Provider::new(&mut maker.conn, &maker.crypto);
    let mut mls =
        MlsGroup::new_with_group_id(&provider, &signer, &create_config(), group, credential)
            .unwrap();
    for _ in 0..updates {
        mls.commit_builder()
            .force_self_update(true)
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.rand(), provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        mls.merge_pending_commit(&provider).unwrap();
    }
    let info = mls
        .export_group_info(provider.crypto(), &signer, true)
        .unwrap()
        .tls_serialize_detached()
        .unwrap();
    let epoch = mls.epoch().as_u64();
    (epoch, lobby().wrap_info(epoch, &info))
}

fn hears(from: &mut Device, to: &mut Device) {
    let frame = from.encrypt(&room(), b"opus frame").unwrap();
    assert_ne!(&frame[..], b"opus frame");
    let opened = to.decrypt(&room(), &frame).unwrap();
    assert_eq!(opened.payload, b"opus frame");
    assert_eq!(
        opened.sender.map(|s| format!("{}#{}", s.address, s.device)),
        Some(from.identity()),
        "the sender is known"
    );
}

async fn started(accounts: &mut Accounts, server: &mut Server, address: &str) -> Device {
    let mut first = accounts.device(address).await;
    assert!(server.create(first.create(&lobby()).unwrap()));
    first.accepted(&room(), 0).unwrap();
    first
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_join_and_hear_each_other() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = accounts.device("kim@example.org").await;
    assert!(kim.identity().starts_with("kim@example.org#"));
    assert!(server.create(kim.create(&lobby()).unwrap()));
    assert!(!kim.is_ready(&room()), "not before the server agrees");
    kim.accepted(&room(), 0).unwrap();
    assert!(kim.is_ready(&room()));

    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    let members = kim.members(&room());
    assert_eq!(members.len(), 2);
    assert!(members.iter().any(|m| m.address == "bo@example.org"
        && m.identity_key == accounts.secret("bo@example.org").identity_key()));

    // What the server keeps names nobody.
    assert!(!String::from_utf8_lossy(&server.group_info).contains("example.org"));
    assert!(
        !server
            .log
            .iter()
            .any(|(_, c)| String::from_utf8_lossy(c).contains("example.org"))
    );

    // A device that is not in the group hears nothing.
    let mut eve = accounts.device("eve@example.org").await;
    let frame = kim.encrypt(&room(), b"secret").unwrap();
    assert!(eve.decrypt(&room(), &frame).is_err());
    // And without the room key, nothing the server keeps opens.
    let other = RoomKey::random();
    assert!(
        eve.join(&other, server.epoch.unwrap(), &server.group_info)
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_needs_its_account_secret_to_join() {
    let mut accounts = Accounts::default();
    let mut server = Server::default();
    let _kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut unlinked = Device::open(None).await.unwrap();
    unlinked.bind("bo@example.org").await.unwrap();
    assert!(unlinked.cert().is_none());
    let err = unlinked
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap_err();
    assert!(err.to_string().contains("not linked"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_server_orders_commits_and_losers_catch_up() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;

    // Two devices join from the same GroupInfo; the second is turned away.
    let mut bo = accounts.device("bo@example.org").await;
    let mut sam = accounts.device("sam@example.org").await;
    let bo_join = bo
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap();
    let sam_join = sam
        .join(&lobby(), server.epoch.unwrap(), &server.group_info)
        .unwrap();
    bo.accepted(&room(), server.commit(&bo_join).unwrap())
        .unwrap();
    assert_eq!(server.commit(&sam_join), None);
    sam.rejected(&room());
    assert_eq!(sam.epoch(&room()), None, "the join that lost is forgotten");

    // Sam tries again from the new GroupInfo.
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);
    assert_eq!(kim.epoch(&room()), Some(2));
    hears(&mut sam, &mut kim);
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut sam);

    // A commit from too far ahead says to catch up first.
    let mut late = accounts.device("kim@example.org").await;
    let first = join(&mut server, &mut late);
    let mut ahead = accounts.device("bo@example.org").await;
    let second = join(&mut server, &mut ahead);
    assert_eq!(
        kim.apply(&lobby(), second.epoch, &second.commit).unwrap(),
        Applied::Behind
    );
    assert_eq!(
        kim.apply(&lobby(), first.epoch, &first.commit).unwrap(),
        Applied::Merged
    );
    assert_eq!(
        kim.apply(&lobby(), first.epoch, &first.commit).unwrap(),
        Applied::Stale
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_that_should_go_are_taken_out() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    server.catch_up(&mut bo);

    // Sam's device should go (say it logged out for good); Kim notices.
    let sam_device = sam.id().to_string();
    let keep = |m: &Member| m.device != sam_device;
    assert_eq!(bo.tidy(&lobby(), &|_| true).unwrap(), None, "nothing to do");
    let removal = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    assert!(kim.is_waiting(&room()));
    // Bo noticed too, but Kim's commit got there first.
    let also = bo.tidy(&lobby(), &keep).unwrap().expect("a commit");
    let epoch = server.commit(&removal).unwrap();
    assert_eq!(server.commit(&also), None);
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    bo.rejected(&room()); // arrives after; harmless
    assert_eq!(
        sam.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Removed
    );
    assert_eq!(sam.epoch(&room()), None);
    assert_eq!(kim.members(&room()).len(), 2);

    // Sam's old key no longer opens anything, and the others still hear each other.
    hears(&mut kim, &mut bo);
    let frame = kim.encrypt(&room(), b"after").unwrap();
    assert!(sam.decrypt(&room(), &frame).is_err());

    // The GroupInfo from a removal still lets someone join.
    let mut back = accounts.device("sam@example.org").await;
    join(&mut server, &mut back);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut back);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_joins_again_drops_its_old_place() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bo.db");
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

    // Bo's copy goes bad (say it fell far behind) and Bo joins afresh.
    bo.forget(&room());
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), 3, "old and new place");
    let tidy = bo
        .tidy(&lobby(), &|_| true)
        .unwrap()
        .expect("drops the old place");
    bo.accepted(&room(), server.commit(&tidy).unwrap()).unwrap();
    server.catch_up(&mut kim);
    assert_eq!(kim.members(&room()).len(), 2);
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn someone_posing_as_another_account_is_taken_out() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    // Mallory's device claims to be one of Kim's, with a certificate signed
    // by an identity key of Mallory's own.
    let mut fake = Device::open(None).await.unwrap();
    fake.bind("kim@example.org").await.unwrap();
    fake.set_secret(AccountSecret::generate()).await.unwrap();
    let c = join(&mut server, &mut fake);
    // Everyone takes the commit, so nobody falls out of step...
    assert_eq!(
        kim.apply(&lobby(), c.epoch, &c.commit).unwrap(),
        Applied::Merged
    );
    // ...and then takes the impostor out, since Kim's identity key is not
    // the one it shows.
    let keep = accounts.keep();
    let removal = kim.tidy(&lobby(), &keep).unwrap().expect("a commit");
    kim.accepted(&room(), server.commit(&removal).unwrap())
        .unwrap();
    assert_eq!(kim.members(&room()).len(), 1);
    assert_eq!(
        fake.apply(&lobby(), removal.epoch, &removal.commit)
            .unwrap(),
        Applied::Removed
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn keys_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys").join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;

    let (id, before) = {
        let mut kim = accounts.open(Some(&path), "kim@example.org").await;
        join(&mut server, &mut kim);
        server.catch_up(&mut bo);
        (kim.id().to_string(), kim.encrypt(&room(), b"one").unwrap())
    };
    assert_eq!(bo.decrypt(&room(), &before).unwrap().payload, b"one");

    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("Kim@Example.org").await.unwrap();
    assert_eq!(kim.id(), id, "same device");
    assert_eq!(
        kim.secret(),
        Some(&accounts.secret("kim@example.org")),
        "the account secret is kept"
    );
    assert_eq!(kim.epoch(&room()), Some(1));
    let after = kim.encrypt(&room(), b"two").unwrap();
    // A new session gives new keys, so frame counters starting over again
    // never repeat a nonce.
    let wrap = kim.groups[&room()].epochs.back().unwrap().wrap.clone();
    assert_ne!(inner_key_id(&wrap, &before), inner_key_id(&wrap, &after));
    assert_eq!(bo.decrypt(&room(), &after).unwrap().payload, b"two");
    hears(&mut bo, &mut kim);

    // The store belongs to one account.
    drop(kim);
    let mut other = Device::open(Some(&path)).await.unwrap();
    assert!(other.bind("bo@example.org").await.is_err());

    // Logging out for good deletes the keys: next time is a new device.
    other.destroy().await.unwrap();
    assert!(!path.exists());
    let fresh = Device::open(Some(&path)).await.unwrap();
    assert_ne!(fresh.id(), id);
    assert!(fresh.secret().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn audio_from_the_last_epoch_still_plays() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let in_flight = kim.encrypt(&room(), b"late").unwrap();
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    assert_eq!(bo.epoch(&room()), Some(2));
    let late = bo.decrypt(&room(), &in_flight).unwrap();
    assert_eq!(late.payload, b"late");
    // It plays, marked as from an epoch that is over.
    assert!(late.ended.is_some());
    server.catch_up(&mut kim);
    let now = kim.encrypt(&room(), b"now").unwrap();
    assert_eq!(bo.decrypt(&room(), &now).unwrap().ended, None);
}

#[test]
fn local_keys_open_only_their_own_audio() {
    let mut key = LocalKey::new().unwrap();
    let turn = new_turn();
    let frame = key.encrypt(&turn, b"echo").unwrap();
    assert_eq!(key.decrypt(&turn, &frame).unwrap(), b"echo");
    assert!(LocalKey::new().unwrap().decrypt(&turn, &frame).is_err());
    // An older recording does not open as this turn's.
    assert!(key.decrypt(&new_turn(), &frame).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_and_stale_group_info_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let first_info = server.group_info.clone();
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    // A frame plays once; the same bytes again are refused.
    let frame = kim.encrypt(&room(), b"hello").unwrap();
    assert!(bo.decrypt(&room(), &frame).is_ok());
    assert!(bo.decrypt(&room(), &frame).is_err(), "replayed");
    let next = kim.encrypt(&room(), b"again").unwrap();
    assert!(bo.decrypt(&room(), &next).is_ok());

    // Audio opens only in the turn it was sealed for: a recording from an
    // earlier turn, never heard here, does not pass for a new turn's.
    let (old, new) = (new_turn(), new_turn());
    let recorded = kim.encrypt_audio(&room(), &old, b"old turn").unwrap();
    assert!(
        bo.decrypt_audio(&room(), &new, &recorded).is_err(),
        "other turn"
    );
    // Nor does audio pass for a note, or a note for audio.
    assert!(bo.decrypt(&room(), &recorded).is_err(), "audio as a note");
    let note = kim.encrypt(&room(), b"note").unwrap();
    assert!(
        bo.decrypt_audio(&room(), &new, &note).is_err(),
        "note as audio"
    );
    // Failing to open used nothing up: the frame still plays in its turn.
    assert_eq!(
        bo.decrypt_audio(&room(), &old, &recorded).unwrap().payload,
        b"old turn"
    );

    // The GroupInfo of epoch 0, offered as the current one, does not open.
    let mut sam = accounts.device("sam@example.org").await;
    assert!(sam.join(&lobby(), 1, &first_info).is_err());
    // The current one does.
    assert!(sam.join(&lobby(), 1, &server.group_info).is_ok());

    // Notes signed by a device check out against its place in the group,
    // and not against anyone else's.
    let signature = kim.sign(&room(), b"talk");
    let members = bo.members(&room());
    let kim_member = members
        .iter()
        .find(|m| m.address == "kim@example.org")
        .unwrap();
    let bo_member = members
        .iter()
        .find(|m| m.address == "bo@example.org")
        .unwrap();
    assert!(kim_member.verify(&room(), b"talk", &signature));
    assert!(!kim_member.verify(&room(), b"other", &signature));
    assert!(!bo_member.verify(&room(), b"talk", &signature));
    assert!(!kim_member.verify("another room", b"talk", &signature));
}

#[tokio::test(flavor = "multi_thread")]
async fn replays_are_refused_after_a_restart_and_when_keys_are_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let (first, second) = {
        let mut kim = accounts.open(Some(&path), "kim@example.org").await;
        join(&mut server, &mut kim);
        server.catch_up(&mut bo);
        let first = bo.encrypt(&room(), b"one").unwrap();
        let second = bo.encrypt(&room(), b"two").unwrap();
        assert_eq!(kim.decrypt(&room(), &first).unwrap().payload, b"one");

        // Keys dropped from memory to make room for others: frames heard
        // with them still do not play again.
        kim.groups.get_mut(&room()).unwrap().receive.clear();
        assert!(kim.decrypt(&room(), &first).is_err(), "replayed");
        (first, second)
    };

    // After a restart, the recorded frame is still refused, and the next
    // one from the same run of Bo's app plays.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    assert!(
        kim.decrypt(&room(), &first).is_err(),
        "replayed after a restart"
    );
    assert_eq!(kim.decrypt(&room(), &second).unwrap().payload, b"two");
    assert!(kim.decrypt(&room(), &second).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_group_is_not_joined_again() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let (old_epoch, old_info) = (server.epoch.unwrap(), server.group_info.clone());
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Bo's copy goes bad. The server offers the GroupInfo of an epoch Bo
    // has been past, sealed for that epoch: refused.
    bo.forget(&room());
    let err = bo.join(&lobby(), old_epoch, &old_info).unwrap_err();
    assert!(err.to_string().contains("older"), "{err}");
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut bo);

    // The room is started over (`heimdall-server channel reset`): a new
    // group, at a lower epoch, is joined all the same...
    let (left_epoch, left_info) = (server.epoch.unwrap(), server.group_info.clone());
    let mut reset = Server::default();
    let mut kim = accounts.device("kim@example.org").await;
    assert!(reset.create(kim.create(&lobby()).unwrap()));
    kim.accepted(&room(), 0).unwrap();
    join(&mut reset, &mut bo);
    reset.catch_up(&mut kim);
    hears(&mut kim, &mut bo);
    // ...and the group it left behind is not joined again.
    bo.forget(&room());
    let err = bo.join(&lobby(), left_epoch, &left_info).unwrap_err();
    assert!(err.to_string().contains("started over"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_bad_group_info_leaves_the_group_a_device_has() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    // A GroupInfo of the same group, whose only member vouched for
    // another room: it does not do.
    let group = bo.groups[&room()].mls.group_id().clone();
    let mut maker = accounts.device("sam@example.org").await;
    let (epoch, info) = forged_info(&mut maker, group, "another room", 1);
    let err = bo.join(&lobby(), epoch, &info).unwrap_err();
    assert!(err.to_string().contains("checks out"), "{err}");
    // Bo still has the group it had.
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_made_up_group_info_does_not_bar_the_real_group() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    // Someone with the room key makes up the same group, far ahead.
    let group = bo.groups[&room()].mls.group_id().clone();
    let mut maker = accounts.device("sam@example.org").await;
    let (epoch, info) = forged_info(&mut maker, group, &room(), 5);
    assert!(epoch > server.epoch.unwrap());
    // Bo joins it, but the server, which has the room at epoch 1, does
    // not take the join.
    let c = bo.join(&lobby(), epoch, &info).unwrap();
    assert!(server.commit(&c).is_none());
    bo.rejected(&room());
    // The real group is still joined.
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    hears(&mut kim, &mut bo);
}

#[tokio::test(flavor = "multi_thread")]
async fn one_member_cannot_flood_the_key_store_with_key_ids() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    // Each run of Kim's app has its own key id; so does a made-up one.
    let run = |kim: &mut Device, n: u64| {
        kim.session = run_context(n, n);
        kim.groups.get_mut(&room()).unwrap().send_keys = [None, None];
        kim.encrypt(&room(), b"note").unwrap()
    };
    for n in 0..MAX_KEYS_PER_SENDER as u64 {
        let frame = run(&mut kim, n);
        assert!(bo.decrypt(&room(), &frame).is_ok(), "run {n}");
    }
    let frame = run(&mut kim, 1000);
    assert!(bo.decrypt(&room(), &frame).is_err());
    // Keys already heard still open.
    let frame = run(&mut kim, 3);
    assert!(bo.decrypt(&room(), &frame).is_ok());
    // A stored turn said to be from the last epoch there is opens nothing,
    // rather than counting past it.
    assert!(bo.open_stored_note(&room(), u64::MAX, &frame).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_named_by_the_room_id_alone_is_not_the_rooms() {
    let mut accounts = Accounts::default();
    let mut maker = accounts.device("sam@example.org").await;
    let (epoch, info) = forged_info(
        &mut maker,
        GroupId::from_slice(room().as_bytes()),
        &room(),
        0,
    );
    let mut bo = accounts.device("bo@example.org").await;
    let err = bo.join(&lobby(), epoch, &info).unwrap_err();
    assert!(err.to_string().contains("another group"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn commits_that_add_someone_are_refused() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    let c = join(&mut server, &mut bo);
    kim.apply(&lobby(), c.epoch, &c.commit).unwrap();

    // Bo's device puts in a device of Eve's, which did not join by itself.
    let mut eve = accounts.device("eve@example.org").await;
    let (eve_signer, eve_credential) = eve.new_signer(&room()).unwrap();
    let key_package = KeyPackage::builder()
        .build(
            CIPHERSUITE,
            &Provider::new(&mut eve.conn, &eve.crypto),
            &eve_signer,
            eve_credential,
        )
        .unwrap()
        .key_package()
        .clone();
    let adding = {
        let Device {
            groups,
            conn,
            crypto,
            ..
        } = &mut bo;
        let g = Device::load(groups, conn, crypto, &room()).unwrap();
        let signer = Device::signer(conn, &g.mls).unwrap();
        let provider = Provider::new(conn, crypto);
        let bundle = g
            .mls
            .commit_builder()
            .propose_adds([key_package])
            .load_psks(provider.storage())
            .unwrap()
            .build(provider.rand(), provider.crypto(), &signer, |_| true)
            .unwrap()
            .stage_commit(&provider)
            .unwrap();
        let (commit, _, _) = bundle.into_messages();
        Commit {
            epoch: g.mls.epoch().as_u64(),
            commit: lobby().wrap(&commit.tls_serialize_detached().unwrap()),
            group_info: Vec::new(),
        }
    };
    server.commit(&adding).unwrap();
    let err = kim
        .apply(&lobby(), adding.epoch, &adding.commit)
        .unwrap_err();
    assert!(err.to_string().contains("never make"), "{err}");
    assert_eq!(kim.epoch(&room()), Some(1), "not applied");
    assert_eq!(kim.members(&room()).len(), 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn frames_out_of_order_play_once() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let frames: Vec<Vec<u8>> = (0..200u8)
        .map(|i| kim.encrypt_audio(&room(), &turn, &[i]).unwrap())
        .collect();
    // Notes in between do not use up audio counters.
    let note = kim.encrypt(&room(), b"note").unwrap();
    let after = kim.encrypt_audio(&room(), &turn, b"after").unwrap();

    // Frames that come late, within the window, still play...
    let last = bo.decrypt_audio(&room(), &turn, &frames[100]).unwrap();
    let late = bo.decrypt_audio(&room(), &turn, &frames[99]).unwrap();
    assert_eq!(late.payload, [99]);
    assert_eq!(last.counter, late.counter + 1, "counters go up by one");
    assert_eq!(
        bo.decrypt_audio(&room(), &turn, &frames[0])
            .unwrap()
            .payload,
        [0],
        "100 frames late is still in the window"
    );
    // ...once.
    for i in [99, 100, 0] {
        assert!(matches!(
            bo.decrypt_audio(&room(), &turn, &frames[i]),
            Err(OpenError::Replayed)
        ));
    }
    // Further back than the window is refused, though it was never heard.
    assert!(bo.decrypt_audio(&room(), &turn, &frames[199]).is_ok());
    assert!(matches!(
        bo.decrypt_audio(&room(), &turn, &frames[50]),
        Err(OpenError::Replayed)
    ));
    assert!(bo.decrypt_audio(&room(), &turn, &frames[150]).is_ok());

    // A frame that does not open is told apart from a replay, and uses
    // nothing up.
    assert!(matches!(
        bo.decrypt_audio(&room(), &new_turn(), &after),
        Err(OpenError::Failed(_))
    ));
    let opened = bo.decrypt_audio(&room(), &turn, &after).unwrap();
    assert_eq!(opened.counter, last.counter + 100, "notes count apart");
    assert_eq!(
        bo.decrypt(&room(), &note).unwrap().sender.unwrap().address,
        "kim@example.org"
    );
    // Audio and notes have keys of their own.
    let wrap = kim.groups[&room()].epochs.back().unwrap().wrap.clone();
    let key_id = |f: &[u8]| inner_key_id(&wrap, f);
    assert_ne!(key_id(&note), key_id(&after));
    assert!(matches!(
        bo.decrypt(&room(), &after),
        Err(OpenError::Failed(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn each_run_has_its_own_key_ids() {
    let mut sessions = std::collections::HashSet::new();
    for _ in 0..8 {
        let device = Device::open(None).await.unwrap();
        assert_eq!(device.session >> CONTEXT_BITS, 0, "fits in the key id");
        assert_eq!(device.session & 1, 0, "the kind bit is clear");
        sessions.insert(device.session);
    }
    assert_eq!(sessions.len(), 8);
    // The count of runs is kept in the key store and goes up with every
    // start, so two runs never share a context, whatever the random bits.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    let run_of = |session: u64| session >> (CONTEXT_BITS - RUN_BITS);
    for run in 1..=3 {
        let device = Device::open(Some(&path)).await.unwrap();
        assert_eq!(run_of(device.session), run);
    }
    assert_eq!(run_of(run_context(5, u64::MAX)), 5);
    assert_eq!(run_context(5, u64::MAX) >> CONTEXT_BITS, 0);
    assert_eq!(run_context(5, u64::MAX) & 1, 0);
    assert_ne!(run_context(1 << RUN_BITS, 0), run_context(1, 0));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_sender_is_known_for_older_epochs() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let in_flight = kim.encrypt_audio(&room(), &turn, b"late").unwrap();
    // The group changes while the frame is on its way.
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    let opened = bo.decrypt_audio(&room(), &turn, &in_flight).unwrap();
    assert_eq!(opened.payload, b"late");
    assert_eq!(
        opened.sender.map(|m| m.address),
        Some("kim@example.org".to_string())
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_group_the_server_does_not_take_does_not_lock_a_device_out() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("bo.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.open(Some(&path), "bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);

    // The server offers Bo another group for the room, then turns the join
    // away: Bo is still in the room's group.
    let mut other = Server::default();
    let mut mallory = accounts.device("mallory@example.org").await;
    assert!(other.create(mallory.create(&lobby()).unwrap()));
    mallory.accepted(&room(), 0).unwrap();
    bo.join(&lobby(), 0, &other.group_info).unwrap();
    assert!(!bo.is_ready(&room()));
    bo.rejected(&room());
    assert!(bo.is_ready(&room()));
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);

    // Or never answers, and the app stops: the room still has its group.
    bo.join(&lobby(), 0, &other.group_info).unwrap();
    drop(bo);
    let mut bo = Device::open(Some(&path)).await.unwrap();
    bo.bind("bo@example.org").await.unwrap();
    assert!(bo.is_ready(&room()), "the group from before");
    assert!(!bo.is_waiting(&room()));
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut kim, &mut bo);
    // A group made and never confirmed is dropped the same way.
    bo.create(&lobby()).unwrap();
    drop(bo);
    let mut bo = Device::open(Some(&path)).await.unwrap();
    bo.bind("bo@example.org").await.unwrap();
    assert_eq!(bo.epoch(&room()), Some(1));
    hears(&mut bo, &mut kim);

    // Neither group was left behind for good: both can still be joined.
    let current = server.group_info.clone();
    bo.forget(&room());
    assert!(bo.join(&lobby(), 1, &current).is_ok());
    bo.rejected(&room());
    let c = bo.join(&lobby(), 0, &other.group_info).unwrap();
    // Once the server takes the other group, the old one is left behind.
    bo.accepted(&room(), other.commit(&c).unwrap()).unwrap();
    bo.forget(&room());
    let err = bo.join(&lobby(), 1, &current).unwrap_err();
    assert!(err.to_string().contains("started over"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_highest_epoch_is_kept_after_every_change() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let group = kim.groups[&room()].mls.group_id().clone();
    assert_eq!(seen(&mut kim.conn, &group).unwrap(), Seen::Epoch(0));
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut kim);
    assert_eq!(seen(&mut kim.conn, &group).unwrap(), Seen::Epoch(2));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_opens_in_one_app_at_a_time() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let first = Device::open(Some(&path)).await.unwrap();
    let err = Device::open(Some(&path)).await.unwrap_err();
    assert!(err.downcast_ref::<KeyStoreInUse>().is_some(), "{err:#}");
    assert!(err.to_string().contains("another Heimdall app"));
    drop(first);
    assert!(Device::open(Some(&path)).await.is_ok());
}

#[tokio::test(flavor = "multi_thread")]
async fn heard_counters_never_go_down() {
    let mut device = Device::open(None).await.unwrap();
    keep_heard(&mut device.conn, "g", 1, 7, 50).unwrap();
    keep_heard(&mut device.conn, "g", 1, 7, 20).unwrap();
    assert_eq!(heard(&mut device.conn, "g", 1, 7).unwrap(), Some(50));
}

#[tokio::test(flavor = "multi_thread")]
async fn deleted_secrets_leave_no_copy_in_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let mut device = Device::open(Some(&path)).await.unwrap();
    device.bind("kim@example.org").await.unwrap();
    let secret = AccountSecret::generate();
    let text = base16ct::lower::encode_string(&secret.to_bytes());
    device.set_secret(secret).await.unwrap();
    let files = || {
        ["", "-wal"]
            .iter()
            .filter_map(|end| std::fs::read(format!("{}{end}", path.display())).ok())
            .collect::<Vec<_>>()
    };
    let holds = |files: &[Vec<u8>]| {
        files
            .iter()
            .any(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    };
    assert!(holds(&files()), "the secret is kept");
    device.clear_secret().await.unwrap();
    assert!(!holds(&files()), "and then gone");
    // So is a secret that was replaced.
    let replaced = AccountSecret::generate();
    let text = base16ct::lower::encode_string(&replaced.to_bytes());
    device.set_secret(replaced).await.unwrap();
    let holds = |files: &[Vec<u8>]| {
        files
            .iter()
            .any(|f| f.windows(text.len()).any(|w| w == text.as_bytes()))
    };
    assert!(holds(&files()));
    device.set_secret(AccountSecret::generate()).await.unwrap();
    assert!(!holds(&files()));
}

/// Moves the group on `n` epochs: someone new joins each time.
async fn new_epochs(accounts: &mut Accounts, server: &mut Server, n: usize) {
    for i in 0..n {
        let mut other = accounts.device(&format!("guest{i}@example.org")).await;
        join(server, &mut other);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_names_what_it_answers_only_inside_the_seal() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);

    // The note a message travels as, without and with the id of the
    // message it answers.
    let answered = "0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d0e";
    let plain =
        br#"{"at":1,"kind":"text","id":"0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d0f","body":"yes"}"#;
    let reply = format!(
        r#"{{"at":1,"kind":"text","id":"0193a1c2-7b4e-7c3a-9d2f-5e6a7b8c9d10","body":"yes","reply_to":"{answered}"}}"#
    );
    let sealed_plain = bo.seal_text(&room(), plain).unwrap();
    let sealed_reply = bo.seal_text(&room(), reply.as_bytes()).unwrap();
    // The server, which keeps both, cannot tell which is a reply, or to
    // what: the id is not readable, and padding hides the longer note.
    assert_eq!(sealed_plain.len(), sealed_reply.len());
    assert!(
        !sealed_reply
            .windows(answered.len())
            .any(|w| w == answered.as_bytes())
    );
    // A member reads it whole.
    let opened = kim.open_text(&room(), &sealed_reply).unwrap();
    assert_eq!(opened.payload, reply.as_bytes());
    assert_eq!(opened.sender.unwrap().address, "bo@example.org");
}

#[tokio::test(flavor = "multi_thread")]
async fn stored_history_opens_after_the_group_moves_on_and_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("kim.db");
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.open(Some(&path), "kim@example.org").await;
    kim.keep_history_keys(Duration::from_secs(3600), Duration::from_secs(3600));
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);

    // Bo writes and talks in epoch 1.
    let text = bo.seal_text(&room(), b"on my way").unwrap();
    let later = bo.seal_text(&room(), b"nearly there").unwrap();
    let turn = new_turn();
    let note = bo.encrypt(&room(), b"talk note").unwrap();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    // Live, Kim reads it at once.
    let opened = kim.open_text(&room(), &text).unwrap();
    assert_eq!(opened.payload, b"on my way");
    assert_eq!(opened.sender.unwrap().address, "bo@example.org");
    assert_eq!(opened.ended, None);
    // A channel's welcome is sealed apart: it opens only as a welcome, in
    // its own epoch.
    let (epoch, welcome) = bo.seal_welcome(&room(), b"be kind").unwrap();
    assert_eq!(epoch, 1);
    assert_eq!(
        kim.open_welcome(&room(), 1, &welcome).as_deref(),
        Some(b"be kind".as_slice())
    );
    assert!(kim.open_welcome(&room(), 2, &welcome).is_none());
    // A move note likewise opens only as one.
    let (epoch, moved) = bo.seal_move(&room(), b"elsewhere").unwrap();
    assert_eq!(
        kim.open_move(&room(), epoch, &moved).as_deref(),
        Some(b"elsewhere".as_slice())
    );
    assert!(kim.open_welcome(&room(), epoch, &moved).is_none());
    assert!(kim.open_text(&room(), &welcome).is_err());

    // Five more epochs: more than live audio keeps.
    new_epochs(&mut accounts, &mut server, 5).await;
    server.catch_up(&mut kim);
    assert!(
        kim.decrypt_audio(&room(), &turn, &frame).is_err(),
        "live keys are gone"
    );
    drop(kim);

    // After a restart, the stored turn still opens with the kept keys, and
    // plays as often as asked; the windows were kept. A text message from
    // epochs back opens too, with the group's own state, and says who
    // sent it and when its epoch ended.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    let stored = kim.open_text(&room(), &later).unwrap();
    assert_eq!(stored.payload, b"nearly there");
    assert_eq!(stored.sender.unwrap().address, "bo@example.org");
    assert!(stored.ended.is_some(), "it says when its epoch ended");
    for _ in 0..2 {
        let played = kim.open_stored_audio(&room(), 1, &turn, &frame).unwrap();
        assert_eq!(played.payload, b"opus");
        assert_eq!(played.sender.unwrap().address, "bo@example.org");
    }
    assert_eq!(
        kim.open_stored_note(&room(), 1, &note).unwrap().payload,
        b"talk note"
    );
    // Only for its own turn, kind and epoch.
    assert!(
        kim.open_stored_audio(&room(), 1, &new_turn(), &frame)
            .is_none()
    );
    assert!(kim.open_stored_note(&room(), 1, &frame).is_none());
    // The server's epoch may be ahead of the talker's: the frame tells.
    assert!(kim.open_stored_audio(&room(), 2, &turn, &frame).is_some());
    // Or behind: the talker moved on during the turn (someone joined).
    assert!(kim.open_stored_audio(&room(), 0, &turn, &frame).is_some());
    // A note cannot pass for a text message, nor the other way round.
    assert!(kim.open_text(&room(), &note).is_err());
    assert!(kim.open_stored_note(&room(), 1, &later).is_none());

    // With the windows closed, the old keys go: notes and voice apart.
    kim.keep_history_keys(Duration::from_secs(3600), Duration::ZERO);
    assert!(kim.open_stored_audio(&room(), 1, &turn, &frame).is_none());
    assert!(kim.open_welcome(&room(), 1, &welcome).is_some());
    kim.keep_history_keys(Duration::ZERO, Duration::ZERO);
    assert!(kim.open_welcome(&room(), 1, &welcome).is_none());
    // The current epoch's keys are kept whatever the windows.
    let now = bo_current(&mut bo, &server);
    assert_eq!(kim.open_text(&room(), &now).unwrap().payload, b"now");
    // A conversation gone from the device takes its kept keys along.
    kim.drop_history_keys(&room());
    drop(kim);
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    // The group itself is still there, so the current epoch opens from it.
    let again = bo.seal_text(&room(), b"again").unwrap();
    assert_eq!(kim.open_text(&room(), &again).unwrap().payload, b"again");
    // Leaving takes the group along: nothing of it opens after.
    let last = bo.seal_text(&room(), b"last").unwrap();
    kim.forget(&room());
    assert!(kim.open_text(&room(), &last).is_err());
}

/// Bo, caught up, writes "now" in the current epoch.
fn bo_current(bo: &mut Device, server: &Server) -> Vec<u8> {
    server.catch_up(bo);
    bo.seal_text(&room(), b"now").unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn text_opens_once_and_hides_its_sender() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Short and long messages are padded to the same sizes.
    let short = bo.seal_text(&room(), b"hi").unwrap();
    let longer = bo.seal_text(&room(), &[b'x'; 150]).unwrap();
    assert_eq!(short.len(), longer.len());
    let long = bo.seal_text(&room(), &[b'x'; 400]).unwrap();
    assert!(long.len() > short.len());

    // It is an MLS PrivateMessage: what is readable in it is the group
    // and the epoch, and nothing of the sender. Two members' messages of
    // the same size differ only in what is encrypted.
    let from_kim = kim.seal_text(&room(), b"hi").unwrap();
    assert_eq!(from_kim.len(), short.len());
    for sealed in [&short, &from_kim] {
        let message = MlsMessageIn::tls_deserialize_exact(sealed.as_slice())
            .unwrap()
            .try_into_protocol_message()
            .unwrap();
        assert!(matches!(message, ProtocolMessage::PrivateMessage(_)));
        assert_eq!(message.epoch().as_u64(), 2);
    }

    // Each member opens it once, and learns who sent it from the group.
    let opened = kim.open_text(&room(), &short).unwrap();
    assert_eq!(opened.payload, b"hi");
    assert_eq!(opened.sender.unwrap().identity_key, {
        let s = accounts.secret("bo@example.org");
        s.identity_key()
    });
    assert!(matches!(
        kim.open_text(&room(), &short),
        Err(OpenError::Replayed)
    ));
    assert_eq!(sam.open_text(&room(), &short).unwrap().payload, b"hi");
    // Out of order is fine.
    assert_eq!(kim.open_text(&room(), &long).unwrap().payload.len(), 400);
    assert_eq!(kim.open_text(&room(), &longer).unwrap().payload.len(), 150);
    // The sender cannot open its own: it knows what it sent.
    assert!(matches!(bo.open_text(&room(), &short), Err(OpenError::Own)));
    // Tampered with, it does not open.
    let mut bad = from_kim.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(matches!(
        bo.open_text(&room(), &bad),
        Err(OpenError::Failed(_))
    ));
    assert_eq!(bo.open_text(&room(), &from_kim).unwrap().payload, b"hi");

    // Someone who was not in the group then cannot open it.
    let mut eve = accounts.device("eve@example.org").await;
    join(&mut server, &mut eve);
    assert!(eve.open_text(&room(), &long).is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn wrapped_frames_show_only_their_epoch() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let turn = new_turn();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    // The epoch's low byte in front, then nothing that reads as SFrame:
    // the header with the sender's place and counter is inside the wrap.
    assert_eq!(frame[0], 1);
    let keys = bo.groups[&room()].epochs.back().unwrap();
    let inner = unwrap_frame(&keys.wrap, &frame).unwrap();
    assert_eq!(frame.len(), 1 + inner.len() + 16);
    let header = EncryptedFrame::try_with_meta_data(&inner, audio_binding(&turn)).unwrap();
    let id = MlsKeyId::from_key_id(header.header().key_id(), key_id_bits());
    assert_eq!(id.member_index(), 0, "the inner header names the sender");
    assert!(
        !frame[1..]
            .windows(inner.len().min(8))
            .any(|w| w == &inner[..inner.len().min(8)]),
        "the header is not readable from outside"
    );
    // A frame changed on the way, or wrapped for another epoch, is refused.
    let mut bad = frame.clone();
    bad[5] ^= 1;
    assert!(kim.decrypt_audio(&room(), &turn, &bad).is_err());
    let mut other = frame.clone();
    other[0] = 0;
    assert!(kim.decrypt_audio(&room(), &turn, &other).is_err());
    assert_eq!(
        kim.decrypt_audio(&room(), &turn, &frame).unwrap().payload,
        b"opus"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn devices_renew_their_own_keys() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let before = bo.groups[&room()].epochs.back().unwrap().base.clone();

    // Kim renews her keys: a commit with nothing in it but her new path.
    let update = kim.update(&lobby()).unwrap().expect("a commit");
    assert_eq!(kim.update(&lobby()).unwrap(), None, "one at a time");
    let epoch = server.commit(&update).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), update.epoch, &update.commit).unwrap(),
        Applied::Merged
    );
    assert!(bo.take_removals().is_empty());
    assert_eq!(bo.epoch(&room()), Some(2));
    assert_eq!(bo.members(&room()).len(), 2);
    let after = bo.groups[&room()].epochs.back().unwrap().base.clone();
    assert_ne!(before, after, "the group's keys are new");
    hears(&mut kim, &mut bo);
    hears(&mut bo, &mut kim);
    // One that loses the race is dropped and can be made again.
    let lost = bo.update(&lobby()).unwrap().expect("a commit");
    let won = kim.update(&lobby()).unwrap().expect("a commit");
    let epoch = server.commit(&won).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(server.commit(&lost), None);
    bo.rejected(&room());
    server.catch_up(&mut bo);
    hears(&mut bo, &mut kim);
    // A device that joins later reads the GroupInfo an update left.
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
}

#[tokio::test(flavor = "multi_thread")]
async fn removals_by_other_accounts_are_reported() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    let mut sam = accounts.device("sam@example.org").await;
    join(&mut server, &mut sam);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);

    // Kim takes Sam out, with no reason anyone else can see.
    let removal = kim
        .tidy(&lobby(), &|m| m.address != "sam@example.org")
        .unwrap()
        .expect("a commit");
    let epoch = server.commit(&removal).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    // Bo merges it, as everyone does, and is told who removed whom.
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    let reported = bo.take_removals();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].room, room());
    assert_eq!(reported[0].target.address, "sam@example.org");
    assert_eq!(reported[0].by.address, "kim@example.org");
    assert!(bo.take_removals().is_empty());
    assert_eq!(
        sam.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Removed
    );

    // An account taking out its own device is nobody else's business.
    let mut kim2 = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim2);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);
    let own = kim2.id().to_string();
    let removal = kim
        .tidy(&lobby(), &|m| m.device != own)
        .unwrap()
        .expect("a commit");
    let epoch = server.commit(&removal).expect("accepted");
    kim.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    assert!(bo.take_removals().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_under_a_borrowed_address_is_reported() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut bo = started(&mut accounts, &mut server, "bo@example.org").await;
    let mut kim = accounts.device("kim@example.org").await;
    join(&mut server, &mut kim);
    server.catch_up(&mut bo);
    // A device that claims Kim's address with a certificate of its own...
    let mut fake = Device::open(None).await.unwrap();
    fake.bind("kim@example.org").await.unwrap();
    fake.set_secret(AccountSecret::generate()).await.unwrap();
    join(&mut server, &mut fake);
    server.catch_up(&mut bo);
    server.catch_up(&mut kim);
    // ...takes Kim's real device out. It is not Kim's account doing so.
    let real = kim.id().to_string();
    let removal = fake
        .tidy(&lobby(), &|m| m.device != real)
        .unwrap()
        .expect("a commit");
    let epoch = server.commit(&removal).expect("accepted");
    fake.accepted(&room(), epoch).unwrap();
    assert_eq!(
        bo.apply(&lobby(), removal.epoch, &removal.commit).unwrap(),
        Applied::Merged
    );
    let reported = bo.take_removals();
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].target.device, real);
    assert!(!reported[0].target.same_account(&reported[0].by));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_of_another_layout_is_not_opened() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    let device = Device::open(Some(&path)).await.unwrap();
    drop(device);
    let mut conn = SqliteConnection::connect(&format!("sqlite://{}", path.display()))
        .await
        .unwrap();
    sqlx::query("UPDATE heimdall_device SET value = '1' WHERE key = 'format'")
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    let err = Device::open(Some(&path)).await.unwrap_err();
    assert!(err.to_string().contains("older Heimdall"), "{err}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_encrypted_key_store_needs_its_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    let key = [7u8; 32];
    if !cipher_available().await {
        // Built without SQLCipher: asking for encryption is refused, not
        // quietly skipped.
        let err = Device::open_with_key(Some(&path), Some(&key))
            .await
            .unwrap_err();
        assert!(err.downcast_ref::<NoCipher>().is_some(), "{err}");
        return;
    }
    let device = Device::open_with_key(Some(&path), Some(&key))
        .await
        .unwrap();
    let id = device.id().to_string();
    drop(device);
    // The file does not read as a database, nor show what is in it.
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes.starts_with(b"SQLite format 3"));
    assert!(!bytes.windows(id.len()).any(|w| w == id.as_bytes()));
    // It opens with its key only.
    assert!(Device::open(Some(&path)).await.is_err());
    assert!(
        Device::open_with_key(Some(&path), Some(&[8u8; 32]))
            .await
            .is_err()
    );
    let again = Device::open_with_key(Some(&path), Some(&key))
        .await
        .unwrap();
    assert_eq!(again.id(), id);
}

#[test]
fn a_move_signature_covers_its_rooms_and_version() {
    let admin = AccountSecret::generate();
    let signature = admin.sign_move("old", "new", 7);
    let check = |from: &str, to: &str, version: u64| {
        heimdall_proto::keys::verify(
            &admin.identity_key(),
            &heimdall_proto::keys::channel_move_message(from, to, version),
            &signature,
        )
    };
    assert!(check("old", "new", 7));
    // Played again at another version, or for other rooms, it fails.
    assert!(!check("old", "new", 8));
    assert!(!check("old", "other", 7));
    assert!(!check("new", "old", 7));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_key_store_is_copied_before_an_update_changes_its_layout() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("keys.db");
    // Encrypted as the apps' are, where the build can.
    let key = cipher_available().await.then_some([7u8; 32]);
    let raw = |file: std::path::PathBuf| async move {
        let mut options = SqliteConnectOptions::new().filename(file);
        if let Some(key) = &key {
            options = options.pragma("key", cipher_pragma(key).to_string());
        }
        options.connect().await.unwrap()
    };

    // A new store, and one that is up to date: nothing to copy.
    let device = Device::open_with_key(Some(&path), key.as_ref())
        .await
        .unwrap();
    let id = device.id().to_string();
    drop(device);
    drop(
        Device::open_with_key(Some(&path), key.as_ref())
            .await
            .unwrap(),
    );
    assert!(store_copies(&path).is_empty());

    // As an older Heimdall left it: the newest migration not run yet.
    let mut conn = raw(path.clone()).await;
    let last: i64 = sqlx::query_scalar("SELECT max(version) FROM _openmls_sqlx_migrations")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    sqlx::query("DELETE FROM _openmls_sqlx_migrations WHERE version = ?")
        .bind(last)
        .execute(&mut conn)
        .await
        .unwrap();
    // The copy made before the update.
    copy_before_migrating(&mut conn, &path).await.unwrap();
    conn.close().await.unwrap();
    let copy = store_copy_path(&path, last);
    assert_eq!(store_copies(&path), vec![copy.clone()]);
    if key.is_some() {
        let bytes = std::fs::read(&copy).unwrap();
        assert!(!bytes.starts_with(b"SQLite format 3"));
    }
    // The copy opens with the same key, as it was before the update.
    let mut conn = raw(copy.clone()).await;
    let kept: String = sqlx::query_scalar("SELECT value FROM heimdall_device WHERE key = 'id'")
        .fetch_one(&mut conn)
        .await
        .unwrap();
    assert_eq!(kept, id);
    let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM _openmls_sqlx_migrations")
        .fetch_all(&mut conn)
        .await
        .unwrap();
    assert!(!applied.contains(&last), "{applied:?}");
    conn.close().await.unwrap();

    // One still there is from an update that did not finish: it is kept
    // as it was, not replaced by a copy of the half-updated store.
    let before = std::fs::read(&copy).unwrap();
    let mut conn = raw(path.clone()).await;
    copy_before_migrating(&mut conn, &path).await.unwrap();
    conn.close().await.unwrap();
    assert_eq!(std::fs::read(&copy).unwrap(), before);

    // Once the store has opened after the update, the copy, which holds
    // secrets deleted since, goes.
    let device = Device::open_with_key(Some(&path), key.as_ref())
        .await
        .unwrap();
    assert_eq!(device.id(), id);
    assert!(store_copies(&path).is_empty());

    // Logging out for good deletes any copy with the store.
    std::fs::write(store_copy_path(&path, 1), "left over").unwrap();
    device.destroy().await.unwrap();
    assert!(store_copies(&path).is_empty());
    assert!(!path.exists());
}

#[tokio::test(flavor = "multi_thread")]
async fn sealing_adds_at_most_audio_seal_bytes() {
    let (mut accounts, mut server) = (Accounts::default(), Server::default());
    let mut kim = started(&mut accounts, &mut server, "kim@example.org").await;
    let mut bo = accounts.device("bo@example.org").await;
    join(&mut server, &mut bo);
    server.catch_up(&mut kim);
    let turn = new_turn();
    let added: Vec<usize> = (0..70_000u32)
        .map(|_| kim.encrypt_audio(&room(), &turn, &[0u8; 24]).unwrap().len() - 24)
        .collect();
    assert!(
        added.iter().all(|&n| n <= crate::AUDIO_SEAL_BYTES),
        "{:?}",
        added.iter().max()
    );
    assert_eq!(
        added.last(),
        Some(&crate::AUDIO_SEAL_BYTES),
        "long turns reach it"
    );
}
