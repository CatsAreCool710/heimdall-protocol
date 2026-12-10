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
    assert_ne!(
        EncryptedFrame::try_new(&before[..])
            .unwrap()
            .header()
            .key_id(),
        EncryptedFrame::try_new(&after[..])
            .unwrap()
            .header()
            .key_id()
    );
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
    assert_eq!(bo.decrypt(&room(), &in_flight).unwrap().payload, b"late");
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
    let key_id = |f: &[u8]| EncryptedFrame::try_new(f).unwrap().header().key_id();
    assert_ne!(key_id(&note), key_id(&after));
    assert!(matches!(
        bo.decrypt(&room(), &after),
        Err(OpenError::Failed(_))
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn each_run_draws_a_random_key_id() {
    let mut sessions = std::collections::HashSet::new();
    for _ in 0..8 {
        let device = Device::open(None).await.unwrap();
        assert_eq!(device.session >> CONTEXT_BITS, 0, "fits in the key id");
        assert_eq!(device.session & 1, 0, "the kind bit is clear");
        sessions.insert(device.session);
    }
    assert_eq!(sessions.len(), 8);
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
    let text = hex(&secret.to_bytes());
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
    let text = hex(&replaced.to_bytes());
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
    assert_eq!(text[..8], 1u64.to_be_bytes(), "the epoch goes in front");
    let turn = new_turn();
    let note = bo.encrypt(&room(), b"talk note").unwrap();
    let frame = bo.encrypt_audio(&room(), &turn, b"opus").unwrap();
    // Live, Kim reads it at once.
    let opened = kim.open_text(&room(), &text).unwrap();
    assert_eq!(opened.payload, b"on my way");
    assert_eq!(opened.sender.unwrap().address, "bo@example.org");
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
    let mut as_text = 1u64.to_be_bytes().to_vec();
    as_text.extend_from_slice(&welcome);
    assert!(kim.open_text(&room(), &as_text).is_err());

    // Five more epochs: more than live audio keeps.
    new_epochs(&mut accounts, &mut server, 5).await;
    server.catch_up(&mut kim);
    assert!(
        kim.decrypt_audio(&room(), &turn, &frame).is_err(),
        "live keys are gone"
    );
    drop(kim);

    // After a restart, the kept keys still open the stored message and turn,
    // and a stored turn plays as often as asked; the windows were kept.
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    let stored = kim.open_stored_text(&room(), &text).unwrap();
    assert_eq!(stored.payload, b"on my way");
    assert!(stored.ended.is_some(), "it says when its epoch ended");
    // Live, a message from an epoch long over is refused: whoever sent it
    // kept keys they should not use.
    assert!(kim.open_text(&room(), &text).is_err());
    // A text message's epoch must be exact.
    let mut moved = text.clone();
    moved[..8].copy_from_slice(&2u64.to_be_bytes());
    assert!(kim.open_stored_text(&room(), &moved).is_err());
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
    // The server's epoch may be ahead of the talker's: the key id tells.
    assert!(kim.open_stored_audio(&room(), 2, &turn, &frame).is_some());
    // Or behind: the talker moved on during the turn (someone joined).
    assert!(kim.open_stored_audio(&room(), 0, &turn, &frame).is_some());
    // A note cannot pass for a text message, nor the other way round.
    let mut forged = 1u64.to_be_bytes().to_vec();
    forged.extend_from_slice(&note);
    assert!(kim.open_stored_text(&room(), &forged).is_err());
    assert!(kim.open_stored_note(&room(), 1, &text[8..]).is_none());

    // With the windows closed, the old keys go: text and voice apart.
    kim.keep_history_keys(Duration::from_secs(3600), Duration::ZERO);
    assert!(kim.open_stored_audio(&room(), 1, &turn, &frame).is_none());
    assert!(kim.open_stored_text(&room(), &text).is_ok());
    kim.keep_history_keys(Duration::ZERO, Duration::ZERO);
    assert!(kim.open_stored_text(&room(), &text).is_err());
    // The current epoch's keys are kept whatever the windows.
    let now = bo_current(&mut bo, &server);
    assert_eq!(kim.open_text(&room(), &now).unwrap().payload, b"now");
    // A conversation gone from the device takes its kept keys along.
    kim.drop_history_keys(&room());
    drop(kim);
    let mut kim = Device::open(Some(&path)).await.unwrap();
    kim.bind("kim@example.org").await.unwrap();
    // The group itself is still there, so the current epoch opens from it.
    assert_eq!(kim.open_text(&room(), &now).unwrap().payload, b"now");
    // Leaving ends its last epoch too: with no window, its keys go at once.
    kim.keep_history_keys(Duration::ZERO, Duration::ZERO);
    kim.forget(&room());
    assert!(kim.open_stored_text(&room(), &now).is_err());
}

/// Bo, caught up, writes "now" in the current epoch.
fn bo_current(bo: &mut Device, server: &Server) -> Vec<u8> {
    server.catch_up(bo);
    bo.seal_text(&room(), b"now").unwrap()
}

#[test]
fn a_move_signature_covers_its_rooms_and_version() {
    let admin = ChannelAdmin::generate();
    let signature = admin.sign_move("old", "new", 7);
    let check = |from: &str, to: &str, version: u64| {
        heimdall_proto::keys::verify(
            &admin.public(),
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
