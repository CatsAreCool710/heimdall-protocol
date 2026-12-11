//! Who can hear what is said in a conversation, counted from its MLS
//! group on the device, not from what the server says about who has the
//! room open: anyone whose device is in the group can open what is sealed
//! for it, online or not, visible or not.

use std::collections::{BTreeMap, BTreeSet};

use crate::Member;

/// One account with devices in a group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listener {
    /// `name@domain`, lower case.
    pub address: String,
    /// How many of its devices are in the group and count.
    pub devices: u32,
}

/// Who can hear what is said in a group with these `members`: every
/// account other than `me` with at least one device that `counts` (the
/// app's membership checks), with how many such devices, by address.
pub fn listeners(members: &[Member], me: &str, counts: impl Fn(&Member) -> bool) -> Vec<Listener> {
    let mut by_account: BTreeMap<&str, u32> = BTreeMap::new();
    for m in members.iter().filter(|m| m.address != me && counts(m)) {
        *by_account.entry(&m.address).or_default() += 1;
    }
    by_account
        .into_iter()
        .map(|(address, devices)| Listener {
            address: address.to_string(),
            devices,
        })
        .collect()
}

/// The accounts with any device in the group, `me` left out, whether or
/// not they pass the checks: what joins and leaves are told from, so
/// someone who should not be there is announced too.
pub fn accounts(members: &[Member], me: &str) -> BTreeSet<String> {
    members
        .iter()
        .filter(|m| m.address != me)
        .map(|m| m.address.clone())
        .collect()
}

/// What changed between two sets of [`accounts`]: who joined, then who
/// left, each by address.
pub fn changes(before: &BTreeSet<String>, after: &BTreeSet<String>) -> (Vec<String>, Vec<String>) {
    (
        after.difference(before).cloned().collect(),
        before.difference(after).cloned().collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn member(address: &str, device: &str) -> Member {
        Member {
            address: address.into(),
            device: device.into(),
            identity_key: vec![1; 32],
            device_key: vec![2; 32],
            leaf: 0,
        }
    }

    #[test]
    fn listeners_are_accounts_not_devices_and_never_you() {
        let members = [
            member("kim@a.example", "k1"),
            member("kim@a.example", "k2"),
            member("sam@a.example", "s1"),
            member("sam@a.example", "s2"),
            member("bo@a.example", "b1"),
            member("eve@b.example", "e1"),
        ];
        // Eve does not pass the checks (say, banned): she does not count.
        let heard = listeners(&members, "kim@a.example", |m| m.address != "eve@b.example");
        assert_eq!(
            heard,
            vec![
                Listener {
                    address: "bo@a.example".into(),
                    devices: 1
                },
                Listener {
                    address: "sam@a.example".into(),
                    devices: 2
                },
            ]
        );
        // Only devices that count are counted.
        let heard = listeners(&members, "kim@a.example", |m| m.device != "s2");
        assert_eq!(heard.iter().map(|l| l.devices).sum::<u32>(), 3);
        assert!(listeners(&members[..2], "kim@a.example", |_| true).is_empty());
    }

    #[test]
    fn joins_and_leaves_are_by_account() {
        let before = accounts(
            &[
                member("kim@a.example", "k1"),
                member("sam@a.example", "s1"),
                member("bo@a.example", "b1"),
            ],
            "kim@a.example",
        );
        // Sam adds a second device: no change. Bo leaves, Eve joins.
        let after = accounts(
            &[
                member("kim@a.example", "k1"),
                member("sam@a.example", "s1"),
                member("sam@a.example", "s2"),
                member("eve@b.example", "e1"),
            ],
            "kim@a.example",
        );
        assert_eq!(
            changes(&before, &after),
            (
                vec!["eve@b.example".to_string()],
                vec!["bo@a.example".to_string()]
            )
        );
        assert_eq!(changes(&after, &after), (vec![], vec![]));
    }
}
