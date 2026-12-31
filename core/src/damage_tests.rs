use crate::crypto::KdfParams;
use crate::header;
use crate::item::{Item, ItemKind};
use crate::vault::{OpenError, RekeyError, Vault};

const PASSWORD: &[u8] = b"correct horse battery staple";

fn vault_with_items(count: usize) -> (Vec<u8>, Vec<Item>) {
    let mut vault = Vault::create("Test", PASSWORD, KdfParams::TEST).unwrap();
    for index in 0..count {
        let mut item = Item::default();
        item.title = format!("Item {index}");
        item.username = format!("user{index}@example.com");
        item.password = format!("secret-{index}-{}", "p".repeat(index % 40));
        item.notes = "n".repeat(index * 7 % 300);
        item.tags = vec!["test".into()];
        vault.add(item).unwrap();
    }
    let items = vault.items().to_vec();
    (vault.to_file_bytes().unwrap(), items)
}

fn header_len(file: &[u8]) -> usize {
    header::probe(file).fixed.unwrap().header_len()
}

fn assert_authentic(found: &[Item], original: &[Item]) {
    for item in found {
        assert!(
            original.contains(item),
            "the reader gave an item that the vault did not have"
        );
    }
}

/// A generator with a fixed seed for the random damage. Each run of the tests gives the same
/// damage.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(bound.max(1)).unwrap()).unwrap()
    }
}

#[test]
fn open_reads_a_file_without_damage() {
    let (file, items) = vault_with_items(60);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.is_clean(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
    assert_eq!(opened.vault.name(), "Test");
    assert_eq!(opened.vault.generation(), 1);
}

#[test]
fn open_rejects_a_wrong_password() {
    let (file, _) = vault_with_items(3);
    assert_eq!(
        Vault::open(&file, b"wrong").err(),
        Some(OpenError::WrongPassword)
    );
}

#[test]
fn open_rejects_other_files() {
    assert_eq!(Vault::open(&[], PASSWORD).err(), Some(OpenError::NotVault));
    assert_eq!(
        Vault::open(&[7; 5000], PASSWORD).err(),
        Some(OpenError::NotVault)
    );
}

#[test]
fn open_rejects_a_newer_format_version() {
    let (file, _) = vault_with_items(1);
    let (header, _) = header::join(&header::probe(&file), &header::Probe::default()).unwrap();
    let mut newer = header.encode();
    *newer.get_mut(8).unwrap() = 3;
    let len = newer.len() - 4;
    let crc = crate::codec::crc32(&[newer.get(..len).unwrap()]).to_le_bytes();
    newer.get_mut(len..).unwrap().copy_from_slice(&crc);
    assert_eq!(
        Vault::open(&newer, PASSWORD).err(),
        Some(OpenError::UnsupportedVersion(3))
    );
}

#[test]
fn open_uses_the_last_header_copy() {
    let (mut file, items) = vault_with_items(20);
    let len = header_len(&file);
    file.get_mut(..len).unwrap().fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert_eq!(opened.report.damaged_header_copies, 1);
    assert!(opened.report.is_fully_restored());
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_uses_the_first_header_copy() {
    let (mut file, items) = vault_with_items(20);
    let len = header_len(&file);
    let end = file.len();
    file.get_mut(end - len - header::FOOTER_LEN..)
        .unwrap()
        .fill(0xaa);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert_eq!(opened.report.damaged_header_copies, 1);
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_joins_the_good_parts_of_two_damaged_header_copies() {
    let (mut file, items) = vault_with_items(20);
    let len = header_len(&file);
    let last = file.len() - len - header::FOOTER_LEN;
    // The damage is in the fixed fields of the first copy and in the key slot of the last copy.
    *file.get_mut(30).unwrap() ^= 0x10;
    *file.get_mut(last + 100).unwrap() ^= 0x10;
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert_eq!(opened.report.damaged_header_copies, 2);
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_fails_without_a_usable_header_copy() {
    let (mut file, _) = vault_with_items(5);
    let len = header_len(&file);
    file.get_mut(..len).unwrap().fill(0);
    let end = file.len();
    file.get_mut(end - len - header::FOOTER_LEN..)
        .unwrap()
        .fill(0);
    assert_eq!(
        Vault::open(&file, PASSWORD).err(),
        Some(OpenError::NotVault)
    );
}

#[test]
fn open_restores_flipped_bits() {
    let (mut file, items) = vault_with_items(200);
    let start = header_len(&file);
    let body = file.len() - 2 * start - header::FOOTER_LEN;
    let mut rng = Rng(0x5eed);
    for _ in 0..40 {
        let position = start + rng.below(body);
        *file.get_mut(position).unwrap() ^= 1 << rng.below(8);
    }
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.damaged_shards > 0);
    assert!(opened.report.is_fully_restored(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
}

/// A vault of 8 items has one stripe. That stripe has as many parity shards as data shards. A
/// flipped byte in each second unit must not lose an item.
#[test]
fn open_restores_a_small_vault_with_flipped_bytes_in_many_shards() {
    let (mut file, items) = vault_with_items(8);
    let start = header_len(&file);
    let body = file.len() - 2 * start - header::FOOTER_LEN;
    let units = body / 516;
    assert!(units >= 8, "{units} units");
    for unit in (0..units).step_by(2) {
        *file.get_mut(start + unit * 516 + 100).unwrap() ^= 0x5a;
    }
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.is_fully_restored(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_restores_a_damaged_range_of_16_kib() {
    let (mut file, items) = vault_with_items(200);
    let middle = file.len() / 2;
    file.get_mut(middle..middle + 16 * 1024).unwrap().fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.restored_shards > 0);
    assert!(opened.report.is_fully_restored(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_restores_a_file_without_its_last_tenth() {
    let (file, items) = vault_with_items(200);
    let cut = file.get(..file.len() * 9 / 10).unwrap();
    let opened = Vault::open(cut, PASSWORD).unwrap();
    assert_eq!(opened.report.damaged_header_copies, 1);
    assert!(opened.report.is_fully_restored(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_keeps_the_items_outside_a_large_damaged_range() {
    let (mut file, items) = vault_with_items(200);
    let start = header_len(&file);
    let body = file.len() - 2 * start - header::FOOTER_LEN;
    file.get_mut(start + body / 4..start + body * 3 / 4)
        .unwrap()
        .fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    let report = &opened.report;
    assert!(report.lost_stripes > 0, "{report:?}");
    assert!(report.missing_items > 0, "{report:?}");
    assert!(!report.is_fully_restored());
    let found = opened.vault.items();
    assert!(!found.is_empty());
    assert_eq!(found.len() + report.missing_items, items.len());
    assert_authentic(found, &items);
}

/// A vault with a login and an SSH key item for each index. A private key has the size of an RSA
/// key of 4096 bits and is not UTF-8 text.
fn vault_with_ssh_keys(count: usize) -> (Vec<u8>, Vec<Item>) {
    let mut vault = Vault::create("Test", PASSWORD, KdfParams::TEST).unwrap();
    for index in 0..count {
        let mut login = Item::default();
        login.title = format!("Login {index}");
        login.password = format!("secret-{index}");
        vault.add(login).unwrap();
        let mut key = Item::default();
        key.kind = ItemKind::SshKey;
        key.title = format!("Key {index}");
        key.password = format!("passphrase-{index}");
        key.private_key = (0..=u8::MAX).cycle().skip(index).take(3400).collect();
        key.public_key = format!("ssh-rsa {} user{index}@example", "A".repeat(700));
        vault.add(key).unwrap();
    }
    let items = vault.items().to_vec();
    (vault.to_file_bytes().unwrap(), items)
}

fn vault_with_bank_cards() -> (Vec<u8>, Vec<Item>) {
    let (logins, _) = vault_with_items(1);
    let mut vault = Vault::open(&logins, PASSWORD).unwrap().vault;
    for (number, code) in [("001234567890", ""), ("0123456789012345678", "0007")] {
        let mut item = Item::default();
        item.kind = ItemKind::BankCard;
        item.title = "Travel".into();
        item.card.number = number.into();
        item.card.holder = "Anna Lake".into();
        item.card.expiry = "09/29".into();
        item.card.cvv = code.into();
        vault.add(item).unwrap();
    }
    (vault.to_file_bytes().unwrap(), vault.items().to_vec())
}

#[test]
fn open_restores_bank_cards_with_and_without_a_code() {
    let (mut file, items) = vault_with_bank_cards();
    let start = header_len(&file);
    let size = usize::try_from(crate::stripe::SHARD_SIZE).unwrap();
    file.get_mut(start..start + size).unwrap().fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.restored_shards > 0);
    assert!(opened.report.is_fully_restored());
    assert_eq!(opened.vault.items(), items.as_slice());
}

fn vault_with_api_keys() -> (Vec<u8>, Vec<Item>) {
    let mut vault = Vault::create("Test", PASSWORD, KdfParams::TEST).unwrap();
    for (service, value, expiry) in [
        ("Build", " 000demo+A/B== ", "2028-02-29"),
        ("Mail", "demo_mail_key", ""),
    ] {
        let mut item = Item::default();
        item.kind = ItemKind::ApiKey;
        item.title = format!("{service} bot");
        item.api_key.service = service.into();
        item.api_key.value = value.into();
        item.api_key.expiry = expiry.into();
        vault.add(item).unwrap();
    }
    (vault.to_file_bytes().unwrap(), vault.items().to_vec())
}

#[test]
fn open_restores_api_keys_with_and_without_an_expiry_date() {
    let (mut file, items) = vault_with_api_keys();
    let start = header_len(&file);
    let body = file.len() - 2 * start - header::FOOTER_LEN;
    file.get_mut(start..start + body / 2).unwrap().fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.restored_shards > 0);
    assert!(opened.report.is_fully_restored());
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_restores_a_small_vault_with_an_ssh_key() {
    let (mut file, items) = vault_with_ssh_keys(1);
    let start = header_len(&file);
    let body = file.len() - 2 * start - header::FOOTER_LEN;
    for unit in (0..body / 516).step_by(2) {
        *file.get_mut(start + unit * 516 + 100).unwrap() ^= 0x5a;
    }
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.restored_shards > 0);
    assert!(opened.report.is_fully_restored(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn open_restores_ssh_keys_in_a_damaged_range_of_16_kib() {
    let (mut file, items) = vault_with_ssh_keys(20);
    let middle = file.len() / 2;
    file.get_mut(middle..middle + 16 * 1024).unwrap().fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(opened.report.restored_shards > 0);
    assert!(opened.report.is_fully_restored(), "{:?}", opened.report);
    assert_eq!(opened.vault.items(), items.as_slice());
}

/// With more damage than parity, an SSH key item is whole or missing. The reader never gives a
/// private key with changed bytes.
#[test]
fn open_gives_no_ssh_key_with_changed_bytes() {
    let (mut file, items) = vault_with_ssh_keys(20);
    let start = header_len(&file);
    let body = file.len() - 2 * start - header::FOOTER_LEN;
    file.get_mut(start + body / 4..start + body * 3 / 4)
        .unwrap()
        .fill(0);
    let opened = Vault::open(&file, PASSWORD).unwrap();
    let report = &opened.report;
    assert!(report.missing_items > 0, "{report:?}");
    let found = opened.vault.items();
    assert_eq!(found.len() + report.missing_items, items.len());
    assert_authentic(found, &items);
}

#[test]
fn open_survives_random_damage() {
    let (file, items) = vault_with_items(80);
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut opened_rounds = 0;
    let mut restored_rounds = 0;
    for round in 0..300 {
        let mut damaged = file.clone();
        match round % 4 {
            0 => {
                for _ in 0..rng.below(200) {
                    let position = rng.below(damaged.len());
                    *damaged.get_mut(position).unwrap() ^= 1 << rng.below(8);
                }
            }
            1 => {
                let start = rng.below(damaged.len());
                let end = (start + rng.below(40_000)).min(damaged.len());
                let value = u8::try_from(rng.below(256)).unwrap();
                damaged.get_mut(start..end).unwrap().fill(value);
            }
            2 => damaged.truncate(rng.below(damaged.len())),
            _ => {
                for _ in 0..rng.below(20) {
                    let position = rng.below(damaged.len());
                    *damaged.get_mut(position).unwrap() = u8::try_from(rng.below(256)).unwrap();
                }
                let start = rng.below(damaged.len());
                damaged.truncate(start + rng.below(damaged.len() - start + 1));
            }
        }
        if let Ok(opened) = Vault::open(&damaged, PASSWORD) {
            opened_rounds += 1;
            assert_authentic(opened.vault.items(), &items);
            if opened.report.is_fully_restored() {
                restored_rounds += 1;
                assert_eq!(opened.vault.items(), items.as_slice(), "round {round}");
            }
        }
    }
    // The limits are a small margin below the results of this seed in 300 rounds.
    assert!(opened_rounds >= 280, "{opened_rounds} rounds opened");
    assert!(
        restored_rounds >= 120,
        "{restored_rounds} rounds restored all items"
    );
}

#[test]
fn open_restores_a_file_with_removed_bytes() {
    for count in [3, 80] {
        let (file, items) = vault_with_items(count);
        for (at, removed) in [(2049, 1433), (header_len(&file) + 700, 3000), (20, 30)] {
            let mut damaged = file.clone();
            if at + removed >= damaged.len() {
                continue;
            }
            damaged.drain(at..at + removed);
            let opened = Vault::open(&damaged, PASSWORD).unwrap();
            assert_eq!(
                opened.vault.items(),
                items.as_slice(),
                "{count} items, {removed} bytes removed at {at}"
            );
        }
    }
}

#[test]
fn open_restores_a_file_with_added_bytes() {
    let (file, items) = vault_with_items(80);
    let mut damaged = file.clone();
    damaged.splice(
        header_len(&file) + 5000..header_len(&file) + 5000,
        vec![0xab; 4321],
    );
    let opened = Vault::open(&damaged, PASSWORD).unwrap();
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn save_after_a_repair_gives_a_file_without_damage() {
    let (mut file, items) = vault_with_items(50);
    let middle = file.len() / 2;
    file.get_mut(middle..middle + 4000).unwrap().fill(0xff);
    let mut opened = Vault::open(&file, PASSWORD).unwrap();
    assert!(!opened.report.is_clean());
    let repaired = opened.vault.to_file_bytes().unwrap();
    let reopened = Vault::open(&repaired, PASSWORD).unwrap();
    assert!(reopened.report.is_clean());
    assert_eq!(reopened.vault.items(), items.as_slice());
    assert_eq!(reopened.vault.generation(), 2);
}

/// Asserts that the file of the vault opens with `password` and not with `other`.
fn assert_password(vault: &mut Vault, password: &[u8], other: &[u8]) {
    let file = vault.to_file_bytes().unwrap();
    assert!(Vault::open(&file, password).is_ok());
    assert_eq!(
        Vault::open(&file, other).err(),
        Some(OpenError::WrongPassword)
    );
}

#[test]
fn rekey_needs_the_current_master_password() {
    let (file, _) = vault_with_items(1);
    let mut vault = Vault::open(&file, PASSWORD).unwrap().vault;
    let keys = vault
        .rekey(KdfParams::TEST)
        .run(b"almost the password", b"new password");
    assert_eq!(vault.finish_rekey(keys), Err(RekeyError::WrongPassword));
    assert_password(&mut vault, PASSWORD, b"new password");
}

#[test]
fn finish_rekey_replaces_the_key_slot() {
    let (file, items) = vault_with_items(5);
    let mut vault = Vault::open(&file, PASSWORD).unwrap().vault;
    let keys = vault.rekey(KdfParams::TEST).run(PASSWORD, b"new password");
    assert_eq!(vault.finish_rekey(keys), Ok(()));
    assert_password(&mut vault, b"new password", PASSWORD);
    let file = vault.to_file_bytes().unwrap();
    let opened = Vault::open(&file, b"new password").unwrap();
    assert_eq!(opened.vault.items(), items.as_slice());
}

#[test]
fn finish_rekey_rejects_the_keys_of_another_vault() {
    let (file, _) = vault_with_items(1);
    let mut vault = Vault::open(&file, PASSWORD).unwrap().vault;
    let other = Vault::create("Other", PASSWORD, KdfParams::TEST).unwrap();
    let keys = other.rekey(KdfParams::TEST).run(PASSWORD, b"new password");
    assert_eq!(vault.finish_rekey(keys), Err(RekeyError::Expired));
    assert_password(&mut vault, PASSWORD, b"new password");
}

#[test]
fn finish_rekey_rejects_a_change_from_an_earlier_open() {
    // The vault locks during the change and opens again from the same file.
    let (file, _) = vault_with_items(1);
    let first = Vault::open(&file, PASSWORD).unwrap().vault;
    let job = first.rekey(KdfParams::TEST);
    drop(first);
    let mut second = Vault::open(&file, PASSWORD).unwrap().vault;
    let keys = job.run(PASSWORD, b"new password");
    assert_eq!(second.finish_rekey(keys), Err(RekeyError::Expired));
    assert_password(&mut second, PASSWORD, b"new password");
}

#[test]
fn finish_rekey_rejects_a_change_that_started_before_another_change() {
    let (file, _) = vault_with_items(1);
    let mut vault = Vault::open(&file, PASSWORD).unwrap().vault;
    let first = vault
        .rekey(KdfParams::TEST)
        .run(PASSWORD, b"first password");
    let second = vault
        .rekey(KdfParams::TEST)
        .run(PASSWORD, b"second password");
    assert_eq!(vault.finish_rekey(first), Ok(()));
    assert_eq!(vault.finish_rekey(second), Err(RekeyError::Expired));
    assert_password(&mut vault, b"first password", b"second password");
}

#[test]
fn update_increases_the_revision() {
    let (file, _) = vault_with_items(2);
    let mut vault = Vault::open(&file, PASSWORD).unwrap().vault;
    let mut item = vault.items().first().unwrap().clone();
    item.password = "changed".into();
    assert!(vault.update(item.clone()));
    let updated = vault.item(item.id).unwrap();
    assert_eq!(updated.revision, 2);
    assert_eq!(updated.password, "changed");
    assert!(vault.remove(item.id));
    assert!(!vault.remove(item.id));
}

/// Applies one random kind of damage. Some kinds move the bytes after the damage.
fn damage(file: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut damaged = file.to_vec();
    let len = damaged.len();
    match rng.below(10) {
        0 => {
            for _ in 0..=rng.below(400) {
                let position = rng.below(len);
                *damaged.get_mut(position).unwrap() ^= 1 << rng.below(8);
            }
        }
        1 => {
            let start = rng.below(len);
            let end = (start + rng.below(60_000)).min(len);
            let value = u8::try_from(rng.below(256)).unwrap();
            damaged.get_mut(start..end).unwrap().fill(value);
        }
        2 => damaged.truncate(rng.below(len)),
        3 => {
            let position = rng.below(len);
            let inserted: Vec<u8> = (0..=rng.below(3000))
                .map(|_| u8::try_from(rng.below(256)).unwrap())
                .collect();
            damaged.splice(position..position, inserted);
        }
        4 => {
            let start = rng.below(len);
            let end = (start + 1 + rng.below(3000)).min(len);
            damaged.drain(start..end);
        }
        5 => {
            let start = rng.below(len);
            let end = (start + rng.below(20_000)).min(len);
            let copy = damaged.get(start..end).unwrap().to_vec();
            let position = rng.below(len);
            damaged.splice(position..position, copy);
        }
        6 => {
            for _ in 0..=rng.below(8) {
                let size = 512.min(len / 2);
                let first = rng.below(len - size);
                let second = rng.below(len - size);
                let block = damaged.get(first..first + size).unwrap().to_vec();
                let other = damaged.get(second..second + size).unwrap().to_vec();
                damaged
                    .get_mut(first..first + size)
                    .unwrap()
                    .copy_from_slice(&other);
                damaged
                    .get_mut(second..second + size)
                    .unwrap()
                    .copy_from_slice(&block);
            }
        }
        7 => {
            let keep = header_len(file).min(len);
            for byte in damaged.get_mut(keep..).unwrap() {
                *byte = u8::try_from(rng.below(256)).unwrap();
            }
        }
        8 => {
            let size = rng.below(2 * len);
            damaged = (0..size)
                .map(|_| u8::try_from(rng.below(256)).unwrap())
                .collect();
        }
        _ => {
            let end = header_len(file).min(len);
            damaged.get_mut(..end).unwrap().fill(0);
            for _ in 0..rng.below(50) {
                let position = rng.below(len);
                *damaged.get_mut(position).unwrap() = u8::try_from(rng.below(256)).unwrap();
            }
        }
    }
    damaged
}

/// A long run of random damage on vaults of several sizes. The reader must not panic, and each
/// item that it gives must be an item of the vault. Start it by hand:
/// `SEPAL_STRESS_ROUNDS=100000 cargo test --release -p sepal-core stress -- --ignored`.
/// `SEPAL_STRESS_SEED` sets the seed. A failure message gives the seed and the round.
#[test]
#[ignore = "a long run that a person starts by hand"]
fn stress_open_of_damaged_files() {
    let rounds: u64 = std::env::var("SEPAL_STRESS_ROUNDS")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(20_000);
    let seed: u64 = std::env::var("SEPAL_STRESS_SEED")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0x5e9a_1000_0000_0001);
    let vaults: Vec<(Vec<u8>, Vec<Item>)> = [0, 1, 3, 20, 80, 250]
        .into_iter()
        .map(vault_with_items)
        .chain(std::iter::once_with(vault_with_bank_cards))
        .chain(std::iter::once_with(vault_with_api_keys))
        .collect();
    let mut opened_rounds = 0_u64;
    for round in 0..rounds {
        let mut rng = Rng(seed ^ round.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let (file, items) = vaults.get(rng.below(vaults.len())).unwrap();
        let damaged = damage(file, &mut rng);
        let result = std::panic::catch_unwind(|| Vault::open(&damaged, PASSWORD));
        let Ok(result) = result else {
            panic!("the reader panicked: seed {seed}, round {round}");
        };
        if let Ok(opened) = result {
            opened_rounds += 1;
            for item in opened.vault.items() {
                assert!(
                    items.contains(item),
                    "the reader gave an item that the vault did not have: seed {seed}, round {round}"
                );
            }
        }
    }
    println!("{rounds} rounds, {opened_rounds} opened");
}
