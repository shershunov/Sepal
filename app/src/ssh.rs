//! The import of SSH key files. Sepal keeps a private key file as it is. This module reads a file
//! for three tasks. It finds the public key, compares a key pair and checks a passphrase.

use sepal_core::{Item, ItemKind};
use ssh_key::public::KeyData;
use ssh_key::{Algorithm, EcdsaCurve, Error, HashAlg, Kdf, PrivateKey, PublicKey};

/// The largest key file that the import accepts, in bytes. An RSA key of 16384 bits has 13 KiB.
pub(crate) const MAX_FILE_LEN: usize = 64 * 1024;
/// The check of a passphrase runs bcrypt with the rounds of the key file. A file with more rounds
/// than this limit gets no check. Thus a hostile file cannot keep a thread busy for hours.
const MAX_CHECK_ROUNDS: u32 = 1000;

const PEM_START: &str = "-----BEGIN ";
const PEM_PRIVATE_END: &str = "PRIVATE KEY-----";
const OPENSSH_HEADER: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const PEM_ENCRYPTED_HEADER: &str = "-----BEGIN ENCRYPTED PRIVATE KEY-----";
const PEM_ENCRYPTED_LINE: &str = "Proc-Type: 4,ENCRYPTED";
const PUTTY_HEADER: &str = "PuTTY-User-Key-File-";
const PUTTY_ENCRYPTION: &str = "Encryption: ";
const PUTTY_COMMENT: &str = "Comment: ";
const PUTTY_PUBLIC: &str = "Public-Lines: ";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    OpenSsh,
    Putty,
    Pem,
}

/// What Sepal reads from a private key file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct KeyFile {
    pub(crate) format: Format,
    /// `None` if Sepal cannot read the file.
    pub(crate) encrypted: Option<bool>,
    /// The public key that the file holds, as an OpenSSH line. Empty if Sepal cannot read it.
    pub(crate) public_key: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum ImportError {
    #[error("the file is not a private key")]
    NotKey,
    #[error("the file is larger than 64 KiB")]
    TooLarge,
    #[error("the public key file belongs to a different private key")]
    Mismatch,
}

#[derive(Debug)]
pub(crate) struct Imported {
    pub(crate) item: Item,
    /// Sepal cannot read the private key file, so it did not compare the key pair.
    pub(crate) unchecked: bool,
}

/// The first line of the text that has characters, without a byte order mark.
fn first_line(data: &[u8]) -> &str {
    let text = std::str::from_utf8(data).unwrap_or_else(|error| {
        // A key file can have bytes after its header that are not UTF-8 text.
        std::str::from_utf8(data.get(..error.valid_up_to()).unwrap_or_default()).unwrap_or_default()
    });
    text.trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_default()
}

fn format_of(data: &[u8]) -> Option<Format> {
    let header = first_line(data);
    if header == OPENSSH_HEADER {
        Some(Format::OpenSsh)
    } else if header.starts_with(PUTTY_HEADER) {
        Some(Format::Putty)
    } else if header.starts_with(PEM_START) && header.ends_with(PEM_PRIVATE_END) {
        Some(Format::Pem)
    } else {
        None
    }
}

fn line_of(key: &PublicKey) -> String {
    key.to_openssh().unwrap_or_default()
}

/// Reads the public part of a PuTTY key file. PuTTY keeps it as plain text, also in a file with a
/// passphrase.
fn putty_file(text: &str) -> KeyFile {
    let mut lines = text.lines().map(str::trim_end);
    let algorithm = lines
        .next()
        .and_then(|header| header.split_once(": "))
        .map_or("", |(_, algorithm)| algorithm);
    let mut encrypted = None;
    let mut comment = "";
    let mut blob = String::new();
    while let Some(line) = lines.next() {
        if let Some(value) = line.strip_prefix(PUTTY_ENCRYPTION) {
            encrypted = Some(value != "none");
        } else if let Some(value) = line.strip_prefix(PUTTY_COMMENT) {
            comment = value;
        } else if let Some(count) = line.strip_prefix(PUTTY_PUBLIC) {
            let count = count.parse::<usize>().unwrap_or(0);
            blob = lines.by_ref().take(count).collect();
            break;
        }
    }
    let public_key = PublicKey::from_openssh(&format!("{algorithm} {blob} {comment}"))
        .map_or_default(|key| line_of(&key));
    KeyFile {
        format: Format::Putty,
        encrypted: encrypted.filter(|_| !public_key.is_empty()),
        public_key,
    }
}

fn pem_file(text: &str) -> KeyFile {
    let encrypted = text.trim_start().starts_with(PEM_ENCRYPTED_HEADER)
        || text.lines().any(|line| line.trim() == PEM_ENCRYPTED_LINE);
    KeyFile {
        format: Format::Pem,
        encrypted: Some(encrypted),
        public_key: String::new(),
    }
}

/// Returns `None` if the file does not start as a private key file does.
pub(crate) fn inspect(data: &[u8]) -> Option<KeyFile> {
    let format = format_of(data)?;
    Some(match format {
        Format::OpenSsh => match PrivateKey::from_openssh(data) {
            Ok(key) => KeyFile {
                format,
                encrypted: Some(key.is_encrypted()),
                public_key: line_of(key.public_key()),
            },
            Err(_) => KeyFile {
                format,
                encrypted: None,
                public_key: String::new(),
            },
        },
        Format::Putty => putty_file(&String::from_utf8_lossy(data)),
        Format::Pem => pem_file(&String::from_utf8_lossy(data)),
    })
}

/// Reads a public key file: one line in the OpenSSH format.
pub(crate) fn public_line(data: &[u8]) -> Option<String> {
    let line = first_line(data);
    PublicKey::from_openssh(line).ok().map(|_| line.to_owned())
}

fn same_key(left: &str, right: &str) -> bool {
    match (
        PublicKey::from_openssh(left),
        PublicKey::from_openssh(right),
    ) {
        (Ok(left), Ok(right)) => left.key_data() == right.key_data(),
        _ => false,
    }
}

/// Makes an SSH key item from a private key file. `public_file` is the public key file next to
/// it, if one exists. `name` is the title of the item.
pub(crate) fn import(
    name: &str,
    data: &[u8],
    public_file: Option<&[u8]>,
) -> Result<Imported, ImportError> {
    // A large file of a different kind is not a key, so the check of the header comes first.
    format_of(data).ok_or(ImportError::NotKey)?;
    if data.len() > MAX_FILE_LEN {
        return Err(ImportError::TooLarge);
    }
    let file = inspect(data).ok_or(ImportError::NotKey)?;
    let from_file = public_file.and_then(public_line);
    let public_key = match from_file {
        Some(line) if file.public_key.is_empty() || same_key(&line, &file.public_key) => line,
        Some(_) => return Err(ImportError::Mismatch),
        None => file.public_key.clone(),
    };
    let mut item = Item::default();
    item.kind = ItemKind::SshKey;
    name.clone_into(&mut item.title);
    item.private_key = data.to_vec();
    item.public_key = public_key;
    Ok(Imported {
        item,
        unchecked: file.public_key.is_empty(),
    })
}

/// Returns the item title for a key file. It is the file name without a key file extension.
pub(crate) fn title_of(file_name: &str) -> &str {
    [".ppk", ".pem", ".key"]
        .iter()
        .find_map(|extension| {
            let cut = file_name.len().checked_sub(extension.len())?;
            let (stem, end) = file_name.split_at_checked(cut)?;
            (end.eq_ignore_ascii_case(extension) && !stem.is_empty()).then_some(stem)
        })
        .unwrap_or(file_name)
}

/// The name of the file for an export. Windows does not accept some characters in a file name.
pub(crate) fn file_name(title: &str, format: Option<Format>) -> String {
    let mut name: String = title
        .trim()
        .chars()
        .map(|character| match character {
            '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*' => '_',
            character if character.is_control() => '_',
            character => character,
        })
        .collect();
    if name.is_empty() {
        name.push_str("key");
    }
    if format == Some(Format::Putty) {
        name.push_str(".ppk");
    }
    name
}

/// Returns true if the passphrase opens the private key. Returns `None` if the key has no
/// passphrase, or if Sepal cannot read the file or its encryption. A file with more than
/// `MAX_CHECK_ROUNDS` rounds also gives `None`.
pub(crate) fn opens(data: &[u8], passphrase: &str) -> Option<bool> {
    if format_of(data) != Some(Format::OpenSsh) {
        return None;
    }
    let key = PrivateKey::from_openssh(data).ok()?;
    let checkable = match key.kdf() {
        Kdf::Bcrypt { rounds, .. } => *rounds <= MAX_CHECK_ROUNDS,
        _ => false,
    };
    if !key.is_encrypted() || !checkable {
        return None;
    }
    match key.decrypt(passphrase) {
        Ok(_) => Some(true),
        Err(Error::Crypto) => Some(false),
        Err(_) => None,
    }
}

/// The fingerprint of a public key, as `ssh-keygen -l` shows it: `SHA256:` and Base64.
pub(crate) fn fingerprint(public_key: &str) -> String {
    PublicKey::from_openssh(public_key)
        .map_or_default(|key| key.fingerprint(HashAlg::Sha256).to_string())
}

/// The key type for the user, for example `Ed25519` or `RSA 4096`. Empty without a public key.
pub(crate) fn type_label(public_key: &str) -> String {
    let Ok(key) = PublicKey::from_openssh(public_key) else {
        return String::new();
    };
    let curve = |curve: EcdsaCurve| match curve {
        EcdsaCurve::NistP256 => "ECDSA P-256",
        EcdsaCurve::NistP384 => "ECDSA P-384",
        EcdsaCurve::NistP521 => "ECDSA P-521",
    };
    match (key.algorithm(), key.key_data()) {
        (Algorithm::Ed25519, _) => "Ed25519".to_owned(),
        (Algorithm::Rsa { .. }, KeyData::Rsa(rsa)) => format!("RSA {}", rsa.key_size()),
        (Algorithm::Ecdsa { curve: id }, _) => curve(id).to_owned(),
        (Algorithm::Dsa, _) => "DSA".to_owned(),
        (Algorithm::SkEd25519, _) => "Ed25519 security key".to_owned(),
        (Algorithm::SkEcdsaSha2NistP256, _) => "ECDSA P-256 security key".to_owned(),
        (algorithm, _) => algorithm.as_str().to_owned(),
    }
}

/// An SSH key item for the demo vault and for tests. Its bytes are constants. It opens no server.
#[cfg(any(test, feature = "demo"))]
pub(crate) fn sample(title: &str) -> Option<Item> {
    use ssh_key::LineEnding;
    use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
    use ssh_key::public::Ed25519PublicKey;

    let pair = Ed25519Keypair {
        public: Ed25519PublicKey([0x5e; 32]),
        private: Ed25519PrivateKey::from_bytes(&[0x9a; 32]),
    };
    let key = PrivateKey::new(KeypairData::Ed25519(pair), "anna@laptop").ok()?;
    let file = key.to_openssh(LineEnding::LF).ok()?;
    import(title, file.as_bytes(), None)
        .ok()
        .map(|imported| imported.item)
}

#[cfg(test)]
mod tests {
    use ssh_key::private::{Ed25519Keypair, Ed25519PrivateKey, KeypairData};
    use ssh_key::public::Ed25519PublicKey;
    use ssh_key::{Cipher, LineEnding};

    use super::*;

    const PASSPHRASE: &str = "correct horse";

    /// A key for the tests. The two halves are not a real key pair. This build of the library
    /// compares only the two copies of the public key in a file.
    fn key(seed: u8) -> PrivateKey {
        let pair = Ed25519Keypair {
            public: Ed25519PublicKey([seed; 32]),
            private: Ed25519PrivateKey::from_bytes(&[seed.wrapping_add(1); 32]),
        };
        PrivateKey::new(KeypairData::Ed25519(pair), "user@example").unwrap()
    }

    fn file(key: &PrivateKey) -> Vec<u8> {
        key.to_openssh(LineEnding::LF).unwrap().as_bytes().to_vec()
    }

    fn encrypted(key: &PrivateKey) -> PrivateKey {
        let kdf = Kdf::Bcrypt {
            salt: vec![7; 16],
            rounds: 2,
        };
        key.encrypt_with(Cipher::Aes256Ctr, kdf, 0x5eed, PASSPHRASE)
            .unwrap()
    }

    fn public_file(key: &PrivateKey) -> Vec<u8> {
        format!("{}\n", key.public_key().to_openssh().unwrap()).into_bytes()
    }

    fn putty(encryption: &str) -> String {
        let blob = key(3).public_key().to_openssh().unwrap();
        let blob = blob.split(' ').nth(1).unwrap();
        let (first, second) = blob.split_at(40);
        format!(
            "PuTTY-User-Key-File-3: ssh-ed25519\r\nEncryption: {encryption}\r\n\
             Comment: user@example\r\nPublic-Lines: 2\r\n{first}\r\n{second}\r\n\
             Private-Lines: 1\r\nAAAA\r\nPrivate-MAC: 00\r\n"
        )
    }

    #[test]
    fn import_keeps_the_bytes_of_the_file() {
        let key = key(1);
        for data in [
            file(&key),
            key.to_openssh(LineEnding::CRLF)
                .unwrap()
                .as_bytes()
                .to_vec(),
        ] {
            let imported = import("server", &data, Some(&public_file(&key))).unwrap();
            assert!(!imported.unchecked);
            assert_eq!(imported.item.kind, ItemKind::SshKey);
            assert_eq!(imported.item.title, "server");
            assert_eq!(imported.item.private_key, data);
            assert_eq!(
                imported.item.public_key,
                key.public_key().to_openssh().unwrap()
            );
        }
    }

    #[test]
    fn import_takes_the_public_key_from_the_private_key_file() {
        let key = key(1);
        let imported = import("server", &file(&key), None).unwrap();
        assert!(same_key(
            &imported.item.public_key,
            &key.public_key().to_openssh().unwrap()
        ));
        let locked = encrypted(&key);
        let imported = import("server", &file(&locked), None).unwrap();
        assert!(!imported.unchecked);
        assert!(same_key(
            &imported.item.public_key,
            &key.public_key().to_openssh().unwrap()
        ));
    }

    #[test]
    fn import_rejects_the_public_key_of_another_key() {
        let result = import("server", &file(&key(1)), Some(&public_file(&key(2))));
        assert_eq!(result.err(), Some(ImportError::Mismatch));
    }

    #[test]
    fn import_rejects_other_files() {
        let known_hosts = b"example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEB\n";
        let files = [
            known_hosts.to_vec(),
            public_file(&key(1)),
            Vec::new(),
            vec![0xff, 0xfe, 0x00],
        ];
        for data in &files {
            assert_eq!(
                import("file", data, None).err(),
                Some(ImportError::NotKey),
                "{data:?}"
            );
        }
        let mut large = file(&key(1));
        large.resize(MAX_FILE_LEN + 1, b'\n');
        assert_eq!(
            import("file", &large, None).err(),
            Some(ImportError::TooLarge)
        );
    }

    #[test]
    fn import_keeps_a_file_that_sepal_cannot_read() {
        let pem = b"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\nAAAA\n-----END RSA PRIVATE KEY-----\n";
        let key = key(1);
        let imported = import("old", pem, Some(&public_file(&key))).unwrap();
        assert!(imported.unchecked);
        assert_eq!(imported.item.private_key, pem);
        assert_eq!(
            imported.item.public_key,
            key.public_key().to_openssh().unwrap()
        );
        assert_eq!(
            inspect(pem),
            Some(KeyFile {
                format: Format::Pem,
                encrypted: Some(true),
                public_key: String::new(),
            })
        );
        let mut damaged = file(&key);
        damaged.truncate(120);
        let imported = import("damaged", &damaged, None).unwrap();
        assert!(imported.unchecked);
        assert_eq!(imported.item.public_key, "");
        assert_eq!(inspect(&damaged).and_then(|file| file.encrypted), None);
    }

    #[test]
    fn inspect_reads_the_public_key_of_a_putty_file() {
        let expected = key(3).public_key().to_openssh().unwrap();
        for (encryption, encrypted) in [("none", false), ("aes256-cbc", true)] {
            let file = inspect(putty(encryption).as_bytes()).unwrap();
            assert_eq!(file.format, Format::Putty);
            assert_eq!(file.encrypted, Some(encrypted));
            assert_eq!(file.public_key, expected);
        }
        let file = inspect(b"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n").unwrap();
        assert_eq!(file.encrypted, None);
        assert_eq!(file.public_key, "");
    }

    #[test]
    fn opens_checks_the_passphrase() {
        let key = key(1);
        let locked = file(&encrypted(&key));
        assert_eq!(opens(&locked, PASSPHRASE), Some(true));
        assert_eq!(opens(&locked, "correct horsf"), Some(false));
        assert_eq!(opens(&locked, ""), Some(false));
        assert_eq!(opens(&file(&key), PASSPHRASE), None);
        assert_eq!(opens(putty("aes256-cbc").as_bytes(), PASSPHRASE), None);
    }

    #[test]
    fn opens_does_not_run_a_file_with_too_many_rounds() {
        let mut bytes = encrypted(&key(1)).to_bytes().unwrap().to_vec();
        // The file starts with the magic, the cipher name, the derivation name, the length of
        // the options and the salt. The rounds come next.
        let rounds = 15 + (4 + 10) + (4 + 6) + 4 + (4 + 16);
        bytes[rounds..rounds + 4].copy_from_slice(&(MAX_CHECK_ROUNDS + 1).to_be_bytes());
        let text = PrivateKey::from_bytes(&bytes)
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap();
        assert_eq!(opens(text.as_bytes(), PASSPHRASE), None);
    }

    #[test]
    fn labels_name_the_key() {
        let line = key(1).public_key().to_openssh().unwrap();
        assert_eq!(type_label(&line), "Ed25519");
        assert!(fingerprint(&line).starts_with("SHA256:"), "{line}");
        assert_eq!(type_label("not a key"), "");
        assert_eq!(fingerprint(""), "");
    }

    #[test]
    fn names_follow_the_file_and_the_title() {
        assert_eq!(title_of("id_ed25519"), "id_ed25519");
        assert_eq!(title_of("server.prod"), "server.prod");
        assert_eq!(title_of("Server.PPK"), "Server");
        assert_eq!(title_of(".pem"), ".pem");
        assert_eq!(file_name(" build: a/b ", None), "build_ a_b");
        assert_eq!(file_name("", Some(Format::OpenSsh)), "key");
        assert_eq!(file_name("server", Some(Format::Putty)), "server.ppk");
    }
}
