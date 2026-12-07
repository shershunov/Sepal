use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

pub(crate) const KEY_LEN: usize = 32;
pub(crate) const NONCE_LEN: usize = 24;
pub(crate) const TAG_LEN: usize = 16;
pub(crate) const SALT_LEN: usize = 32;
/// The length of the key commitment in a key slot of kind 2. It fills the place of the nonce.
pub(crate) const COMMITMENT_LEN: usize = NONCE_LEN;

/// A key on the heap. A move of a value with a key copies only the address. Thus the stack gets no
/// copy of the key.
pub(crate) type Key = Box<Zeroizing<[u8; KEY_LEN]>>;

pub(crate) fn empty_key() -> Key {
    Box::new(Zeroizing::new([0; KEY_LEN]))
}

/// The Argon2id cost of a key slot. `iterations` is the number of passes, and `parallelism` is the
/// number of lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl KdfParams {
    /// The cost for a new vault: 256 MiB, 8 passes and 4 lanes. The key derivation takes about
    /// 0.3 s on a desktop processor with 6 cores. The passes give that time, so the memory can stay
    /// at 256 MiB.
    pub const DEFAULT: Self = Self {
        memory_kib: 256 * 1024,
        iterations: 8,
        parallelism: 4,
    };

    /// A higher cost: 512 MiB, 8 passes and 4 lanes. The key derivation takes about two times
    /// longer than with the default cost.
    pub const STRONG: Self = Self {
        memory_kib: 512 * 1024,
        iterations: 8,
        parallelism: 4,
    };

    /// The upper limits of a key slot: 4 GiB of memory, 64 passes and 16 lanes. They protect the
    /// reader from a damaged or hostile header.
    const MAX_MEMORY_KIB: u32 = 4 * 1024 * 1024;
    const MAX_ITERATIONS: u32 = 64;
    const MAX_PARALLELISM: u32 = 16;

    #[cfg(test)]
    pub(crate) const TEST: Self = Self {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
    };

    pub(crate) const fn is_supported(&self) -> bool {
        self.memory_kib <= Self::MAX_MEMORY_KIB
            && self.iterations >= 1
            && self.iterations <= Self::MAX_ITERATIONS
            && self.parallelism >= 1
            && self.parallelism <= Self::MAX_PARALLELISM
    }
}

#[derive(Clone, Debug, thiserror::Error, PartialEq, Eq)]
pub(crate) enum CryptoError {
    #[error("the key derivation parameters are not supported")]
    UnsupportedKdf,
    #[error("the key derivation failed")]
    Kdf,
    #[error("the random number generator of the system failed")]
    Random,
    #[error("the data is damaged, or the key is wrong")]
    Authentication,
}

fn argon2(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
    out: &mut [u8],
) -> Result<(), CryptoError> {
    if !kdf.is_supported() {
        return Err(CryptoError::UnsupportedKdf);
    }
    let params = Params::new(
        kdf.memory_kib,
        kdf.iterations,
        kdf.parallelism,
        Some(out.len()),
    )
    .map_err(|_| CryptoError::UnsupportedKdf)?;
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, out)
        .map_err(|_| CryptoError::Kdf)
}

/// Derives the key of a key slot of kind 1.
pub(crate) fn derive_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<Key, CryptoError> {
    let mut key = empty_key();
    argon2(password, salt, kdf, &mut key[..])?;
    Ok(key)
}

/// Derives the key and the key commitment of a key slot of kind 2. Two passwords give the same
/// commitment with a probability of 2^-192.
pub(crate) fn derive_committed_key(
    password: &[u8],
    salt: &[u8; SALT_LEN],
    kdf: KdfParams,
) -> Result<(Key, [u8; COMMITMENT_LEN]), CryptoError> {
    let mut output = Box::new(Zeroizing::new([0; KEY_LEN + COMMITMENT_LEN]));
    argon2(password, salt, kdf, &mut output[..])?;
    let (key_part, commitment_part) = output.split_at_checked(KEY_LEN).ok_or(CryptoError::Kdf)?;
    let mut key = empty_key();
    key.copy_from_slice(key_part);
    let commitment = commitment_part.try_into().map_err(|_| CryptoError::Kdf)?;
    Ok((key, commitment))
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], CryptoError> {
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes).map_err(|_| CryptoError::Random)?;
    Ok(bytes)
}

pub(crate) fn random_key() -> Result<Key, CryptoError> {
    let mut key = empty_key();
    getrandom::fill(&mut key[..]).map_err(|_| CryptoError::Random)?;
    Ok(key)
}

fn cipher(key: &Key) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(<&chacha20poly1305::Key>::from(&***key))
}

/// Encrypts with a random nonce. The result is the nonce and the ciphertext with its tag.
pub(crate) fn seal(
    key: &Key,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<([u8; NONCE_LEN], Vec<u8>), CryptoError> {
    let nonce = random::<NONCE_LEN>()?;
    let ciphertext = cipher(key)
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)?;
    Ok((nonce, ciphertext))
}

/// Encrypts with the nonce zero. Use it only with a key that encrypts one message. A key slot has
/// such a key, because each slot gets a new random salt.
pub(crate) fn seal_once(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    cipher(key)
        .encrypt(
            &XNonce::from([0; NONCE_LEN]),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CryptoError::Authentication)
}

pub(crate) fn open(
    key: &Key,
    nonce: &[u8; NONCE_LEN],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    cipher(key)
        .decrypt(
            &XNonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Authentication)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_reverses_seal() {
        let key = random_key().unwrap();
        let (nonce, ciphertext) = seal(&key, b"aad", b"secret").unwrap();
        assert_eq!(ciphertext.len(), 6 + TAG_LEN);
        assert_eq!(
            open(&key, &nonce, b"aad", &ciphertext).unwrap().as_slice(),
            b"secret"
        );
    }

    #[test]
    fn open_fails_with_other_associated_data() {
        let key = random_key().unwrap();
        let (nonce, ciphertext) = seal(&key, b"aad", b"secret").unwrap();
        assert_eq!(
            open(&key, &nonce, b"other", &ciphertext),
            Err(CryptoError::Authentication)
        );
    }

    #[test]
    fn open_fails_after_one_flipped_bit() {
        let key = random_key().unwrap();
        let (nonce, mut ciphertext) = seal(&key, b"", b"secret").unwrap();
        *ciphertext.get_mut(2).unwrap() ^= 1;
        assert_eq!(
            open(&key, &nonce, b"", &ciphertext),
            Err(CryptoError::Authentication)
        );
    }

    #[test]
    fn derive_key_depends_only_on_the_password_and_the_salt() {
        let kdf = KdfParams {
            memory_kib: 32,
            iterations: 3,
            parallelism: 4,
        };
        let salt = [2; SALT_LEN];
        let first = derive_key(&[1; 32], &salt, kdf).unwrap();
        let second = derive_key(&[1; 32], &salt, kdf).unwrap();
        assert_eq!(*first, *second);
        assert_ne!(*first, *derive_key(&[3; 32], &salt, kdf).unwrap());
    }

    #[test]
    fn derive_key_rejects_a_hostile_cost() {
        let kdf = KdfParams {
            memory_kib: u32::MAX,
            iterations: 1,
            parallelism: 1,
        };
        assert_eq!(
            derive_key(b"pw", &[0; SALT_LEN], kdf).err(),
            Some(CryptoError::UnsupportedKdf)
        );
    }
}
