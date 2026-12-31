//! The vault of Sepal: the file format, the encryption and the recovery of damaged files.
//!
//! A vault file has two header copies and a body with Reed-Solomon parity. Each item is a
//! separate encrypted frame. If the parity cannot restore a damaged part, the reader keeps the
//! items outside that part and reports the loss.

// The reader reads damaged files. An index or a cast that can fail must be an error.
#![deny(clippy::indexing_slicing, clippy::cast_possible_truncation)]

mod codec;
mod crypto;
mod frame;
pub mod generator;
mod header;
mod item;
pub mod otp;
pub mod store;
pub mod strength;
mod stripe;
mod vault;

#[cfg(test)]
mod damage_tests;

pub use crypto::KdfParams;
pub use item::{ApiKey, BankCard, CustomField, Item, ItemId, ItemKind};
pub use vault::{
    DamageReport, OpenError, Opened, PasswordCheck, PasswordKeys, RekeyError, RekeyJob, RekeyKeys,
    Vault, VaultError,
};
