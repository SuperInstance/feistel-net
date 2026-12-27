//! A teaching toy for studying Feistel networks. It must not protect anything.
//!
//! A balanced Feistel network, a key schedule, S-box analysis, bit
//! permutations and a round function.
//!
//! # Example
//!
//! ```
//! use feistel_net::{BalancedFeistel, FeistelError};
//!
//! fn main() -> Result<(), FeistelError> {
//!     let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6];
//!     let cipher = BalancedFeistel::from_key(&key, 16)?;
//!
//!     let plaintext: u64 = 0x0123456789abcdef;
//!     let ciphertext = cipher.encrypt_block(plaintext);
//!     assert_eq!(cipher.decrypt_block(ciphertext), plaintext);
//!     Ok(())
//! }
//! ```
//!

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct ReadmeDoctests;

pub mod error;

pub mod feistel;
pub mod key_schedule;
pub mod permutation;
pub mod round;
pub mod sbox;

pub use error::FeistelError;
pub use feistel::BalancedFeistel;
pub use key_schedule::KeySchedule;
pub use sbox::SBox;
