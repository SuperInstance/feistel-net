//! A teaching toy for studying Feistel networks. It must not protect anything.
//!
//! A balanced Feistel network, a key schedule, S-box analysis, bit
//! permutations and a round function.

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
