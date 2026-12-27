//! Balanced Feistel network on 64-bit blocks.
//!
//! A teaching toy. It is not a vetted cipher and must not protect anything.

use crate::error::FeistelError;
use crate::key_schedule::KeySchedule;
use crate::round::{RoundFunction, SimpleRound};

/// Balanced Feistel network operating on 64-bit blocks (teaching toy).
pub struct BalancedFeistel {
    round_fn: SimpleRound,
    round_keys: Vec<u64>,
}

impl BalancedFeistel {
    /// Use the first `num_rounds` keys of the schedule.
    pub fn new(schedule: KeySchedule, num_rounds: usize) -> Result<Self, FeistelError> {
        if num_rounds == 0 || num_rounds > schedule.num_rounds() {
            return Err(FeistelError::BadRounds(num_rounds));
        }
        Ok(Self {
            round_fn: SimpleRound::aes(),
            round_keys: schedule.all_keys()[..num_rounds].to_vec(),
        })
    }

    /// Create with a raw key and number of rounds.
    pub fn from_key(key: &[u8], num_rounds: usize) -> Result<Self, FeistelError> {
        Self::new(KeySchedule::new(key, num_rounds)?, num_rounds)
    }

    /// Encrypt a 64-bit block.
    pub fn encrypt_block(&self, block: u64) -> u64 {
        self.run(block, self.round_keys.iter())
    }

    /// Decrypt a 64-bit block.
    pub fn decrypt_block(&self, block: u64) -> u64 {
        self.run(block, self.round_keys.iter().rev())
    }

    fn run<'a>(&self, block: u64, keys: impl Iterator<Item = &'a u64>) -> u64 {
        let mut left = (block >> 32) as u32;
        let mut right = block as u32;
        for &rk in keys {
            (left, right) = (right, left ^ self.round_fn.round(right, rk));
        }
        // Final swap, so that decryption is the same walk with the keys reversed.
        ((right as u64) << 32) | (left as u64)
    }

    /// Get the number of rounds.
    pub fn num_rounds(&self) -> usize {
        self.round_keys.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_balanced_roundtrip() {
        let cipher = BalancedFeistel::from_key(b"test-key-12345", 16).unwrap();
        let plaintext: u64 = 0x0123456789abcdef;
        let ct = cipher.encrypt_block(plaintext);
        assert_eq!(cipher.decrypt_block(ct), plaintext);
    }

    #[test]
    fn test_balanced_different_inputs_differ() {
        let cipher = BalancedFeistel::from_key(b"key", 16).unwrap();
        assert_ne!(cipher.encrypt_block(0), cipher.encrypt_block(1));
    }

    #[test]
    fn test_balanced_different_keys_differ() {
        let c1 = BalancedFeistel::from_key(b"key1", 16).unwrap();
        let c2 = BalancedFeistel::from_key(b"key2", 16).unwrap();
        let pt = 0xdeadbeefcafe1234;
        assert_ne!(c1.encrypt_block(pt), c2.encrypt_block(pt));
    }

    #[test]
    fn test_balanced_avalanche() {
        let cipher = BalancedFeistel::from_key(b"avalanche-key", 16).unwrap();
        let base = cipher.encrypt_block(0x1234567890abcdef);
        let mut total_flips = 0u32;
        for bit in 0..64 {
            let ct = cipher.encrypt_block(0x1234567890abcdef ^ (1u64 << bit));
            total_flips += (base ^ ct).count_ones();
        }
        let avg = total_flips as f64 / 64.0;
        // Should be near 32 (half of 64 bits)
        assert!(avg > 16.0, "Block avalanche too weak: avg={avg}");
    }
}
