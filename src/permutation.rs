//! Bit-level permutation networks.

use crate::error::FeistelError;

/// A permutation that maps bit positions to other bit positions.
#[derive(Clone)]
pub struct Permutation {
    /// Maps source bit position to destination bit position.
    table: Vec<usize>,
    /// Inverse permutation.
    inverse: Vec<usize>,
}

impl Permutation {
    /// Create a permutation from a mapping table of at most 64 entries.
    /// table[i] = j means bit position i maps to position j.
    pub fn new(table: Vec<usize>) -> Result<Self, FeistelError> {
        let n = table.len();
        if n > 64 {
            return Err(FeistelError::TooWide);
        }
        let mut inverse = vec![usize::MAX; n];
        for (i, &j) in table.iter().enumerate() {
            if j >= n || inverse[j] != usize::MAX {
                return Err(FeistelError::NotAPermutation);
            }
            inverse[j] = i;
        }
        Ok(Self { table, inverse })
    }

    /// Number of bits the permutation acts on.
    pub fn width(&self) -> usize {
        self.table.len()
    }

    /// Apply the permutation. Fails if `input` has bits above the width.
    pub fn permute(&self, input: u64) -> Result<u64, FeistelError> {
        Self::apply(&self.table, input)
    }

    /// Apply the inverse permutation. Fails if `input` has bits above the width.
    pub fn inverse_permute(&self, input: u64) -> Result<u64, FeistelError> {
        Self::apply(&self.inverse, input)
    }

    fn apply(table: &[usize], input: u64) -> Result<u64, FeistelError> {
        if table.len() < 64 && input >> table.len() != 0 {
            return Err(FeistelError::TooWide);
        }
        Ok(table
            .iter()
            .enumerate()
            .fold(0, |out, (i, &j)| out | (((input >> i) & 1) << j)))
    }

    /// Create a simple P-box that reverses bit order.
    pub fn reverse(width: usize) -> Result<Self, FeistelError> {
        if width > 64 {
            return Err(FeistelError::TooWide);
        }
        Self::new((0..width).rev().collect())
    }

    /// Create a rotation permutation.
    pub fn rotate_left(width: usize, shift: usize) -> Result<Self, FeistelError> {
        if width > 64 {
            return Err(FeistelError::TooWide);
        }
        Self::new((0..width).map(|i| (i + shift % width) % width).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_permute_roundtrip() {
        let perm = Permutation::reverse(8).unwrap();
        let val: u64 = 0b10110011;
        let p = perm.permute(val).unwrap();
        let inv = perm.inverse_permute(p).unwrap();
        assert_eq!(inv, val);
    }

    #[test]
    fn test_reverse_permutation() {
        let perm = Permutation::reverse(8).unwrap();
        // 0b10110011 reversed is 0b11001101
        assert_eq!(perm.permute(0b10110011).unwrap(), 0b11001101);
    }

    #[test]
    fn test_rotate_permutation() {
        let perm = Permutation::rotate_left(4, 1).unwrap();
        // 0b1010 rotated left by 1 in 4-bit = 0b0101
        assert_eq!(perm.permute(0b1010).unwrap(), 0b0101);
    }
}
