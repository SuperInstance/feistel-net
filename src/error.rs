//! Errors returned instead of panics or silent truncation.

/// Why a value could not be built or used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeistelError {
    /// The key is empty.
    EmptyKey,
    /// The round count is 0, above [`MAX_ROUNDS`](crate::key_schedule::MAX_ROUNDS),
    /// or larger than the key schedule holds.
    BadRounds(usize),
    /// The table is not a permutation, or is longer than allowed.
    NotAPermutation,
    /// The input or width does not fit the permutation.
    TooWide,
}

impl std::fmt::Display for FeistelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyKey => write!(f, "the key is empty"),
            Self::BadRounds(n) => write!(f, "unusable round count: {n}"),
            Self::NotAPermutation => write!(f, "the table is not a permutation"),
            Self::TooWide => write!(f, "the value or width does not fit"),
        }
    }
}

impl std::error::Error for FeistelError {}
