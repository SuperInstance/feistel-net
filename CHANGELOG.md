# Changelog

## 0.2.0

- This is a teaching toy and now says so. It must not protect anything.
- `BalancedFeistel` ignored the key given to it. It now keeps its round keys, and `encrypt_block` and `decrypt_block` take only the block.
- Removed `UnbalancedFeistel`: it was a second balanced 32/32 network.
- `SBox::nonlinearity` checked only the 8 single output bits; it now checks all 255 combinations.
- `Permutation::new` accepted tables that were not permutations.
- Bad input (empty key, 0 or too many rounds, bad tables, bits above the width) is now a `FeistelError` instead of a panic or a lost bit.
- Licence is MIT.
