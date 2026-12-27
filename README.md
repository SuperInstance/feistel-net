# feistel-net

A teaching toy for studying Feistel networks in pure Rust. It must not protect anything.

The cipher here is not a published one. It has a 64-bit internal key, matches no test vectors and has had no cryptanalysis. Use a reviewed library for real data.

## Features

- **Balanced Feistel Network** — Classic equal-half construction on 64-bit blocks
- **Key Schedule** — Derivation of round keys from a master key
- **S-box Design** — Substitution boxes (including the AES one) with nonlinearity analysis
- **Permutation Networks** — Bit-level permutation primitives, up to 64 bits
- **Round Function** — An S-box, rotate and key-mix round, with an avalanche score

## Install

```sh
cargo add feistel-net
```

## Usage

```rust
use feistel_net::{BalancedFeistel, FeistelError};

fn main() -> Result<(), FeistelError> {
    let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6];
    let cipher = BalancedFeistel::from_key(&key, 16)?;

    let plaintext: u64 = 0x0123456789abcdef;
    let ciphertext = cipher.encrypt_block(plaintext);
    assert_eq!(cipher.decrypt_block(ciphertext), plaintext);
    Ok(())
}
```

## Version history

See [CHANGELOG.md](CHANGELOG.md). Current release: see crates.io.

## License

MIT
