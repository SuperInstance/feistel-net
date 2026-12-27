use feistel_net::{BalancedFeistel, FeistelError};

fn main() -> Result<(), FeistelError> {
    let key = [0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6];
    let cipher = BalancedFeistel::from_key(&key, 16)?;

    let plaintext: u64 = 0x0123456789abcdef;
    let ciphertext = cipher.encrypt_block(plaintext);
    assert_eq!(cipher.decrypt_block(ciphertext), plaintext);
    Ok(())
}
