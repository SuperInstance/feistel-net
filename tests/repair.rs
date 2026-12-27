use feistel_net::{permutation::Permutation, sbox::aes_sbox, sbox::SBox, BalancedFeistel};

#[test]
fn the_key_matters() {
    let a = BalancedFeistel::from_key(b"a", 16).unwrap();
    let b = BalancedFeistel::from_key(b"b", 16).unwrap();
    let p = 0x1122334455667788;
    assert_ne!(a.encrypt_block(p), b.encrypt_block(p));
    assert_ne!(a.encrypt_block(p), 0x5566778811223344);
}

#[test]
fn bad_input_is_an_error() {
    assert!(BalancedFeistel::from_key(b"", 16).is_err());
    assert!(BalancedFeistel::from_key(b"k", 0).is_err());
    assert!(BalancedFeistel::from_key(b"k", usize::MAX).is_err());
    assert!(Permutation::new(vec![0, 0]).is_err());
    assert!(Permutation::reverse(65).is_err());
    assert!(Permutation::reverse(8).unwrap().permute(0x100).is_err());
    assert!(Permutation::rotate_left(0, 3).is_ok());
}

#[test]
fn nonlinearity_covers_output_combinations() {
    // out0 ^ out1 equals input bit 0, while each single output bit is not affine.
    let aes = aes_sbox();
    let seven: Vec<u8> = (0..=255u8)
        .map(|x| aes.substitute(x))
        .filter(|&y| y < 128)
        .collect();
    let t: [u8; 256] = std::array::from_fn(|x| {
        let p = seven[x >> 1];
        (p & !1) << 1 | ((p ^ x as u8) & 1) << 1 | (p & 1)
    });
    assert_eq!(SBox::new(t).unwrap().nonlinearity(), 0);
}

/// Slow definition: distance to the nearest affine function, over every mask.
fn slow_nonlinearity(t: &[u8; 256]) -> u32 {
    let mut best = 256u32;
    for mask in 1..=255u8 {
        for a in 0..=255u8 {
            let differ = (0..=255u8)
                .filter(|&x| ((t[x as usize] & mask).count_ones() + (x & a).count_ones()) % 2 == 1)
                .count() as u32;
            best = best.min(differ).min(256 - differ);
        }
    }
    best
}

#[test]
fn nonlinearity_matches_slow_definition() {
    for s in [SBox::from_seed(7), aes_sbox()] {
        assert_eq!(s.nonlinearity(), slow_nonlinearity(s.table()));
    }
    // Published value for the AES S-box (Nyberg 1993): 112.
    assert_eq!(aes_sbox().nonlinearity(), 112);
}

#[test]
fn aes_table_matches_the_fips_197_definition() {
    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut r = 0;
        while b > 0 {
            if b & 1 == 1 {
                r ^= a;
            }
            a = (a << 1) ^ if a & 0x80 != 0 { 0x1b } else { 0 };
            b >>= 1;
        }
        r
    }
    for x in 0..=255u8 {
        let inv = (1..=255u8).find(|&y| mul(x, y) == 1).unwrap_or(0);
        let want = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
        assert_eq!(aes_sbox().substitute(x), want);
    }
}
