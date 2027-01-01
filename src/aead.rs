//! ChaCha20-Poly1305 AEAD as specified by RFC 8439.
//!
//! Pure Rust, no third-party crypto, `unsafe` forbidden. The construction
//! is the RFC 8439 one: a 256-bit key, a 96-bit nonce, ChaCha20 block
//! counter 0 for the Poly1305 one-time key, and encryption starting at
//! counter 1. Tag comparison does not return early.
//!
//! This module is verified against the RFC 8439 test vectors. It is not a
//! formally audited constant-time library, and it is not a KMS.

/// AEAD open failure. The plaintext is not returned.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AeadError {
    /// The computed tag did not match the received tag.
    TagMismatch,
    /// The message is longer than ChaCha20's 32-bit block counter allows
    /// when encryption starts at counter 1.
    MessageTooLong,
}

impl core::fmt::Display for AeadError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AeadError::TagMismatch => f.write_str("AEAD tag mismatch"),
            AeadError::MessageTooLong => f.write_str("AEAD message too long"),
        }
    }
}

const CHACHA_CONST: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// Maximum plaintext bytes for one AEAD invocation with initial counter 1:
/// `(2^32 - 1) * 64`.
const MAX_AEAD_BYTES: u64 = ((u32::MAX as u64) - 1) * 64;

fn load_u32_le(bytes: &[u8]) -> u32 {
    u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

fn quarter_round(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(16);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(12);

    state[a] = state[a].wrapping_add(state[b]);
    state[d] ^= state[a];
    state[d] = state[d].rotate_left(8);

    state[c] = state[c].wrapping_add(state[d]);
    state[b] ^= state[c];
    state[b] = state[b].rotate_left(7);
}

fn chacha_init(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u32; 16] {
    let mut state = [0u32; 16];
    state[0] = CHACHA_CONST[0];
    state[1] = CHACHA_CONST[1];
    state[2] = CHACHA_CONST[2];
    state[3] = CHACHA_CONST[3];
    for i in 0..8 {
        state[4 + i] = load_u32_le(&key[i * 4..i * 4 + 4]);
    }
    state[12] = counter;
    state[13] = load_u32_le(&nonce[0..4]);
    state[14] = load_u32_le(&nonce[4..8]);
    state[15] = load_u32_le(&nonce[8..12]);
    state
}

fn chacha_permute(state: &mut [u32; 16]) {
    for _ in 0..10 {
        quarter_round(state, 0, 4, 8, 12);
        quarter_round(state, 1, 5, 9, 13);
        quarter_round(state, 2, 6, 10, 14);
        quarter_round(state, 3, 7, 11, 15);
        quarter_round(state, 0, 5, 10, 15);
        quarter_round(state, 1, 6, 11, 12);
        quarter_round(state, 2, 7, 8, 13);
        quarter_round(state, 3, 4, 9, 14);
    }
}

/// RFC 8439 ChaCha20 block function. Returns 64 serialized bytes.
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let initial = chacha_init(key, counter, nonce);
    let mut state = initial;
    chacha_permute(&mut state);
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = state[i].wrapping_add(initial[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// RFC 8439 ChaCha20 XOR. `counter` is the initial block counter.
pub fn chacha20_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut offset = 0usize;
    let mut block_counter = counter;
    while offset < input.len() {
        let stream = chacha20_block(key, block_counter, nonce);
        let take = core::cmp::min(64, input.len() - offset);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ stream[i];
        }
        offset += take;
        block_counter = block_counter.wrapping_add(1);
    }
    out
}

fn poly1305_mac(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    // Clamp r (RFC 8439 §2.5).
    let mut r_bytes = [0u8; 16];
    r_bytes.copy_from_slice(&key[..16]);
    r_bytes[3] &= 15;
    r_bytes[7] &= 15;
    r_bytes[11] &= 15;
    r_bytes[15] &= 15;
    r_bytes[4] &= 252;
    r_bytes[8] &= 252;
    r_bytes[12] &= 252;

    let t0 = load_u32_le(&r_bytes[0..4]);
    let t1 = load_u32_le(&r_bytes[4..8]);
    let t2 = load_u32_le(&r_bytes[8..12]);
    let t3 = load_u32_le(&r_bytes[12..16]);

    let r0 = t0 & 0x03ff_ffff;
    let r1 = ((t0 >> 26) | (t1 << 6)) & 0x03ff_ffff;
    let r2 = ((t1 >> 20) | (t2 << 12)) & 0x03ff_ffff;
    let r3 = ((t2 >> 14) | (t3 << 18)) & 0x03ff_ffff;
    let r4 = (t3 >> 8) & 0x03ff_ffff;

    let s1 = r1.wrapping_mul(5);
    let s2 = r2.wrapping_mul(5);
    let s3 = r3.wrapping_mul(5);
    let s4 = r4.wrapping_mul(5);

    let mut h0: u32 = 0;
    let mut h1: u32 = 0;
    let mut h2: u32 = 0;
    let mut h3: u32 = 0;
    let mut h4: u32 = 0;

    let mut offset = 0usize;
    while offset < msg.len() {
        let mut block = [0u8; 16];
        let take = core::cmp::min(16, msg.len() - offset);
        block[..take].copy_from_slice(&msg[offset..offset + take]);
        let hibit = if take == 16 {
            1u32 << 24
        } else {
            block[take] = 1;
            0
        };

        let b0 = load_u32_le(&block[0..4]);
        let b1 = load_u32_le(&block[4..8]);
        let b2 = load_u32_le(&block[8..12]);
        let b3 = load_u32_le(&block[12..16]);

        h0 = h0.wrapping_add(b0 & 0x03ff_ffff);
        h1 = h1.wrapping_add(((b0 >> 26) | (b1 << 6)) & 0x03ff_ffff);
        h2 = h2.wrapping_add(((b1 >> 20) | (b2 << 12)) & 0x03ff_ffff);
        h3 = h3.wrapping_add(((b2 >> 14) | (b3 << 18)) & 0x03ff_ffff);
        h4 = h4.wrapping_add(((b3 >> 8) | hibit) & 0x03ff_ffff);

        let d0 = (h0 as u64) * (r0 as u64)
            + (h1 as u64) * (s4 as u64)
            + (h2 as u64) * (s3 as u64)
            + (h3 as u64) * (s2 as u64)
            + (h4 as u64) * (s1 as u64);
        let mut d1 = (h0 as u64) * (r1 as u64)
            + (h1 as u64) * (r0 as u64)
            + (h2 as u64) * (s4 as u64)
            + (h3 as u64) * (s3 as u64)
            + (h4 as u64) * (s2 as u64);
        let mut d2 = (h0 as u64) * (r2 as u64)
            + (h1 as u64) * (r1 as u64)
            + (h2 as u64) * (r0 as u64)
            + (h3 as u64) * (s4 as u64)
            + (h4 as u64) * (s3 as u64);
        let mut d3 = (h0 as u64) * (r3 as u64)
            + (h1 as u64) * (r2 as u64)
            + (h2 as u64) * (r1 as u64)
            + (h3 as u64) * (r0 as u64)
            + (h4 as u64) * (s4 as u64);
        let mut d4 = (h0 as u64) * (r4 as u64)
            + (h1 as u64) * (r3 as u64)
            + (h2 as u64) * (r2 as u64)
            + (h3 as u64) * (r1 as u64)
            + (h4 as u64) * (r0 as u64);

        let mut c = d0 >> 26;
        h0 = (d0 as u32) & 0x03ff_ffff;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 as u32) & 0x03ff_ffff;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 as u32) & 0x03ff_ffff;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 as u32) & 0x03ff_ffff;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 as u32) & 0x03ff_ffff;
        h0 = h0.wrapping_add((c as u32).wrapping_mul(5));
        c = (h0 >> 26) as u64;
        h0 &= 0x03ff_ffff;
        h1 = h1.wrapping_add(c as u32);

        offset += take;
    }

    // Fully carry h.
    let mut c = h1 >> 26;
    h1 &= 0x03ff_ffff;
    h2 = h2.wrapping_add(c);
    c = h2 >> 26;
    h2 &= 0x03ff_ffff;
    h3 = h3.wrapping_add(c);
    c = h3 >> 26;
    h3 &= 0x03ff_ffff;
    h4 = h4.wrapping_add(c);
    c = h4 >> 26;
    h4 &= 0x03ff_ffff;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    c = h0 >> 26;
    h0 &= 0x03ff_ffff;
    h1 = h1.wrapping_add(c);

    // h + -p. Select h if h < p, otherwise h - p.
    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 26;
    g0 &= 0x03ff_ffff;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 26;
    g1 &= 0x03ff_ffff;
    let mut g2 = h2.wrapping_add(c);
    c = g2 >> 26;
    g2 &= 0x03ff_ffff;
    let mut g3 = h3.wrapping_add(c);
    c = g3 >> 26;
    g3 &= 0x03ff_ffff;
    let mut g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);

    let mask = (g4 >> 31).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    g4 &= mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4;

    let mut f0 = (h0 | (h1 << 26)) as u64;
    let mut f1 = ((h1 >> 6) | (h2 << 20)) as u64;
    let mut f2 = ((h2 >> 12) | (h3 << 14)) as u64;
    let mut f3 = ((h3 >> 18) | (h4 << 8)) as u64;

    let s0 = load_u32_le(&key[16..20]) as u64;
    let s1k = load_u32_le(&key[20..24]) as u64;
    let s2k = load_u32_le(&key[24..28]) as u64;
    let s3k = load_u32_le(&key[28..32]) as u64;

    f0 += s0;
    f1 += s1k + (f0 >> 32);
    f2 += s2k + (f1 >> 32);
    f3 += s3k + (f2 >> 32);

    let mut tag = [0u8; 16];
    tag[0..4].copy_from_slice(&(f0 as u32).to_le_bytes());
    tag[4..8].copy_from_slice(&(f1 as u32).to_le_bytes());
    tag[8..12].copy_from_slice(&(f2 as u32).to_le_bytes());
    tag[12..16].copy_from_slice(&(f3 as u32).to_le_bytes());
    tag
}

/// RFC 8439 §2.6: Poly1305 one-time key from ChaCha20 block counter 0.
pub fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    let mut otk = [0u8; 32];
    otk.copy_from_slice(&block[..32]);
    otk
}

/// RFC 8439 Poly1305 tag. Exposed for the RFC fixtures.
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    poly1305_mac(key, msg)
}

fn pad16_len(n: usize) -> usize {
    let rem = n % 16;
    if rem == 0 {
        0
    } else {
        16 - rem
    }
}

fn aead_mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let mut mac = Vec::with_capacity(
        aad.len() + pad16_len(aad.len()) + ciphertext.len() + pad16_len(ciphertext.len()) + 16,
    );
    mac.extend_from_slice(aad);
    mac.resize(mac.len() + pad16_len(aad.len()), 0);
    mac.extend_from_slice(ciphertext);
    mac.resize(mac.len() + pad16_len(ciphertext.len()), 0);
    mac.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    mac.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    mac
}

fn tags_equal(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn check_len(n: usize) -> Result<(), AeadError> {
    if (n as u64) > MAX_AEAD_BYTES {
        Err(AeadError::MessageTooLong)
    } else {
        Ok(())
    }
}

/// Seal `plaintext` under RFC 8439 ChaCha20-Poly1305.
/// Returns `(ciphertext, tag)`.
pub fn seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), AeadError> {
    check_len(plaintext.len())?;
    let otk = poly1305_key_gen(key, nonce);
    let ciphertext = chacha20_xor(key, 1, nonce, plaintext);
    let tag = poly1305_mac(&otk, &aead_mac_data(aad, &ciphertext));
    Ok((ciphertext, tag))
}

/// Open an RFC 8439 ChaCha20-Poly1305 ciphertext. On tag mismatch the
/// plaintext is not returned.
pub fn open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, AeadError> {
    check_len(ciphertext.len())?;
    let otk = poly1305_key_gen(key, nonce);
    let expect = poly1305_mac(&otk, &aead_mac_data(aad, ciphertext));
    if !tags_equal(&expect, tag) {
        return Err(AeadError::TagMismatch);
    }
    Ok(chacha20_xor(key, 1, nonce, ciphertext))
}

/// Apply one RFC 8439 quarter round. Exposed for the §2.1.1 fixture.
pub fn quarter_round_words(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let mut state = [0u32; 16];
    state[0] = a;
    state[1] = b;
    state[2] = c;
    state[3] = d;
    quarter_round(&mut state, 0, 1, 2, 3);
    (state[0], state[1], state[2], state[3])
}

/// Apply `QUARTERROUND(x, y, z, w)` to a 16-word state. Exposed for §2.2.1.
pub fn quarter_round_state(state: &mut [u32; 16], x: usize, y: usize, z: usize, w: usize) {
    quarter_round(state, x, y, z, w);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quarter_round_rfc_2_1_1() {
        let (a, b, c, d) = quarter_round_words(0x1111_1111, 0x0102_0304, 0x9b8d_6f43, 0x0123_4567);
        assert_eq!(a, 0xea2a_92f4);
        assert_eq!(b, 0xcb1c_f8ce);
        assert_eq!(c, 0x4581_472e);
        assert_eq!(d, 0x5881_c4bb);
    }

    #[test]
    fn seal_open_roundtrip_and_reject_flip() {
        let key = [7u8; 32];
        let nonce = [9u8; 12];
        let aad = b"forget-cert";
        let pt = b"authenticated payload";
        let (ct, tag) = seal(&key, &nonce, aad, pt).unwrap();
        assert_ne!(ct, pt);
        assert_eq!(open(&key, &nonce, aad, &ct, &tag).unwrap(), pt);

        let mut bad = ct.clone();
        bad[0] ^= 0x01;
        assert_eq!(
            open(&key, &nonce, aad, &bad, &tag),
            Err(AeadError::TagMismatch)
        );
        assert_eq!(
            open(&key, &nonce, b"other-aad", &ct, &tag),
            Err(AeadError::TagMismatch)
        );
    }
}
