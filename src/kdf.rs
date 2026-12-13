// Author: Lechnio (https://github.com/Lechnio)
//! Key derivation built directly on the SHA-1 / SHA-256 compression functions.
//!
//! The `sha1`/`sha2` crates pick SHA-NI at runtime via CPUID, so calling their
//! `compress` keeps the hardware acceleration while skipping the per-call
//! buffering and padding work that the generic `Hmac`/`pbkdf2` types repeat on
//! every one of the thousands of PBKDF2 iterations.

use sha2::digest::generic_array::GenericArray;

const BLOCK: usize = 64;

/// A Merkle-Damgard hash with big-endian 32-bit words and 64-byte blocks
/// (SHA-1 when `N = 5`, SHA-256 when `N = 8`).
pub struct Sha<const N: usize> {
    iv: [u32; N],
    compress: fn(&mut [u32; N], &[u8; BLOCK]),
}

fn sha1_compress(state: &mut [u32; 5], block: &[u8; BLOCK]) {
    sha1::compress(state, std::slice::from_ref(GenericArray::from_slice(block)));
}

fn sha256_compress(state: &mut [u32; 8], block: &[u8; BLOCK]) {
    sha2::compress256(state, std::slice::from_ref(GenericArray::from_slice(block)));
}

pub const SHA1: Sha<5> = Sha { iv: [0x6745_2301, 0xEFCD_AB89, 0x98BA_DCFE, 0x1032_5476, 0xC3D2_E1F0], compress: sha1_compress };

pub const SHA256: Sha<8> = Sha {
    iv: [0x6a09_e667, 0xbb67_ae85, 0x3c6e_f372, 0xa54f_f53a, 0x510e_527f, 0x9b05_688c, 0x1f83_d9ab, 0x5be0_cd19],
    compress: sha256_compress,
};

fn put_words<const N: usize>(dst: &mut [u8], words: &[u32; N]) {
    for (chunk, w) in dst.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        chunk.copy_from_slice(&w.to_be_bytes());
    }
}

pub fn words_to_bytes<const N: usize>(words: &[u32; N]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

impl<const N: usize> Sha<N> {
    /// Hashes `tail` on top of `state`, which has already absorbed
    /// `total_len - tail.len()` bytes (a whole number of blocks), and pads.
    pub fn finish(&self, mut state: [u32; N], tail: &[u8], total_len: u64) -> [u32; N] {
        let (blocks, rest) = tail.as_chunks::<BLOCK>();
        for b in blocks {
            (self.compress)(&mut state, b);
        }
        let mut last = [0u8; 2 * BLOCK];
        last[..rest.len()].copy_from_slice(rest);
        last[rest.len()] = 0x80;
        let padded = if rest.len() < BLOCK - 8 { BLOCK } else { 2 * BLOCK };
        last[padded - 8..padded].copy_from_slice(&(total_len * 8).to_be_bytes());
        for b in last[..padded].as_chunks::<BLOCK>().0 {
            (self.compress)(&mut state, b);
        }
        state
    }

    pub fn digest(&self, data: &[u8]) -> [u32; N] {
        self.finish(self.iv, data, data.len() as u64)
    }

    pub fn absorb(&self, state: &mut [u32; N], block: &[u8; BLOCK]) {
        (self.compress)(state, block);
    }

    pub fn initial(&self) -> [u32; N] {
        self.iv
    }

    /// HMAC inner and outer states after absorbing `key ^ ipad` and `key ^ opad`.
    fn hmac_pads(&self, key: &[u8]) -> ([u32; N], [u32; N]) {
        let mut k0 = [0u8; BLOCK];
        if key.len() > BLOCK {
            put_words(&mut k0, &self.digest(key));
        } else {
            k0[..key.len()].copy_from_slice(key);
        }
        let pad = |byte: u8| {
            let mut block = k0;
            block.iter_mut().for_each(|b| *b ^= byte);
            let mut state = self.iv;
            (self.compress)(&mut state, &block);
            state
        };
        (pad(0x36), pad(0x5c))
    }

    /// One `block_index` (1-based) output block of PBKDF2-HMAC, as hash words.
    pub fn pbkdf2_block(&self, password: &[u8], salt: &[u8], iterations: u32, block_index: u32) -> [u32; N] {
        let (inner, outer) = self.hmac_pads(password);
        let digest_len = 4 * N;
        let hmac_len = (BLOCK + digest_len) as u64;

        let mut msg = salt.to_vec();
        msg.extend_from_slice(&block_index.to_be_bytes());
        let first_inner = self.finish(inner, &msg, (BLOCK + msg.len()) as u64);
        let mut digest_bytes = [0u8; 32];
        put_words(&mut digest_bytes[..digest_len], &first_inner);
        let mut u = self.finish(outer, &digest_bytes[..digest_len], hmac_len);

        // Every later HMAC input is one previous digest, so the padded block is fixed
        // apart from its first `digest_len` bytes.
        let mut block = [0u8; BLOCK];
        block[digest_len] = 0x80;
        block[BLOCK - 8..].copy_from_slice(&(hmac_len * 8).to_be_bytes());

        let mut t = u;
        for _ in 1..iterations {
            put_words(&mut block[..digest_len], &u);
            let mut s = inner;
            (self.compress)(&mut s, &block);
            put_words(&mut block[..digest_len], &s);
            u = outer;
            (self.compress)(&mut u, &block);
            for (acc, x) in t.iter_mut().zip(&u) {
                *acc ^= x;
            }
        }
        t
    }
}

/// RAR 3.x/4.x key and IV: SHA-1 over 2^18 repetitions of
/// `password (UTF-16LE) || salt || 24-bit counter`; every 2^14-th
/// intermediate digest contributes one IV byte.
pub fn rar3_kdf(password: &[u8], salt: &[u8; 8]) -> ([u8; 16], [u8; 16]) {
    const ROUNDS: u32 = 0x40000;
    const IV_EVERY: u32 = 0x4000;
    // 64 chunks of any length always fill a whole number of blocks, so the
    // hash can run on raw blocks with no buffering in between.
    const CHUNKS_PER_PASS: u32 = 64;

    let mut chunk = utf16le(password);
    chunk.extend_from_slice(salt);
    chunk.extend_from_slice(&[0, 0, 0]);
    let chunk_len = chunk.len();
    let mut pass = chunk.repeat(CHUNKS_PER_PASS as usize);

    let mut state = SHA1.initial();
    let mut iv = [0u8; 16];
    for first in (0..ROUNDS).step_by(CHUNKS_PER_PASS as usize) {
        for (j, c) in pass.chunks_exact_mut(chunk_len).enumerate() {
            let counter = first + j as u32;
            c[chunk_len - 3..].copy_from_slice(&counter.to_le_bytes()[..3]);
        }
        if first % IV_EVERY == 0 {
            let absorbed = first as u64 * chunk_len as u64;
            let snapshot = SHA1.finish(state, &pass[..chunk_len], absorbed + chunk_len as u64);
            iv[(first / IV_EVERY) as usize] = snapshot[4] as u8;
        }
        for block in pass.as_chunks::<BLOCK>().0 {
            SHA1.absorb(&mut state, block);
        }
    }
    let digest = SHA1.finish(state, &[], ROUNDS as u64 * chunk_len as u64);
    let mut key = [0u8; 16];
    for (dst, w) in key.as_chunks_mut::<4>().0.iter_mut().zip(&digest) {
        dst.copy_from_slice(&w.to_le_bytes());
    }
    (key, iv)
}

/// The password as UTF-16LE, which both RAR 3.x and 7-Zip hash.
pub fn utf16le(password: &[u8]) -> Vec<u8> {
    String::from_utf8_lossy(password).encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// 7-Zip AES-256 key: SHA-256 over 2^`cycles` repetitions of
/// `salt || password (UTF-16LE) || 64-bit counter`.
pub fn sevenzip_kdf(password: &[u8], salt: &[u8], cycles: u8) -> [u8; 32] {
    const PASS: u64 = 64;
    let mut chunk = salt.to_vec();
    chunk.extend_from_slice(&utf16le(password));
    if cycles == 0x3F {
        // "no hashing": the key is salt || password, zero-padded
        let mut key = [0u8; 32];
        let n = chunk.len().min(32);
        key[..n].copy_from_slice(&chunk[..n]);
        return key;
    }
    chunk.extend_from_slice(&[0; 8]);
    let chunk_len = chunk.len();
    let rounds = 1u64 << cycles;
    let mut pass = chunk.repeat(PASS as usize);
    let mut state = SHA256.initial();
    let fill = |pass: &mut [u8], first: u64, count: usize| {
        for (j, c) in pass.chunks_exact_mut(chunk_len).take(count).enumerate() {
            c[chunk_len - 8..].copy_from_slice(&(first + j as u64).to_le_bytes());
        }
    };
    let whole = rounds / PASS * PASS;
    for first in (0..whole).step_by(PASS as usize) {
        fill(&mut pass, first, PASS as usize);
        for block in pass.as_chunks::<BLOCK>().0 {
            SHA256.absorb(&mut state, block);
        }
    }
    let rest = (rounds - whole) as usize;
    fill(&mut pass, whole, rest);
    let digest = SHA256.finish(state, &pass[..rest * chunk_len], rounds * chunk_len as u64);
    let mut key = [0u8; 32];
    key.copy_from_slice(&words_to_bytes(&digest));
    key
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use sha1::{Digest, Sha1};

    /// The straightforward streaming version, kept as the reference.
    pub(crate) fn rar3_kdf_reference(pw: &[u8], salt: &[u8; 8]) -> ([u8; 16], [u8; 16]) {
        let mut data: Vec<u8> = String::from_utf8_lossy(pw).encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        data.extend_from_slice(salt);
        let n = data.len();
        data.extend_from_slice(&[0, 0, 0]);
        let mut h = Sha1::new();
        let mut iv = [0u8; 16];
        for i in 0..0x40000u32 {
            data[n..].copy_from_slice(&i.to_le_bytes()[..3]);
            h.update(&data);
            if i % 0x4000 == 0 {
                iv[(i / 0x4000) as usize] = h.clone().finalize()[19];
            }
        }
        let d = h.finalize();
        let mut key = [0u8; 16];
        for j in 0..4 {
            for k in 0..4 {
                key[j * 4 + k] = d[j * 4 + 3 - k];
            }
        }
        (key, iv)
    }

    #[test]
    fn digest_matches_sha_crates() {
        for len in [0, 1, 55, 56, 63, 64, 65, 119, 120, 200] {
            let data: Vec<u8> = (0..len).map(|i| i as u8).collect();
            assert_eq!(words_to_bytes(&SHA1.digest(&data)), Sha1::digest(&data).to_vec(), "sha1 len {len}");
            assert_eq!(words_to_bytes(&SHA256.digest(&data)), sha2::Sha256::digest(&data).to_vec(), "sha256 len {len}");
        }
    }

    #[test]
    fn pbkdf2_matches_pbkdf2_crate() {
        for pw in [&b""[..], b"a", b"password", &[b'x'; 64], &[b'y'; 100]] {
            let salt = b"0123456789abcdef";
            let mut want = [0u8; 64];
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(pw, salt, 1000, &mut want);
            assert_eq!(words_to_bytes(&SHA256.pbkdf2_block(pw, salt, 1000, 1)), want[..32]);
            assert_eq!(words_to_bytes(&SHA256.pbkdf2_block(pw, salt, 1000, 2)), want[32..]);

            let mut want = [0u8; 80];
            pbkdf2::pbkdf2_hmac::<Sha1>(pw, &salt[..12], 1000, &mut want);
            for b in 0..4 {
                assert_eq!(words_to_bytes(&SHA1.pbkdf2_block(pw, &salt[..12], 1000, b + 1)), want[b as usize * 20..][..20]);
            }
        }
    }

    #[test]
    fn sevenzip_kdf_matches_reference() {
        for (pw, salt, cycles) in [(&b"a"[..], &b""[..], 6u8), (b"dcba", b"", 10), (b"zazolc", b"0123456789abcdef", 7), (b"x", b"", 3)] {
            let mut h = sha2::Sha256::new();
            let mut chunk = salt.to_vec();
            chunk.extend_from_slice(&utf16le(pw));
            for i in 0..1u64 << cycles {
                h.update(&chunk);
                h.update(i.to_le_bytes());
            }
            assert_eq!(sevenzip_kdf(pw, salt, cycles).to_vec(), h.finalize().to_vec(), "{cycles}");
        }
    }

    #[test]
    fn rar3_kdf_matches_reference() {
        for pw in [&b"a"[..], b"test", b"zazolc", "żółć1".as_bytes(), &[b'q'; 27]] {
            assert_eq!(rar3_kdf(pw, b"saltsalt"), rar3_kdf_reference(pw, b"saltsalt"));
        }
    }
}
