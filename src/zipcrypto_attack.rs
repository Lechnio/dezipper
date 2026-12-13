// Author: Lechnio (https://github.com/Lechnio)
//! Known-plaintext attack on ZipCrypto (Biham and Kocher, 1994), in the form
//! used by bkcrack. From at least 12 known plaintext bytes, 8 of them in a
//! row, it recovers the cipher's internal state, and with it the keys that
//! decrypt every file of the archive, without the password.
//!
//! Notation: before byte i is processed the state is (X_i, Y_i, Z_i) and the
//! keystream byte depends on Z_i[2,16) only. Processing plaintext p_i gives
//!   X_{i+1} = crc32(X_i, p_i)
//!   Y_{i+1} = (Y_i + lsb(X_{i+1})) * MULT + 1
//!   Z_{i+1} = crc32(Z_i, msb(Y_{i+1}))
//! and each of these steps can be run backwards.

use crate::check::CRC_TABLE;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

const MULT: u32 = 0x0808_8405;
const MULTINV: u32 = 0xD94F_A8CD;
const MASK_0_24: u32 = 0x00FF_FFFF;
const MASK_0_26: u32 = 0x03FF_FFFF;
const MASK_2_32: u32 = 0xFFFF_FFFC;
const MASK_8_32: u32 = 0xFFFF_FF00;
const MASK_10_32: u32 = 0xFFFF_FC00;
const MASK_24_32: u32 = 0xFF00_0000;
const MASK_26_32: u32 = 0xFC00_0000;
const MAXDIFF_0_24: u32 = MASK_0_24 + 0xFF;
const MAXDIFF_0_26: u32 = MASK_0_26 + 0xFF;

/// Contiguous known plaintext the attack needs, and in total.
pub const CONTIGUOUS: usize = 8;
pub const MINIMUM: usize = 12;
pub const HEADER_LEN: usize = 12;

fn msb(x: u32) -> u32 {
    x >> 24
}
fn lsb(x: u32) -> u32 {
    x & 0xFF
}

struct Tables {
    crc_inv: [u32; 256],
    /// Z[2,16) values per keystream byte and Z[10,16).
    ks_inv: Vec<Vec<u32>>,
    multinv: [u32; 256],
    fiber2: Vec<Vec<u8>>,
    fiber3: Vec<Vec<u8>>,
}

fn tables() -> &'static Tables {
    static T: OnceLock<Tables> = OnceLock::new();
    T.get_or_init(|| {
        let mut crc_inv = [0u32; 256];
        for (b, &t) in CRC_TABLE.iter().enumerate() {
            crc_inv[(t >> 24) as usize] = (t << 8) ^ b as u32;
        }
        let mut ks_inv = vec![vec![]; 256 * 64];
        for z in (0u32..1 << 16).step_by(4) {
            let k = lsb(((z | 2).wrapping_mul(z | 3)) >> 8);
            ks_inv[(k * 64 + (z >> 10)) as usize].push(z);
        }
        let (mut multinv, mut fiber2, mut fiber3) = ([0u32; 256], vec![vec![]; 256], vec![vec![]; 256]);
        let mut prod = 0u32;
        for x in 0..256u32 {
            multinv[x as usize] = prod;
            let m = msb(prod) as usize;
            fiber2[m].push(x as u8);
            fiber2[(m + 1) % 256].push(x as u8);
            fiber3[(m + 255) % 256].push(x as u8);
            fiber3[m].push(x as u8);
            fiber3[(m + 1) % 256].push(x as u8);
            prod = prod.wrapping_add(MULTINV);
        }
        Tables { crc_inv, ks_inv, multinv, fiber2, fiber3 }
    })
}

fn crc32(x: u32, b: u32) -> u32 {
    (x >> 8) ^ CRC_TABLE[((x ^ b) & 0xFF) as usize]
}
fn crc32inv(x: u32, b: u32) -> u32 {
    (x << 8) ^ tables().crc_inv[msb(x) as usize] ^ (b & 0xFF)
}
/// MSB(Y_{i+1}) in the top byte, from Z_{i+1} and Z_i.
fn y_24_32(zi: u32, zim1: u32) -> u32 {
    (crc32inv(zi, 0) ^ zim1) << 24
}
fn zim1_10_32(zi_2_32: u32) -> u32 {
    crc32inv(zi_2_32, 0) & MASK_10_32
}
fn z_2_16(k: u8, zi_10_32: u32) -> &'static [u32] {
    &tables().ks_inv[k as usize * 64 + ((zi_10_32 & 0xFFFF) >> 10) as usize]
}

/// The cipher state.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Keys {
    pub x: u32,
    pub y: u32,
    pub z: u32,
}

impl Keys {
    #[cfg(test)]
    pub fn from_password(pw: &[u8]) -> Keys {
        let mut k = Keys { x: 0x1234_5678, y: 0x2345_6789, z: 0x3456_7890 };
        for &c in pw {
            k.update(c);
        }
        k
    }
    pub fn k(&self) -> u8 {
        let t = self.z | 2;
        lsb(t.wrapping_mul(t ^ 1) >> 8) as u8
    }
    pub fn update(&mut self, p: u8) {
        self.x = crc32(self.x, p as u32);
        self.y = self.y.wrapping_add(lsb(self.x)).wrapping_mul(MULT).wrapping_add(1);
        self.z = crc32(self.z, msb(self.y));
    }
    /// Undoes the update that consumed ciphertext byte `c`.
    fn update_backward(&mut self, c: u8) {
        self.z = crc32inv(self.z, msb(self.y));
        self.y = self.y.wrapping_sub(1).wrapping_mul(MULTINV).wrapping_sub(lsb(self.x));
        self.x = crc32inv(self.x, (c ^ self.k()) as u32);
    }
    pub fn decrypt(&mut self, c: u8) -> u8 {
        let p = c ^ self.k();
        self.update(p);
        p
    }
}

/// Known plaintext of one encrypted stream (the 12-byte header included).
pub struct Known<'a> {
    pub cipher: &'a [u8],
    /// Offset in `cipher` of the contiguous known bytes, and the bytes.
    pub offset: usize,
    pub plain: Vec<u8>,
    /// Other known bytes: (offset in `cipher`, byte).
    pub extra: Vec<(usize, u8)>,
}

impl Known<'_> {
    fn keystream(&self) -> Vec<u8> {
        self.plain.iter().zip(&self.cipher[self.offset..]).map(|(p, c)| p ^ c).collect()
    }
}

/// Reduces the Z[10,32) candidates going backwards through the keystream;
/// returns the index (into the keystream) with the fewest candidates and
/// those candidates as full Z[2,32) values.
fn reduce(ks: &[u8]) -> (usize, Vec<u32>) {
    let has = |k: u8, z: u32| !z_2_16(k, z).is_empty();
    let mut index = ks.len() - 1;
    let mut zi: Vec<u32> = (0..1u32 << 22).map(|z| z << 10).filter(|&z| has(ks[index], z)).collect();

    const TRACK: usize = 1 << 16;
    const WAIT: usize = 1 << 8;
    let (mut tracking, mut best_copy, mut best_index, mut best_size) = (false, vec![], index, TRACK);
    let (mut waiting, mut wait) = (false, 0usize);
    let mut seen = vec![false; 1 << 22];
    let mut i = index;
    while i >= CONTIGUOUS {
        let mut next = Vec::with_capacity(zi.len());
        seen.iter_mut().for_each(|s| *s = false);
        let mut count = 0usize;
        for &z in &zi {
            for &low in z_2_16(ks[i], z) {
                let prev = zim1_10_32(z | low);
                if !seen[(prev >> 10) as usize] && has(ks[i - 1], prev) {
                    seen[(prev >> 10) as usize] = true;
                    next.push(prev);
                    count += z_2_16(ks[i - 1], prev).len();
                }
            }
        }
        if count <= best_size {
            tracking = true;
            best_index = i - 1;
            best_size = count;
            waiting = false;
        } else if tracking {
            if best_index == i {
                best_copy = std::mem::take(&mut zi);
                if best_size <= WAIT {
                    waiting = true;
                    wait = best_size * 4;
                }
            }
            if waiting {
                wait -= 1;
                if wait == 0 {
                    zi = next;
                    break;
                }
            }
        }
        zi = next;
        i -= 1;
    }
    if tracking {
        if best_index != CONTIGUOUS - 1 && !best_copy.is_empty() {
            zi = best_copy;
        }
        index = best_index;
    } else {
        index = CONTIGUOUS - 1;
    }
    // expand Z[10,32) to Z[2,32)
    let full = zi.iter().flat_map(|&z| z_2_16(ks[index], z).iter().map(move |&low| z | low)).collect();
    (index, full)
}

/// Depth-first search from one Z candidate, as in bkcrack's Attack class.
struct Search<'a> {
    known: &'a Known<'a>,
    ks: &'a [u8],
    /// Keystream index of zlist[0].
    index: usize,
    z: [u32; 8],
    y: [u32; 8],
    x: [u32; 8],
    found: Option<Keys>,
}

impl Search<'_> {
    fn explore_z(&mut self, i: usize) {
        if self.found.is_some() {
            return;
        }
        if i != 0 {
            let prev_10_32 = zim1_10_32(self.z[i]);
            for &low in z_2_16(self.ks[self.index + i - 1], prev_10_32) {
                self.z[i - 1] = prev_10_32 | low;
                self.z[i] &= MASK_2_32;
                self.z[i] |= (crc32inv(self.z[i], 0) ^ self.z[i - 1]) >> 8;
                if i < 7 {
                    self.y[i + 1] = y_24_32(self.z[i + 1], self.z[i]);
                }
                self.explore_z(i - 1);
            }
        } else {
            let t = tables();
            let mut prod = (t.multinv[msb(self.y[7]) as usize] << 24).wrapping_sub(MULTINV);
            for y7_8_24 in (0..1u32 << 24).step_by(1 << 8) {
                let fiber = &t.fiber3[(msb(self.y[6]).wrapping_sub(msb(prod)) & 0xFF) as usize];
                for &y7_0_8 in fiber {
                    if prod.wrapping_add(t.multinv[y7_0_8 as usize]).wrapping_sub(self.y[6] & MASK_24_32) <= MAXDIFF_0_24 {
                        self.y[7] = y7_0_8 as u32 | y7_8_24 | (self.y[7] & MASK_24_32);
                        self.explore_y(7);
                        if self.found.is_some() {
                            return;
                        }
                    }
                }
                prod = prod.wrapping_add(MULTINV << 8);
            }
        }
    }

    fn explore_y(&mut self, i: usize) {
        if i != 3 {
            let t = tables();
            let fy = self.y[i].wrapping_sub(1).wrapping_mul(MULTINV);
            let ffy = fy.wrapping_sub(1).wrapping_mul(MULTINV);
            for &xi in &t.fiber2[(msb(ffy.wrapping_sub(self.y[i - 2] & MASK_24_32)) & 0xFF) as usize] {
                let yim1 = fy.wrapping_sub(xi as u32);
                if ffy.wrapping_sub(t.multinv[xi as usize]).wrapping_sub(self.y[i - 2] & MASK_24_32) <= MAXDIFF_0_24
                    && msb(yim1) == msb(self.y[i - 1])
                {
                    self.y[i - 1] = yim1;
                    self.x[i] = xi as u32;
                    self.explore_y(i - 1);
                }
            }
        } else {
            self.test_x();
        }
    }

    fn test_x(&mut self) {
        let k = self.known;
        let p = |j: usize| k.plain[self.index + j] as u32;
        for i in 5..=7 {
            self.x[i] = (crc32(self.x[i - 1], p(i - 1)) & MASK_8_32) | lsb(self.x[i]);
        }
        let mut x = self.x[7];
        for i in (3..=6).rev() {
            x = crc32inv(x, p(i));
        }
        let y1_26_32 = y_24_32(self.z[1], self.z[0]) & MASK_26_32;
        let check = self.y[3].wrapping_sub(1).wrapping_mul(MULTINV).wrapping_sub(lsb(x)).wrapping_sub(1).wrapping_mul(MULTINV).wrapping_sub(y1_26_32);
        if check > MAXDIFF_0_26 {
            return;
        }

        // the rest of the contiguous plaintext, forwards...
        let mut fwd = Keys { x: self.x[7], y: self.y[7], z: self.z[7] };
        fwd.update(k.plain[self.index + 7]);
        for j in self.index + 8..k.plain.len() {
            if k.cipher[k.offset + j] ^ fwd.k() != k.plain[j] {
                return;
            }
            fwd.update(k.plain[j]);
        }
        let mut at_fwd = k.offset + k.plain.len();
        // ...and backwards
        let mut back = Keys { x, y: self.y[3], z: self.z[3] };
        for j in (0..self.index + 3).rev() {
            let c = k.cipher[k.offset + j];
            back.update_backward(c);
            if c ^ back.k() != k.plain[j] {
                return;
            }
        }
        let mut at_back = k.offset;
        // the extra known bytes
        for &(pos, want) in &k.extra {
            let got = if pos < at_back {
                while at_back > pos {
                    at_back -= 1;
                    back.update_backward(k.cipher[at_back]);
                }
                k.cipher[at_back] ^ back.k()
            } else {
                while at_fwd < pos {
                    fwd.decrypt(k.cipher[at_fwd]);
                    at_fwd += 1;
                }
                k.cipher[at_fwd] ^ fwd.k()
            };
            if got != want {
                return;
            }
        }
        // the state before the first byte of the stream: the keys after the password
        while at_back > 0 {
            at_back -= 1;
            back.update_backward(k.cipher[at_back]);
        }
        self.found = Some(back);
    }
}

/// Recovers the keys the stream was encrypted with (the state right after the
/// password). `progress` is called with (candidates done, total).
pub fn attack(known: &Known, progress: &(dyn Fn(usize, usize) + Sync)) -> Option<Keys> {
    let ks = known.keystream();
    if ks.len() < CONTIGUOUS || ks.len() + known.extra.len() < MINIMUM {
        return None;
    }
    let (z_index, candidates) = reduce(&ks);
    let start = z_index + 1 - CONTIGUOUS;
    let next = AtomicUsize::new(0);
    let done = AtomicBool::new(false);
    let result: Mutex<Option<Keys>> = Mutex::new(None);
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut search = Search { known, ks: &ks, index: start, z: [0; 8], y: [0; 8], x: [0; 8], found: None };
                while !done.load(Ordering::Relaxed) {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&z) = candidates.get(i) else { break };
                    search.z[7] = z;
                    search.explore_z(7);
                    if let Some(keys) = search.found {
                        *result.lock().unwrap() = Some(keys);
                        done.store(true, Ordering::Relaxed);
                    }
                    if i.is_multiple_of(4096) {
                        progress(i, candidates.len());
                    }
                }
            });
        }
    });
    result.into_inner().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn multinv_is_the_inverse() {
        assert_eq!(MULT.wrapping_mul(MULTINV), 1);
    }

    #[test]
    fn crc32inv_undoes_crc32() {
        for (x, b) in [(0x1234_5678u32, 0x9Au32), (0xFFFF_FFFF, 0), (0, 0xFF)] {
            assert_eq!(crc32inv(crc32(x, b), b), x);
        }
    }

    #[test]
    fn update_backward_undoes_update() {
        let mut k = Keys::from_password(b"secret");
        let before = k;
        let c = 0x5Au8 ^ k.k();
        k.update(0x5A);
        k.update_backward(c);
        assert_eq!(k, before);
    }

    /// A long password is out of reach for brute force but not for this attack.
    /// Takes about two minutes: cargo test --release recovers_keys -- --ignored
    #[test]
    #[ignore]
    fn recovers_keys_of_a_stored_png() {
        let keys = Keys::from_password(b"a long and unguessable passphrase 123!");
        let mut plain = b"\x89PNG\r\n\x1a\n\x00\x00\x00\x0DIHDR".to_vec();
        plain.extend((0..3000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8));
        plain.extend_from_slice(b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82");
        let check = 0xA7u8;
        let mut stream: Vec<u8> = (0..11u8).map(|i| i.wrapping_mul(37)).collect();
        stream.push(check);
        stream.extend_from_slice(&plain);
        let mut enc = keys;
        let cipher: Vec<u8> = stream.iter().map(|&p| {
            let c = p ^ enc.k();
            enc.update(p);
            c
        }).collect();

        let mut first = vec![check];
        first.extend_from_slice(&plain[..16]);
        let end = cipher.len() - 12;
        let known = Known {
            cipher: &cipher,
            offset: HEADER_LEN - 1,
            plain: first,
            extra: (0..12).map(|i| (end + i, plain[plain.len() - 12 + i])).collect(),
        };
        assert_eq!(attack(&known, &|_, _| {}), Some(keys));
    }
}
