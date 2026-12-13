// Author: Lechnio (https://github.com/Lechnio)
//! RAR5: the password check value from the encryption header (-hp) or a file's
//! encryption record.

use super::{Kind, R, Rd, Target, hex, sub};
use sha2::{Digest, Sha256};

pub(super) const SIGNATURE: &[u8] = b"Rar!\x1a\x07\x01\x00";

const FILE_HEADER: u64 = 2;
const SERVICE_HEADER: u64 = 3;
const ENCRYPTION_HEADER: u64 = 4;
const END_HEADER: u64 = 5;
const EXTRA_CRYPT: u64 = 1;

/// The encryption parameters as RAR5 stores them, wherever they were found.
struct Crypt<'a> {
    version: u64,
    flags: u64,
    kdf: u8,
    salt: &'a [u8],
    iv: &'a [u8],
    check: Option<&'a [u8]>,
}

pub(super) fn analyze(rd: &mut Rd, start: u64) -> R<Target> {
    let mut pos = start + SIGNATURE.len() as u64;
    while pos + 7 <= rd.len {
        let pre = rd.at_most(pos, 16)?;
        let mut p = 4;
        let hsize = vint(&pre, &mut p)?;
        let hstart = pos + p as u64;
        if hsize == 0 || hsize > 4 << 20 {
            return Err("corrupted RAR5 header".into());
        }
        let h = rd.at(hstart, hsize as usize)?;
        let mut q = 0;
        let htype = vint(&h, &mut q)?;
        let hflags = vint(&h, &mut q)?;
        let extra = if hflags & 1 != 0 { vint(&h, &mut q)? } else { 0 };
        let data = if hflags & 2 != 0 { vint(&h, &mut q)? } else { 0 };
        let block_end = hstart + hsize;

        if htype == ENCRYPTION_HEADER {
            let version = vint(&h, &mut q)?;
            let flags = vint(&h, &mut q)?;
            let kdf = *h.get(q).ok_or("corrupted RAR5 header")?;
            let salt = sub(&h, q + 1, 16)?;
            let check = if flags & 1 != 0 { Some(sub(&h, q + 17, 12)?) } else { None };
            // the IV is the first 16 bytes after the header
            let iv = rd.at_most(block_end, 16)?;
            let crypt = Crypt { version, flags, kdf, salt, iv: &iv, check };
            return Ok(target("headers and file names encrypted (-hp)", None, &crypt));
        }

        if (htype == FILE_HEADER || htype == SERVICE_HEADER) && extra > 0 && extra <= hsize {
            let name = file_name(&h, q)?;
            let mut e = (hsize - extra) as usize;
            while e < h.len() {
                let rsize = vint(&h, &mut e)? as usize;
                let record = e;
                let mut q2 = e;
                if vint(&h, &mut q2)? == EXTRA_CRYPT {
                    let version = vint(&h, &mut q2)?;
                    let flags = vint(&h, &mut q2)?;
                    let kdf = *h.get(q2).ok_or("corrupted RAR5 header")?;
                    let salt = sub(&h, q2 + 1, 16)?;
                    let iv = sub(&h, q2 + 17, 16)?;
                    let check = if flags & 1 != 0 { Some(sub(&h, q2 + 33, 12)?) } else { None };
                    let crypt = Crypt { version, flags, kdf, salt, iv, check };
                    return Ok(target("only file contents encrypted (names in clear)", Some(&name), &crypt));
                }
                e = record + rsize;
            }
        }
        if htype == END_HEADER {
            break;
        }
        pos = block_end + data;
    }
    Ok(Target::plain("RAR5"))
}

/// RAR5's variable-length integer: 7 bits per byte, high bit = more follows.
fn vint(b: &[u8], pos: &mut usize) -> R<u64> {
    let mut v = 0u64;
    let mut sh = 0;
    loop {
        let x = *b.get(*pos).ok_or("corrupted RAR5 header")?;
        *pos += 1;
        v |= ((x & 0x7f) as u64) << sh;
        if x & 0x80 == 0 {
            return Ok(v);
        }
        sh += 7;
        if sh > 63 {
            return Err("corrupted RAR5 header".into());
        }
    }
}

/// The name from a file header whose fields start at `pos` (shown in the log only).
fn file_name(h: &[u8], mut pos: usize) -> R<String> {
    const HAS_MTIME: u64 = 2;
    const HAS_CRC: u64 = 4;
    let file_flags = vint(h, &mut pos)?;
    let _unpacked_size = vint(h, &mut pos)?;
    let _attributes = vint(h, &mut pos)?;
    if file_flags & HAS_MTIME != 0 {
        pos += 4;
    }
    if file_flags & HAS_CRC != 0 {
        pos += 4;
    }
    let _compression = vint(h, &mut pos)?;
    let _host_os = vint(h, &mut pos)?;
    let name_len = vint(h, &mut pos)? as usize;
    Ok(String::from_utf8_lossy(h.get(pos..pos + name_len).unwrap_or(b"?")).to_string())
}

fn target(scope: &str, file: Option<&str>, c: &Crypt) -> Target {
    if c.version != 0 {
        let mut t = Target::new("RAR5", format!("unknown RAR5 encryption version ({})", c.version));
        t.note = Some("unsupported encryption version".into());
        return t;
    }
    let kdf = c.kdf;
    let mut t = Target::new("RAR5", "AES-256 (CBC), key: PBKDF2-HMAC-SHA256");
    t.details.push(format!("Scope       : {scope}"));
    if let Some(f) = file {
        t.details.push(format!("File        : {f}"));
    }
    t.details.push(format!("KDF         : 2^{kdf} = {} iterations (+32 for the check value)", crate::log::num(1u128 << kdf)));
    t.details.push(format!("Salt        : {}", hex(c.salt)));
    t.details.push(format!("IV          : {}", hex(c.iv)));
    if c.flags & 2 != 0 {
        t.details.push("CRC sums    : replaced by HMAC (tweaked checksums)".into());
    }
    let Some(check) = c.check else {
        t.note = Some("the archive contains no password check value".into());
        return t;
    };
    if kdf > 24 {
        t.note = Some(format!("invalid KDF iteration count (2^{kdf})"));
        return t;
    }
    let ok = Sha256::digest(&check[..8])[..4] == check[8..12];
    t.details.push(format!("PswCheck    : {} (checksum {})", hex(&check[..8]), if ok { "OK" } else { "INVALID" }));
    t.hash = Some(format!("$rar5$16${}${kdf}${}$8${}", hex(c.salt), hex(c.iv), hex(&check[..8])));
    t.hashcat_mode = Some(13000);
    t.kind = Some(Kind::Rar5 { salt: c.salt.try_into().unwrap(), kdf, check: check[..8].try_into().unwrap() });
    t
}
