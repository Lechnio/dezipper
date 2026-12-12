// Author: Lechnio (https://github.com/Lechnio)
//! Recognizing archives, encryption methods and extracting hashes
//! (the equivalent of rar2john / zip2john).

use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

type R<T> = Result<T, String>;

const RAR5_SIG: &[u8] = b"Rar!\x1a\x07\x01\x00";
const RAR4_SIG: &[u8] = b"Rar!\x1a\x07\x00";

const RAR5_FILE_HEADER: u64 = 2;
const RAR5_SERVICE_HEADER: u64 = 3;
const RAR5_ENCRYPTION_HEADER: u64 = 4;
const RAR5_END_HEADER: u64 = 5;
const RAR5_EXTRA_CRYPT: u64 = 1;

const RAR4_MAIN_HEADER: u8 = 0x73;
const RAR4_FILE_HEADER: u8 = 0x74;
const RAR4_END_HEADER: u8 = 0x7B;
const RAR4_MAIN_PASSWORD: u16 = 0x0080;
const RAR4_FILE_ENCRYPTED: u16 = 0x0004;
const RAR4_FILE_DIRECTORY: u16 = 0x00E0;
const RAR4_FILE_LARGE: u16 = 0x0100;
const RAR4_FILE_SALT: u16 = 0x0400;
const RAR4_LONG_BLOCK: u16 = 0x8000;
const RAR4_METHOD_STORE: u8 = 0x30;

const ZIP_ENCRYPTED: u16 = 0x0001;
const ZIP_DATA_DESCRIPTOR: u16 = 0x0008;
const ZIP_STRONG_ENCRYPTION: u16 = 0x0040;
const ZIP_METHOD_AES: u16 = 99;

/// A ZIP file encrypted with ZipCrypto. `data` = the whole encrypted stream
/// (for the auxiliary files, only the 12-byte header).
pub struct ZcFile {
    pub data: Vec<u8>,
    pub check_byte: u8,
    pub crc: u32,
    pub method: u16,
    pub unp_size: u64,
}

/// The data needed to check passwords.
pub enum Kind {
    Rar5 { salt: [u8; 16], kdf: u8, check: [u8; 8] },
    Rar3Hp { salt: [u8; 8], enc: [u8; 16] },
    Rar3File { salt: [u8; 8], data: Vec<u8>, crc: u32, unp_size: u64 },
    ZipCrypto { files: Vec<ZcFile> },
    ZipAes { salt: Vec<u8>, klen: usize, verifier: [u8; 2], enc: Vec<u8>, auth: [u8; 10] },
}

pub struct Target {
    pub format: &'static str,
    pub method: String,
    pub details: Vec<String>,
    pub hash: Option<String>,
    pub hashcat_mode: Option<u32>,
    pub kind: Option<Kind>,
    pub note: Option<String>,
}

impl Target {
    fn new(format: &'static str, method: impl Into<String>) -> Self {
        Target { format, method: method.into(), details: vec![], hash: None, hashcat_mode: None, kind: None, note: None }
    }
    fn plain(format: &'static str) -> Self {
        let mut t = Target::new(format, "no encryption");
        t.note = Some("the archive is not password-protected".into());
        t
    }
}

// ------------------------------------------------------------------ helpers

struct Rd {
    f: File,
    len: u64,
}

impl Rd {
    fn at(&mut self, off: u64, n: usize) -> R<Vec<u8>> {
        if off.checked_add(n as u64).is_none_or(|e| e > self.len) {
            return Err("corrupted archive (read past end of file)".into());
        }
        self.f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
        let mut v = vec![0; n];
        self.f.read_exact(&mut v).map_err(|e| e.to_string())?;
        Ok(v)
    }
    fn at_most(&mut self, off: u64, n: usize) -> R<Vec<u8>> {
        let n = n.min(self.len.saturating_sub(off) as usize);
        self.at(off, n)
    }
}

pub fn hex(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        let _ = write!(s, "{x:02x}");
    }
    s
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().unwrap())
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    h.windows(n.len()).position(|w| w == n)
}

fn sub(b: &[u8], from: usize, len: usize) -> R<&[u8]> {
    b.get(from..from + len).ok_or_else(|| "corrupted header".to_string())
}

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

// ------------------------------------------------------------------ entry point

pub fn analyze(path: &Path) -> R<Target> {
    let f = File::open(path).map_err(|e| format!("cannot open file: {e}"))?;
    let len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut rd = Rd { f, len };
    let head = rd.at_most(0, 8 << 20)?;

    if head.starts_with(b"PK\x03\x04") {
        return analyze_zip(&mut rd);
    }
    if let Some(p) = find(&head, RAR5_SIG) {
        let mut t = analyze_rar5(&mut rd, p as u64)?;
        sfx_note(&mut t, p);
        return Ok(t);
    }
    if let Some(p) = find(&head, RAR4_SIG) {
        let mut t = analyze_rar4(&mut rd, p as u64)?;
        sfx_note(&mut t, p);
        return Ok(t);
    }
    if let Ok(t) = analyze_zip(&mut rd) {
        return Ok(t);
    }
    Err("unknown file format (supported: RAR 3.x/4.x, RAR5, ZIP)".into())
}

fn sfx_note(t: &mut Target, p: usize) {
    if p > 0 {
        t.details.insert(0, format!("Self-extracting archive (SFX), data starts at byte {p}"));
    }
}

// ------------------------------------------------------------------ RAR5

fn analyze_rar5(rd: &mut Rd, start: u64) -> R<Target> {
    let mut pos = start + 8;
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

        if htype == RAR5_ENCRYPTION_HEADER {
            let ver = vint(&h, &mut q)?;
            let flags = vint(&h, &mut q)?;
            let kdf = *h.get(q).ok_or("corrupted RAR5 header")?;
            let salt = sub(&h, q + 1, 16)?;
            let check = if flags & 1 != 0 { Some(sub(&h, q + 17, 12)?) } else { None };
            let iv = rd.at_most(block_end, 16)?;
            return rar5_target("headers and file names encrypted (-hp)", None, ver, flags, kdf, salt, &iv, check);
        }

        if (htype == RAR5_FILE_HEADER || htype == RAR5_SERVICE_HEADER) && extra > 0 && extra <= hsize {
            let name = rar5_file_name(&h, q)?;
            let mut e = (hsize - extra) as usize;
            while e < h.len() {
                let rsize = vint(&h, &mut e)? as usize;
                let r = e;
                let mut q2 = e;
                if vint(&h, &mut q2)? == RAR5_EXTRA_CRYPT {
                    let ver = vint(&h, &mut q2)?;
                    let flags = vint(&h, &mut q2)?;
                    let kdf = *h.get(q2).ok_or("corrupted RAR5 header")?;
                    let salt = sub(&h, q2 + 1, 16)?;
                    let iv = sub(&h, q2 + 17, 16)?;
                    let check = if flags & 1 != 0 { Some(sub(&h, q2 + 33, 12)?) } else { None };
                    return rar5_target("only file contents encrypted (names in clear)", Some(&name), ver, flags, kdf, salt, iv, check);
                }
                e = r + rsize;
            }
        }
        if htype == RAR5_END_HEADER {
            break;
        }
        pos = block_end + data;
    }
    Ok(Target::plain("RAR5"))
}

/// The name from a RAR5 file header whose fields start at `pos` (shown in the log only).
fn rar5_file_name(h: &[u8], mut pos: usize) -> R<String> {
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

#[allow(clippy::too_many_arguments)]
fn rar5_target(scope: &str, file: Option<&str>, ver: u64, flags: u64, kdf: u8, salt: &[u8], iv: &[u8], check: Option<&[u8]>) -> R<Target> {
    if ver != 0 {
        let mut t = Target::new("RAR5", format!("unknown RAR5 encryption version ({ver})"));
        t.note = Some("unsupported encryption version".into());
        return Ok(t);
    }
    let mut t = Target::new("RAR5", "AES-256 (CBC), key: PBKDF2-HMAC-SHA256");
    t.details.push(format!("Scope       : {scope}"));
    if let Some(f) = file {
        t.details.push(format!("File        : {f}"));
    }
    t.details.push(format!("KDF         : 2^{kdf} = {} iterations (+32 for the check value)", crate::log::num(1u128 << kdf)));
    t.details.push(format!("Salt        : {}", hex(salt)));
    t.details.push(format!("IV          : {}", hex(iv)));
    if flags & 2 != 0 {
        t.details.push("CRC sums    : replaced by HMAC (tweaked checksums)".into());
    }
    let Some(check) = check else {
        t.note = Some("the archive contains no password check value".into());
        return Ok(t);
    };
    if kdf > 24 {
        t.note = Some(format!("invalid KDF iteration count (2^{kdf})"));
        return Ok(t);
    }
    let ok = Sha256::digest(&check[..8])[..4] == check[8..12];
    t.details.push(format!("PswCheck    : {} (checksum {})", hex(&check[..8]), if ok { "OK" } else { "INVALID" }));
    t.hash = Some(format!("$rar5$16${}${kdf}${}$8${}", hex(salt), hex(iv), hex(&check[..8])));
    t.hashcat_mode = Some(13000);
    t.kind = Some(Kind::Rar5 { salt: salt.try_into().unwrap(), kdf, check: check[..8].try_into().unwrap() });
    Ok(t)
}

// ------------------------------------------------------------------ RAR 1.5 - 4.x

const RAR3_AES: &str = "RAR 3.x/4.x: AES-128 (CBC), key: SHA-1 × 262 144";

fn rar4_version(v: u8) -> String {
    match v {
        29 | 36 => RAR3_AES.into(),
        20 | 26 => "RAR 2.0: custom block cipher".into(),
        15 => "RAR 1.5: custom, weak cipher".into(),
        _ => format!("unknown RAR version ({v})"),
    }
}

struct Rar4File {
    name: String,
    unp_ver: u8,
    method: u8,
    crc: u32,
    pack: u64,
    unp: u64,
    salt: Option<[u8; 8]>,
    data_off: u64,
}

fn analyze_rar4(rd: &mut Rd, start: u64) -> R<Target> {
    let mut pos = start + 7;
    let mh = rd.at(pos, 7)?;
    if mh[2] != RAR4_MAIN_HEADER {
        return Err("unrecognized RAR archive header".into());
    }
    if le16(&mh, 3) & RAR4_MAIN_PASSWORD != 0 {
        // Encrypted headers: the test block is the encrypted end-of-archive
        // block (the last 24 bytes: salt + 16 bytes).
        if rd.len < 24 {
            return Err("corrupted archive (too short)".into());
        }
        let tail = rd.at(rd.len - 24, 24)?;
        let (salt, enc) = (&tail[..8], &tail[8..]);
        let mut t = Target::new("RAR4", RAR3_AES);
        t.details.push("Scope       : headers and file names encrypted (-hp)".into());
        t.details.push(format!("Salt        : {}", hex(salt)));
        t.details.push(format!("Test block  : {} (encrypted end of archive)", hex(enc)));
        t.hash = Some(format!("$RAR3$*0*{}*{}", hex(salt), hex(enc)));
        t.hashcat_mode = Some(12500);
        t.kind = Some(Kind::Rar3Hp { salt: salt.try_into().unwrap(), enc: enc.try_into().unwrap() });
        return Ok(t);
    }
    pos += le16(&mh, 5) as u64;

    let mut files = vec![];
    while pos + 7 <= rd.len {
        let b = rd.at(pos, 7)?;
        let (htype, hflags, hsize) = (b[2], le16(&b, 3), le16(&b, 5) as u64);
        if hsize < 7 {
            break;
        }
        let mut add = 0u64;
        if htype == RAR4_FILE_HEADER {
            let h = rd.at(pos, hsize as usize)?;
            if h.len() < 32 {
                break;
            }
            add = le32(&h, 7) as u64;
            let mut unp = le32(&h, 11) as u64;
            let mut np = 32;
            if hflags & RAR4_FILE_LARGE != 0 {
                add |= (le32(&h, 32) as u64) << 32;
                unp |= (le32(&h, 36) as u64) << 32;
                np = 40;
            }
            let nl = le16(&h, 26) as usize;
            let is_dir = hflags & RAR4_FILE_DIRECTORY == RAR4_FILE_DIRECTORY;
            if hflags & RAR4_FILE_ENCRYPTED != 0 && !is_dir {
                let raw = h.get(np..np + nl).unwrap_or(b"?");
                let name = String::from_utf8_lossy(raw.split(|&c| c == 0).next().unwrap_or(raw)).to_string();
                let salt = if hflags & RAR4_FILE_SALT != 0 { h.get(np + nl..np + nl + 8).map(|s| s.try_into().unwrap()) } else { None };
                files.push(Rar4File { name, unp_ver: h[24], method: h[25], crc: le32(&h, 16), pack: add, unp, salt, data_off: pos + hsize });
            }
        } else if hflags & RAR4_LONG_BLOCK != 0 {
            add = le32(&rd.at(pos + 7, 4)?, 0) as u64;
        }
        if htype == RAR4_END_HEADER {
            break;
        }
        pos += hsize + add;
    }
    if files.is_empty() {
        return Ok(Target::plain("RAR4"));
    }

    // An uncompressed file can be fully verified by its CRC; the smallest is the cheapest.
    let pick = files
        .iter()
        .filter(|f| f.method == RAR4_METHOD_STORE)
        .min_by_key(|f| f.pack)
        .unwrap_or_else(|| files.iter().min_by_key(|f| f.pack).unwrap());
    let mut t = Target::new("RAR4", rar4_version(pick.unp_ver));
    t.details.push("Scope       : only file contents encrypted (names in clear)".into());
    t.details.push(format!(
        "Test file   : {} ({} B packed, {} B, method 0x{:02x}{}), encrypted files: {}",
        pick.name, pick.pack, pick.unp, pick.method, if pick.method == RAR4_METHOD_STORE { " = no compression" } else { "" }, files.len()
    ));
    if pick.unp_ver != 29 && pick.unp_ver != 36 {
        t.note = Some("this old RAR cipher is not supported".into());
        return Ok(t);
    }
    let Some(salt) = pick.salt else {
        t.note = Some("no salt in the file header - unsupported variant".into());
        return Ok(t);
    };
    if pick.pack > 64 << 20 {
        t.note = Some("the smallest encrypted file is larger than 64 MB - unsupported".into());
        return Ok(t);
    }
    let data = rd.at(pick.data_off, pick.pack as usize)?;
    t.details.push(format!("Salt        : {}", hex(&salt)));
    t.details.push(format!("CRC32       : {:08x}", pick.crc));
    t.hash = Some(format!(
        "$RAR3$*1*{}*{}*{}*{}*1*{}*{:02x}",
        // the CRC as its bytes appear in the file (little-endian), as rar2john writes it
        hex(&salt), hex(&pick.crc.to_le_bytes()), pick.pack, pick.unp, hex(&data), pick.method
    ));
    if pick.method == RAR4_METHOD_STORE {
        t.hashcat_mode = Some(23700);
        t.kind = Some(Kind::Rar3File { salt, data, crc: pick.crc, unp_size: pick.unp });
    } else {
        t.hashcat_mode = Some(23800);
        t.note = Some(
            "all encrypted files are compressed - cracking would require RAR 2.9 decompression, \
             the program only prints the hash (hashcat -m 23800)"
                .into(),
        );
    }
    Ok(t)
}

// ------------------------------------------------------------------ ZIP

struct ZipEntry {
    name: String,
    flags: u16,
    method: u16,
    time: u16,
    crc: u32,
    csize: u64,
    usize: u64,
    lho: u64,
    aes: Option<AesExtra>,
}

/// The WinZip AES extra field (0x9901).
#[derive(Clone, Copy)]
struct AesExtra {
    version: u16,
    strength: u8,
    method: u16,
}

fn analyze_zip(rd: &mut Rd) -> R<Target> {
    let tail_len = rd.len.min(65_557) as usize;
    let tail = rd.at(rd.len - tail_len as u64, tail_len)?;
    let ep = tail.windows(4).rposition(|w| w == b"PK\x05\x06").ok_or("ZIP central directory not found")?;
    let eocd_pos = rd.len - tail_len as u64 + ep as u64;
    let e = sub(&tail, ep, 22)?;
    let mut total = le16(e, 10) as u64;
    let mut cd_size = le32(e, 12) as u64;
    let mut cd_off = le32(e, 16) as u64;
    let mut cd_end = eocd_pos;
    if (total == 0xffff || cd_size == 0xffff_ffff || cd_off == 0xffff_ffff) && eocd_pos >= 20 {
        let loc = rd.at(eocd_pos - 20, 20)?;
        if &loc[..4] == b"PK\x06\x07" {
            let zpos = le64(&loc, 8);
            let z = rd.at(zpos, 56)?;
            if &z[..4] == b"PK\x06\x06" {
                total = le64(&z, 32);
                cd_size = le64(&z, 40);
                cd_off = le64(&z, 48);
                cd_end = zpos;
            }
        }
    }
    // Data prepended to the ZIP (e.g. an SFX stub) shifts every stored offset.
    let sfx_shift = cd_end.saturating_sub(cd_off + cd_size);
    if cd_size > 256 << 20 {
        return Err("ZIP central directory is too large".into());
    }
    let cd = rd.at(cd_off + sfx_shift, cd_size as usize)?;

    let mut entries = vec![];
    let mut p = 0usize;
    for _ in 0..total {
        let h = sub(&cd, p, 46)?;
        if &h[..4] != b"PK\x01\x02" {
            break;
        }
        let (nl, el, cl) = (le16(h, 28) as usize, le16(h, 30) as usize, le16(h, 32) as usize);
        let flags = le16(h, 8);
        let raw_name = sub(&cd, p + 46, nl)?;
        let mut en = ZipEntry {
            name: String::from_utf8_lossy(raw_name).to_string(),
            flags,
            method: le16(h, 10),
            time: le16(h, 12),
            crc: le32(h, 16),
            csize: le32(h, 20) as u64,
            usize: le32(h, 24) as u64,
            lho: le32(h, 42) as u64,
            aes: None,
        };
        let mut ex = sub(&cd, p + 46 + nl, el)?;
        while ex.len() >= 4 {
            let (id, l) = (le16(ex, 0), le16(ex, 2) as usize);
            let body = ex.get(4..4 + l).unwrap_or(&[]);
            if id == 0x0001 {
                let mut o = 0;
                for field in [&mut en.usize, &mut en.csize, &mut en.lho] {
                    if *field == 0xffff_ffff && o + 8 <= body.len() {
                        *field = le64(body, o);
                        o += 8;
                    }
                }
            } else if id == 0x9901 && body.len() >= 7 {
                en.aes = Some(AesExtra { version: le16(body, 0), strength: body[4], method: le16(body, 5) });
            }
            ex = ex.get(4 + l..).unwrap_or(&[]);
        }
        entries.push(en);
        p += 46 + nl + el + cl;
    }

    let enc: Vec<&ZipEntry> = entries.iter().filter(|e| e.flags & ZIP_ENCRYPTED != 0 && !e.name.ends_with('/')).collect();
    if enc.is_empty() {
        return Ok(Target::plain("ZIP"));
    }
    if enc.iter().any(|e| e.flags & ZIP_STRONG_ENCRYPTION != 0) {
        let mut t = Target::new("ZIP", "PKWARE Strong Encryption (SES)");
        t.note = Some("this encryption type is not supported".into());
        return Ok(t);
    }

    let mut data_at = |e: &ZipEntry, n: u64| -> R<Vec<u8>> {
        let lh = rd.at(e.lho + sfx_shift, 30)?;
        if &lh[..4] != b"PK\x03\x04" {
            return Err("corrupted ZIP local header".into());
        }
        let off = e.lho + sfx_shift + 30 + le16(&lh, 26) as u64 + le16(&lh, 28) as u64;
        rd.at(off, n as usize)
    };
    let common = |e: &ZipEntry| {
        format!("Test file   : {} ({} B packed, {} B), encrypted files: {}", e.name, e.csize, e.usize, enc.len())
    };

    if let Some((e, aes)) = enc.iter().filter(|e| e.method == ZIP_METHOD_AES).filter_map(|e| Some((e, e.aes?))).min_by_key(|(e, _)| e.csize) {
        let klen = match aes.strength {
            1 => 16,
            2 => 24,
            3 => 32,
            _ => return Err("unknown AES encryption strength".into()),
        };
        let slen = klen / 2;
        if e.csize > 64 << 20 {
            return Err("the smallest encrypted file is larger than 64 MB".into());
        }
        let d = data_at(e, e.csize)?;
        if d.len() < slen + 12 {
            return Err("corrupted AES data".into());
        }
        let (salt, ver, encd, auth) = (&d[..slen], &d[slen..slen + 2], &d[slen + 2..d.len() - 10], &d[d.len() - 10..]);
        let mut t = Target::new("ZIP", format!("WinZip AES-{} (CTR), key: PBKDF2-HMAC-SHA1 × 1000, AE-{}", klen * 8, aes.version));
        t.details.push(common(e));
        t.details.push(format!("Compression : method {}", aes.method));
        t.details.push(format!("Salt        : {}", hex(salt)));
        t.details.push(format!("Verifier    : {}", hex(ver)));
        t.details.push(format!("HMAC        : {}", hex(auth)));
        t.hash = Some(format!("$zip2$*0*{}*0*{}*{}*{:x}*{}*{}*$/zip2$", aes.strength, hex(salt), hex(ver), encd.len(), hex(encd), hex(auth)));
        t.hashcat_mode = Some(13600);
        t.kind = Some(Kind::ZipAes {
            salt: salt.to_vec(),
            klen,
            verifier: ver.try_into().unwrap(),
            enc: encd.to_vec(),
            auth: auth.try_into().unwrap(),
        });
        return Ok(t);
    }

    // ZipCrypto: the test file is the smallest one stored or deflated; up to two
    // more files add their check bytes (fewer false hits).
    let mut zc: Vec<&ZipEntry> = enc.iter().copied().filter(|e| e.method != ZIP_METHOD_AES && e.csize >= 12).collect();
    if zc.is_empty() {
        return Err("no ZipCrypto files to analyze".into());
    }
    zc.sort_by_key(|e| (!(e.method == 0 || e.method == 8), e.csize));
    let main = zc[0];
    if main.csize > 64 << 20 {
        return Err("the smallest encrypted file is larger than 64 MB".into());
    }
    let check_of = |e: &ZipEntry| if e.flags & ZIP_DATA_DESCRIPTOR != 0 { (e.time >> 8) as u8 } else { (e.crc >> 24) as u8 };
    let mut files = vec![];
    for (i, e) in zc.iter().take(3).enumerate() {
        let data = data_at(e, if i == 0 { e.csize } else { 12 })?;
        files.push(ZcFile { data, check_byte: check_of(e), crc: e.crc, method: e.method, unp_size: e.usize });
    }
    let lh = rd.at(main.lho + sfx_shift, 30)?;
    let data_rel = 30 + le16(&lh, 26) as u64 + le16(&lh, 28) as u64;

    let mut t = Target::new("ZIP", "ZipCrypto (traditional PKWARE encryption, weak)");
    t.details.push(common(main));
    t.details.push(format!("Compression : method {}{}", main.method, match main.method {
        0 => " (no compression)",
        8 => " (deflate)",
        _ => " (unsupported - verified by check bytes only)",
    }));
    t.details.push(format!("CRC32       : {:08x}", main.crc));
    t.details.push(format!(
        "Check bytes : {} (from {} files)",
        files.iter().map(|f| format!("{:02x}", f.check_byte)).collect::<Vec<_>>().join(" "),
        files.len()
    ));
    let d = &files[0].data;
    t.hash = Some(format!(
        "$pkzip2$1*1*2*0*{:x}*{:x}*{:08x}*{:x}*{:x}*{:x}*{:x}*{:04x}*{:04x}*{}*$/pkzip2$",
        main.csize, main.usize, main.crc, main.lho, data_rel, main.method, d.len(), main.crc >> 16, main.time, hex(d)
    ));
    t.hashcat_mode = match main.method {
        8 => Some(17200),
        0 => Some(17210),
        _ => None,
    };
    t.kind = Some(Kind::ZipCrypto { files });
    Ok(t)
}
