// Author: Lechnio (https://github.com/Lechnio)
//! RAR 1.5 - 4.x: the encrypted end of archive (-hp) or one encrypted file.

use super::{Kind, Options, R, Rd, Target, hex, le16, le32};
use crate::signatures::{self, Signature};

pub(super) const SIGNATURE: &[u8] = b"Rar!\x1a\x07\x00";

const MAIN_HEADER: u8 = 0x73;
const FILE_HEADER: u8 = 0x74;
const END_HEADER: u8 = 0x7B;
const MAIN_PASSWORD: u16 = 0x0080;
const FILE_ENCRYPTED: u16 = 0x0004;
const FILE_DIRECTORY: u16 = 0x00E0;
const FILE_LARGE: u16 = 0x0100;
const FILE_SALT: u16 = 0x0400;
const LONG_BLOCK: u16 = 0x8000;
const METHOD_STORE: u8 = 0x30;
/// The encrypted end-of-archive block of a -hp archive: salt (8) + 16 bytes.
const HP_TAIL_LEN: u64 = 24;
const MAX_TEST_FILE: u64 = 64 << 20;

const RAR3_AES: &str = "RAR 3.x/4.x: AES-128 (CBC), key: SHA-1 × 262 144";

/// An encrypted file from the archive's file headers.
struct EncryptedFile {
    name: String,
    unp_ver: u8,
    method: u8,
    crc: u32,
    pack: u64,
    unp: u64,
    salt: Option<[u8; 8]>,
    data_off: u64,
}

impl EncryptedFile {
    fn is_stored(&self) -> bool {
        self.method == METHOD_STORE
    }
}

pub(super) fn analyze(rd: &mut Rd, start: u64, opts: Options) -> R<Target> {
    let pos = start + SIGNATURE.len() as u64;
    let mh = rd.at(pos, 7)?;
    if mh[2] != MAIN_HEADER {
        return Err("unrecognized RAR archive header".into());
    }
    if le16(&mh, 3) & MAIN_PASSWORD != 0 {
        return encrypted_headers(rd);
    }
    let files = encrypted_files(rd, pos + le16(&mh, 5) as u64)?;
    if files.is_empty() {
        return Ok(Target::plain("RAR4"));
    }
    encrypted_file(rd, &files, opts)
}

/// Headers encrypted (-hp): the test block is the encrypted end of the archive.
fn encrypted_headers(rd: &mut Rd) -> R<Target> {
    if rd.len < HP_TAIL_LEN {
        return Err("corrupted archive (too short)".into());
    }
    let tail = rd.at(rd.len - HP_TAIL_LEN, HP_TAIL_LEN as usize)?;
    let (salt, enc) = (&tail[..8], &tail[8..]);
    let mut t = Target::new("RAR4", RAR3_AES);
    t.details.push("Scope       : headers and file names encrypted (-hp)".into());
    t.details.push(format!("Salt        : {}", hex(salt)));
    t.details.push(format!("Test block  : {} (encrypted end of archive)", hex(enc)));
    t.hash = Some(format!("$RAR3$*0*{}*{}", hex(salt), hex(enc)));
    t.hashcat_mode = Some(12500);
    t.kind = Some(Kind::Rar3Hp { salt: salt.try_into().unwrap(), enc: enc.try_into().unwrap() });
    Ok(t)
}

/// The encrypted (non-directory) files, walking the blocks from `pos`.
fn encrypted_files(rd: &mut Rd, mut pos: u64) -> R<Vec<EncryptedFile>> {
    let mut files = vec![];
    while pos + 7 <= rd.len {
        let b = rd.at(pos, 7)?;
        let (htype, hflags, hsize) = (b[2], le16(&b, 3), le16(&b, 5) as u64);
        if hsize < 7 {
            break;
        }
        let mut add = 0u64;
        if htype == FILE_HEADER {
            let h = rd.at(pos, hsize as usize)?;
            if h.len() < 32 {
                break;
            }
            add = le32(&h, 7) as u64;
            let mut unp = le32(&h, 11) as u64;
            let mut np = 32;
            if hflags & FILE_LARGE != 0 {
                add |= (le32(&h, 32) as u64) << 32;
                unp |= (le32(&h, 36) as u64) << 32;
                np = 40;
            }
            let nl = le16(&h, 26) as usize;
            let is_dir = hflags & FILE_DIRECTORY == FILE_DIRECTORY;
            if hflags & FILE_ENCRYPTED != 0 && !is_dir {
                let raw = h.get(np..np + nl).unwrap_or(b"?");
                let name = String::from_utf8_lossy(raw.split(|&c| c == 0).next().unwrap_or(raw)).to_string();
                let salt = if hflags & FILE_SALT != 0 { h.get(np + nl..np + nl + 8).map(|s| s.try_into().unwrap()) } else { None };
                files.push(EncryptedFile { name, unp_ver: h[24], method: h[25], crc: le32(&h, 16), pack: add, unp, salt, data_off: pos + hsize });
            }
        } else if hflags & LONG_BLOCK != 0 {
            add = le32(&rd.at(pos + 7, 4)?, 0) as u64;
        }
        if htype == END_HEADER {
            break;
        }
        pos += hsize + add;
    }
    Ok(files)
}

fn version_name(v: u8) -> String {
    match v {
        29 | 36 => RAR3_AES.into(),
        20 | 26 => "RAR 2.0: custom block cipher".into(),
        15 => "RAR 1.5: custom, weak cipher".into(),
        _ => format!("unknown RAR version ({v})"),
    }
}

/// Only file contents encrypted: one file is picked to test passwords on.
fn encrypted_file(rd: &mut Rd, files: &[EncryptedFile], opts: Options) -> R<Target> {
    // stored files of a recognised type: their first bytes are known
    let known: Vec<(&EncryptedFile, &Signature)> = files
        .iter()
        .filter(|f| f.is_stored() && f.salt.is_some() && f.pack >= 16)
        .filter_map(|f| Some((f, signatures::for_name(&f.name)?)))
        .filter(|(f, s)| f.unp >= s.known_prefix().len() as u64)
        .collect();
    let known_pick = opts.trust_extensions.then(|| known.iter().max_by_key(|(f, s)| (s.known_prefix().len(), std::cmp::Reverse(f.pack)))).flatten();

    // An uncompressed file can be fully verified by its CRC; the smallest is the cheapest.
    let pick = known_pick.map(|&(f, _)| f).unwrap_or_else(|| {
        files.iter().filter(|f| f.is_stored()).min_by_key(|f| f.pack).unwrap_or_else(|| files.iter().min_by_key(|f| f.pack).unwrap())
    });
    let mut t = Target::new("RAR4", version_name(pick.unp_ver));
    t.details.push("Scope       : only file contents encrypted (names in clear)".into());
    t.details.push(format!(
        "Test file   : {} ({} B packed, {} B, method 0x{:02x}{}), encrypted files: {}",
        pick.name,
        pick.pack,
        pick.unp,
        pick.method,
        if pick.is_stored() { " = no compression" } else { "" },
        files.len()
    ));
    if pick.unp_ver != 29 && pick.unp_ver != 36 {
        t.note = Some("this old RAR cipher is not supported".into());
        return Ok(t);
    }
    let Some(salt) = pick.salt else {
        t.note = Some("no salt in the file header - unsupported variant".into());
        return Ok(t);
    };
    if pick.pack > MAX_TEST_FILE {
        t.note = Some("the smallest encrypted file is larger than 64 MB - unsupported".into());
        return Ok(t);
    }
    let data = rd.at(pick.data_off, pick.pack as usize)?;
    t.details.push(format!("Salt        : {}", hex(&salt)));
    t.details.push(format!("CRC32       : {:08x}", pick.crc));
    t.describe_known(known.len(), known_pick.map(|&(f, s)| (f.name.as_str(), s)), opts);
    let known_start = known_pick.map(|(_, s)| s.known_prefix()).unwrap_or_default();
    t.hash = Some(format!(
        "$RAR3$*1*{}*{}*{}*{}*1*{}*{:02x}",
        // the CRC as its bytes appear in the file (little-endian), as rar2john writes it
        hex(&salt),
        hex(&pick.crc.to_le_bytes()),
        pick.pack,
        pick.unp,
        hex(&data),
        pick.method
    ));
    if pick.is_stored() {
        t.hashcat_mode = Some(23700);
        t.kind = Some(Kind::Rar3File { salt, data, crc: pick.crc, unp_size: pick.unp, known_start });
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
