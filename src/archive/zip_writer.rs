// Author: Lechnio (https://github.com/Lechnio)
//! The decrypted copy of a ZipCrypto archive, written once its keys are known.

use super::R;
use super::zip::{DATA_DESCRIPTOR, ENCRYPTED, HEADER_LEN, ZipEntry, ZipFile};
use crate::zipcrypto_attack::Keys;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::path::Path;

/// Entries are copied in chunks of this size.
const CHUNK: u64 = 1 << 20;
const ZIP32_LIMIT: u64 = 0xffff_ffff;

/// Writes a copy of the ZIP at `src` with every ZipCrypto entry decrypted by
/// `keys` (the state right after the password); returns how many it decrypted.
pub fn write_decrypted_zip(src: &Path, keys: Keys, out: &Path) -> R<usize> {
    let ZipFile { mut data, entries } = ZipFile::open(src)?;
    if entries.iter().any(|e| e.csize >= ZIP32_LIMIT || e.usize >= ZIP32_LIMIT || e.lho >= ZIP32_LIMIT) {
        return Err("writing ZIP64 archives is not supported".into());
    }
    if let Some(e) = entries.iter().find(|e| e.flags & ENCRYPTED != 0 && !e.is_zipcrypto()) {
        return Err(format!("{} is not ZipCrypto-encrypted", e.name));
    }
    let file = File::create(out).map_err(|e| format!("cannot create {}: {e}", out.display()))?;
    let mut w = BufWriter::new(file);
    let io = |e: std::io::Error| e.to_string();
    let (mut pos, mut central, mut decrypted) = (0u64, vec![], 0);
    for e in &entries {
        let encrypted = e.flags & ENCRYPTED != 0;
        let size = if encrypted { e.csize.saturating_sub(HEADER_LEN) } else { e.csize };
        let local = local_header(e, size);
        w.write_all(&local).map_err(io)?;
        central.extend_from_slice(&central_header(e, size, pos));

        let start = data.offset(e)?;
        let mut k = keys;
        let mut at = 0u64;
        while at < e.csize {
            let n = CHUNK.min(e.csize - at);
            let mut chunk = data.rd.at(start + at, n as usize)?;
            let skip = if encrypted {
                chunk.iter_mut().for_each(|c| *c = k.decrypt(*c));
                HEADER_LEN.saturating_sub(at).min(n) as usize
            } else {
                0
            };
            w.write_all(&chunk[skip..]).map_err(io)?;
            at += n;
        }
        pos += local.len() as u64 + size;
        decrypted += encrypted as usize;
    }
    let count = entries.len() as u16;
    let mut eocd = b"PK\x05\x06".to_vec();
    for v in [0u16, 0, count, count] {
        eocd.extend_from_slice(&v.to_le_bytes());
    }
    eocd.extend_from_slice(&(central.len() as u32).to_le_bytes());
    eocd.extend_from_slice(&(pos as u32).to_le_bytes());
    eocd.extend_from_slice(&0u16.to_le_bytes());
    w.write_all(&central).map_err(io)?;
    w.write_all(&eocd).map_err(io)?;
    w.flush().map_err(io)?;
    Ok(decrypted)
}

/// Without a data descriptor: the sizes and the CRC go into the headers.
fn plain_flags(e: &ZipEntry) -> u16 {
    e.flags & !(ENCRYPTED | DATA_DESCRIPTOR)
}

fn local_header(e: &ZipEntry, size: u64) -> Vec<u8> {
    let mut h = b"PK\x03\x04".to_vec();
    for v in [e.version_needed, plain_flags(e), e.method, e.time, e.date] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    for v in [e.crc, size as u32, e.usize as u32] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    for v in [e.raw_name.len() as u16, 0] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    h.extend_from_slice(&e.raw_name);
    h
}

fn central_header(e: &ZipEntry, size: u64, local_offset: u64) -> Vec<u8> {
    let mut h = b"PK\x01\x02".to_vec();
    for v in [e.version_made, e.version_needed, plain_flags(e), e.method, e.time, e.date] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    for v in [e.crc, size as u32, e.usize as u32] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    for v in [e.raw_name.len() as u16, 0, 0, 0, 0] {
        h.extend_from_slice(&v.to_le_bytes());
    }
    h.extend_from_slice(&e.external_attributes.to_le_bytes());
    h.extend_from_slice(&(local_offset as u32).to_le_bytes());
    h.extend_from_slice(&e.raw_name);
    h
}
