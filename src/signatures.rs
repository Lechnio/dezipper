// Author: Lechnio (https://github.com/Lechnio)
//! Bytes that files of a given type always contain, recognised by the file
//! name's extension. The header (the magic at the start) serves
//! the early password check; all known bytes together serve the ZipCrypto attack.
//!
//! The list lives in signatures.toml at the repository root; build.rs turns
//! it into the `SIGNATURES` table below at compile time.

pub struct Signature {
    pub name: &'static str,
    extensions: &'static [&'static str],
    /// The magic bytes at the start of the file.
    pub header: &'static [u8],
    /// More known bytes: (offset, bytes); a negative offset counts from the end.
    pub known: &'static [(i64, &'static [u8])],
    /// Enough known bytes for the ZipCrypto attack (worked out by build.rs).
    pub attack: bool,
}

include!(concat!(env!("OUT_DIR"), "/signatures.rs"));

impl Signature {
    /// Every known byte of a file of `size` bytes, as (offset, byte), in order.
    pub fn known_bytes(&self, size: u64) -> Vec<(u64, u8)> {
        let mut out: Vec<(u64, u8)> = self.header.iter().enumerate().map(|(i, &b)| (i as u64, b)).collect();
        for &(offset, bytes) in self.known {
            let at = if offset < 0 { size as i64 + offset } else { offset };
            out.extend(bytes.iter().enumerate().filter(|_| at >= 0).map(|(i, &b)| (at as u64 + i as u64, b)));
        }
        out.retain(|&(o, _)| o < size);
        out.sort_by_key(|&(o, _)| o);
        out.dedup_by_key(|&mut (o, _)| o);
        out
    }

    /// The smallest file size in which the bytes known from the start and
    /// those known from the end do not meet.
    pub fn min_size(&self) -> u64 {
        let front = self.known.iter().filter(|(o, _)| *o >= 0).map(|(o, b)| *o as u64 + b.len() as u64).fold(self.header.len() as u64, u64::max);
        let back = self.known.iter().filter(|(o, _)| *o < 0).map(|(o, _)| o.unsigned_abs()).max().unwrap_or(0);
        front + back
    }

    /// The header, extended by known bytes that continue it without a gap:
    /// what the early password check compares the start of a file with.
    pub fn known_prefix(&self) -> Vec<u8> {
        let mut prefix = self.header.to_vec();
        let mut segments: Vec<_> = self.known.iter().filter(|(o, _)| *o >= 0).collect();
        segments.sort_by_key(|(o, _)| *o);
        for (o, b) in segments {
            if *o as usize == prefix.len() {
                prefix.extend_from_slice(b);
            }
        }
        prefix
    }
}

/// The main extension of every type usable for the ZipCrypto attack.
pub fn attack_extensions() -> Vec<&'static str> {
    SIGNATURES.iter().filter(|s| s.attack).filter_map(|s| s.extensions.first().copied()).collect()
}

/// The signature for a file name, by its extension.
pub fn for_name(name: &str) -> Option<&'static Signature> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    SIGNATURES.iter().find(|s| s.extensions.contains(&ext.as_str()))
}

/// These hold for whatever signatures.toml contains.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_entry_is_usable() {
        assert!(!SIGNATURES.is_empty());
        for s in SIGNATURES {
            assert!(!s.header.is_empty() && !s.extensions.is_empty(), "{}", s.name);
            assert!(s.known_prefix().starts_with(s.header), "{}", s.name);
            let size = s.min_size() + 100;
            let known = s.known_bytes(size);
            assert!(known.windows(2).all(|w| w[0].0 < w[1].0), "{}: known bytes overlap", s.name);
            assert!(known.iter().all(|&(o, _)| o < size), "{}", s.name);
            let header: Vec<u8> = known.iter().take(s.header.len()).map(|&(_, b)| b).collect();
            assert_eq!(header, s.header, "{}", s.name);
        }
    }

    /// The table's `attack` flags come from the same rule build.rs applies.
    #[test]
    fn attack_flags_follow_the_rule() {
        for s in SIGNATURES {
            let known: Vec<(i64, Vec<u8>)> = s.known.iter().map(|&(o, b)| (o, b.to_vec())).collect();
            assert_eq!(s.attack, crate::signature_compile::attack_ready(s.header.len() as u64, &known), "{}", s.name);
        }
    }

    #[test]
    fn every_extension_is_found_case_insensitively() {
        for s in SIGNATURES {
            for ext in s.extensions {
                let found = for_name(&format!("dir/File.{}", ext.to_ascii_uppercase())).unwrap();
                assert!(std::ptr::eq(found, s), "{ext}");
            }
        }
        assert!(for_name("README").is_none());
    }
}
