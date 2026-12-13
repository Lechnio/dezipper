// Author: Lechnio (https://github.com/Lechnio)
//! Each format's kernel and its arguments (those after the common mask ones).

use super::{R, ZIP_STORED};
use crate::archive::Kind;
use crate::check::CRC_TABLE;

/// The encryption header that precedes every ZipCrypto file's data.
const HEADER_LEN: usize = 12;
use opencl3::context::Context;
use opencl3::kernel::ExecuteKernel;
use opencl3::memory::{Buffer, CL_MEM_COPY_HOST_PTR, CL_MEM_READ_ONLY};

pub(super) enum FormatArgs {
    Rar5 { iterations: u32, salt: Buffer<u32>, check_even: u32, check_odd: u32 },
    ZipAes { salt: Buffer<u32>, salt_words: u32, block_index: u32, verifier_word: u32, verifier: u32 },
    ZipCrypto {
        stored: bool,
        headers: Buffer<u8>,
        checks: Buffer<u8>,
        files: u32,
        body: Buffer<u8>,
        body_len: u32,
        crc32: u32,
        unp_size: u64,
        known: Buffer<u8>,
        known_len: u32,
        crc_table: Buffer<u32>,
    },
    Rar3 { salt: Buffer<u8> },
    SevenZip { salt: Buffer<u8>, salt_len: u32, cycles: u32 },
}

impl FormatArgs {
    pub fn new(kind: &Kind, ctx: &Context) -> R<Self> {
        match kind {
            Kind::Rar5 { salt, kdf, check } => {
                let check = be_words(check);
                Ok(FormatArgs::Rar5 {
                    iterations: (1 << kdf) + 32,
                    salt: const_buf(ctx, &be_words(salt))?,
                    check_even: check[0],
                    check_odd: check[1],
                })
            }
            Kind::ZipAes { salt, klen, verifier, .. } => {
                // The verifier follows the two keys: byte 2*klen of the PBKDF2 output,
                // always the start of a word inside a 20-byte SHA-1 block.
                let at = 2 * klen;
                debug_assert!(at % 20 % 4 == 0 && salt.len() % 4 == 0);
                Ok(FormatArgs::ZipAes {
                    salt: const_buf(ctx, &be_words(salt))?,
                    salt_words: (salt.len() / 4) as u32,
                    block_index: (at / 20 + 1) as u32,
                    verifier_word: (at % 20 / 4) as u32,
                    verifier: u16::from_be_bytes(*verifier) as u32,
                })
            }
            Kind::ZipCrypto { files } => {
                let headers: Vec<u8> = files.iter().flat_map(|f| f.data[..HEADER_LEN].iter().copied()).collect();
                let checks: Vec<u8> = files.iter().map(|f| f.check_byte).collect();
                let test = &files[0];
                let body = &test.data[HEADER_LEN..];
                Ok(FormatArgs::ZipCrypto {
                    stored: test.method == ZIP_STORED,
                    headers: const_buf(ctx, &headers)?,
                    checks: const_buf(ctx, &checks)?,
                    files: files.len() as u32,
                    body: const_buf(ctx, body)?,
                    body_len: body.len() as u32,
                    crc32: test.crc,
                    unp_size: test.unp_size,
                    known: const_buf(ctx, &test.known_start)?,
                    known_len: test.known_start.len() as u32,
                    crc_table: const_buf(ctx, &CRC_TABLE)?,
                })
            }
            Kind::Rar3Hp { salt, .. } | Kind::Rar3File { salt, .. } => Ok(FormatArgs::Rar3 { salt: const_buf(ctx, salt)? }),
            Kind::SevenZip(sz) => Ok(FormatArgs::SevenZip {
                salt: const_buf(ctx, &sz.salt)?,
                salt_len: sz.salt.len() as u32,
                cycles: sz.cycles as u32,
            }),
        }
    }

    /// Key-derivation kernels hand back a key per candidate, not filter hits.
    pub fn returns_keys(&self) -> bool {
        matches!(self, FormatArgs::Rar3 { .. } | FormatArgs::SevenZip { .. })
    }

    pub fn kernel_name(&self) -> &'static str {
        match self {
            FormatArgs::Rar5 { .. } => "rar5",
            FormatArgs::ZipAes { .. } => "zipaes",
            FormatArgs::ZipCrypto { stored: true, .. } => "zipcrypto_stored",
            FormatArgs::ZipCrypto { stored: false, .. } => "zipcrypto_deflate",
            FormatArgs::Rar3 { .. } => "rar3",
            FormatArgs::SevenZip { .. } => "sevenzip",
        }
    }

    pub unsafe fn bind(&self, exec: &mut ExecuteKernel) {
        unsafe {
            match self {
                FormatArgs::Rar5 { iterations, salt, check_even, check_odd } => {
                    exec.set_arg(iterations).set_arg(salt).set_arg(check_even).set_arg(check_odd);
                }
                FormatArgs::ZipAes { salt, salt_words, block_index, verifier_word, verifier } => {
                    exec.set_arg(salt).set_arg(salt_words).set_arg(block_index).set_arg(verifier_word).set_arg(verifier);
                }
                FormatArgs::ZipCrypto { headers, checks, files, body, body_len, crc32, unp_size, known, known_len, crc_table, .. } => {
                    exec.set_arg(headers)
                        .set_arg(checks)
                        .set_arg(files)
                        .set_arg(body)
                        .set_arg(body_len)
                        .set_arg(crc32)
                        .set_arg(unp_size)
                        .set_arg(known)
                        .set_arg(known_len)
                        .set_arg(crc_table);
                }
                FormatArgs::Rar3 { salt } => {
                    exec.set_arg(salt);
                }
                FormatArgs::SevenZip { salt, salt_len, cycles } => {
                    exec.set_arg(salt).set_arg(salt_len).set_arg(cycles);
                }
            }
        }
    }
}

/// A read-only buffer holding `data`; an empty slice gets a one-element buffer
/// that is never read (its pointer must not be handed to the driver to copy).
pub(super) fn const_buf<T: Copy>(ctx: &Context, data: &[T]) -> R<Buffer<T>> {
    let buffer = if data.is_empty() {
        unsafe { Buffer::<T>::create(ctx, CL_MEM_READ_ONLY, 1, std::ptr::null_mut()) }
    } else {
        unsafe { Buffer::<T>::create(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, data.len(), data.as_ptr() as *mut _) }
    };
    buffer.map_err(|e| e.to_string())
}

/// Bytes as big-endian 32-bit words, the way the SHA kernels read them.
fn be_words(bytes: &[u8]) -> Vec<u32> {
    bytes.chunks(4).map(|c| c.iter().enumerate().fold(0, |w, (i, &b)| w | (b as u32) << (24 - 8 * i))).collect()
}
