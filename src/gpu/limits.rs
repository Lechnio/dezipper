// Author: Lechnio (https://github.com/Lechnio)
//! Sizes the kernels are compiled with. Shared with build.rs, which builds the
//! CUDA kernels with the same values the OpenCL ones get at run time.

/// Filter hits one batch can report; ZipCrypto's filter passes roughly one candidate in 10^4.
pub const HIT_CAP: usize = 1 << 20;
/// The RAR 3.x and 7z kernels keep the per-candidate chunk in local memory, sized for this.
pub const KDF_MAX_PW: usize = 16;
pub const SEVENZIP_MAX_SALT: usize = 16;
/// Password prefixes per work-item of the stored ZipCrypto kernel: enough
/// candidates per work-group to give each of its threads one to check in full.
pub const ZC_STORED_PREFIXES: u64 = 16;

/// Preprocessor definitions for either compiler.
pub fn kernel_defines() -> Vec<String> {
    vec![
        format!("-DHIT_CAP={HIT_CAP}u"),
        format!("-DKDF_MAX_PW={KDF_MAX_PW}"),
        format!("-DSEVENZIP_MAX_SALT={SEVENZIP_MAX_SALT}"),
        format!("-DZC_STORED_PREFIXES={ZC_STORED_PREFIXES}u"),
    ]
}
