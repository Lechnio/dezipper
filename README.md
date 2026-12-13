# dezipper

<p align="center">
  <img src="assets/icon.png" width="160" alt="dezipper icon: a folder with its zipper open and bytes spilling out"/>
</p>

<p align="center">
  <b>Password recovery for encrypted RAR, ZIP and 7z archives, accelerated on the GPU.</b>
</p>

<p align="center">
  <a href="https://github.com/Lechnio/dezipper/actions/workflows/build.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lechnio/dezipper/build.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=build" alt="Build"/></a>
  <a href="https://github.com/Lechnio/dezipper/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/Lechnio/dezipper/tests.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=tests" alt="Tests"/></a>
  <img src="https://img.shields.io/badge/Windows-x64-0078D4?style=flat-square&logo=data:image/svg%2bxml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciIHZpZXdCb3g9IjAgMCAyNCAyNCI+PHBhdGggZmlsbD0id2hpdGUiIGQ9Ik0wIDBoMTF2MTFIMHptMTMgMGgxMXYxMUgxM3pNMCAxM2gxMXYxMUgwem0xMyAwaDExdjExSDEzeiIvPjwvc3ZnPg==" alt="Windows x64"/>
  <img src="https://img.shields.io/badge/OpenCL-GPU%20accelerated-ED1C24?style=flat-square&logo=khronosgroup&logoColor=white" alt="OpenCL GPU accelerated"/>
  <img src="https://img.shields.io/badge/Rust-2024-B7410E?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024"/>
  <img src="https://img.shields.io/badge/RAR%20%7C%20ZIP%20%7C%207z-supported-4C9A2A?style=flat-square" alt="RAR, ZIP and 7z"/>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-GPL--3.0-A42E2B?style=flat-square&logo=gnu&logoColor=white" alt="GPL-3.0"/></a>
</p>

<p align="center">
  <a href="https://buymeacoffee.com/Lechnio"><img src="https://img.shields.io/badge/Support%20my%20work-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Support my work"/></a>
</p>

A single executable (`dezipper.exe`) for analyzing and recovering the password
of a RAR, ZIP or 7z archive. There is nothing to install: it does not need
WinRAR, 7-Zip, hashcat or John. It computes on the CPU (all threads) or on the
GPU (OpenCL, driver loaded dynamically).

```powershell
PS X:\dezipper\target\release> .\dezipper.exe --gpu --max 8 -nl .\test-archive.zip
22:34:21 [INFO] Archive     : .\test-archive.zip (537 798 B)
22:34:21 [INFO] Format      : ZIP
22:34:21 [INFO] Encryption  : ZipCrypto (traditional PKWARE encryption, weak)
22:34:21 [INFO]   Test file   : dezipper.exe (537640 B packed, 1200128 B), encrypted files: 1
22:34:21 [INFO]   Compression : method 8 (deflate)
22:34:21 [INFO]   CRC32       : a4445b81
22:34:21 [INFO]   Check bytes : a4 (from 1 files)
22:34:21 [INFO] Hash (hashcat -m 17200, John the Ripper):
22:34:21 [INFO]   $pkzip2$1*1*2*0*83428*125000*a4445b81*0*2a*8*83428*a444*89b2*dc13281a6452ff3ef01c82e353ce9918c7f4733214a65cec8a92da52b9b038358d2fa54f39d577b7fece50caee72e47351f...97a9316a1e55e82c899a7d37d8488a*$/pkzip2$ (1075351 characters)
22:34:21 [INFO] Hash saved to: .\test-archive.zip.hash
22:34:21 [INFO] Attack      : mask, set of 36 characters, length 1-8, 2 901 713 047 668 combinations
22:34:21 [INFO] GPU: NVIDIA GeForce RTX 4070 Ti SUPER (NVIDIA Corporation, 66 compute units, 2625 MHz)
22:34:21 [INFO] GPU mode: mask attack, 2 901 713 047 668 combinations, length 1-8
22:34:26 [INFO] Progress: 200 862 224 388 / 2 901 713 047 668 (6.922%), 38 585 576 021 H/s, remaining ~1.2 min
22:34:31 [INFO] Progress: 407 020 654 404 / 2 901 713 047 668 (14.027%), 39 682 003 431 H/s, remaining ~1.0 min
22:34:36 [INFO] Progress: 613 179 084 420 / 2 901 713 047 668 (21.132%), 39 770 704 624 H/s, remaining ~58 s
22:34:41 [INFO] Progress: 819 337 514 436 / 2 901 713 047 668 (28.236%), 39 939 594 990 H/s, remaining ~52 s
22:34:46 [INFO] Progress: 1 021 200 977 160 / 2 901 713 047 668 (35.193%), 39 809 447 232 H/s, remaining ~47 s
22:34:51 [INFO] Progress: 1 227 359 407 176 / 2 901 713 047 668 (42.298%), 39 876 797 063 H/s, remaining ~42 s
22:34:56 [INFO] Progress: 1 433 517 837 192 / 2 901 713 047 668 (49.402%), 39 945 504 843 H/s, remaining ~37 s
22:35:02 [INFO] Progress: 1 639 676 267 208 / 2 901 713 047 668 (56.507%), 39 991 054 751 H/s, remaining ~32 s
22:35:07 [INFO] Progress: 1 845 834 697 224 / 2 901 713 047 668 (63.612%), 40 024 232 598 H/s, remaining ~26 s
22:35:12 [INFO] Progress: 2 051 993 127 240 / 2 901 713 047 668 (70.717%), 40 048 551 170 H/s, remaining ~21 s
22:35:13 [INFO] ========================================
22:35:13 [INFO] PASSWORD FOUND: "pope2137"
22:35:13 [INFO] ========================================
```

## Supported archives

| Format | Encryption | Detection + hash (hashcat mode) | CPU cracking | GPU cracking |
|---|---|---|---|---|
| RAR5 (WinRAR 5+) | AES-256, PBKDF2-SHA256 | ✅ (`-m 13000`) | ✅ | ✅ |
| RAR 3.x/4.x `-hp` | AES-128, SHA-1 ×262144 | ✅ (`-m 12500`) | ✅ | ✅ (ASCII character sets) |
| RAR 3.x/4.x files (stored) | AES-128 | ✅ (`-m 23700`) | ✅ | ✅ (ASCII character sets) |
| RAR 3.x/4.x files (compressed) | AES-128 | ✅ (`-m 23800`) | ❌ (hash only) | ❌ |
| ZIP ZipCrypto | PKWARE (weak) | ✅ (`-m 17200` deflate, `-m 17210` stored) | ✅ | ✅ (stored and deflated files) |
| ZIP WinZip AES | AES-128/192/256 | ✅ (`-m 13600`) | ✅ | ✅ |
| 7z (7-Zip) | AES-256, SHA-256 ×2^19 | ✅ (`-m 11600`) | ✅ | ✅ (ASCII character sets) |

For 7z, files compressed with LZMA, LZMA2, PPMd, BZip2, Deflate or stored are
supported, and so are archives with encrypted file names (`-mhe`). hashcat 8.1.0
rejects 7z hashes of PPMd and BZip2 data, but dezipper cracks them itself. When 7-Zip also put a
filter such as BCJ (used for executables) behind the compression, a match can
only be checked by an exact unpack: it is reported as a *possible password*.
`.tar.gz` and `.tgz` have no password at all; an "encrypted tar.gz" is always
wrapped in something else (GnuPG, OpenSSL, age, or a ZIP/7z with a password).

The extracted hash is compatible with the **hashcat / John the Ripper** format
and is saved next to the archive as `<archive>.hash`, so it can be moved to a
more powerful machine if needed. The `-m` numbers are hashcat's hash modes:
the value to pass to hashcat for that hash, e.g. `hashcat -m 13000 archive.rar.hash -a 3 ?l?l?l?l`.
John the Ripper recognizes the format by itself.

## Usage

```powershell
dezipper backup.zip --hash                  # only show the encryption and the hash
dezipper photos.rar -n --max 6              # digits, up to 6 characters
dezipper notes.7z -l -n --max 8 --gpu       # lowercase letters and digits on the GPU
dezipper secret.zip -a --min 4 --max 6      # every printable ASCII character, 4 to 6 long
dezipper docs.rar -w passwords.txt          # dictionary attack with rules
dezipper photos.rar --resume                # continue after Ctrl+C
dezipper old.zip --known-file report.pdf    # ZipCrypto: decrypt with one known file
```

Run `dezipper --help` for every option.

## Compared with hashcat

[hashcat](https://github.com/hashcat/hashcat) **8.1.0** against dezipper on the
same RTX 4070 Ti SUPER, both through OpenCL:

| Format (hashcat mode) | dezipper | hashcat 8.1.0 | dezipper vs hashcat |
|---|---|---|---|
| RAR5, KDF 2^15 (`-m 13000`) | 134 k H/s | 124 k H/s | 1.1× |
| RAR 3.x `-hp` (`-m 12500`) | 159 k H/s | 139 k H/s | 1.1× |
| RAR 3.x stored 4 KB file (`-m 23700`) | 161 k H/s | 117 k H/s | 1.4× |
| ZIP AES-128 (`-m 13600`) | 10.9 M H/s | 10.0 M H/s | 1.1× |
| ZIP AES-192 (`-m 13600`) | 10.9 M H/s | 9.9 M H/s | 1.1× |
| ZIP AES-256 (`-m 13600`) | 10.9 M H/s | 7.0 M H/s | 1.6× |
| ZipCrypto deflate, 64 KB file (`-m 17200`) | 38.0 G H/s | 15.6 G H/s | 2.4× |
| ZipCrypto stored, 1 KB file (`-m 17210`) | 26.5 G H/s | 2.1 G H/s | 13× |
| ZipCrypto stored, 64 KB file (`-m 17210`) | 624 M H/s | 27.7 M H/s | 23× |
| 7z, encrypted header (`-m 11600`) | 41.4 k H/s | 40.9 k H/s | 1.0× |

## Performance (RTX 4070 Ti SUPER / Ryzen 7 5800X)

| Format | CPU (16 threads) | GPU |
|---|---|---|
| RAR5 (KDF 2^15) | ~6 200 H/s | ~133 000 H/s |
| RAR 3.x/4.x `-hp` | ~5 800 H/s | ~162 000 H/s |
| RAR 3.x/4.x file (4 KB, stored) | ~5 600 H/s | ~162 000 H/s |
| ZIP AES-128/192/256 | ~205 000 H/s | ~10 900 000 H/s |
| ZipCrypto (deflate) | ~150 000 000 H/s | ~38 000 000 000 H/s |
| ZipCrypto (stored, 1 KB file) | ~114 000 000 H/s | ~26 000 000 000 H/s |
| ZipCrypto (stored, 64 KB file) | ~8 200 000 H/s | ~620 000 000 H/s |
| ZipCrypto (stored, 1 MB file) | ~500 000 H/s | ~38 000 000 H/s |
| 7z (KDF 2^19) | ~2 800 H/s | ~41 000 H/s |

A stored ZipCrypto file has no cheap early test: every 256th password passes
the check byte and needs the whole file decrypted for its CRC, so the speed
falls roughly in proportion to the size of the smallest encrypted file.

Measured with `cargo test --release bench_all -- --ignored --nocapture` on
synthetic targets for every format, with each GPU run lasting at least 10 s,
so that start-up (OpenCL context, kernel build) does not lower the result.

## Building

```powershell
cargo build --release
# result: target\release\dezipper.exe
```

For GPU operation you only need a graphics card driver with OpenCL support
(NVIDIA/AMD/Intel). No SDK is needed.

## Tests and benchmarks

```powershell
cargo test --release                                   # unit + end-to-end tests (CPU)
cargo test --release gpu_finds -- --ignored --test-threads=1   # GPU, incl. the multi-device path
cargo test --release bench_all -- --ignored --nocapture        # H/s for every format, CPU and GPU
$env:BENCH_ONLY="rar3"; cargo test --release bench_all -- --ignored --nocapture   # only some formats
```

The end-to-end tests build synthetic targets for every format with independent
reference code (the `pbkdf2`/`hmac` crates, the straightforward RAR 3.x KDF)
and require both the CPU and the GPU path to find the password.
