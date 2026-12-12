# archpass

<p align="center">
  <a href="https://buymeacoffee.com/Lechnio"><img src="https://img.shields.io/badge/Support%20my%20work-FFDD00?style=for-the-badge&logo=buymeacoffee&logoColor=black" alt="Support my work"/></a>
</p>

A single executable (`archpass.exe`) for analyzing and recovering the password
of RAR or ZIP archive. There is nothing to install: it does not need
WinRAR, 7-Zip, hashcat or John. It computes on the CPU (all threads) or on the
GPU (OpenCL, driver loaded dynamically).

```powershell
PS X:\archpass\target\release> .\archpass.exe --gpu --max 8 -nl .\test-archive.zip
22:34:21 [INFO] Archive     : .\test-archive.zip (537 798 B)
22:34:21 [INFO] Format      : ZIP
22:34:21 [INFO] Encryption  : ZipCrypto (traditional PKWARE encryption, weak)
22:34:21 [INFO]   Test file   : archpass.exe (537640 B packed, 1200128 B), encrypted files: 1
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
| RAR 3.x/4.x files (compressed) | AES-128 | ✅ (`-m 23800`) | no (hash only) | no |
| ZIP ZipCrypto | PKWARE (weak) | ✅ (`-m 17200` deflate, `-m 17210` stored) | ✅ | ✅ (stored and deflated files) |
| ZIP WinZip AES | AES-128/192/256 | ✅ (`-m 13600`) | ✅ | ✅ |

The extracted hash is compatible with the **hashcat / John the Ripper** format
and is saved next to the archive as `<archive>.hash`, so it can be moved to a
more powerful machine if needed. The `-m` numbers are hashcat's hash modes:
the value to pass to hashcat for that hash, e.g. `hashcat -m 13000 archive.rar.hash -a 3 ?l?l?l?l`.
John the Ripper recognizes the format by itself.

## Usage

```powershell
PS X:\archpass>archpass --help
Analyze and brute-force the password of RAR or ZIP archive

Usage: archpass [OPTIONS] <ARCHIVE>

Arguments:
  <ARCHIVE>  Path to the .rar / .zip archive

Options:
  -n, --numbers          Digits 0-9
  -l, --lower            Lowercase letters a-z [alias: --small]
  -u, --upper            Uppercase letters A-Z [alias: --big]
  -s, --symbols          The remaining printable ASCII characters (space and symbols) [alias: --other]
  -a, --all              Shorthand for -n -l -u -s (all ASCII characters)
  -c, --charset <CHARS>  Custom character set (instead of the flags above)
      --min <MIN>        Minimum password length [default: 1]
      --max <MAX>        Maximum password length [default: 8] [alias: --size]
  -w, --wordlist <FILE>  Dictionary attack with rules (file: one word per line) instead of a mask
      --cpu              Compute on the CPU, all threads (default)
      --gpu              Compute on the GPU via OpenCL
      --threads <N>      Number of CPU threads (default: all)
      --resume           Resume an interrupted run for this archive (flags loaded from the cache)
      --restart          Ignore the saved state and start over
      --hash             Only detect the encryption and show the hash, do not crack
  -h, --help             Print help
  -V, --version          Print version
```

Character sets for the mask attack (can be combined):

| flag | meaning |
|---|---|
| `-n`, `--numbers` | digits `0-9` |
| `-l`, `--lower` | lowercase letters `a-z` |
| `-u`, `--upper` | uppercase letters `A-Z` |
| `-s`, `--symbols` | space and ASCII symbols |
| `-a`, `--all` | all of the above |
| `-c "CHARS"` | custom character set |

Other options:

```

## Interrupting and resuming

Pressing **Ctrl+C** prints a message, finishes the current batch and saves the
state next to the archive as `<archive>.archpass-resume`. The file stores the
flags used (character set / dictionary, length range, device) and the position
the search had reached.

```powershell
# you start a long crack, then interrupt it with Ctrl+C after a while
archpass archive.rar -a --max 8 --gpu

# you resume from exactly that point - no need to repeat the flags
archpass archive.rar --resume
```

- Running with the **same** flags automatically detects the saved state and
  resumes (no `--resume` needed). `--restart` forces a fresh start.
- Resuming never skips a password. The saved position is exact, because every
  batch that was started is finished before saving. Switching devices between runs
  may repeat at most one batch.
- Once the password is found or the range is exhausted, the state file is deleted.

## Performance (RTX 4070 Ti SUPER / Ryzen 7 5800X)

| Format | CPU (16 threads) | GPU |
|---|---|---|
| RAR5 (KDF 2^15) | ~6 200 H/s | ~133 000 H/s |
| RAR 3.x/4.x `-hp` | ~5 800 H/s | ~162 000 H/s |
| RAR 3.x/4.x file (4 KB, stored) | ~5 600 H/s | ~162 000 H/s |
| ZIP AES-128/192/256 | ~205 000 H/s | ~10 000 000 H/s |
| ZipCrypto (deflate) | ~150 000 000 H/s | ~38 000 000 000 H/s |
| ZipCrypto (stored, 13 B file) | ~155 000 000 H/s | ~52 000 000 000 H/s |
| ZipCrypto (stored, 64 KB file) | ~8 300 000 H/s | ~630 000 000 H/s |

Measured with `cargo test --release bench_all -- --ignored --nocapture` on
synthetic targets for every format, with each GPU run lasting at least 10 s,
so that start-up (OpenCL context, kernel build) does not lower the result.

### Compared with hashcat

[hashcat](https://github.com/hashcat/hashcat) **8.1.0** against archpass on the
same RTX 4070 Ti SUPER, both through OpenCL:

| Format (hashcat mode) | archpass | hashcat 8.1.0 | archpass vs hashcat |
|---|---|---|---|
| RAR5, KDF 2^15 (`-m 13000`) | 134 k H/s | 124 k H/s | 1.1× |
| RAR 3.x `-hp` (`-m 12500`) | 159 k H/s | 139 k H/s | 1.1× |
| RAR 3.x stored 4 KB file (`-m 23700`) | 161 k H/s | 117 k H/s | 1.4× |
| ZIP AES-128 (`-m 13600`) | 9.9 M H/s | 10.0 M H/s | 1.0× |
| ZIP AES-192 (`-m 13600`) | 9.6 M H/s | 9.9 M H/s | 1.0× |
| ZIP AES-256 (`-m 13600`) | 9.5 M H/s | 7.0 M H/s | 1.4× |
| ZipCrypto deflate, 64 KB file (`-m 17200`) | 38.0 G H/s | 15.6 G H/s | 2.4× |
| ZipCrypto stored, 1 KB file (`-m 17210`) | 26.5 G H/s | 2.1 G H/s | 13× |
| ZipCrypto stored, 64 KB file (`-m 17210`) | 624 M H/s | 27.7 M H/s | 23× |

Both programs attacked the same targets (hashes exported by archpass, which
hashcat cracks too) with the same mask lengths, each run lasting at least 25 s.
The lead comes from keeping the GPU's warps busy: the expensive final checks are
batched and shared across a work-group instead of stalling the other threads.

**A stored ZipCrypto file** can only be verified by its check byte and CRC-32,
about 40 bits. Past roughly 10^12 tries, wrong passwords start to match too, so
such matches are printed as *possible passwords* and the search goes on; the
list is shown again at the end. A deflated file is verified by decompressing it
exactly, so a match there is the password.

RAR5 and ZIP-AES are intentionally slow to crack. The practical reach is short
passwords, or passwords with a known structure (mask) or close to a dictionary
word.

The hardware is detected at runtime, so the same `archpass.exe` runs on any
x86-64 machine:

- On the CPU, SHA-1/SHA-256 use the SHA-NI instructions and AES uses AES-NI
  whenever the processor has them (checked with CPUID), with a portable
  fallback otherwise. The key derivations call the hash compression function
  directly, without the generic HMAC/PBKDF2 overhead.
- On the GPU, every discrete card is used at once. Each card pulls batches from
  a shared queue, so a faster card simply takes more of them. An integrated GPU
  is used only when there is no discrete one. The work-group size is taken from
  what the driver reports for the kernel.

## Building

```powershell
cargo build --release
# result: target\release\archpass.exe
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
