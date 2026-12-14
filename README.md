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
  <img src="https://img.shields.io/badge/CUDA-NVIDIA-76B900?style=flat-square&logo=nvidia&logoColor=white" alt="CUDA on NVIDIA"/>
  <img src="https://img.shields.io/badge/OpenCL-AMD%20%7C%20Intel%20%7C%20NVIDIA-ED1C24?style=flat-square&logo=khronosgroup&logoColor=white" alt="OpenCL on AMD, Intel and NVIDIA"/>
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
GPU (CUDA on NVIDIA, OpenCL on the others; drivers loaded dynamically).

## Compared with hashcat

[hashcat](https://github.com/hashcat/hashcat) **8.1.0** against dezipper on the
same RTX 4070 Ti SUPER and the same targets. dezipper runs with its default
(`--gpu-api auto`: on NVIDIA it measures CUDA and OpenCL at start-up and keeps
the faster one); hashcat runs on whichever of its CUDA and OpenCL backends was
faster for the format.

| Format (hashcat mode) | dezipper | hashcat 8.1.0 | dezipper vs hashcat |
|---|---|---|---|
| RAR5, KDF 2^15 (`-m 13000`) | 147 k H/s | 136 k H/s (CUDA) | 1.1× |
| RAR 3.x `-hp` (`-m 12500`) | 197 k H/s | 150 k H/s (CUDA) | 1.3× |
| RAR 3.x stored 4 KB file (`-m 23700`) | 197 k H/s | 121 k H/s (OpenCL) | 1.6× |
| ZIP AES-128 (`-m 13600`) | 11.2 M H/s | 10.7 M H/s (CUDA) | 1.05× |
| ZIP AES-192 (`-m 13600`) | 11.2 M H/s | 10.6 M H/s (CUDA) | 1.05× |
| ZIP AES-256 (`-m 13600`) | 11.2 M H/s | 10.6 M H/s (CUDA) | 1.05× |
| ZipCrypto deflate, 64 KB file (`-m 17200`) | 50.0 G H/s | 16.0 G H/s (OpenCL) | 3.1× |
| ZipCrypto stored, 1 KB file (`-m 17210`) | 38.3 G H/s | 2.0 G H/s (CUDA) | 19× |
| ZipCrypto stored, 64 KB file (`-m 17210`) | 1.99 G H/s | 27.6 M H/s (OpenCL) | 72× |
| 7z, encrypted header (`-m 11600`) | 54.1 k H/s | 40.1 k H/s (OpenCL) | 1.3× |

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

## Performance (RTX 4070 Ti SUPER)

| Format | GPU, CUDA | GPU, OpenCL |
|---|---|---|
| RAR5 (KDF 2^15) | ~147 000 H/s | ~150 000 H/s |
| RAR 3.x/4.x `-hp` | ~189 000 H/s | ~198 000 H/s |
| RAR 3.x/4.x file (4 KB, stored) | ~188 000 H/s | ~198 000 H/s |
| ZIP AES-128/192/256 | ~10 800 000 H/s | ~11 200 000 H/s |
| ZipCrypto (deflate) | ~49 800 000 000 H/s | ~47 700 000 000 H/s |
| ZipCrypto (stored, 1 KB file) | ~38 500 000 000 H/s | ~37 700 000 000 H/s |
| ZipCrypto (stored, 64 KB file) | ~1 990 000 000 H/s | ~1 980 000 000 H/s |
| ZipCrypto (stored, 1 MB file) | ~120 000 000 H/s | ~120 000 000 H/s |
| 7z (KDF 2^19) | ~52 600 H/s | ~54 400 H/s |

The default `--gpu-api auto` runs each format on the faster of the two.

A stored ZipCrypto file has no cheap early test: every 256th password passes
the check byte and needs the whole file decrypted for its CRC, so the speed
falls roughly in proportion to the size of the smallest encrypted file.

RAR and ZIP AES measured with `bench_all` (see below) on synthetic targets,
each run lasting at least 10 s so that start-up (GPU context, kernel build)
barely lowers the result; ZipCrypto and 7z on real archives (`-u`, 9 and 5
characters), the speed shown after 35 s.

## Building

```powershell
cargo build --release
# result: target\release\dezipper.exe
```

Running on the GPU needs only the graphics driver. AMD and Intel GPUs run on
OpenCL. An NVIDIA GPU can run on CUDA or OpenCL: a speed test of a fraction of
a second at the start picks the faster one for the archive's format (the two
compilers do better on different kernels), and OpenCL takes over if CUDA cannot
start. `--gpu-api cuda|opencl` picks one API.

The CUDA kernels are compiled while building, by NVIDIA's NVRTC library.
`.\scripts\cargo.cmd` fetches it once into `.tools\` of the repository (with
pip, nothing is installed outside the project) and runs cargo with it:

```powershell
.\scripts\cargo.cmd                  # cargo build --release, with CUDA
.\scripts\cargo.cmd test --release   # any cargo command
```

A plain `cargo build` also works: without NVRTC it builds without CUDA, and
NVIDIA GPUs run on OpenCL.

## Tests and benchmarks

```powershell
cargo test --release                                   # unit + end-to-end tests (CPU)
cargo test --release gpu_finds -- --ignored --test-threads=1   # GPU, incl. the multi-device path
$env:BENCH_GPU_ONLY=1; cargo test --release bench_all -- --ignored --nocapture   # GPU H/s for every format
$env:BENCH_ONLY="rar3"; cargo test --release bench_all -- --ignored --nocapture  # only some formats
```

The end-to-end tests build synthetic targets for every format with independent
reference code (the `pbkdf2`/`hmac` crates, the straightforward RAR 3.x KDF)
and require both the CPU and the GPU path to find the password.
