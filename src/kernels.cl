// Author: Lechnio (https://github.com/Lechnio)
// OpenCL kernels: mask candidate generation + PBKDF2 for RAR5 and ZIP-AES,
// the SHA-1 / SHA-256 key derivations of RAR 3.x and 7-Zip, and key schedule
// + deflate / CRC filters for ZipCrypto.
// Each work-item tests the password with index (base + global_id).
//
// All hashing works on big-endian 32-bit words. Every PBKDF2 iteration hashes
// one previous digest, so the padding words are compile-time constants and the
// fully unrolled rounds let the compiler drop their share of the work.

typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  u64;

// HIT_CAP comes from the host (-D HIT_CAP=...).
#define KEY_WORDS 16

// result[0] = hit counter, result[1..] = ids (gid) to confirm on the CPU.
inline void emit_hit(__global u32* result, u32 gid) {
    u32 slot = atomic_inc(&result[0]);
    if (slot < HIT_CAP) result[slot + 1] = gid;
}

// The password of length plen and index idx (a number in base cs_len) as
// big-endian words, zero-padded to one HMAC key block.
inline void candidate_words(u64 idx, __constant u8* cs, u32 cs_len, u32 plen, u32* key) {
    for (int i = 0; i < KEY_WORDS; i++) key[i] = 0;
    for (int i = (int)plen - 1; i >= 0; i--) {
        key[i >> 2] |= (u32)cs[idx % cs_len] << (24 - ((i & 3) << 3));
        idx /= cs_len;
    }
}

#define CH(x, y, z)  bitselect((z), (y), (x))
#define MAJ(x, y, z) bitselect((x), (y), (x) ^ (z))
#define ROTL(x, n)   rotate((u32)(x), (u32)(n))

// ================================================================= SHA-256
__constant u32 K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};

#define BSIG0(x) (ROTL(x,30) ^ ROTL(x,19) ^ ROTL(x,10))
#define BSIG1(x) (ROTL(x,26) ^ ROTL(x,21) ^ ROTL(x,7))
#define SSIG0(x) (ROTL(x,25) ^ ROTL(x,14) ^ ((x) >> 3))
#define SSIG1(x) (ROTL(x,15) ^ ROTL(x,13) ^ ((x) >> 10))

inline void sha256_init(u32* st) {
    st[0]=0x6a09e667; st[1]=0xbb67ae85; st[2]=0x3c6ef372; st[3]=0xa54ff53a;
    st[4]=0x510e527f; st[5]=0x9b05688c; st[6]=0x1f83d9ab; st[7]=0x5be0cd19;
}

// Compresses one block; w[16] is used as the rolling message schedule and is clobbered.
inline void sha256_block(u32* st, u32* w) {
    u32 a=st[0], b=st[1], c=st[2], d=st[3], e=st[4], f=st[5], g=st[6], h=st[7];
    #pragma unroll
    for (int i = 0; i < 64; i++) {
        if (i >= 16)
            w[i & 15] += SSIG1(w[(i - 2) & 15]) + w[(i - 7) & 15] + SSIG0(w[(i - 15) & 15]);
        u32 t1 = h + BSIG1(e) + CH(e, f, g) + K256[i] + w[i & 15];
        u32 t2 = BSIG0(a) + MAJ(a, b, c);
        h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e; st[5]+=f; st[6]+=g; st[7]+=h;
}

inline void hmac256_pads(const u32* key, u32* ip, u32* op) {
    u32 w[16];
    for (int i = 0; i < 16; i++) w[i] = key[i] ^ 0x36363636;
    sha256_init(ip); sha256_block(ip, w);
    for (int i = 0; i < 16; i++) w[i] = key[i] ^ 0x5c5c5c5c;
    sha256_init(op); sha256_block(op, w);
}

// Outer HMAC hash over the 32-byte inner digest; the result goes to out.
inline void hmac256_outer(const u32* op, const u32* inner, u32* out) {
    u32 w[16];
    for (int i = 0; i < 8; i++) { w[i] = inner[i]; out[i] = op[i]; }
    w[8] = 0x80000000;
    for (int i = 9; i < 15; i++) w[i] = 0;
    w[15] = (64 + 32) * 8;
    sha256_block(out, w);
}

// u = HMAC(u): one PBKDF2 iteration.
inline void hmac256_iterate(const u32* ip, const u32* op, u32* u) {
    u32 w[16], st[8];
    for (int i = 0; i < 8; i++) { w[i] = u[i]; st[i] = ip[i]; }
    w[8] = 0x80000000;
    for (int i = 9; i < 15; i++) w[i] = 0;
    w[15] = (64 + 32) * 8;
    sha256_block(st, w);
    hmac256_outer(op, st, u);
}

__kernel void rar5(__constant u8* cs, u32 cs_len, u32 plen, u64 base, u64 n,
                   u32 iters, __constant u32* salt, u32 check_even, u32 check_odd,
                   __global u32* result) {
    u64 gid = get_global_id(0);
    if (gid >= n) return;
    u32 key[KEY_WORDS], ip[8], op[8];
    candidate_words(base + gid, cs, cs_len, plen, key);
    hmac256_pads(key, ip, op);

    // U1 = HMAC(salt || 00 00 00 01): 16 + 4 bytes, padded to one block
    u32 w[16], st[8], u[8], t[8];
    for (int i = 0; i < 4; i++) w[i] = salt[i];
    w[4] = 1;
    w[5] = 0x80000000;
    for (int i = 6; i < 15; i++) w[i] = 0;
    w[15] = (64 + 20) * 8;
    for (int i = 0; i < 8; i++) st[i] = ip[i];
    sha256_block(st, w);
    hmac256_outer(op, st, u);

    for (int i = 0; i < 8; i++) t[i] = u[i];
    for (u32 it = 1; it < iters; it++) {
        hmac256_iterate(ip, op, u);
        for (int i = 0; i < 8; i++) t[i] ^= u[i];
    }
    if ((t[0] ^ t[2] ^ t[4] ^ t[6]) == check_even && (t[1] ^ t[3] ^ t[5] ^ t[7]) == check_odd)
        emit_hit(result, (u32)gid);
}

// ================================================================= SHA-1
inline void sha1_init(u32* st) {
    st[0]=0x67452301; st[1]=0xEFCDAB89; st[2]=0x98BADCFE; st[3]=0x10325476; st[4]=0xC3D2E1F0;
}

inline void sha1_block(u32* st, u32* w) {
    u32 a=st[0], b=st[1], c=st[2], d=st[3], e=st[4];
    #pragma unroll
    for (int i = 0; i < 80; i++) {
        if (i >= 16)
            w[i & 15] = ROTL(w[(i - 3) & 15] ^ w[(i - 8) & 15] ^ w[(i - 14) & 15] ^ w[i & 15], 1);
        u32 f, k;
        if (i < 20)      { f = CH(b, c, d);  k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d;    k = 0x6ed9eba1; }
        else if (i < 60) { f = MAJ(b, c, d); k = 0x8f1bbcdc; }
        else             { f = b ^ c ^ d;    k = 0xca62c1d6; }
        u32 t = ROTL(a, 5) + f + e + k + w[i & 15];
        e = d; d = c; c = ROTL(b, 30); b = a; a = t;
    }
    st[0]+=a; st[1]+=b; st[2]+=c; st[3]+=d; st[4]+=e;
}

inline void hmac1_pads(const u32* key, u32* ip, u32* op) {
    u32 w[16];
    for (int i = 0; i < 16; i++) w[i] = key[i] ^ 0x36363636;
    sha1_init(ip); sha1_block(ip, w);
    for (int i = 0; i < 16; i++) w[i] = key[i] ^ 0x5c5c5c5c;
    sha1_init(op); sha1_block(op, w);
}

// SHA-1 of a 20-byte message that follows one 64-byte block (an HMAC pad).
// The full 80-word schedule with its constant words lets the compiler fold
// them away; a rolling 16-word schedule hides most of them. ~9% faster.
#define S1R(f, k, wv) { u32 t_ = ROTL(a,5) + (f) + e + (k) + (wv); e = d; d = c; c = ROTL(b,30); b = a; a = t_; }
inline void sha1_20(const u32* init, const u32* m, u32* out) {
    u32 a=init[0], b=init[1], c=init[2], d=init[3], e=init[4];
    u32 W[80];
    W[0]=m[0]; W[1]=m[1]; W[2]=m[2]; W[3]=m[3]; W[4]=m[4];
    W[5]=0x80000000; for (int i = 6; i < 15; i++) W[i] = 0; W[15] = (64 + 20) * 8;
    #pragma unroll
    for (int i = 16; i < 80; i++) W[i] = ROTL(W[i-3] ^ W[i-8] ^ W[i-14] ^ W[i-16], 1);
    #pragma unroll
    for (int i = 0; i < 20; i++) S1R(CH(b,c,d), 0x5a827999, W[i]);
    #pragma unroll
    for (int i = 20; i < 40; i++) S1R(b^c^d, 0x6ed9eba1, W[i]);
    #pragma unroll
    for (int i = 40; i < 60; i++) S1R(MAJ(b,c,d), 0x8f1bbcdc, W[i]);
    #pragma unroll
    for (int i = 60; i < 80; i++) S1R(b^c^d, 0xca62c1d6, W[i]);
    out[0]=init[0]+a; out[1]=init[1]+b; out[2]=init[2]+c; out[3]=init[3]+d; out[4]=init[4]+e;
}

inline void hmac1_outer(const u32* op, const u32* inner, u32* out) { sha1_20(op, inner, out); }

inline void hmac1_iterate(const u32* ip, const u32* op, u32* u) {
    u32 st[5];
    sha1_20(ip, u, st);
    sha1_20(op, st, u);
}

// ZIP-AES prefilter: only the PBKDF2 block holding the 2-byte verifier, which
// is the high half of word `verifier_word` of that block.
__kernel void zipaes(__constant u8* cs, u32 cs_len, u32 plen, u64 base, u64 n,
                     __constant u32* salt, u32 salt_words, u32 block_index,
                     u32 verifier_word, u32 verifier,
                     __global u32* result) {
    u64 gid = get_global_id(0);
    if (gid >= n) return;
    u32 key[KEY_WORDS], ip[5], op[5];
    candidate_words(base + gid, cs, cs_len, plen, key);
    hmac1_pads(key, ip, op);

    // U1 = HMAC(salt || be32(block_index))
    u32 w[16], st[5], u[5], t[5];
    for (int i = 0; i < 16; i++) w[i] = 0;
    for (u32 i = 0; i < salt_words; i++) w[i] = salt[i];
    w[salt_words] = block_index;
    w[salt_words + 1] = 0x80000000;
    w[15] = (64 + salt_words * 4 + 4) * 8;
    for (int i = 0; i < 5; i++) st[i] = ip[i];
    sha1_block(st, w);
    hmac1_outer(op, st, u);

    for (int i = 0; i < 5; i++) t[i] = u[i];
    for (u32 it = 1; it < 1000; it++) {
        hmac1_iterate(ip, op, u);
        for (int i = 0; i < 5; i++) t[i] ^= u[i];
    }
    u32 word = t[0];
    for (u32 i = 1; i < 5; i++) if (i == verifier_word) word = t[i];
    if ((word >> 16) == verifier) emit_hit(result, (u32)gid);
}

// ================================================================= RAR 3.x
// SHA-1 over 2^18 repetitions of password (UTF-16LE) || salt || 24-bit counter;
// every 2^14-th intermediate digest gives one IV byte. The kernel only derives
// key and IV (8 words per candidate); the cheap AES/CRC test runs on the CPU.

// The hashed stream is chunk, chunk, ... with chunk = password || salt ||
// counter, c = 2*plen + 11 bytes. 64 chunks always fill exactly c blocks (a
// "pass"), so the stream is built straight into block words: the 4 bytes at
// chunk offset q are the precomputed word W[q] (counter bytes left zero), and
// the counter is or-ed in only for the words that overlap it.

#define RAR3_ROUNDS 0x40000u
#define RAR3_MAX_CHUNK (2 * KDF_MAX_PW + 11)
#define RAR3_MAX_GROUP 256

// W[q] for this work-item; stored column-wise in local memory (no bank conflicts).
#define W_AT(q) W[(q) * get_local_size(0) + get_local_id(0)]

// The 4 stream bytes at chunk offset q of chunk number `chunk`.
inline u32 rar3_word(__local const u32* W, u32 q, u32 c, u32 chunk) {
    u32 word = W_AT(q);
    if (q + 3 >= c - 3) {
        for (u32 i = 0; i < 4; i++) {
            u32 r = q + i;
            if (r >= c - 3 && r < c) word |= ((chunk >> (8 * (r - (c - 3)))) & 0xff) << (24 - 8 * i);
        }
    }
    return word;
}

__kernel __attribute__((reqd_work_group_size(RAR3_MAX_GROUP, 1, 1)))
void rar3(__constant u8* cs, u32 cs_len, u32 plen, u64 base, u64 n,
          __constant u8* salt, __global u32* out) {
    __local u32 W[RAR3_MAX_CHUNK * RAR3_MAX_GROUP];
    u64 gid = get_global_id(0);
    if (gid >= n) return;

    // chunk template t[] (password as UTF-16LE, salt, zeroed counter) -> W[q]
    u8 t[RAR3_MAX_CHUNK];
    u32 c = 2 * plen + 11;
    u64 idx = base + gid;
    for (int i = (int)plen - 1; i >= 0; i--) { t[2 * i] = cs[idx % cs_len]; t[2 * i + 1] = 0; idx /= cs_len; }
    for (u32 i = 0; i < 8; i++) t[2 * plen + i] = salt[i];
    t[c - 3] = t[c - 2] = t[c - 1] = 0;
    for (u32 q = 0, q1 = 1 % c, q2 = 2 % c, q3 = 3 % c; q < c; q++) {
        W_AT(q) = (u32)t[q] << 24 | (u32)t[q1] << 16 | (u32)t[q2] << 8 | t[q3];
        q1 = q1 + 1 == c ? 0 : q1 + 1; q2 = q2 + 1 == c ? 0 : q2 + 1; q3 = q3 + 1 == c ? 0 : q3 + 1;
    }

    u32 st[5], x[16], iv[4] = {0, 0, 0, 0};
    sha1_init(st);
    u32 q = 0, chunk = 0;
    for (u32 pass = 0; pass < RAR3_ROUNDS / 64; pass++) {
        if (pass % 256 == 0) {
            // IV byte: the digest right after the first chunk of this pass
            u32 s2[5] = {st[0], st[1], st[2], st[3], st[4]};
            for (int i = 0; i < 16; i++) x[i] = 0;
            for (u32 r = 0; r < c; r++) {
                u32 byte = r < c - 3 ? t[r] : (chunk >> (8 * (r - (c - 3)))) & 0xff;
                x[r >> 2] |= byte << (24 - 8 * (r & 3));
            }
            x[c >> 2] |= 0x80u << (24 - 8 * (c & 3));
            x[15] = (chunk + 1) * c * 8;
            sha1_block(s2, x);
            u32 b = pass / 256;
            iv[b >> 2] |= (s2[4] & 0xff) << (8 * (b & 3));
        }
        for (u32 blk = 0; blk < c; blk++) {
            #pragma unroll
            for (int k = 0; k < 16; k++) {
                x[k] = rar3_word(W, q, c, chunk);
                q += 4;
                if (q >= c) { q -= c; chunk++; }
            }
            sha1_block(st, x);
        }
    }
    // the stream is a whole number of blocks: the padding block is constant
    for (int i = 0; i < 16; i++) x[i] = 0;
    x[0] = 0x80000000u;
    x[15] = c << 21;
    sha1_block(st, x);

    __global u32* o = out + gid * 8;
    for (int i = 0; i < 4; i++) { o[i] = st[i]; o[4 + i] = iv[i]; }
}

// ================================================================= 7-Zip
// SHA-256 over 2^cycles repetitions of salt || password (UTF-16LE) || 64-bit
// counter, built from word templates as in the RAR 3.x kernel. Outputs the
// 8-word key; AES and the CRC are checked on the CPU.

#define SZ_MAX_CHUNK (SEVENZIP_MAX_SALT + 2 * KDF_MAX_PW + 8)
#define SZ_GROUP 128

// The 4 stream bytes at chunk offset q of chunk number `chunk` (its counter).
inline u32 sz_word(__local const u32* W, u32 q, u32 c, u64 chunk) {
    u32 word = W_AT(q);
    if (q + 3 >= c - 8) {
        for (u32 i = 0; i < 4; i++) {
            u32 r = q + i;
            if (r >= c - 8 && r < c) word |= (u32)((chunk >> (8 * (r - (c - 8)))) & 0xff) << (24 - 8 * i);
        }
    }
    return word;
}

__kernel __attribute__((reqd_work_group_size(SZ_GROUP, 1, 1)))
void sevenzip(__constant u8* cs, u32 cs_len, u32 plen, u64 base, u64 n,
              __constant u8* salt, u32 salt_len, u32 cycles, __global u32* out) {
    __local u32 W[SZ_MAX_CHUNK * SZ_GROUP];
    u64 gid = get_global_id(0);
    if (gid >= n) return;

    u8 t[SZ_MAX_CHUNK];
    u32 c = salt_len + 2 * plen + 8;
    for (u32 i = 0; i < salt_len; i++) t[i] = salt[i];
    u64 idx = base + gid;
    for (int i = (int)plen - 1; i >= 0; i--) {
        t[salt_len + 2 * i] = cs[idx % cs_len];
        t[salt_len + 2 * i + 1] = 0;
        idx /= cs_len;
    }
    for (u32 i = c - 8; i < c; i++) t[i] = 0;
    for (u32 q = 0, q1 = 1 % c, q2 = 2 % c, q3 = 3 % c; q < c; q++) {
        W_AT(q) = (u32)t[q] << 24 | (u32)t[q1] << 16 | (u32)t[q2] << 8 | t[q3];
        q1 = q1 + 1 == c ? 0 : q1 + 1; q2 = q2 + 1 == c ? 0 : q2 + 1; q3 = q3 + 1 == c ? 0 : q3 + 1;
    }

    u32 st[8], x[16];
    sha256_init(st);
    u32 q = 0;
    u64 chunk = 0;
    u32 passes = 1u << (cycles - 6);   // 64 chunks fill exactly c blocks
    for (u32 pass = 0; pass < passes; pass++) {
        for (u32 blk = 0; blk < c; blk++) {
            #pragma unroll
            for (int k = 0; k < 16; k++) {
                x[k] = sz_word(W, q, c, chunk);
                q += 4;
                if (q >= c) { q -= c; chunk++; }
            }
            sha256_block(st, x);
        }
    }
    // the stream is a whole number of blocks: the padding block is constant
    u64 bits = ((u64)c << cycles) * 8;
    for (int i = 0; i < 16; i++) x[i] = 0;
    x[0] = 0x80000000u;
    x[14] = (u32)(bits >> 32);
    x[15] = (u32)bits;
    sha256_block(st, x);

    __global u32* o = out + gid * 8;
    for (int i = 0; i < 8; i++) o[i] = st[i];
}

// ================================================================= ZipCrypto
// Same filter as deflate_plausible() in check.rs: does the start of the
// decrypted stream look like valid deflate. Running out of input = plausible.

__constant u16 LBASE[29] = {3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
__constant u8  LEXT[29]  = {0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
__constant u16 DBASE[30] = {1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
__constant u8  DEXT[30]  = {0,0,0,0,1,1,2,2,3,3,4,4,5,5,6,6,7,7,8,8,9,9,10,10,11,11,12,12,13,13};

typedef struct { const u8* b; u32 pos, end; int eof; } bits_t;

// n bits, least significant first
inline u32 bits_lsb(bits_t* s, u32 n) {
    if (s->pos + n > s->end) { s->eof = 1; return 0; }
    u32 v = 0;
    for (u32 q = 0; q < n; q++, s->pos++) v |= (u32)((s->b[s->pos >> 3] >> (s->pos & 7)) & 1) << q;
    return v;
}

// n bits, most significant first (Huffman codes)
inline u32 bits_msb(bits_t* s, u32 n) {
    u32 v = 0;
    for (u32 q = 0; q < n; q++) v = (v << 1) | bits_lsb(s, 1);
    return v;
}

inline int deflate_ok(const u8* b, u32 len, u64 unp) {
    if (len >= 5 && ((b[0] >> 1) & 3) == 0) {
        u32 stored_len = b[1] | (u32)b[2] << 8, stored_nlen = b[3] | (u32)b[4] << 8;
        return stored_len == (~stored_nlen & 0xffff) && !((b[0] & 1) && stored_len != unp);
    }
    bits_t s = { b, 0, len * 8, 0 };
    u32 is_final = bits_lsb(&s, 1);
    u32 type = bits_lsb(&s, 2);
    if (s.eof || type == 0) return 1;
    if (type == 3) return 0;
    if (type == 2) {
        u32 hlit = bits_lsb(&s, 5), hdist = bits_lsb(&s, 5), hclen = bits_lsb(&s, 4);
        if (s.eof) return 1;
        if (hlit > 29 || hdist > 29) return 0;
        u32 kraft = 0;
        for (u32 i = 0; i < hclen + 4; i++) {
            u32 l = bits_lsb(&s, 3);
            if (s.eof) return 1;
            if (l) kraft += 128 >> l;
        }
        return kraft == 128;
    }
    u64 out = 0;
    for (;;) {
        u32 code = bits_msb(&s, 7), sym;
        if (s.eof) return 1;
        if (code <= 0x17) {
            sym = 256 + code;
        } else {
            code = (code << 1) | bits_lsb(&s, 1);
            if (code >= 0x30 && code <= 0xBF)      sym = code - 0x30;
            else if (code >= 0xC0 && code <= 0xC7) sym = 280 + code - 0xC0;
            else { code = (code << 1) | bits_lsb(&s, 1); sym = 144 + code - 0x190; }
            if (s.eof) return 1;
        }
        if (sym < 256) {
            out++;
        } else if (sym == 256) {
            return !(is_final && out != unp);
        } else if (sym > 285) {
            return 0;
        } else {
            u32 li = sym - 257;
            u32 length = LBASE[li] + bits_lsb(&s, LEXT[li]);
            u32 dc = bits_msb(&s, 5);
            if (s.eof) return 1;
            if (dc >= 30) return 0;
            u32 dist = DBASE[dc] + bits_lsb(&s, DEXT[dc]);
            if (s.eof) return 1;
            if (dist > out) return 0;
            out += length;
        }
        if (out > unp) return 0;
    }
}

#define ZC_HEADER 12
#define ZC_PROBE 32

inline void zc_update(u32* k, u32 c, __local const u32* crc) {
    k[0] = crc[(k[0] ^ c) & 0xff] ^ (k[0] >> 8);
    k[1] = (k[1] + (k[0] & 0xff)) * 134775813u + 1u;
    k[2] = crc[(k[2] ^ (k[1] >> 24)) & 0xff] ^ (k[2] >> 8);
}

inline u32 zc_dec(u32* k, u32 c, __local const u32* crc) {
    u32 t = (k[2] | 2) & 0xffff;
    u32 p = (c ^ (t * (t ^ 1) >> 8)) & 0xff;
    zc_update(k, p, crc);
    return p;
}

// One work-item = one password prefix (plen-1 characters, index base+gid);
// it derives the prefix keys once and tries every last character. A hit id
// is gid * cs_len + (last character index).
// headers: 12 encrypted header bytes per file (file 0 = the test file);
// body: the test file's encrypted data after its header.

inline void zc_load_table(__constant u32* table, __local u32* crc) {
    for (u32 i = get_local_id(0); i < 256; i += get_local_size(0)) crc[i] = table[i];
    barrier(CLK_LOCAL_MEM_FENCE);
}

// Keys after the password prefix of work-item `idx`.
inline void zc_prefix_keys(__constant u8* cs, u32 cs_len, u32 plen, u64 idx, __local const u32* crc, u32* pk) {
    u8 prefix[64];
    for (int i = (int)plen - 2; i >= 0; i--) { prefix[i] = cs[idx % cs_len]; idx /= cs_len; }
    pk[0] = 0x12345678; pk[1] = 0x23456789; pk[2] = 0x34567890;
    for (u32 i = 0; i + 1 < plen; i++) zc_update(pk, prefix[i], crc);
}

// Do all check bytes match for the password ending in `last_char`; test = the
// keys after the test file's header.
inline int zc_headers_ok(const u32* pk, u32 last_char, __constant u8* headers, __constant u8* checks,
                         u32 nfiles, __local const u32* crc, u32* test) {
    u32 k[3] = {pk[0], pk[1], pk[2]};
    zc_update(k, last_char, crc);
    for (u32 f = 0; f < nfiles; f++) {
        u32 kk[3] = {k[0], k[1], k[2]}, last = 0;
        for (int i = 0; i < ZC_HEADER; i++) last = zc_dec(kk, headers[f * ZC_HEADER + i], crc);
        if (last != checks[f]) return 0;
        if (f == 0) { test[0] = kk[0]; test[1] = kk[1]; test[2] = kk[2]; }
    }
    return 1;
}

// Deflated test file: the start of the decrypted stream must look like deflate.
__kernel void zipcrypto_deflate(__constant u8* cs, u32 cs_len, u32 plen, u64 base, u64 n,
                                __constant u8* headers, __constant u8* checks, u32 nfiles,
                                __global const u8* body, u32 body_len, u32 crc32, u64 unp,
                                __constant u8* known, u32 known_len,
                                __constant u32* crc_table, __global u32* result) {
    __local u32 crc[256];
    zc_load_table(crc_table, crc);
    u64 gid = get_global_id(0);
    if (gid >= n) return;
    u32 pk[3], test[3];
    zc_prefix_keys(cs, cs_len, plen, base + gid, crc, pk);
    u32 probe_len = min(body_len, (u32)ZC_PROBE);
    for (u32 d = 0; d < cs_len; d++) {
        if (!zc_headers_ok(pk, cs[d], headers, checks, nfiles, crc, test)) continue;
        u8 plain[ZC_PROBE];
        for (u32 i = 0; i < probe_len; i++) plain[i] = zc_dec(test, body[i], crc);
        if (deflate_ok(plain, probe_len, unp)) emit_hit(result, (u32)(gid * cs_len + d));
    }
}

// Stored test file: only its CRC over the whole data can confirm a password.
// That loop is long and only 1 candidate in 256 needs it, so instead of
// running it where it is found (stalling the other 31 threads of the warp),
// candidates are queued per work-group and the whole group works the queue.
#define ZC_QUEUE 1024

__kernel void zipcrypto_stored(__constant u8* cs, u32 cs_len, u32 plen, u64 base, u64 n,
                               __constant u8* headers, __constant u8* checks, u32 nfiles,
                               __global const u8* body, u32 body_len, u32 crc32, u64 unp,
                               __constant u8* known, u32 known_len,
                               __constant u32* crc_table, __global u32* result) {
    __local u32 crc[256];
    __local u32 queue_keys[ZC_QUEUE * 3], queue_ids[ZC_QUEUE], queued;
    if (get_local_id(0) == 0) queued = 0;
    zc_load_table(crc_table, crc);

    u64 gid = get_global_id(0);
    if (gid < n) {
        u32 pk[3], test[3];
        zc_prefix_keys(cs, cs_len, plen, base + gid, crc, pk);
        for (u32 d = 0; d < cs_len; d++) {
            if (!zc_headers_ok(pk, cs[d], headers, checks, nfiles, crc, test)) continue;
            // --known-start: the file type's header, before the costly CRC
            u32 k[3] = {test[0], test[1], test[2]}, i = 0;
            while (i < known_len && zc_dec(k, body[i], crc) == known[i]) i++;
            if (i < known_len) continue;
            u32 id = (u32)(gid * cs_len + d), slot = atomic_inc(&queued);
            if (slot < ZC_QUEUE) {
                queue_keys[3 * slot] = test[0]; queue_keys[3 * slot + 1] = test[1]; queue_keys[3 * slot + 2] = test[2];
                queue_ids[slot] = id;
            } else {
                emit_hit(result, id);   // queue full: the CPU checks it
            }
        }
    }
    barrier(CLK_LOCAL_MEM_FENCE);

    u32 count = min(queued, (u32)ZC_QUEUE);
    for (u32 e = get_local_id(0); e < count; e += get_local_size(0)) {
        u32 k[3] = {queue_keys[3 * e], queue_keys[3 * e + 1], queue_keys[3 * e + 2]}, r = 0xffffffffu;
        for (u32 i = 0; i < body_len; i++) {
            u32 p = zc_dec(k, body[i], crc);
            r = crc[(r ^ p) & 0xff] ^ (r >> 8);
        }
        if (~r == crc32) emit_hit(result, queue_ids[e]);
    }
}
