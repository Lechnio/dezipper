// Author: Lechnio (https://github.com/Lechnio)
// Put in front of kernels.cl so that one source builds as OpenCL C (by the
// driver, at run time) and as CUDA C++ (by NVRTC, at build time). The kernels
// use only these names for what the two differ in.

#ifdef __CUDACC__

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long long u64;

#define KERNEL          extern "C" __global__
#define KERNEL_GROUP(n) extern "C" __global__ __launch_bounds__(n)
#define INLINE          __device__ __forceinline__
#define GLOBAL_AS
#define LOCAL_AS
#define CONSTANT_AS     const
#define CONSTANT_TABLE  __constant__
#define SHARED          __shared__

#define GID()           ((u64)blockIdx.x * blockDim.x + threadIdx.x)
#define LID()           threadIdx.x
#define LSIZE()         blockDim.x
#define BARRIER()       __syncthreads()
#define ATOMIC_INC(p)   atomicAdd((p), 1u)

#define ROTL32(x, n)    __funnelshift_l((x), (x), (n))
#define BSWAP32(x)      __byte_perm((x), 0, 0x0123)
#define UMIN(a, b)      ((a) < (b) ? (a) : (b))

// The 3-input bit functions of SHA, each one LOP3 instruction (its truth
// table is the immediate). Written as C, NVVM splits MAJ into two.
INLINE u32 lop3_ca(u32 x, u32 y, u32 z) { u32 r; asm("lop3.b32 %0, %1, %2, %3, 0xCA;" : "=r"(r) : "r"(x), "r"(y), "r"(z)); return r; }
INLINE u32 lop3_e8(u32 x, u32 y, u32 z) { u32 r; asm("lop3.b32 %0, %1, %2, %3, 0xE8;" : "=r"(r) : "r"(x), "r"(y), "r"(z)); return r; }
#define CHOOSE32(x, y, z)   lop3_ca((x), (y), (z))
#define MAJORITY32(x, y, z) lop3_e8((x), (y), (z))

// a + b as a multiply-add (IMAD, on the FMA pipe) instead of an IADD3 (on
// the ALU pipe, which the hash rounds keep 95% busy while the FMA pipe idles;
// see the profiling in scripts/profile.ps1). The compiler would fold a
// multiplication by a literal 1 back into an addition, so the 1 is a variable
// it cannot see through.
__device__ u32 dz_one = 1;
#define ADD_FMA(a, b) ((a) * dz_one + (b))

#else

typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long  u64;

#define KERNEL          __kernel
#define KERNEL_GROUP(n) __kernel __attribute__((reqd_work_group_size(n, 1, 1)))
#define INLINE          inline
#define GLOBAL_AS       __global
#define LOCAL_AS        __local
#define CONSTANT_AS     __constant
#define CONSTANT_TABLE  __constant
#define SHARED          __local

#define GID()           get_global_id(0)
#define LID()           get_local_id(0)
#define LSIZE()         get_local_size(0)
#define BARRIER()       barrier(CLK_LOCAL_MEM_FENCE)
#define ATOMIC_INC(p)   atomic_inc(p)

#define ROTL32(x, n)    rotate((x), (n))
#define BSWAP32(x)      as_uint(as_uchar4(x).s3210)
#define UMIN(a, b)      min((a), (b))

// a + b on the FMA pipe (see the CUDA part); the kernels always run in one
// dimension, so get_work_dim() is the 1 the compiler cannot see through
#define ADD_FMA(a, b) ((a) * get_work_dim() + (b))

// x ? y : z bit by bit, and the majority of x, y, z
#define CHOOSE32(x, y, z)   bitselect((z), (y), (x))
#define MAJORITY32(x, y, z) bitselect((x), (y), (x) ^ (z))

#endif
