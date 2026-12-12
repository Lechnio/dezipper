// Author: Lechnio (https://github.com/Lechnio)
//! GPU cracking via OpenCL (the driver is loaded at runtime, no SDK needed).
//! Mask attack on every suitable GPU at once; every GPU hit is confirmed on the CPU.

use crate::archive::Kind;
use crate::candidates::Mask;
use crate::check::{CRC_TABLE, accept, rar3_key_matches};
use crate::log::Progress;
use crate::state::{Outcome, Resume};
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_COPY_HOST_PTR, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uint, cl_ulong};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

const SRC: &str = include_str!("kernels.cl");
/// Filter hits one batch can report; ZipCrypto's filter passes roughly one candidate in 10^4.
const HIT_CAP: usize = 1 << 20;
const TARGET_BATCH_SECONDS: f64 = 1.0;
const MIN_BATCH: u64 = 1 << 12;
/// RAR 3.x returns key + IV (8 words) for every candidate, so its batches are capped.
const MAX_RAR3_BATCH: u64 = 1 << 20;
const RAR3_OUTPUT_WORDS: usize = 8;
/// The RAR 3.x kernel keeps the per-candidate chunk in local memory, sized for this.
const RAR3_MAX_PW: usize = 16;
const ZIPCRYPTO_HEADER_LEN: usize = 12;
const ZIP_STORED: u16 = 0;
const ZIP_DEFLATED: u16 = 8;
/// Work-items per compute unit in the first batch: enough to fill the GPU at once.
const FIRST_BATCH_PER_CU: u64 = 2048;

type R<T> = Result<T, String>;

/// Why this attack cannot run on the GPU, or `None` if it can.
pub fn unsupported_reason(kind: &Kind, mask: &Mask) -> Option<&'static str> {
    match kind {
        Kind::Rar5 { .. } | Kind::ZipAes { .. } => None,
        Kind::ZipCrypto { files } if matches!(files[0].method, ZIP_STORED | ZIP_DEFLATED) => None,
        Kind::ZipCrypto { .. } => Some("the test file uses a compression method only the CPU can check"),
        Kind::Rar3Hp { .. } | Kind::Rar3File { .. } if !mask.charset.is_ascii() => {
            Some("the RAR 3.x kernel converts the password to UTF-16 for ASCII only")
        }
        Kind::Rar3Hp { .. } | Kind::Rar3File { .. } if mask.max > RAR3_MAX_PW => Some("the RAR 3.x kernel handles passwords up to 16 characters"),
        Kind::Rar3Hp { .. } | Kind::Rar3File { .. } => None,
    }
}

pub fn run_mask(kind: &Kind, mask: &Mask, stop: Arc<AtomicBool>, resume: Option<Resume>) -> R<Outcome> {
    run_on(&select_devices()?, kind, mask, &stop, resume)
}

/// Every device pulls batches from one shared queue, so a faster card simply
/// takes more of them. A device always finishes the batch it took, so after
/// all of them stop, everything before the queue's cursor has been tested.
fn run_on(devices: &[Device], kind: &Kind, mask: &Mask, stop: &AtomicBool, resume: Option<Resume>) -> R<Outcome> {
    let total = mask.total();
    crate::info!("GPU mode: mask attack, {} combinations, length {}-{}", crate::log::num(total), mask.min, mask.max);

    let queue = WorkQueue::new(mask, candidates_per_item(kind, mask), resume);
    let tested = AtomicU64::new(0);
    let found: Mutex<Option<String>> = Mutex::new(None);
    let quit = AtomicBool::new(false);
    let mut progress = Progress::new(total, queue.skipped);

    let ctx = WorkerCtx { kind, mask, queue: &queue, tested: &tested, found: &found, stop, quit: &quit };
    let results: Vec<R<()>> = thread::scope(|s| {
        let ctx = &ctx;
        let workers: Vec<_> = devices
            .iter()
            .map(|dev| {
                s.spawn(move || {
                    let r = Worker::new(dev, kind, mask).and_then(|mut w| w.run(ctx));
                    if r.is_err() {
                        ctx.quit.store(true, Ordering::Relaxed);
                    }
                    r
                })
            })
            .collect();
        while workers.iter().any(|w| !w.is_finished()) {
            thread::sleep(Duration::from_millis(200));
            progress.update(queue.skipped + tested.load(Ordering::Relaxed) as u128);
        }
        workers.into_iter().map(|w| w.join().unwrap()).collect()
    });

    if let Some(pw) = found.into_inner().unwrap() {
        return Ok(Outcome::Found(pw));
    }
    results.into_iter().collect::<R<Vec<()>>>()?;
    Ok(match queue.position() {
        Some(at) => Outcome::Stopped(at),
        None => Outcome::Exhausted,
    })
}

/// All discrete GPUs; an integrated one only when there is nothing else, since it
/// would mostly compete with the CPU threads that confirm the hits.
fn select_devices() -> R<Vec<Device>> {
    let ids = get_all_devices(CL_DEVICE_TYPE_GPU).map_err(|e| format!("OpenCL: {e}"))?;
    let all: Vec<Device> = ids.iter().map(|&id| Device::new(id)).collect();
    let score = |d: &Device| d.max_compute_units().unwrap_or(0) as u64 * d.max_clock_frequency().unwrap_or(0) as u64;
    let discrete: Vec<Device> = all.iter().copied().filter(|d| !d.host_unified_memory().unwrap_or(false)).collect();
    let chosen = if discrete.is_empty() { all.iter().copied().max_by_key(score).into_iter().collect() } else { discrete };
    if chosen.is_empty() {
        return Err("no OpenCL-capable GPU device found".into());
    }
    for d in &chosen {
        crate::info!(
            "GPU: {} ({}, {} compute units, {} MHz)",
            d.name().unwrap_or_else(|_| "GPU".into()),
            d.vendor().unwrap_or_default(),
            d.max_compute_units().unwrap_or(0),
            d.max_clock_frequency().unwrap_or(0)
        );
    }
    if all.len() > chosen.len() {
        crate::info!("Using {} of {} GPU devices (integrated ones are skipped next to discrete ones)", chosen.len(), all.len());
    }
    Ok(chosen)
}

/// The ZipCrypto kernel tries every last character of a prefix itself.
fn candidates_per_item(kind: &Kind, mask: &Mask) -> u64 {
    match kind {
        Kind::ZipCrypto { .. } => mask.charset.len() as u64,
        _ => 1,
    }
}

// ------------------------------------------------------------------ work queue

struct Batch {
    len: usize,
    first_item: u64,
    items: u64,
}

/// The mask keyspace in work-items (`per_item` candidates each), length by length.
struct WorkQueue {
    per_item: u64,
    /// (length, items) for every length that still has work.
    lengths: Vec<(usize, u64)>,
    /// (index into `lengths`, next item).
    cursor: Mutex<(usize, u64)>,
    skipped: u128,
}

impl WorkQueue {
    fn new(mask: &Mask, per_item: u64, resume: Option<Resume>) -> Self {
        let mut resume = resume.unwrap_or(Resume { len: mask.min, idx: 0 });
        resume.idx -= resume.idx % per_item as u128;
        let mut skipped: u128 = (mask.min..resume.len).map(|l| mask.count(l)).sum::<u128>() + resume.idx;
        let mut lengths = vec![];
        for len in resume.len.max(mask.min)..=mask.max {
            let count = mask.count(len);
            if count > u64::MAX as u128 {
                crate::warn!("Length {len} has too many combinations for GPU mode - skipping (use a shorter mask)");
                skipped += count;
                continue;
            }
            lengths.push((len, count as u64 / per_item));
        }
        let first = if lengths.first().is_some_and(|l| l.0 == resume.len) { (resume.idx / per_item as u128) as u64 } else { 0 };
        WorkQueue { per_item, lengths, cursor: Mutex::new((0, first)), skipped }
    }

    /// Takes up to `max_items` items; a batch never spans two lengths.
    fn take(&self, max_items: u64) -> Option<Batch> {
        let mut cur = self.cursor.lock().unwrap();
        while let Some(&(len, items)) = self.lengths.get(cur.0) {
            if cur.1 < items {
                let n = max_items.min(items - cur.1);
                let batch = Batch { len, first_item: cur.1, items: n };
                cur.1 += n;
                return Some(batch);
            }
            *cur = (cur.0 + 1, 0);
        }
        None
    }

    /// Where to resume, or `None` when every batch has been handed out.
    fn position(&self) -> Option<Resume> {
        let cur = self.cursor.lock().unwrap();
        let mut i = cur.0;
        let mut item = cur.1;
        while let Some(&(len, items)) = self.lengths.get(i) {
            if item < items {
                return Some(Resume { len, idx: (item * self.per_item) as u128 });
            }
            (i, item) = (i + 1, 0);
        }
        None
    }
}

// ------------------------------------------------------------------ device worker

struct WorkerCtx<'a> {
    kind: &'a Kind,
    mask: &'a Mask,
    queue: &'a WorkQueue,
    tested: &'a AtomicU64,
    found: &'a Mutex<Option<String>>,
    stop: &'a AtomicBool,
    /// Another worker found the password or failed.
    quit: &'a AtomicBool,
}

struct Worker {
    queue: CommandQueue,
    kernel: Kernel,
    local: usize,
    args: FormatArgs,
    charset: Buffer<u8>,
    result: Buffer<cl_uint>,
    batch: u64,
    max_batch: u64,
    _ctx: Context,
}

impl Worker {
    fn new(dev: &Device, kind: &Kind, mask: &Mask) -> R<Self> {
        let ctx = Context::from_device(dev).map_err(|e| format!("OpenCL context: {e}"))?;
        let options = format!("-D HIT_CAP={HIT_CAP}u -D RAR3_MAX_PW={RAR3_MAX_PW}");
        let program = Program::create_and_build_from_source(&ctx, SRC, &options).map_err(|e| format!("kernel compilation:\n{e}"))?;
        let queue = CommandQueue::create_default_with_properties(&ctx, 0, 0).map_err(|e| format!("OpenCL queue: {e}"))?;
        let args = FormatArgs::new(kind, &ctx)?;
        let kernel = Kernel::create(&program, args.kernel_name()).map_err(|e| format!("kernel {}: {e}", args.kernel_name()))?;

        let per_item = candidates_per_item(kind, mask);
        // Hit ids must fit in u32; RAR 3.x needs room for one output per item.
        let (max_batch, result_words) = match args {
            FormatArgs::Rar3 { .. } => (MAX_RAR3_BATCH, MAX_RAR3_BATCH as usize * RAR3_OUTPUT_WORDS),
            _ => (u32::MAX as u64 / per_item, HIT_CAP + 1),
        };
        let result = unsafe { Buffer::<cl_uint>::create(&ctx, CL_MEM_READ_WRITE, result_words, std::ptr::null_mut()) }
            .map_err(|e| e.to_string())?;
        Ok(Worker {
            local: work_group_size(&kernel, dev),
            charset: const_buf(&ctx, &mask.charset)?,
            queue,
            kernel,
            args,
            result,
            batch: (dev.max_compute_units().unwrap_or(1) as u64 * FIRST_BATCH_PER_CU).clamp(MIN_BATCH.min(max_batch), max_batch),
            max_batch,
            _ctx: ctx,
        })
    }

    /// A pipeline: while the GPU runs batch k+1, the CPU confirms the results
    /// of batch k. On stop, the batch in flight is still finished and confirmed.
    fn run(&mut self, c: &WorkerCtx) -> R<()> {
        let mut pending: Option<(Batch, Vec<u32>)> = None;
        loop {
            let started = Instant::now();
            let keep_going = !c.stop.load(Ordering::Relaxed) && !c.quit.load(Ordering::Relaxed);
            let next = if keep_going { c.queue.take(self.batch) } else { None };
            if let Some(b) = &next {
                self.enqueue(c.mask, b)?;
            }
            if let Some((b, results)) = pending.take() {
                let first = b.first_item as u128 * c.queue.per_item as u128;
                let pw = match self.args {
                    FormatArgs::Rar3 { .. } => confirm_rar3(c.kind, c.mask, b.len, first, &results),
                    _ => confirm(c.kind, c.mask, b.len, first, &results),
                };
                if let Some(pw) = pw {
                    *c.found.lock().unwrap() = Some(pw);
                    c.quit.store(true, Ordering::Relaxed);
                    return Ok(());
                }
                c.tested.fetch_add(b.items * c.queue.per_item, Ordering::Relaxed);
            }
            let Some(b) = next else { return Ok(()) };
            self.queue.finish().map_err(|e| e.to_string())?;
            let results = match self.args {
                FormatArgs::Rar3 { .. } => self.read_rar3_keys(b.items)?,
                _ => self.read_hits()?,
            };
            pending = Some((b, results));
            // At most x4 per step, so one unusually fast batch cannot overshoot.
            let factor = (TARGET_BATCH_SECONDS / started.elapsed().as_secs_f64().max(1e-4)).min(4.0);
            self.batch = ((self.batch as f64 * factor) as u64).clamp(MIN_BATCH.min(self.max_batch), self.max_batch);
        }
    }

    /// Queues the kernel for batch `b` without waiting for it.
    fn enqueue(&mut self, mask: &Mask, b: &Batch) -> R<()> {
        if !matches!(self.args, FormatArgs::Rar3 { .. }) {
            unsafe { self.queue.enqueue_write_buffer(&mut self.result, CL_BLOCKING, 0, &[0u32], &[]) }.map_err(|e| e.to_string())?;
        }
        let mut exec = ExecuteKernel::new(&self.kernel);
        unsafe {
            exec.set_arg(&self.charset)
                .set_arg(&(mask.charset.len() as cl_uint))
                .set_arg(&(b.len as cl_uint))
                .set_arg(&(b.first_item as cl_ulong))
                .set_arg(&(b.items as cl_ulong));
            self.args.bind(&mut exec);
            exec.set_arg(&self.result)
                .set_global_work_size((b.items as usize).div_ceil(self.local) * self.local)
                .set_local_work_size(self.local)
                .enqueue_nd_range(&self.queue)
                .map_err(|e| e.to_string())?;
        }
        self.queue.flush().map_err(|e| e.to_string())
    }

    /// Ids of the candidates that passed the kernel's filter.
    fn read_hits(&self) -> R<Vec<u32>> {
        let mut count = [0u32];
        unsafe { self.queue.enqueue_read_buffer(&self.result, CL_BLOCKING, 0, &mut count, &[]) }.map_err(|e| e.to_string())?;
        let hits = count[0] as usize;
        if hits == 0 {
            return Ok(vec![]);
        }
        if hits > HIT_CAP {
            crate::warn!("Too many filter hits in one batch ({hits}) - some were not verified; reduce the mask or use --cpu");
        }
        let mut ids = vec![0u32; hits.min(HIT_CAP)];
        let offset = std::mem::size_of::<u32>();
        unsafe { self.queue.enqueue_read_buffer(&self.result, CL_BLOCKING, offset, &mut ids, &[]) }.map_err(|e| e.to_string())?;
        Ok(ids)
    }

    fn read_rar3_keys(&self, items: u64) -> R<Vec<u32>> {
        let mut words = vec![0u32; items as usize * RAR3_OUTPUT_WORDS];
        unsafe { self.queue.enqueue_read_buffer(&self.result, CL_BLOCKING, 0, &mut words, &[]) }.map_err(|e| e.to_string())?;
        Ok(words)
    }
}

/// Runs `test` over `items` on all CPU threads; returns the first password it yields.
fn parallel_find<T: Sync>(items: &[T], test: impl Fn(usize, &T) -> Option<String> + Sync) -> Option<String> {
    let threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(1);
    let per_thread = items.len().div_ceil(threads).max(256);
    thread::scope(|s| {
        let test = &test;
        let workers: Vec<_> = items
            .chunks(per_thread)
            .enumerate()
            .map(|(c, part)| s.spawn(move || part.iter().enumerate().find_map(|(i, x)| test(c * per_thread + i, x))))
            .collect();
        workers.into_iter().find_map(|w| w.join().unwrap())
    })
}

fn candidate(mask: &Mask, len: usize, idx: u128) -> ([u8; Mask::MAX_LEN], usize) {
    let mut buf = [0u8; Mask::MAX_LEN];
    let l = mask.write(len, idx, &mut buf);
    (buf, l)
}

fn confirm(kind: &Kind, mask: &Mask, len: usize, first: u128, hits: &[u32]) -> Option<String> {
    parallel_find(hits, |_, &id| {
        let (buf, l) = candidate(mask, len, first + id as u128);
        accept(kind, &buf[..l]).then(|| String::from_utf8_lossy(&buf[..l]).into_owned())
    })
}

/// Tests the GPU-derived key and IV of every candidate; a match is re-checked in full.
fn confirm_rar3(kind: &Kind, mask: &Mask, len: usize, first: u128, words: &[u32]) -> Option<String> {
    let per_candidate = words.as_chunks::<RAR3_OUTPUT_WORDS>().0;
    parallel_find(per_candidate, |i, out| {
        let mut key = [0u8; 16];
        let mut iv = [0u8; 16];
        for j in 0..4 {
            key[4 * j..4 * j + 4].copy_from_slice(&out[j].to_le_bytes());
            iv[4 * j..4 * j + 4].copy_from_slice(&out[4 + j].to_le_bytes());
        }
        if !rar3_key_matches(kind, &key, &iv) {
            return None;
        }
        let (buf, l) = candidate(mask, len, first + i as u128);
        accept(kind, &buf[..l]).then(|| String::from_utf8_lossy(&buf[..l]).into_owned())
    })
}

/// An explicit work-group size: left to the driver, an odd global size can
/// make it choose tiny groups and leave most of the GPU idle.
fn work_group_size(kernel: &Kernel, dev: &Device) -> usize {
    let multiple = kernel.get_work_group_size_multiple(dev.id()).unwrap_or(32).max(1);
    let max = kernel.get_work_group_size(dev.id()).unwrap_or(256).max(1);
    (256.min(max) / multiple * multiple).max(1)
}

fn const_buf<T: Copy>(ctx: &Context, data: &[T]) -> R<Buffer<T>> {
    unsafe { Buffer::<T>::create(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, data.len().max(1), data.as_ptr() as *mut _) }
        .map_err(|e| e.to_string())
}

fn be_words(bytes: &[u8]) -> Vec<u32> {
    bytes.chunks(4).map(|c| c.iter().enumerate().fold(0, |w, (i, &b)| w | (b as u32) << (24 - 8 * i))).collect()
}

/// The kernel for a format and its arguments that follow the common mask ones.
enum FormatArgs {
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
        crc_table: Buffer<u32>,
    },
    Rar3 { salt: Buffer<u8> },
}

impl FormatArgs {
    fn new(kind: &Kind, ctx: &Context) -> R<Self> {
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
                let headers: Vec<u8> = files.iter().flat_map(|f| f.data[..ZIPCRYPTO_HEADER_LEN].iter().copied()).collect();
                let checks: Vec<u8> = files.iter().map(|f| f.check_byte).collect();
                let test = &files[0];
                let body = &test.data[ZIPCRYPTO_HEADER_LEN..];
                Ok(FormatArgs::ZipCrypto {
                    stored: test.method == ZIP_STORED,
                    headers: const_buf(ctx, &headers)?,
                    checks: const_buf(ctx, &checks)?,
                    files: files.len() as u32,
                    body: const_buf(ctx, body)?,
                    body_len: body.len() as u32,
                    crc32: test.crc,
                    unp_size: test.unp_size,
                    crc_table: const_buf(ctx, &CRC_TABLE)?,
                })
            }
            Kind::Rar3Hp { salt, .. } | Kind::Rar3File { salt, .. } => Ok(FormatArgs::Rar3 { salt: const_buf(ctx, salt)? }),
        }
    }

    fn kernel_name(&self) -> &'static str {
        match self {
            FormatArgs::Rar5 { .. } => "rar5",
            FormatArgs::ZipAes { .. } => "zipaes",
            FormatArgs::ZipCrypto { stored: true, .. } => "zipcrypto_stored",
            FormatArgs::ZipCrypto { stored: false, .. } => "zipcrypto_deflate",
            FormatArgs::Rar3 { .. } => "rar3",
        }
    }

    unsafe fn bind(&self, exec: &mut ExecuteKernel) {
        unsafe {
            match self {
                FormatArgs::Rar5 { iterations, salt, check_even, check_odd } => {
                    exec.set_arg(iterations).set_arg(salt).set_arg(check_even).set_arg(check_odd);
                }
                FormatArgs::ZipAes { salt, salt_words, block_index, verifier_word, verifier } => {
                    exec.set_arg(salt).set_arg(salt_words).set_arg(block_index).set_arg(verifier_word).set_arg(verifier);
                }
                FormatArgs::ZipCrypto { headers, checks, files, body, body_len, crc32, unp_size, crc_table, .. } => {
                    exec.set_arg(headers)
                        .set_arg(checks)
                        .set_arg(files)
                        .set_arg(body)
                        .set_arg(body_len)
                        .set_arg(crc32)
                        .set_arg(unp_size)
                        .set_arg(crc_table);
                }
                FormatArgs::Rar3 { salt } => {
                    exec.set_arg(salt);
                }
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The multi-device path, exercised with the first GPU opened twice.
    pub fn run_on_two_contexts(kind: &Kind, mask: &Mask) -> R<Outcome> {
        let id = *get_all_devices(CL_DEVICE_TYPE_GPU).map_err(|e| e.to_string())?.first().ok_or("no GPU")?;
        run_on(&[Device::new(id), Device::new(id)], kind, mask, &AtomicBool::new(false), None)
    }

    #[test]
    fn work_queue_hands_out_everything_once_and_resumes() {
        let mask = Mask { charset: b"abc".to_vec(), min: 1, max: 3 };
        let q = WorkQueue::new(&mask, 3, None);
        let mut taken = 0u128;
        while let Some(b) = q.take(2) {
            taken += (b.items * 3) as u128;
            if let Some(at) = q.position() {
                assert_eq!(WorkQueue::new(&mask, 3, Some(at)).skipped, taken);
            }
        }
        assert_eq!(taken, mask.total());
        assert!(q.position().is_none());
    }
}
