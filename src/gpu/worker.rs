// Author: Lechnio (https://github.com/Lechnio)
//! One GPU device: builds the kernels, runs batches from the shared queue and
//! confirms on the CPU what each batch found.

use super::formats::FormatArgs;
use super::queue::{Batch, WorkQueue};
use super::{KDF_MAX_PW, R, SEVENZIP_MAX_SALT, candidates_per_item};
use crate::archive::Kind;
use crate::candidates::Mask;
use crate::check::{accept, rar3_key_matches, sevenzip_key_matches};
use crate::state::Control;
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::Device;
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uint, cl_ulong};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Instant;

const SRC: &str = include_str!("../kernels.cl");
/// Filter hits one batch can report; ZipCrypto's filter passes roughly one candidate in 10^4.
const HIT_CAP: usize = 1 << 20;
const TARGET_BATCH_SECONDS: f64 = 1.0;
const MIN_BATCH: u64 = 1 << 12;
/// The RAR 3.x and 7z kernels return a derived key (8 words) for every
/// candidate instead of filter hits, so their batches are capped.
const MAX_KEY_BATCH: u64 = 1 << 20;
pub(super) const KEY_OUTPUT_WORDS: usize = 8;
/// Work-items per compute unit in the first batch: enough to fill the GPU at once.
const FIRST_BATCH_PER_CU: u64 = 2048;

/// What all device workers share.
pub(super) struct WorkerCtx<'a> {
    pub kind: &'a Kind,
    pub mask: &'a Mask,
    pub queue: &'a WorkQueue,
    pub tested: &'a AtomicU64,
    pub found: &'a Mutex<Option<String>>,
    pub ctl: &'a Control,
    /// Another worker found the password or failed.
    pub quit: &'a AtomicBool,
}

pub(super) struct Worker {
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
    pub fn new(dev: &Device, kind: &Kind, mask: &Mask) -> R<Self> {
        let ctx = Context::from_device(dev).map_err(|e| format!("OpenCL context: {e}"))?;
        let options = format!("-D HIT_CAP={HIT_CAP}u -D KDF_MAX_PW={KDF_MAX_PW} -D SEVENZIP_MAX_SALT={SEVENZIP_MAX_SALT}");
        let program = Program::create_and_build_from_source(&ctx, SRC, &options).map_err(|e| format!("kernel compilation:\n{e}"))?;
        let queue = CommandQueue::create_default_with_properties(&ctx, 0, 0).map_err(|e| format!("OpenCL queue: {e}"))?;
        let args = FormatArgs::new(kind, &ctx)?;
        let kernel = Kernel::create(&program, args.kernel_name()).map_err(|e| format!("kernel {}: {e}", args.kernel_name()))?;

        let per_item = candidates_per_item(kind, mask);
        // Hit ids must fit in u32; key-returning kernels need room for one output per item.
        let (max_batch, result_words) = if args.returns_keys() {
            (MAX_KEY_BATCH, MAX_KEY_BATCH as usize * KEY_OUTPUT_WORDS)
        } else {
            (u32::MAX as u64 / per_item, HIT_CAP + 1)
        };
        let result = unsafe { Buffer::<cl_uint>::create(&ctx, CL_MEM_READ_WRITE, result_words, std::ptr::null_mut()) }
            .map_err(|e| e.to_string())?;
        Ok(Worker {
            local: work_group_size(&kernel, dev),
            charset: super::formats::const_buf(&ctx, &mask.charset)?,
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
    pub fn run(&mut self, c: &WorkerCtx) -> R<()> {
        let mut pending: Option<(Batch, Vec<u32>)> = None;
        loop {
            let started = Instant::now();
            let keep_going = !c.ctl.stopped() && !c.quit.load(Ordering::Relaxed);
            let next = if keep_going { c.queue.take(self.batch) } else { None };
            if let Some(b) = &next {
                self.enqueue(c.mask, b)?;
            }
            if let Some((b, results)) = pending.take() {
                if let Some(pw) = self.confirm(c, &b, &results) {
                    *c.found.lock().unwrap() = Some(pw);
                    c.quit.store(true, Ordering::Relaxed);
                    return Ok(());
                }
                c.tested.fetch_add(b.items * c.queue.per_item, Ordering::Relaxed);
            }
            let Some(b) = next else { return Ok(()) };
            self.queue.finish().map_err(|e| e.to_string())?;
            let results = if self.args.returns_keys() { self.read_keys(b.items)? } else { self.read_hits()? };
            pending = Some((b, results));
            // At most x4 per step, so one unusually fast batch cannot overshoot.
            let factor = (TARGET_BATCH_SECONDS / started.elapsed().as_secs_f64().max(1e-4)).min(4.0);
            self.batch = ((self.batch as f64 * factor) as u64).clamp(MIN_BATCH.min(self.max_batch), self.max_batch);
        }
    }

    /// Queues the kernel for batch `b` without waiting for it.
    fn enqueue(&mut self, mask: &Mask, b: &Batch) -> R<()> {
        if !self.args.returns_keys() {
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

    fn read_keys(&self, items: u64) -> R<Vec<u32>> {
        let mut words = vec![0u32; items as usize * KEY_OUTPUT_WORDS];
        unsafe { self.queue.enqueue_read_buffer(&self.result, CL_BLOCKING, 0, &mut words, &[]) }.map_err(|e| e.to_string())?;
        Ok(words)
    }

    /// Checks a batch's results on all CPU threads: filter hits get the full
    /// check, derived keys first the cheap one that follows the key derivation.
    fn confirm(&self, c: &WorkerCtx, b: &Batch, results: &[u32]) -> Option<String> {
        let first = b.first_item as u128 * c.queue.per_item as u128;
        let full_check = |idx: u128| {
            let mut buf = [0u8; Mask::MAX_LEN];
            let l = c.mask.write(b.len, idx, &mut buf);
            accept(c.kind, &buf[..l], &c.ctl.possible).then(|| String::from_utf8_lossy(&buf[..l]).into_owned())
        };
        if self.args.returns_keys() {
            let keys = results.as_chunks::<KEY_OUTPUT_WORDS>().0;
            parallel_find(keys, |i, out| if derived_key_matches(c.kind, out) { full_check(first + i as u128) } else { None })
        } else {
            parallel_find(results, |_, &id| full_check(first + id as u128))
        }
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

/// Does the key a KDF kernel derived open the archive?
fn derived_key_matches(kind: &Kind, out: &[u32; KEY_OUTPUT_WORDS]) -> bool {
    match kind {
        // SHA-256 digest words, big-endian
        Kind::SevenZip(sz) => {
            let mut key = [0u8; 32];
            for (dst, w) in key.as_chunks_mut::<4>().0.iter_mut().zip(out) {
                *dst = w.to_be_bytes();
            }
            sevenzip_key_matches(sz, &key)
        }
        // RAR 3.x: key from the SHA-1 digest words and the IV, both little-endian
        _ => {
            let mut key = [0u8; 16];
            let mut iv = [0u8; 16];
            for j in 0..4 {
                key[4 * j..4 * j + 4].copy_from_slice(&out[j].to_le_bytes());
                iv[4 * j..4 * j + 4].copy_from_slice(&out[4 + j].to_le_bytes());
            }
            rar3_key_matches(kind, &key, &iv)
        }
    }
}

/// An explicit work-group size: left to the driver, an odd global size can
/// make it choose tiny groups and leave most of the GPU idle.
fn work_group_size(kernel: &Kernel, dev: &Device) -> usize {
    // a kernel declaring reqd_work_group_size must run with exactly that size
    if let Some(&required) = kernel.get_compile_work_group_size(dev.id()).ok().as_ref().and_then(|s| s.first()).filter(|&&s| s > 0) {
        return required;
    }
    let multiple = kernel.get_work_group_size_multiple(dev.id()).unwrap_or(32).max(1);
    let max = kernel.get_work_group_size(dev.id()).unwrap_or(256).max(1);
    (256.min(max) / multiple * multiple).max(1)
}
