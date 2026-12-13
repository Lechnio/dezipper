// Author: Lechnio (https://github.com/Lechnio)
//! GPU cracking via OpenCL (the driver is loaded at runtime, no SDK needed).
//! Mask attack on every suitable GPU at once; every GPU hit is confirmed on the CPU.
//!
//! - `queue`: the keyspace split into batches the devices take in turn
//! - `worker`: one device: kernel launches and confirming its hits
//! - `formats`: each format's kernel and arguments

mod formats;
mod queue;
mod worker;

use crate::archive::Kind;
use crate::candidates::Mask;
use crate::log::Progress;
use crate::state::{Control, Outcome, Resume};
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use queue::WorkQueue;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;
use worker::{Worker, WorkerCtx};

type R<T> = Result<T, String>;

/// The RAR 3.x and 7z kernels keep the per-candidate chunk in local memory, sized for this.
const KDF_MAX_PW: usize = 16;
const SEVENZIP_MAX_SALT: usize = 16;
const ZIP_STORED: u16 = 0;
const ZIP_DEFLATED: u16 = 8;

/// Why this attack cannot run on the GPU, or `None` if it can.
pub fn unsupported_reason(kind: &Kind, mask: &Mask) -> Option<&'static str> {
    match kind {
        Kind::Rar5 { .. } | Kind::ZipAes { .. } => None,
        Kind::ZipCrypto { files } if matches!(files[0].method, ZIP_STORED | ZIP_DEFLATED) => None,
        Kind::ZipCrypto { .. } => Some("the test file uses a compression method only the CPU can check"),
        Kind::Rar3Hp { .. } | Kind::Rar3File { .. } | Kind::SevenZip(_) if !mask.charset.is_ascii() => {
            Some("the kernel converts the password to UTF-16 for ASCII only")
        }
        Kind::Rar3Hp { .. } | Kind::Rar3File { .. } | Kind::SevenZip(_) if mask.max > KDF_MAX_PW => {
            Some("the kernel handles passwords up to 16 characters")
        }
        Kind::SevenZip(sz) if sz.cycles < 6 || sz.cycles > 30 || sz.salt.len() > SEVENZIP_MAX_SALT => {
            Some("unusual 7z key derivation settings")
        }
        Kind::Rar3Hp { .. } | Kind::Rar3File { .. } | Kind::SevenZip(_) => None,
    }
}

pub fn run_mask(kind: &Kind, mask: &Mask, ctl: &Control, resume: Option<Resume>) -> R<Outcome> {
    run_on(&select_devices()?, kind, mask, ctl, resume)
}

/// Every device pulls batches from one shared queue, so a faster card simply
/// takes more of them. A device always finishes the batch it took, so after
/// all of them stop, everything before the queue's cursor has been tested.
fn run_on(devices: &[Device], kind: &Kind, mask: &Mask, ctl: &Control, resume: Option<Resume>) -> R<Outcome> {
    let total = mask.total();
    crate::info!("GPU mode: mask attack, {} combinations, length {}-{}", crate::log::num(total), mask.min, mask.max);

    let queue = WorkQueue::new(mask, candidates_per_item(kind, mask), resume);
    let tested = AtomicU64::new(0);
    let found: Mutex<Option<String>> = Mutex::new(None);
    let quit = AtomicBool::new(false);
    let mut progress = Progress::new(total, queue.skipped);

    let wctx = WorkerCtx { kind, mask, queue: &queue, tested: &tested, found: &found, ctl, quit: &quit };
    let results: Vec<R<()>> = thread::scope(|s| {
        let wctx = &wctx;
        let workers: Vec<_> = devices
            .iter()
            .map(|dev| {
                s.spawn(move || {
                    let r = Worker::new(dev, kind, mask).and_then(|mut w| w.run(wctx));
                    if r.is_err() {
                        wctx.quit.store(true, Ordering::Relaxed);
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// The multi-device path, exercised with the first GPU opened twice.
    pub fn run_on_two_contexts(kind: &Kind, mask: &Mask, ctl: &Control) -> R<Outcome> {
        let id = *get_all_devices(CL_DEVICE_TYPE_GPU).map_err(|e| e.to_string())?.first().ok_or("no GPU")?;
        run_on(&[Device::new(id), Device::new(id)], kind, mask, ctl, None)
    }
}
