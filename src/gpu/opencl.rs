// Author: Lechnio (https://github.com/Lechnio)
//! The OpenCL backend: any GPU with an OpenCL driver (loaded at run time,
//! no SDK needed). The kernels are compiled by the driver on start.

use super::R;
use super::engine::Engine;
use super::formats::{Arg, KernelSpec};
use super::limits::kernel_defines;
use super::queue::Start;
use opencl3::command_queue::CommandQueue;
use opencl3::context::Context;
use opencl3::device::{CL_DEVICE_TYPE_GPU, Device, get_all_devices};
use opencl3::kernel::{ExecuteKernel, Kernel};
use opencl3::memory::{Buffer, CL_MEM_COPY_HOST_PTR, CL_MEM_READ_ONLY, CL_MEM_READ_WRITE};
use opencl3::program::Program;
use opencl3::types::{CL_BLOCKING, cl_uint, cl_ulong};

/// The kernels behind the prelude that maps them to OpenCL C.
pub(super) const SRC: &str = concat!(include_str!("../kernel_prelude.h"), "\n", include_str!("../kernels.cl"));

pub(super) fn build_options() -> String {
    kernel_defines().join(" ")
}

/// Every GPU an OpenCL driver offers.
pub(super) fn devices() -> R<Vec<Device>> {
    let ids = get_all_devices(CL_DEVICE_TYPE_GPU).map_err(|e| format!("OpenCL: {e}"))?;
    Ok(ids.into_iter().map(Device::new).collect())
}

pub(super) fn is_integrated(d: &Device) -> bool {
    d.host_unified_memory().unwrap_or(false)
}

pub(super) fn is_nvidia(d: &Device) -> bool {
    d.vendor().is_ok_and(|v| v.to_ascii_uppercase().contains("NVIDIA"))
}

/// An NVIDIA GPU's PCI (bus, device), to find the same GPU in CUDA.
pub(super) fn pci_location(d: &Device) -> Option<(i32, i32)> {
    let bus = d.pci_bus_id_nv().ok()?;
    let slot = d.pci_slot_id_nv().ok()?;
    // the slot id holds the device number above the 3 function bits
    Some((bus as i32, (slot >> 3) as i32))
}

pub(super) fn describe(d: &Device) -> String {
    format!(
        "{} (OpenCL, {}, {} compute units, {} MHz)",
        d.name().unwrap_or_else(|_| "GPU".into()),
        d.vendor().unwrap_or_default(),
        d.max_compute_units().unwrap_or(0),
        d.max_clock_frequency().unwrap_or(0)
    )
}

enum ClArg {
    U32(cl_uint),
    U64(cl_ulong),
    Bytes(Buffer<u8>),
    Words(Buffer<u32>),
}

pub(super) struct OpenClEngine {
    queue: CommandQueue,
    kernel: Kernel,
    local: usize,
    charset: Buffer<u8>,
    charset_len: cl_uint,
    args: Vec<ClArg>,
    result: Buffer<cl_uint>,
    returns_keys: bool,
    items_per_thread: u64,
    compute_units: u64,
    _ctx: Context,
}

impl OpenClEngine {
    pub fn open(dev: &Device, spec: &KernelSpec, charset: &[u8], result_words: usize) -> R<Self> {
        let ctx = Context::from_device(dev).map_err(|e| format!("OpenCL context: {e}"))?;
        let program = Program::create_and_build_from_source(&ctx, SRC, &build_options()).map_err(|e| format!("kernel compilation:\n{e}"))?;
        let queue = CommandQueue::create_default_with_properties(&ctx, 0, 0).map_err(|e| format!("OpenCL queue: {e}"))?;
        let kernel = Kernel::create(&program, spec.name).map_err(|e| format!("kernel {}: {e}", spec.name))?;
        let args = spec
            .args
            .iter()
            .map(|a| {
                Ok(match a {
                    Arg::U32(v) => ClArg::U32(*v),
                    Arg::U64(v) => ClArg::U64(*v),
                    Arg::Bytes(b) => ClArg::Bytes(const_buf(&ctx, b)?),
                    Arg::Words(w) => ClArg::Words(const_buf(&ctx, w)?),
                })
            })
            .collect::<R<Vec<_>>>()?;
        let result = unsafe { Buffer::<cl_uint>::create(&ctx, CL_MEM_READ_WRITE, result_words, std::ptr::null_mut()) }
            .map_err(|e| e.to_string())?;
        Ok(OpenClEngine {
            local: work_group_size(&kernel, dev),
            charset: const_buf(&ctx, charset)?,
            charset_len: charset.len() as cl_uint,
            queue,
            kernel,
            args,
            result,
            returns_keys: spec.returns_keys,
            items_per_thread: spec.items_per_thread,
            compute_units: dev.max_compute_units().unwrap_or(1) as u64,
            _ctx: ctx,
        })
    }
}

impl Engine for OpenClEngine {
    fn compute_units(&self) -> u64 {
        self.compute_units
    }

    fn launch(&mut self, len: usize, start: Start, items: u64) -> R<()> {
        if !self.returns_keys {
            unsafe { self.queue.enqueue_write_buffer(&mut self.result, CL_BLOCKING, 0, &[0u32], &[]) }.map_err(|e| e.to_string())?;
        }
        let mut exec = ExecuteKernel::new(&self.kernel);
        unsafe {
            exec.set_arg(&self.charset)
                .set_arg(&self.charset_len)
                .set_arg(&(len as cl_uint))
                .set_arg(&(start.lo as cl_ulong))
                .set_arg(&(start.mid as cl_ulong))
                .set_arg(&(start.hi as cl_ulong))
                .set_arg(&(start.digits as cl_uint))
                .set_arg(&(items as cl_ulong));
            for arg in &self.args {
                match arg {
                    ClArg::U32(v) => exec.set_arg(v),
                    ClArg::U64(v) => exec.set_arg(v),
                    ClArg::Bytes(b) => exec.set_arg(b),
                    ClArg::Words(w) => exec.set_arg(w),
                };
            }
            exec.set_arg(&self.result)
                .set_global_work_size((items.div_ceil(self.items_per_thread) as usize).div_ceil(self.local) * self.local)
                .set_local_work_size(self.local)
                .enqueue_nd_range(&self.queue)
                .map_err(|e| e.to_string())?;
        }
        self.queue.flush().map_err(|e| e.to_string())
    }

    fn finish(&mut self) -> R<()> {
        self.queue.finish().map_err(|e| e.to_string())
    }

    fn read(&mut self, offset: usize, out: &mut [u32]) -> R<()> {
        let bytes = offset * std::mem::size_of::<u32>();
        unsafe { self.queue.enqueue_read_buffer(&self.result, CL_BLOCKING, bytes, out, &[]) }.map(|_| ()).map_err(|e| e.to_string())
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

/// A read-only buffer holding `data`; an empty slice gets a one-element buffer
/// that is never read (its pointer must not be handed to the driver to copy).
fn const_buf<T: Copy>(ctx: &Context, data: &[T]) -> R<Buffer<T>> {
    let buffer = if data.is_empty() {
        unsafe { Buffer::<T>::create(ctx, CL_MEM_READ_ONLY, 1, std::ptr::null_mut()) }
    } else {
        unsafe { Buffer::<T>::create(ctx, CL_MEM_READ_ONLY | CL_MEM_COPY_HOST_PTR, data.len(), data.as_ptr() as *mut _) }
    };
    buffer.map_err(|e| e.to_string())
}
