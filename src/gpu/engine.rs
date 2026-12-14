// Author: Lechnio (https://github.com/Lechnio)
//! What the batch pipeline needs from a GPU API (OpenCL or CUDA).

use super::R;
use super::queue::Start;

/// One GPU with a format's kernel built and its data uploaded.
pub(super) trait Engine {
    /// Compute units (OpenCL) or streaming multiprocessors (CUDA).
    fn compute_units(&self) -> u64;

    /// Queues the kernel over `items` work-items from `start`, for passwords
    /// of `len` characters, without waiting for it. A filter kernel starts
    /// with an empty hit list.
    fn launch(&mut self, len: usize, start: Start, items: u64) -> R<()>;

    /// Waits until the queued kernel is done.
    fn finish(&mut self) -> R<()>;

    /// Copies words of the result buffer from word `offset` on.
    fn read(&mut self, offset: usize, out: &mut [u32]) -> R<()>;
}
