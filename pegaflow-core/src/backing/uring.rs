// Copyright 2025 foyer Project Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// Adapted for PegaFlow: simplified to a single-file engine with blocking read/write APIs.

use io_uring::{IoUring, opcode, types::Fd};
use log::{info, warn};
use std::collections::HashMap;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::{Arc, Mutex, MutexGuard, mpsc};
use std::thread::JoinHandle;
use tokio::sync::oneshot;

use super::SSD_ALIGNMENT;

const DEFAULT_URING_THREADS: usize = 16;

/// Linux kernel limit on the number of iovecs accepted by a single
/// `readv`/`writev` (and therefore a single io_uring `Readv`/`Writev` SQE).
/// Exceeding it makes the kernel return `-EINVAL`. Defined as `UIO_MAXIOV`
/// (= 1024) in the kernel UAPI (`include/uapi/linux/limits.h`); the value is
/// 1024 on every supported kernel.
const UIO_MAXIOV: usize = 1024;

/// Per-SQE iovec cap we enforce when a request must be split. Kept 25% below
/// `UIO_MAXIOV` so every individual SQE stays clear of the kernel boundary.
/// `1024` would also be legal, but operating away from the exact limit tolerates
/// any future change in kernel accounting, at the cost of a few extra SQEs in the
/// rare large-TP case that triggers batching at all. `768 == UIO_MAXIOV * 3 / 4`.
const IOVEC_BATCH_SIZE: usize = 768;

/// Configuration for io_uring engine.
#[derive(Debug, Clone)]
pub(super) struct UringConfig {
    pub threads: usize,
    pub io_depth: usize,
    /// Enable SQ polling; requires kernel support. Off by default.
    pub sqpoll: bool,
    /// Idle time in ms before the kernel SQ poll thread sleeps.
    pub sqpoll_idle: u32,
}

impl Default for UringConfig {
    fn default() -> Self {
        Self {
            threads: DEFAULT_URING_THREADS,
            io_depth: 128,
            sqpoll: false,
            sqpoll_idle: 10,
        }
    }
}

#[derive(Clone, Copy)]
enum IoType {
    Readv,
    Writev,
}

struct IoCtx {
    io_type: IoType,
    fd: RawFd,
    len: usize,
    offset: u64,
    complete: oneshot::Sender<io::Result<usize>>,
    iovecs: Option<Box<[libc::iovec]>>,
}

// SAFETY: IoCtx is created on one thread and sent to the io_uring shard thread
// via mpsc channel. The raw pointers in iovecs reference pinned memory that
// outlives the I/O operation (guaranteed by the caller).
unsafe impl Send for IoCtx {}

/// Aggregation state shared by every SQE belonging to one logical batched I/O.
///
/// A batched request is split into N SQEs (each at most `IOVEC_BATCH_SIZE`
/// iovecs); the N completions are reduced here into the single `oneshot` result
/// that the caller awaits. Semantics: the batch resolves `Ok(total_bytes)` once
/// every SQE completes successfully, or `Err(_)` on the first failing SQE (later
/// CQEs are ignored). This makes awaiting a batched request equivalent to
/// awaiting a single-SQE request — no partial success ever reaches the caller.
///
/// All N SQEs of a batch are submitted to the same shard thread, so after
/// construction this state is touched by at most one thread; the `Mutex` exists
/// solely to satisfy `Send + Sync` for crossing the caller→shard channel.
struct BatchState {
    /// SQEs still awaiting completion.
    remaining: usize,
    /// Bytes accumulated from successful SQEs so far.
    total_bytes: usize,
    /// Resolves the caller's receiver exactly once; `None` after resolution.
    complete: Option<oneshot::Sender<io::Result<usize>>>,
}

impl BatchState {
    fn new(batch_count: usize, complete: oneshot::Sender<io::Result<usize>>) -> Self {
        debug_assert!(batch_count > 0, "a batch must contain at least one SQE");
        Self {
            remaining: batch_count,
            total_bytes: 0,
            complete: Some(complete),
        }
    }

    /// Fold one SQE completion into the batch. Returns `true` if this call
    /// resolved the batch (delivered the final result to the receiver). After
    /// resolution further feeds are no-ops and return `false`.
    fn feed(&mut self, res: io::Result<usize>) -> bool {
        if self.complete.is_none() {
            return false;
        }
        let outcome = match res {
            Err(e) => Some(Err(e)),
            Ok(n) => {
                self.total_bytes += n;
                self.remaining -= 1;
                if self.remaining == 0 {
                    Some(Ok(self.total_bytes))
                } else {
                    None
                }
            }
        };
        if let Some(final_result) = outcome {
            if let Some(complete) = self.complete.take() {
                let _ = complete.send(final_result);
                return true;
            }
        }
        false
    }
}

/// One SQE of a batched (multi-SQE) readv/writev. Owns its iovec slice — the
/// pointers and lengths are copied unchanged from the caller's input, so
/// `O_DIRECT` per-iovec alignment is preserved verbatim — and shares
/// aggregation state with its siblings via `group`.
struct BatchCtx {
    io_type: IoType,
    fd: RawFd,
    /// File offset for this batch's slice; advanced per batch by the engine.
    offset: u64,
    /// This SQE's iovec slice.
    iovecs: Box<[libc::iovec]>,
    /// Shared aggregation state; the last completion resolves the receiver.
    group: Arc<Mutex<BatchState>>,
}

// SAFETY: BatchCtx is created on the caller thread and sent to the io_uring
// shard thread. The raw pointers inside `iovecs` reference pinned caller memory
// that outlives the I/O (guaranteed by the caller, same contract as `IoCtx`).
unsafe impl Send for BatchCtx {}

/// A unit of work handed to a shard thread. `Single` is the original path used
/// when the iovec count is within the kernel `UIO_MAXIOV` limit; `Batch` carries
/// one SQE of a transparently split request. `IoJob` is `Send` because both
/// variants are.
enum IoJob {
    Single(IoCtx),
    Batch(BatchCtx),
}

/// Lock a batch group's shared state, transparently recovering from a poisoned
/// mutex (which cannot occur in practice — `BatchState::feed` never panics).
fn lock_batch(group: &Arc<Mutex<BatchState>>) -> MutexGuard<'_, BatchState> {
    group.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

struct UringShard {
    rx: mpsc::Receiver<IoJob>,
    uring: IoUring,
    io_depth: usize,
    /// Batch groups currently in flight, keyed by their `Arc` identity pointer.
    /// A group is inserted when its first SQE is submitted and removed once it
    /// resolves. Touched only on the batch path (requests larger than
    /// `UIO_MAXIOV`); the single-SQE hot path never touches it. On fatal shard
    /// shutdown it lets us resolve groups whose remaining SQEs will never
    /// complete, so no caller blocks forever on a broken ring.
    active_groups: HashMap<usize, Arc<Mutex<BatchState>>>,
}

impl UringShard {
    fn run(mut self) {
        let mut inflight = 0usize;
        let mut channel_closed = false;

        loop {
            // Try to prepare as many as possible up to io_depth.
            while inflight < self.io_depth && !channel_closed {
                let next = if inflight == 0 {
                    // If idle, block until we have at least one job.
                    match self.rx.recv() {
                        Ok(job) => Some(job),
                        Err(e) => {
                            warn!("io_uring shard recv closed: {e}");
                            channel_closed = true;
                            None
                        }
                    }
                } else {
                    match self.rx.try_recv() {
                        Ok(job) => Some(job),
                        Err(mpsc::TryRecvError::Disconnected) => {
                            channel_closed = true;
                            None
                        }
                        Err(mpsc::TryRecvError::Empty) => None,
                    }
                };
                let job = match next {
                    Some(job) => job,
                    None => break,
                };

                if self.try_submit(job) {
                    inflight += 1;
                }
            }

            // If channel is closed and no inflight requests, exit gracefully.
            if channel_closed && inflight == 0 {
                info!("io_uring shard shutting down gracefully");
                return;
            }

            if inflight == 0 {
                continue;
            }

            // Submit and wait for at least one completion.
            if let Err(e) = self.uring.submit_and_wait(1) {
                // Fatal error; fail every still-inflight request, then exit.
                warn!("io_uring submit_and_wait failed: {e}, shutting down");
                self.fail_all(format!("io_uring submit failed: {e}"));
                info!("io_uring shard shut down due to submit error");
                return;
            }

            let mut completed = 0usize;
            for cqe in self.uring.completion() {
                completed += 1;
                let data = cqe.user_data();
                let result = cqe.result();
                if data == 0 {
                    warn!("io_uring completion with user_data=0, res={result}");
                    continue;
                }
                let res = if result < 0 {
                    Err(io::Error::from_raw_os_error(-result))
                } else {
                    Ok(result as usize)
                };
                // SAFETY: `data` was produced via `Box::into_raw` in `try_submit`
                // and is recovered exactly once here.
                let job = unsafe { Box::from_raw(data as *mut IoJob) };
                match *job {
                    IoJob::Single(ctx) => {
                        let _ = ctx.complete.send(res);
                    }
                    IoJob::Batch(bctx) => {
                        let group_ptr = Arc::as_ptr(&bctx.group) as usize;
                        let resolved = lock_batch(&bctx.group).feed(res);
                        if resolved {
                            self.active_groups.remove(&group_ptr);
                        }
                    }
                }
            }
            inflight = inflight.saturating_sub(completed);
        }
    }

    /// Build and push one SQE for `job`. Returns `true` iff the SQE was pushed
    /// (the caller then counts it as inflight). On a submission-queue-full
    /// failure the job's receiver is already resolved with an error here, so no
    /// completion will arrive for it.
    fn try_submit(&mut self, job: IoJob) -> bool {
        match job {
            IoJob::Single(ctx) => {
                let fd = Fd(ctx.fd);
                let sqe = match ctx.io_type {
                    IoType::Readv => {
                        let iovecs_ptr = ctx
                            .iovecs
                            .as_ref()
                            .expect("readv must have iovecs")
                            .as_ptr();
                        opcode::Readv::new(fd, iovecs_ptr, ctx.len as _)
                            .offset(ctx.offset)
                            .build()
                    }
                    IoType::Writev => {
                        let iovecs_ptr = ctx
                            .iovecs
                            .as_ref()
                            .expect("writev must have iovecs")
                            .as_ptr();
                        opcode::Writev::new(fd, iovecs_ptr, ctx.len as _)
                            .offset(ctx.offset)
                            .build()
                    }
                };
                let data = Box::into_raw(Box::new(IoJob::Single(ctx))) as u64;
                let sqe = sqe.user_data(data);
                // SAFETY: same Box::into_raw/from_raw contract as the original
                // single-SQE path. iovec pointers reference pinned caller memory
                // valid until the oneshot completes.
                if unsafe { self.uring.submission().push(&sqe) }.is_err() {
                    // Recover the leaked job and resolve its receiver; the SQE
                    // never reached the kernel so no CQE will arrive for it.
                    let job = unsafe { Box::from_raw(data as *mut IoJob) };
                    self.fail_job(*job, io::Error::other("submission queue full"));
                    return false;
                }
                true
            }
            IoJob::Batch(bctx) => {
                let fd = Fd(bctx.fd);
                let group_ptr = Arc::as_ptr(&bctx.group) as usize;
                let group_clone = bctx.group.clone();
                let iovecs_ptr = bctx.iovecs.as_ptr();
                let count = bctx.iovecs.len();
                let offset = bctx.offset;
                let sqe = match bctx.io_type {
                    IoType::Readv => {
                        opcode::Readv::new(fd, iovecs_ptr, count as _)
                            .offset(offset)
                            .build()
                    }
                    IoType::Writev => {
                        opcode::Writev::new(fd, iovecs_ptr, count as _)
                            .offset(offset)
                            .build()
                    }
                };
                let data = Box::into_raw(Box::new(IoJob::Batch(bctx))) as u64;
                let sqe = sqe.user_data(data);
                // SAFETY: iovecs_ptr references the buffer owned by the boxed
                // IoJob; the box (and thus the buffer) lives until its CQE is
                // processed in `run`. Pointers/lengths are unchanged from the
                // caller's input, so O_DIRECT alignment is preserved per iovec.
                if unsafe { self.uring.submission().push(&sqe) }.is_err() {
                    // SQE never reached the kernel; resolve via the shared path
                    // (folds the error into the batch group, no dangling CQE).
                    let job = unsafe { Box::from_raw(data as *mut IoJob) };
                    self.fail_job(*job, io::Error::other("submission queue full"));
                    return false;
                }
                self.active_groups.entry(group_ptr).or_insert(group_clone);
                true
            }
        }
    }

    /// Resolve a recovered job with `err`: deliver it to the single receiver, or
    /// fold it into the batch group's shared state (resolving on first error).
    /// Used by the push-failure path where a SQE never reached the kernel.
    fn fail_job(&mut self, job: IoJob, err: io::Error) {
        match job {
            IoJob::Single(ctx) => {
                let _ = ctx.complete.send(Err(err));
            }
            IoJob::Batch(bctx) => {
                let group_ptr = Arc::as_ptr(&bctx.group) as usize;
                let resolved = lock_batch(&bctx.group).feed(Err(err));
                if resolved {
                    self.active_groups.remove(&group_ptr);
                }
            }
        }
    }

    /// Fatal-error path: resolve every still-inflight request with an error so
    /// no caller blocks on a dead ring. SQEs that produced a CQE are resolved
    /// through the normal path; batch groups whose remaining SQEs will never
    /// produce a CQE are resolved via the `active_groups` table.
    fn fail_all(&mut self, reason: String) {
        for cqe in self.uring.completion() {
            let data = cqe.user_data();
            if data == 0 {
                warn!(
                    "io_uring completion with user_data=0, res={}",
                    cqe.result()
                );
                continue;
            }
            let err = io::Error::other(reason.clone());
            // SAFETY: `data` was produced via `Box::into_raw` in `try_submit`.
            let job = unsafe { Box::from_raw(data as *mut IoJob) };
            match *job {
                IoJob::Single(ctx) => {
                    let _ = ctx.complete.send(Err(err));
                }
                IoJob::Batch(bctx) => {
                    let group_ptr = Arc::as_ptr(&bctx.group) as usize;
                    let resolved = lock_batch(&bctx.group).feed(Err(err));
                    if resolved {
                        self.active_groups.remove(&group_ptr);
                    }
                }
            }
        }
        // Batch groups whose remaining SQEs never produced a CQE (the kernel did
        // not complete them before the ring broke) would otherwise hang forever.
        for group in self.active_groups.values() {
            let _ = lock_batch(group).feed(Err(io::Error::other(reason.clone())));
        }
    }
}

/// io_uring based engine for read/write against one or more cache files.
pub(super) struct UringIoEngine {
    fds: Vec<RawFd>,
    txs: Vec<mpsc::SyncSender<IoJob>>,
    #[allow(
        dead_code,
        reason = "join handles keep io_uring shard threads alive until Drop"
    )]
    handles: Vec<JoinHandle<()>>,
}

impl UringIoEngine {
    pub(super) fn new_multi(fds: Vec<RawFd>, cfg: UringConfig) -> io::Result<Self> {
        if cfg.threads == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "threads must be > 0",
            ));
        }
        if fds.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "at least one fd is required",
            ));
        }

        let mut txs = Vec::with_capacity(cfg.threads);
        let mut handles = Vec::with_capacity(cfg.threads);

        for idx in 0..cfg.threads {
            let (tx, rx) = mpsc::sync_channel(cfg.io_depth * 2);
            let mut builder = IoUring::builder();
            if cfg.sqpoll {
                builder.setup_sqpoll(cfg.sqpoll_idle);
            }
            let uring = builder.build(cfg.io_depth as u32)?;
            let shard = UringShard {
                rx,
                uring,
                io_depth: cfg.io_depth,
                active_groups: HashMap::new(),
            };
            let handle = std::thread::Builder::new()
                .name(format!("pegaflow-uring-{idx}"))
                .spawn(move || shard.run())?;
            txs.push(tx);
            handles.push(handle);
        }

        Ok(Self { fds, txs, handles })
    }

    fn pick_tx(&self, shard_id: usize) -> &mpsc::SyncSender<IoJob> {
        let idx = if self.txs.len() == 1 {
            0
        } else {
            shard_id % self.txs.len()
        };
        &self.txs[idx]
    }

    fn fd(&self, shard_id: usize) -> io::Result<RawFd> {
        self.fds.get(shard_id).copied().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid SSD shard id {shard_id}"),
            )
        })
    }

    fn validate_direct_io(
        iovecs: impl IntoIterator<Item = (usize, usize)>,
        offset: u64,
    ) -> io::Result<()> {
        Self::ensure_aligned("offset", offset as usize)?;
        for (addr, len) in iovecs {
            Self::ensure_aligned("buffer address", addr)?;
            Self::ensure_aligned("iovec length", len)?;
        }
        Ok(())
    }

    fn ensure_aligned(name: &str, value: usize) -> io::Result<()>
    where
        Self: Sized,
    {
        if value.is_multiple_of(SSD_ALIGNMENT) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("O_DIRECT {name} {value:#x} is not {SSD_ALIGNMENT}-byte aligned"),
            ))
        }
    }

    /// Whether a request with `iovec_count` iovecs must be transparently split to
    /// stay under the kernel `UIO_MAXIOV` limit. Requests at or below the limit
    /// take the original single-SQE path unchanged.
    fn needs_batching(iovec_count: usize) -> bool {
        iovec_count > UIO_MAXIOV
    }

    /// Pure helper: split `iovecs` into per-SQE chunks of at most
    /// `IOVEC_BATCH_SIZE` and compute each chunk's file offset as
    /// `base + Σ(preceding iovecs' iov_len)`. Returns `(offset, count)` per
    /// batch. Extracted so the batching math is unit-testable without io_uring.
    fn plan_batches(iovecs: &[libc::iovec], base: u64) -> Vec<(u64, usize)> {
        let mut plan = Vec::new();
        let mut cursor = base;
        for chunk in iovecs.chunks(IOVEC_BATCH_SIZE) {
            let offset = cursor;
            let count = chunk.len();
            cursor += chunk.iter().map(|iv| iv.iov_len as u64).sum::<u64>();
            plan.push((offset, count));
        }
        plan
    }

    /// Common submit path shared by readv/writev. Within the kernel limit this
    /// is the original single-SQE behavior (one `IoCtx`, one CQE, one receiver);
    /// above it the request is transparently split into multiple SQEs whose
    /// completions are aggregated into the single returned receiver, so callers
    /// cannot tell the difference.
    fn dispatch(
        &self,
        shard_id: usize,
        io_type: IoType,
        iovecs: Vec<libc::iovec>,
        offset: u64,
    ) -> io::Result<oneshot::Receiver<io::Result<usize>>> {
        let fd = self.fd(shard_id)?;
        let tx = self.pick_tx(shard_id);

        if !Self::needs_batching(iovecs.len()) {
            // Single-SQE path: issues the same one Readv/Writev SQE and resolves
            // the receiver on its single CQE. The only differences from the
            // original code are the IoJob::Single wrapper and the needs_batching
            // branch above; observable behavior is unchanged.
            let (complete, rx) = oneshot::channel();
            let ctx = IoCtx {
                io_type,
                fd,
                len: iovecs.len(),
                offset,
                complete,
                iovecs: Some(iovecs.into_boxed_slice()),
            };
            tx.send(IoJob::Single(ctx)).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    format!("io_uring submit send failed: {e}"),
                )
            })?;
            return Ok(rx);
        }

        // Batched path: split into chunks of ≤ IOVEC_BATCH_SIZE, each its own SQE.
        // Per-batch file offsets advance so the byte concatenation is identical to
        // a single readv/writev over the whole array. The engine computes offsets
        // purely from its own iovec length array — no caller knowledge required.
        let plan = Self::plan_batches(&iovecs, offset);
        let (complete, rx) = oneshot::channel();
        let group = Arc::new(Mutex::new(BatchState::new(plan.len(), complete)));

        for ((batch_offset, _), chunk) in plan.into_iter().zip(iovecs.chunks(IOVEC_BATCH_SIZE)) {
            // Copy the iovec structs (pointers/lengths unchanged) into a per-SQE
            // owned slice; the caller's pinned buffers stay referenced verbatim.
            let batch_iovecs: Box<[libc::iovec]> = chunk
                .iter()
                .map(|iv| libc::iovec {
                    iov_base: iv.iov_base,
                    iov_len: iv.iov_len,
                })
                .collect::<Vec<_>>()
                .into_boxed_slice();
            let bctx = BatchCtx {
                io_type,
                fd,
                offset: batch_offset,
                iovecs: batch_iovecs,
                group: Arc::clone(&group),
            };
            if tx.send(IoJob::Batch(bctx)).is_err() {
                // Channel closed mid-batch (engine shutting down). Resolve with an
                // error so the caller does not block; any in-flight siblings are
                // failed by the shard shutdown path.
                let _ = lock_batch(&group).feed(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "io_uring batch send failed: channel closed",
                )));
                break;
            }
        }
        Ok(rx)
    }

    /// Vectorized read (readv) - reads into multiple buffers in a single syscall.
    ///
    /// # Arguments
    /// * `iovecs` - Array of (ptr, len) pairs to read into sequentially
    /// * `offset` - File offset to start reading
    ///
    /// # Safety
    /// Caller must ensure all buffer pointers remain valid until the returned receiver completes.
    pub(super) fn readv_at_async(
        &self,
        shard_id: usize,
        iovecs: Vec<(*mut u8, usize)>,
        offset: u64,
    ) -> io::Result<oneshot::Receiver<io::Result<usize>>> {
        if iovecs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "readv requires at least one iovec",
            ));
        }
        Self::validate_direct_io(
            iovecs.iter().map(|(ptr, len)| (*ptr as usize, *len)),
            offset,
        )?;

        let iovecs_libc: Vec<libc::iovec> = iovecs
            .iter()
            .map(|(ptr, len)| libc::iovec {
                iov_base: *ptr as *mut libc::c_void,
                iov_len: *len,
            })
            .collect();

        self.dispatch(shard_id, IoType::Readv, iovecs_libc, offset)
    }

    /// Vectorized write (writev) - writes multiple buffers in a single syscall.
    ///
    /// # Arguments
    /// * `iovecs` - Array of (ptr, len) pairs to write sequentially
    /// * `offset` - File offset to start writing
    ///
    /// # Safety
    /// Caller must ensure all buffer pointers remain valid until the returned receiver completes.
    pub(super) fn writev_at_async(
        &self,
        shard_id: usize,
        iovecs: Vec<(*const u8, usize)>,
        offset: u64,
    ) -> io::Result<oneshot::Receiver<io::Result<usize>>> {
        if iovecs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "writev requires at least one iovec",
            ));
        }
        Self::validate_direct_io(
            iovecs.iter().map(|(ptr, len)| (*ptr as usize, *len)),
            offset,
        )?;

        let iovecs_libc: Vec<libc::iovec> = iovecs
            .iter()
            .map(|(ptr, len)| libc::iovec {
                iov_base: *ptr as *mut libc::c_void,
                iov_len: *len,
            })
            .collect();

        self.dispatch(shard_id, IoType::Writev, iovecs_libc, offset)
    }
}

impl Drop for UringIoEngine {
    fn drop(&mut self) {
        // Drop senders to unblock shards, then join.
        self.txs.clear();
        for handle in self.handles.drain(..) {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_direct_io_rejects_unaligned_offset() {
        let iovecs = vec![(SSD_ALIGNMENT, SSD_ALIGNMENT)];
        let err = UringIoEngine::validate_direct_io(iovecs, 1).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_direct_io_rejects_unaligned_buffer() {
        let iovecs = vec![(SSD_ALIGNMENT + 1, SSD_ALIGNMENT)];
        let err = UringIoEngine::validate_direct_io(iovecs, 0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn validate_direct_io_rejects_unaligned_length() {
        let iovecs = vec![(SSD_ALIGNMENT, SSD_ALIGNMENT - 1)];
        let err = UringIoEngine::validate_direct_io(iovecs, 0).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    // ---- batching decision boundary (≤1024 single path, >1024 batched) ----

    #[test]
    fn batching_decision_respects_uio_maxiov_boundary() {
        assert!(!UringIoEngine::needs_batching(0));
        assert!(!UringIoEngine::needs_batching(1));
        // Exactly at the boundary → original single-SQE path.
        assert!(!UringIoEngine::needs_batching(UIO_MAXIOV));
        // One over the boundary → transparently batched.
        assert!(UringIoEngine::needs_batching(UIO_MAXIOV + 1));
        // Large-TP case (num_layers × tp × 2 ≫ 1024) → batched.
        assert!(UringIoEngine::needs_batching(UIO_MAXIOV * 8));
    }

    // ---- offset accumulation & chunk counts ----

    fn fake_iovecs(lens: &[usize]) -> Vec<libc::iovec> {
        // iov_base is irrelevant to plan_batches (only iov_len drives offsets);
        // use an aligned fake address to keep the structs well-formed.
        lens.iter()
            .map(|&l| libc::iovec {
                iov_base: SSD_ALIGNMENT as *mut libc::c_void,
                iov_len: l,
            })
            .collect()
    }

    #[test]
    fn plan_batches_within_limit_is_single_chunk() {
        // IOVEC_BATCH_SIZE iovecs fit in exactly one chunk (== the chunk cap);
        // requests <= UIO_MAXIOV never even reach plan_batches in production
        // (gated by needs_batching in dispatch), so we test the splitter itself.
        let ivs = fake_iovecs(&[SSD_ALIGNMENT; IOVEC_BATCH_SIZE]);
        let plan = UringIoEngine::plan_batches(&ivs, 0);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0], (0, IOVEC_BATCH_SIZE));
    }

    #[test]
    fn plan_batches_splits_over_limit_with_correct_offsets() {
        // 1025 iovecs of 512B each, base offset 4096 → 2 batches (768 + 257).
        let n = UIO_MAXIOV + 1;
        let ivs = fake_iovecs(&[SSD_ALIGNMENT; n]);
        let plan = UringIoEngine::plan_batches(&ivs, 4096);
        assert_eq!(plan.len(), 2);

        // Batch 0 starts at the base offset.
        assert_eq!(plan[0].0, 4096);
        assert_eq!(plan[0].1, IOVEC_BATCH_SIZE);

        // Batch 1 starts at base + Σ(batch0 iov_len) = 4096 + 768*512.
        let expected_off = 4096 + (IOVEC_BATCH_SIZE * SSD_ALIGNMENT) as u64;
        assert_eq!(plan[1].0, expected_off);
        assert_eq!(plan[1].1, n - IOVEC_BATCH_SIZE);
    }

    #[test]
    fn plan_batches_offsets_track_individual_iovec_lengths() {
        // Varying lengths: offsets must be the running sum of actual iov_lens,
        // not (count × fixed_len).
        let lens = vec![SSD_ALIGNMENT, SSD_ALIGNMENT * 2, SSD_ALIGNMENT * 3, SSD_ALIGNMENT];
        let ivs = fake_iovecs(&lens);
        let plan = UringIoEngine::plan_batches(&ivs, 100);
        assert_eq!(plan.len(), 1); // 4 ≤ IOVEC_BATCH_SIZE → single chunk
        assert_eq!(plan[0].0, 100);
        assert_eq!(plan[0].1, 4);

        // Force a split with > IOVEC_BATCH_SIZE iovecs; the second batch's offset
        // must equal base + Σ(first IOVEC_BATCH_SIZE iov_lens).
        let mut big = vec![SSD_ALIGNMENT; IOVEC_BATCH_SIZE + 5];
        big[0] = SSD_ALIGNMENT * 7; // perturb so it's not uniform
        let ivs2 = fake_iovecs(&big);
        let plan2 = UringIoEngine::plan_batches(&ivs2, 100);
        assert_eq!(plan2.len(), 2);
        assert_eq!(plan2[0].0, 100);
        let first_chunk_len: u64 = big[..IOVEC_BATCH_SIZE].iter().map(|&l| l as u64).sum();
        assert_eq!(plan2[1].0, 100 + first_chunk_len);
        assert_eq!(plan2[1].1, 5);
    }

    // ---- BatchState aggregation (single SQE failure propagates the error) ----

    fn recv_batch(rx: &mut oneshot::Receiver<io::Result<usize>>) -> Option<io::Result<usize>> {
        rx.try_recv().ok()
    }

    #[test]
    fn batch_state_resolves_total_bytes_when_all_succeed() {
        let (tx, mut rx) = oneshot::channel();
        let mut st = BatchState::new(3, tx);
        assert!(!st.feed(Ok(100)));
        assert!(!st.feed(Ok(200)));
        assert!(st.feed(Ok(300))); // last SQE resolves the batch
        assert_eq!(recv_batch(&mut rx).unwrap().unwrap(), 600);
    }

    #[test]
    fn batch_state_resolves_error_on_first_failure() {
        let (tx, mut rx) = oneshot::channel();
        let mut st = BatchState::new(3, tx);
        assert!(!st.feed(Ok(100)));
        // A single failing SQE resolves the whole batch with that error.
        assert!(st.feed(Err(io::Error::from_raw_os_error(5))));
        // Later completions are ignored.
        assert!(!st.feed(Ok(300)));
        assert!(recv_batch(&mut rx).unwrap().is_err());
    }

    #[test]
    fn batch_state_ignores_feeds_after_resolution() {
        let (tx, mut rx) = oneshot::channel();
        let mut st = BatchState::new(1, tx);
        assert!(st.feed(Ok(42)));
        // Already resolved: further feeds must not double-resolve.
        assert!(!st.feed(Ok(99)));
        assert!(!st.feed(Err(io::Error::from_raw_os_error(1))));
        assert_eq!(recv_batch(&mut rx).unwrap().unwrap(), 42);
    }
}

#[cfg(target_os = "linux")]
#[cfg(test)]
mod linux_batch_io_tests {
    use super::*;
    use std::os::unix::io::AsRawFd;

    const ALIGN: usize = SSD_ALIGNMENT; // 512

    /// Allocate `count` 512-byte, 512-aligned iovec slots over one owned buffer,
    /// filled with `fill`. The returned `Vec<u8>` must outlive the I/O.
    fn build_iovecs(count: usize, fill: u8) -> (Vec<u8>, Vec<(*mut u8, usize)>) {
        let total = count * ALIGN;
        let mut storage = vec![0u8; total + ALIGN];
        let base = storage.as_mut_ptr();
        let off = base.align_offset(ALIGN);
        assert!(off + total <= storage.len(), "alignment slack overflowed buffer");
        for b in &mut storage[off..off + total] {
            *b = fill;
        }
        let iovecs: Vec<(*mut u8, usize)> = (0..count)
            .map(|i| (unsafe { base.add(off + i * ALIGN) }, ALIGN))
            .collect();
        (storage, iovecs)
    }

    /// End-to-end: >UIO_MAXIOV iovecs forces transparent batching; the engine
    /// must split, submit multiple SQEs, aggregate them, and the round-trip must
    /// report the exact total byte count with correct contents. Uses a regular
    /// (buffered) tempfile — UIO_MAXIOV is enforced in the VFS readv/writev path
    /// regardless of O_DIRECT, so this reproduces the original `-EINVAL` failure
    /// mode while staying fs-agnostic.
    #[test]
    fn batched_write_then_read_roundtrip_above_uio_maxiov() {
        let count = UIO_MAXIOV + 5;
        let total = count * ALIGN;

        let tmp = tempfile::tempfile().expect("create tempfile");
        let fd = tmp.as_raw_fd();
        let engine = UringIoEngine::new_multi(
            vec![fd],
            UringConfig {
                threads: 1,
                ..Default::default()
            },
        )
        .expect("build engine");

        // Write `count` aligned iovecs (pattern 0xA7).
        let (wbuf, wbuf_iovecs) = build_iovecs(count, 0xA7);
        let wiovecs: Vec<(*const u8, usize)> = wbuf_iovecs
            .into_iter()
            .map(|(p, l)| (p as *const u8, l))
            .collect();
        let wrx = engine
            .writev_at_async(0, wiovecs, 0)
            .expect("submit batched writev");
        let written = wrx
            .blocking_recv()
            .expect("write receiver dropped")
            .expect("batched writev failed");
        assert_eq!(written, total, "batched write must report total bytes");

        // Read them back into a fresh buffer.
        let (rbuf, riovecs) = build_iovecs(count, 0x00);
        let rrx = engine
            .readv_at_async(0, riovecs, 0)
            .expect("submit batched readv");
        let read = rrx
            .blocking_recv()
            .expect("read receiver dropped")
            .expect("batched readv failed");
        assert_eq!(read, total, "batched read must report total bytes");

        // Verify every byte matches the write pattern.
        let rbase = rbuf.as_ptr();
        let roff = rbase.align_offset(ALIGN);
        for i in 0..count {
            let slot = unsafe { rbase.add(roff + i * ALIGN) };
            for j in 0..ALIGN {
                assert_eq!(
                    unsafe { *slot.add(j) },
                    0xA7,
                    "content mismatch at iovec {i} byte {j}"
                );
            }
        }

        drop(wbuf);
        drop(rbuf);
        drop(tmp);
        drop(engine);
    }
}
