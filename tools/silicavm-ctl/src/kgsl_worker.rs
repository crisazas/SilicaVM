// SPDX-License-Identifier: GPL-3.0-only
//! Isolated per-`ttbr0` host `/dev/kgsl-3d0` worker process (`silicavm-ctl kgsl-worker`).
//!
//! Qualcomm's KGSL driver allocates one `kgsl_process_private` (and thus one hardware SMMU
//! page table) per Linux process (`tgid`). Running multiple guest Android contexts (`SurfaceFlinger`,
//! `SystemUI`, foreground app) inside a single host process forces constant `IOCTL_KGSL_GPUMEM_BIND_RANGES`
//! thrashing at `0x40_0000_0000` (3–7 ms per context switch).
//!
//! Spawning a small LRU pool of lightweight `silicavm-ctl kgsl-worker` child processes that
//! `mmap(MAP_SHARED)` the exact same `memfd:crosvm_guest` guest RAM (0 extra physical RAM) gives
//! each hot guest `ttbr0` its own isolated Adreno 830 SMMU pagetable and 240 GiB sparse VBO,
//! eliminating VBO rebind thrashing on `SurfaceFlinger` <-> App context switches.

use adreno_kgsl_proxy::HostKgslContextMirror;
use std::collections::HashMap;
use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::ptr;
use std::time::Instant;

const MAGIC_INIT: u32 = 0x5356_4B57; // "SVKW"
const MAGIC_EXEC: u32 = 0x5356_4B45; // "SVKE"
const SPANS_UNCHANGED_SENTINEL: u32 = u32::MAX;
const MAX_INIT_FDS: usize = 16;

struct MappedRegion {
    gpa: u64,
    hva: *mut u8,
    size: usize,
}

impl Drop for MappedRegion {
    fn drop(&mut self) {
        if !self.hva.is_null() && self.size > 0 {
            unsafe {
                libc::munmap(self.hva as *mut libc::c_void, self.size);
            }
            self.hva = ptr::null_mut();
        }
    }
}

fn read_exact_fd(fd: RawFd, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let rc = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "IPC peer closed"));
        }
        buf = &mut buf[rc as usize..];
    }
    Ok(())
}

fn write_all_fd(fd: RawFd, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let rc = unsafe { libc::write(fd, buf.as_ptr() as *const libc::c_void, buf.len()) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "IPC short write"));
        }
        buf = &buf[rc as usize..];
    }
    Ok(())
}

/// Receive the init header and up to `MAX_INIT_FDS` guest-RAM `memfd`s via `SCM_RIGHTS`.
fn recv_init_with_fds(fd: RawFd) -> io::Result<(Vec<u8>, Vec<RawFd>)> {
    let mut data_buf = vec![0u8; 4096];
    let cmsg_space = unsafe { libc::CMSG_SPACE((MAX_INIT_FDS * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space];

    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: data_buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = loop {
        let rc = unsafe { libc::recvmsg(fd, &mut msg, 0) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "EOF on init recvmsg"));
        }
        break rc as usize;
    };
    data_buf.truncate(n);

    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let payload_len = (*cmsg).cmsg_len as usize - libc::CMSG_LEN(0) as usize;
                let count = payload_len / std::mem::size_of::<RawFd>();
                let ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                for i in 0..count {
                    fds.push(ptr::read_unaligned(ptr.add(i)));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((data_buf, fds))
}

#[inline]
fn hash_page_256_fast(data: &[u8]) -> [u64; 4] {
    let mut a0: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut a1: u64 = 0xbf58_476d_1ce4_e5b9;
    let mut a2: u64 = 0x94d0_49bb_1331_11eb;
    let mut a3: u64 = 0xd6e8_feb8_6659_fd93;
    for chunk in data.chunks_exact(32) {
        let w0 = u64::from_le_bytes(chunk[0..8].try_into().unwrap());
        let w1 = u64::from_le_bytes(chunk[8..16].try_into().unwrap());
        let w2 = u64::from_le_bytes(chunk[16..24].try_into().unwrap());
        let w3 = u64::from_le_bytes(chunk[24..32].try_into().unwrap());
        a0 = a0.wrapping_add(w0).rotate_left(13).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        a1 = a1.wrapping_add(w1).rotate_left(17).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        a2 = a2.wrapping_add(w2).rotate_left(23).wrapping_mul(0x94d0_49bb_1331_11eb);
        a3 = a3.wrapping_add(w3).rotate_left(29).wrapping_mul(0xd6e8_feb8_6659_fd93);
    }
    [a0, a1, a2, a3]
}

fn guest_slice(regions: &[MappedRegion], pa: u64, len: usize) -> Option<&[u8]> {
    for r in regions {
        if pa >= r.gpa {
            let off = (pa - r.gpa) as usize;
            if off.checked_add(len).is_some_and(|end| end <= r.size) {
                return Some(unsafe { std::slice::from_raw_parts(r.hva.add(off), len) });
            }
        }
    }
    None
}

fn guest_slice_mut(regions: &[MappedRegion], pa: u64, len: usize) -> Option<&mut [u8]> {
    for r in regions {
        if pa >= r.gpa {
            let off = (pa - r.gpa) as usize;
            if off.checked_add(len).is_some_and(|end| end <= r.size) {
                return Some(unsafe { std::slice::from_raw_parts_mut(r.hva.add(off), len) });
            }
        }
    }
    None
}

fn send_init_reply(
    fd: RawFd,
    status: u32,
    vbo_base: u64,
    vbo_end: u64,
    vbo_count: u32,
    vbo_gib: u32,
    flags: u64,
    coherent: bool,
    err_msg: &str,
) -> io::Result<()> {
    let err_bytes = err_msg.as_bytes();
    let mut out = Vec::with_capacity(48 + err_bytes.len());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&vbo_count.to_le_bytes());
    out.extend_from_slice(&vbo_gib.to_le_bytes());
    out.extend_from_slice(&(u32::from(coherent)).to_le_bytes());
    out.extend_from_slice(&vbo_base.to_le_bytes());
    out.extend_from_slice(&vbo_end.to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&(err_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(err_bytes);
    write_all_fd(fd, &out)
}

#[allow(clippy::too_many_arguments)]
fn send_exec_reply(
    fd: RawFd,
    status: u32,
    host_ts: u32,
    rebound: u32,
    missed: u32,
    svm_cnt: u32,
    svm_mb: u32,
    vbo_ent: u32,
    vbo_mb: u32,
    chunks: u32,
    ctxs: u32,
    in_us: u64,
    gpu_us: u64,
    out_us: u64,
    err_msg: &str,
) -> io::Result<()> {
    let err_bytes = err_msg.as_bytes();
    let mut out = Vec::with_capacity(72 + err_bytes.len());
    out.extend_from_slice(&status.to_le_bytes());
    out.extend_from_slice(&host_ts.to_le_bytes());
    out.extend_from_slice(&rebound.to_le_bytes());
    out.extend_from_slice(&missed.to_le_bytes());
    out.extend_from_slice(&svm_cnt.to_le_bytes());
    out.extend_from_slice(&svm_mb.to_le_bytes());
    out.extend_from_slice(&vbo_ent.to_le_bytes());
    out.extend_from_slice(&vbo_mb.to_le_bytes());
    out.extend_from_slice(&chunks.to_le_bytes());
    out.extend_from_slice(&ctxs.to_le_bytes());
    out.extend_from_slice(&in_us.to_le_bytes());
    out.extend_from_slice(&gpu_us.to_le_bytes());
    out.extend_from_slice(&out_us.to_le_bytes());
    out.extend_from_slice(&(err_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(err_bytes);
    write_all_fd(fd, &out)
}

pub fn run_kgsl_worker_socket(sock_path: &Path, vbo_gib: u64) -> io::Result<()> {
    let stream = UnixStream::connect(sock_path)?;
    run_kgsl_worker_fd(stream.as_raw_fd(), vbo_gib)
}

pub fn run_kgsl_worker_fd(ipc_fd: RawFd, vbo_gib: u64) -> io::Result<()> {
    // Ensure we never become an orphan if parent crosvm exits unexpectedly.
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM, 0, 0, 0);
    }

    let (init_buf, fds) = recv_init_with_fds(ipc_fd)?;
    if init_buf.len() < 12 {
        let _ = send_init_reply(ipc_fd, 1, 0, 0, 0, 0, 0, false, "truncated init header");
        return Err(io::Error::new(io::ErrorKind::InvalidData, "truncated init header"));
    }
    let magic = u32::from_le_bytes(init_buf[0..4].try_into().unwrap());
    let num_fds = u32::from_le_bytes(init_buf[4..8].try_into().unwrap()) as usize;
    let num_regions = u32::from_le_bytes(init_buf[8..12].try_into().unwrap()) as usize;
    if magic != MAGIC_INIT || num_fds != fds.len() || init_buf.len() < 12 + num_regions * 32 {
        for fd in fds {
            unsafe { libc::close(fd); }
        }
        let _ = send_init_reply(ipc_fd, 1, 0, 0, 0, 0, 0, false, "invalid init header or fd count");
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid init header"));
    }

    let mut mapped: Vec<MappedRegion> = Vec::with_capacity(num_regions);
    let mut ram_regions: Vec<(u64, u64, u64)> = Vec::with_capacity(num_regions);
    for i in 0..num_regions {
        let off = 12 + i * 32;
        let gpa = u64::from_le_bytes(init_buf[off..off + 8].try_into().unwrap());
        let shm_offset = u64::from_le_bytes(init_buf[off + 8..off + 16].try_into().unwrap());
        let size = u64::from_le_bytes(init_buf[off + 16..off + 24].try_into().unwrap()) as usize;
        let fd_idx = u32::from_le_bytes(init_buf[off + 24..off + 28].try_into().unwrap()) as usize;
        if fd_idx >= fds.len() || size == 0 {
            continue;
        }
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fds[fd_idx],
                shm_offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            for fd in fds {
                unsafe { libc::close(fd); }
            }
            let _ = send_init_reply(ipc_fd, 1, 0, 0, 0, 0, 0, false, &format!("mmap region {i} failed: {err}"));
            return Err(err);
        }
        mapped.push(MappedRegion {
            gpa,
            hva: ptr as *mut u8,
            size,
        });
        ram_regions.push((gpa, ptr as u64, size as u64));
    }
    // Close the memfd descriptors after mmap; mappings keep the underlying pages alive.
    for fd in fds {
        unsafe { libc::close(fd); }
    }

    let vbo_cap_bytes = vbo_gib.clamp(2, 240) * 1024 * 1024 * 1024;
    let mut mirror = match HostKgslContextMirror::new_zero_copy_vbo_with_cap(ram_regions, vbo_cap_bytes) {
        Ok(m) => m,
        Err(e) => {
            let _ = send_init_reply(ipc_fd, 1, 0, 0, 0, 0, 0, false, &format!("new_zero_copy_vbo failed: {e}"));
            return Err(e);
        }
    };

    send_init_reply(
        ipc_fd,
        0,
        mirror.non_svm_base(),
        mirror.non_svm_end(),
        mirror.vbo_count() as u32,
        (mirror.vbo_total_bytes() / (1024 * 1024 * 1024)) as u32,
        mirror.arena_flags(),
        mirror.arena_coherent(),
        "",
    )?;

    let mut hdr_buf = [0u8; 48];
    let mut ib_bytes = Vec::<u8>::with_capacity(256);
    let mut span_bytes = Vec::<u8>::with_capacity(16384);
    let mut ibs = Vec::<(u64, u64)>::with_capacity(16);
    let mut cached_spans = Vec::<(u64, u64, u64, bool)>::with_capacity(1024);
    let mut wr_pages = Vec::<(u64, u64, [u64; 4])>::with_capacity(256);
    let mut page_hashes = HashMap::<u64, [u64; 4]>::with_capacity(256);

    loop {
        if let Err(e) = read_exact_fd(ipc_fd, &mut hdr_buf) {
            if e.kind() == io::ErrorKind::UnexpectedEof {
                return Ok(());
            }
            return Err(e);
        }
        let magic = u32::from_le_bytes(hdr_buf[0..4].try_into().unwrap());
        if magic != MAGIC_EXEC {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad exec magic"));
        }
        let ctxt_id = u32::from_le_bytes(hdr_buf[4..8].try_into().unwrap());
        let ctx_flags = u32::from_le_bytes(hdr_buf[8..12].try_into().unwrap());
        let num_ibs = u32::from_le_bytes(hdr_buf[12..16].try_into().unwrap()) as usize;
        let num_spans_raw = u32::from_le_bytes(hdr_buf[16..20].try_into().unwrap());
        let pt_ttbr0 = u64::from_le_bytes(hdr_buf[24..32].try_into().unwrap());
        let min_va = u64::from_le_bytes(hdr_buf[32..40].try_into().unwrap());
        let max_va = u64::from_le_bytes(hdr_buf[40..48].try_into().unwrap());

        ib_bytes.resize(num_ibs * 16, 0);
        if !ib_bytes.is_empty() {
            read_exact_fd(ipc_fd, &mut ib_bytes)?;
        }
        ibs.clear();
        for i in 0..num_ibs {
            let o = i * 16;
            let addr = u64::from_le_bytes(ib_bytes[o..o + 8].try_into().unwrap());
            let sz = u64::from_le_bytes(ib_bytes[o + 8..o + 16].try_into().unwrap());
            ibs.push((addr, sz));
        }

        if num_spans_raw != SPANS_UNCHANGED_SENTINEL {
            let num_spans = num_spans_raw as usize;
            span_bytes.resize(num_spans * 24, 0);
            if !span_bytes.is_empty() {
                read_exact_fd(ipc_fd, &mut span_bytes)?;
            }
            cached_spans.clear();
            for i in 0..num_spans {
                let o = i * 24;
                let va = u64::from_le_bytes(span_bytes[o..o + 8].try_into().unwrap());
                let pa = u64::from_le_bytes(span_bytes[o + 8..o + 16].try_into().unwrap());
                let sz_wr = u64::from_le_bytes(span_bytes[o + 16..o + 24].try_into().unwrap());
                let wr = (sz_wr & 1) != 0;
                let sz = sz_wr & !1u64;
                cached_spans.push((va, pa, sz, wr));
            }
        }

        let t_in = Instant::now();
        let non_svm_base = mirror.non_svm_base();
        let non_svm_end = mirror.non_svm_end();

        if let Some((bad_va, bad_sz)) = mirror.find_uncovered_non_svm_span(&cached_spans) {
            let msg = format!(
                "guest non-SVM span {bad_va:#x}..{:#x} outside host VBO ({non_svm_base:#x}..{non_svm_end:#x}); refusing submission",
                bad_va.saturating_add(bad_sz)
            );
            send_exec_reply(ipc_fd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &msg)?;
            continue;
        }

        let (rebound, mut missed) = match mirror.sync_vbo_spans(pt_ttbr0, &cached_spans) {
            Ok(v) => v,
            Err(e) => {
                send_exec_reply(ipc_fd, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, &format!("sync_vbo_spans failed: {e}"))?;
                continue;
            }
        };

        wr_pages.clear();
        let mut active_svm: Vec<(u64, u64)> = Vec::new();
        for &(va, _, sz, _) in &cached_spans {
            if va < non_svm_base {
                active_svm.push((va, sz));
            }
        }
        let _ = mirror.begin_svm_submission(&active_svm);
        if !active_svm.is_empty() {
            for &(va, pa, sz, wr) in &cached_spans {
                if va >= non_svm_base {
                    continue;
                }
                mirror.ensure_svm_range(va, sz as usize);
                let len = sz as usize;
                let Some(dst_span) = mirror.slice_mut(va, len) else {
                    missed += len / 4096;
                    continue;
                };
                let Some(src_span) = guest_slice(&mapped, pa, len) else {
                    continue;
                };
                dst_span.copy_from_slice(src_span);
                if wr {
                    let mut off = 0usize;
                    while off + 4096 <= len {
                        wr_pages.push((
                            va + off as u64,
                            pa + off as u64,
                            hash_page_256_fast(&src_span[off..off + 4096]),
                        ));
                        off += 4096;
                    }
                }
            }
        }
        let in_us = t_in.elapsed().as_micros() as u64;

        let t_gpu = Instant::now();
        let exec_res = mirror.execute_ibs_for_ctx(
            (pt_ttbr0, ctxt_id),
            ctx_flags,
            &ibs,
            min_va,
            max_va,
            2500,
        );
        let gpu_us = t_gpu.elapsed().as_micros() as u64;

        let t_out = Instant::now();
        if exec_res.is_ok() && !wr_pages.is_empty() {
            for &(va, pa, pre_h) in &wr_pages {
                if let Some(src) = mirror.slice(va, 4096) {
                    let post_h = hash_page_256_fast(src);
                    if post_h != pre_h {
                        if let Some(dst) = guest_slice_mut(&mapped, pa, 4096) {
                            dst.copy_from_slice(src);
                        }
                        page_hashes.insert(va, post_h);
                    }
                }
            }
        }
        let out_us = t_out.elapsed().as_micros() as u64;

        match exec_res {
            Ok(host_ts) => {
                send_exec_reply(
                    ipc_fd,
                    0,
                    host_ts,
                    rebound as u32,
                    missed as u32,
                    mirror.svm_region_count() as u32,
                    (mirror.svm_total_bytes() / (1024 * 1024)) as u32,
                    mirror.bound_vbo_entries() as u32,
                    (mirror.bound_vbo_bytes() / (1024 * 1024)) as u32,
                    mirror.imported_ram_chunks() as u32,
                    mirror.guest_ctx_count() as u32,
                    in_us,
                    gpu_us,
                    out_us,
                    "",
                )?;
            }
            Err(e) => {
                send_exec_reply(
                    ipc_fd,
                    1,
                    0,
                    rebound as u32,
                    missed as u32,
                    mirror.svm_region_count() as u32,
                    (mirror.svm_total_bytes() / (1024 * 1024)) as u32,
                    mirror.bound_vbo_entries() as u32,
                    (mirror.bound_vbo_bytes() / (1024 * 1024)) as u32,
                    mirror.imported_ram_chunks() as u32,
                    mirror.guest_ctx_count() as u32,
                    in_us,
                    gpu_us,
                    out_us,
                    &format!("host GPU execute_ibs failed: {e}"),
                )?;
            }
        }
    }
}
