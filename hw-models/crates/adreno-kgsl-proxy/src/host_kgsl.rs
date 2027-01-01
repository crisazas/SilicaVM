// SPDX-License-Identifier: GPL-3.0-only

//! Live host `/dev/kgsl-3d0` ioctl backend for same-silicon Adreno 830 execution.
//!
//! Opens the physical Qualcomm KGSL device on the host Android phone, creates a
//! native draw context, allocates `mmap`-backed shadow GPU objects (`IOCTL_KGSL_GPUOBJ_ALLOC`),
//! rewrites guest PM4 Indirect Buffers via `Pm4StreamRewriter`, and submits them
//! directly to the physical Adreno 830 Command Processor (`IOCTL_KGSL_GPU_COMMAND`).

use crate::pm4::{pm4_type7_header, Pm4StreamRewriter, ShadowGpuVaTable, CP_MEM_WRITE, CP_NOP};
use crate::uapi::*;
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;
use std::ptr;

#[derive(Debug, Clone)]
pub struct HostGpuProperties {
    pub chip_id: u32,
    pub gpu_id: u32,
    pub mmu_enabled: bool,
    pub gmem_size_bytes: usize,
    pub bitness: u32,
    pub gpu_model: String,
}

use std::sync::atomic::{fence, Ordering};

/// Virtual Buffer Object (`KGSL_MEMFLAGS_VBO`) reserving a multi-GiB GPU VA window
/// with zero physical RAM cost; backing physical pages are bound dynamically via
/// `IOCTL_KGSL_GPUMEM_BIND_RANGES`.
pub struct HostVboObject {
    pub id: u32,
    pub gpuaddr: u64,
    pub flags: u64,
    pub size: u64,
}

/// Zero-copy imported host userspace memory region (`KGSL_USER_MEM_TYPE_ADDR`),
/// pinning guest RAM pages directly for hardware-coherent Adreno DMA.
pub struct HostImportedRam {
    pub id: u32,
    pub gpuaddr: u64,
    pub flags: u64,
    pub coherent: bool,
    pub size: u64,
}

/// CPU+GPU mapped allocation backed by a physical host `/dev/kgsl-3d0` GPU object.
pub struct HostGpuObject {
    pub id: u32,
    pub gpuaddr: u64,
    pub flags: u64,
    pub coherent: bool,
    pub size: usize,
    pub mmap_size: usize,
    cpu_ptr: *mut u8,
}

// SAFETY: HostGpuObject owns its mmap region and is synchronized via HostKgslDevice ownership.
unsafe impl Send for HostGpuObject {}

impl HostGpuObject {
    pub fn as_slice(&self) -> &[u8] {
        unsafe { std::slice::from_raw_parts(self.cpu_ptr, self.size) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.cpu_ptr, self.size) }
    }

    pub fn write_u32_at(&mut self, byte_offset: usize, val: u32) {
        let slice = self.as_mut_slice();
        if byte_offset + 4 <= slice.len() {
            slice[byte_offset..byte_offset + 4].copy_from_slice(&val.to_le_bytes());
        }
    }

    pub fn read_u32_at(&self, byte_offset: usize) -> u32 {
        let slice = self.as_slice();
        if byte_offset + 4 <= slice.len() {
            u32::from_le_bytes(slice[byte_offset..byte_offset + 4].try_into().unwrap())
        } else {
            0
        }
    }
}

impl Drop for HostGpuObject {
    fn drop(&mut self) {
        if !self.cpu_ptr.is_null() && self.mmap_size > 0 {
            unsafe {
                libc::munmap(self.cpu_ptr as *mut libc::c_void, self.mmap_size);
            }
            self.cpu_ptr = ptr::null_mut();
        }
    }
}

/// Handle to the host's physical `/dev/kgsl-3d0` Adreno GPU device.
pub struct HostKgslDevice {
    file: File,
    props: HostGpuProperties,
    default_ctx_id: Option<u32>,
}

fn do_ioctl<T>(fd: i32, req: u64, arg: &mut T) -> io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong as _, arg as *mut T) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

impl HostKgslDevice {
    /// Open `/dev/kgsl-3d0` and query Adreno device properties.
    pub fn open() -> io::Result<Self> {
        Self::open_path(KGSL_DEVICE_PATH)
    }

    pub fn open_path(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let props = Self::query_properties(file.as_raw_fd())?;
        Ok(Self {
            file,
            props,
            default_ctx_id: None,
        })
    }

    pub fn properties(&self) -> &HostGpuProperties {
        &self.props
    }

    fn query_properties(fd: i32) -> io::Result<HostGpuProperties> {
        let mut devinfo = KgslDevinfo::default();
        let mut prop = KgslDeviceGetProperty {
            prop_type: KGSL_PROP_DEVICE_INFO,
            pad: 0,
            value: (&mut devinfo as *mut KgslDevinfo) as u64,
            sizebytes: core::mem::size_of::<KgslDevinfo>(),
        };
        do_ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &mut prop)?;

        let mut bitness: u32 = 48;
        let mut bit_prop = KgslDeviceGetProperty {
            prop_type: KGSL_PROP_DEVICE_BITNESS,
            pad: 0,
            value: (&mut bitness as *mut u32) as u64,
            sizebytes: core::mem::size_of::<u32>(),
        };
        let _ = do_ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &mut bit_prop);

        let mut model_buf = [0u8; 64];
        let mut model_prop = KgslDeviceGetProperty {
            prop_type: KGSL_PROP_GPU_MODEL,
            pad: 0,
            value: model_buf.as_mut_ptr() as u64,
            sizebytes: model_buf.len(),
        };
        let gpu_model = if do_ioctl(fd, IOCTL_KGSL_DEVICE_GETPROPERTY, &mut model_prop).is_ok() {
            let end = model_buf.iter().position(|&b| b == 0).unwrap_or(model_buf.len());
            let s = String::from_utf8_lossy(&model_buf[..end]).trim().to_string();
            if !s.is_empty() {
                s
            } else if devinfo.chip_id == ADRENO_830V2_CHIP_ID {
                "Adreno830v2".to_string()
            } else {
                format!("Adreno-0x{:08x}", devinfo.chip_id)
            }
        } else if devinfo.chip_id == ADRENO_830V2_CHIP_ID {
            "Adreno830v2".to_string()
        } else {
            format!("Adreno-0x{:08x}", devinfo.chip_id)
        };

        Ok(HostGpuProperties {
            chip_id: devinfo.chip_id,
            gpu_id: devinfo.gpu_id,
            mmu_enabled: devinfo.mmu_enabled != 0,
            gmem_size_bytes: devinfo.gmem_sizebytes,
            bitness,
            gpu_model,
        })
    }

    /// Create (or reuse) the proxy's native Adreno draw context on `/dev/kgsl-3d0`.
    pub fn ensure_draw_context(&mut self) -> io::Result<u32> {
        if let Some(id) = self.default_ctx_id {
            return Ok(id);
        }
        let id = self.create_draw_context()?;
        self.default_ctx_id = Some(id);
        Ok(id)
    }

    /// Create an independent native Adreno draw context on this `/dev/kgsl-3d0` handle.
    pub fn create_draw_context(&self) -> io::Result<u32> {
        self.create_draw_context_with_flags(KGSL_CONTEXT_TYPE_GL)
    }

    /// Create a native Adreno draw context matching the guest's flags (stripping only
    /// `USER_GENERATED_TS`, `NO_FAULT_TOLERANCE`, and `SECURE`, falling back to minimal
    /// GL/VK flags if the host kernel rejects any extended bit).
    pub fn create_draw_context_with_flags(&self, guest_flags: u32) -> io::Result<u32> {
        let filtered = (guest_flags & !(0x0000_0080 | 0x0000_0200 | 0x0002_0000))
            | KGSL_CONTEXT_NO_GMEM_ALLOC
            | KGSL_CONTEXT_SUBMIT_IB_LIST;
        let mut req = KgslDrawctxtCreate {
            flags: filtered,
            drawctxt_id: 0,
        };
        if do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_DRAWCTXT_CREATE, &mut req).is_ok() {
            return Ok(req.drawctxt_id);
        }
        let ctx_type = guest_flags & (0xf << 20);
        let eff_type = if ctx_type != 0 {
            ctx_type
        } else {
            KGSL_CONTEXT_TYPE_GL
        };
        let mut fallback = KgslDrawctxtCreate {
            flags: KGSL_CONTEXT_NO_GMEM_ALLOC
                | KGSL_CONTEXT_SUBMIT_IB_LIST
                | KGSL_CONTEXT_PREAMBLE
                | eff_type,
            drawctxt_id: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_DRAWCTXT_CREATE, &mut fallback)?;
        Ok(fallback.drawctxt_id)
    }

    /// Destroy a previously created draw context.
    pub fn destroy_draw_context(&self, ctx_id: u32) {
        let mut req = KgslDrawctxtDestroy { drawctxt_id: ctx_id };
        let _ = do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_DRAWCTXT_DESTROY, &mut req);
    }

    /// Allocate a page-aligned GPU object on the host Adreno SMMU and `mmap` it into CPU space.
    /// Requests `KGSL_MEMFLAGS_IOCOHERENT` for hardware CPU/GPU cache coherency on SM8750.
    pub fn alloc_gpuobj(&self, size: usize) -> io::Result<HostGpuObject> {
        let aligned = size.max(4096).div_ceil(4096) * 4096;
        let mut alloc = KgslGpuobjAlloc {
            size: aligned as u64,
            flags: KGSL_CACHEMODE_WRITEBACK | KGSL_MEMFLAGS_IOCOHERENT,
            va_len: 0,
            mmapsize: 0,
            id: 0,
            metadata_len: 0,
            metadata: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_ALLOC, &mut alloc)?;

        let mut info = KgslGpuobjInfo {
            id: alloc.id,
            ..Default::default()
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_INFO, &mut info)?;

        let mmap_size = (alloc.mmapsize as usize).max(aligned);
        // KGSL mmap offset convention: `(id as off_t) << 12` (PAGE_SHIFT)
        let mmap_off = (alloc.id as libc::off_t) << 12;
        let cpu_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                mmap_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.file.as_raw_fd(),
                mmap_off,
            )
        };
        if cpu_ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            let _ = self.free_gpuobj_id(alloc.id);
            return Err(err);
        }

        Ok(HostGpuObject {
            id: alloc.id,
            gpuaddr: info.gpuaddr,
            flags: info.flags,
            coherent: (info.flags & KGSL_MEMFLAGS_IOCOHERENT) != 0,
            size: aligned,
            mmap_size,
            cpu_ptr: cpu_ptr as *mut u8,
        })
    }

    /// Allocate a host GPU object pinned at an exact SVM address (`< 0x40_0000_0000`)
    /// via `KGSL_MEMFLAGS_USE_CPU_MAP` + `mmap(hint = target_va)`.
    pub fn alloc_gpuobj_at(&self, target_va: u64, size: usize) -> io::Result<HostGpuObject> {
        let aligned = size.max(4096).div_ceil(4096) * 4096;
        let mut alloc = KgslGpuobjAlloc {
            size: aligned as u64,
            flags: KGSL_MEMFLAGS_USE_CPU_MAP | KGSL_CACHEMODE_WRITEBACK | KGSL_MEMFLAGS_IOCOHERENT,
            va_len: 0,
            mmapsize: 0,
            id: 0,
            metadata_len: 0,
            metadata: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_ALLOC, &mut alloc)?;

        let mmap_size = (alloc.mmapsize as usize).max(aligned);
        let mmap_off = (alloc.id as libc::off_t) << 12;
        let cpu_ptr = unsafe {
            libc::mmap(
                target_va as *mut libc::c_void,
                mmap_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                self.file.as_raw_fd(),
                mmap_off,
            )
        };
        if cpu_ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            let _ = self.free_gpuobj_id(alloc.id);
            return Err(err);
        }

        let mut info = KgslGpuobjInfo {
            id: alloc.id,
            ..Default::default()
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_INFO, &mut info)?;
        if info.gpuaddr != target_va {
            unsafe {
                libc::munmap(cpu_ptr, mmap_size);
            }
            let _ = self.free_gpuobj_id(alloc.id);
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("SVM pin mismatch: wanted {target_va:#x}, got {:#x}", info.gpuaddr),
            ));
        }

        Ok(HostGpuObject {
            id: alloc.id,
            gpuaddr: info.gpuaddr,
            flags: info.flags,
            coherent: (info.flags & KGSL_MEMFLAGS_IOCOHERENT) != 0,
            size: aligned,
            mmap_size,
            cpu_ptr: cpu_ptr as *mut u8,
        })
    }

    /// Allocate a sparse Virtual Buffer Object (`KGSL_MEMFLAGS_VBO`) reserving `size` bytes
    /// of contiguous GPU virtual address space with zero physical RAM allocation.
    pub fn alloc_vbo(&self, size: u64) -> io::Result<HostVboObject> {
        let aligned = size.max(4096).div_ceil(4096) * 4096;
        let mut alloc = KgslGpuobjAlloc {
            size: aligned,
            flags: KGSL_MEMFLAGS_VBO,
            va_len: 0,
            mmapsize: 0,
            id: 0,
            metadata_len: 0,
            metadata: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_ALLOC, &mut alloc)?;

        let mut info = KgslGpuobjInfo {
            id: alloc.id,
            ..Default::default()
        };
        if let Err(e) = do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_INFO, &mut info) {
            let _ = self.free_gpuobj_id(alloc.id);
            return Err(e);
        }
        Ok(HostVboObject {
            id: alloc.id,
            gpuaddr: info.gpuaddr,
            flags: info.flags,
            size: info.size.max(aligned),
        })
    }

    /// Import an existing page-aligned host virtual address range (such as `crosvm`'s
    /// Gunyah-shared guest RAM `memfd` mapping) for zero-copy hardware-coherent GPU DMA.
    pub fn import_useraddr(&self, virtaddr: u64, size: u64) -> io::Result<HostImportedRam> {
        let aligned = size.max(4096).div_ceil(4096) * 4096;
        let useraddr = KgslGpuobjImportUseraddr { virtaddr };
        let mut imp = KgslGpuobjImport {
            priv_ptr: (&useraddr as *const KgslGpuobjImportUseraddr) as u64,
            priv_len: aligned,
            flags: KGSL_CACHEMODE_WRITEBACK | KGSL_MEMFLAGS_IOCOHERENT,
            mem_type: KGSL_USER_MEM_TYPE_ADDR,
            id: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_IMPORT, &mut imp)?;

        let mut info = KgslGpuobjInfo {
            id: imp.id,
            ..Default::default()
        };
        if let Err(e) = do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_INFO, &mut info) {
            let _ = self.free_gpuobj_id(imp.id);
            return Err(e);
        }
        Ok(HostImportedRam {
            id: imp.id,
            gpuaddr: info.gpuaddr,
            flags: info.flags,
            coherent: (info.flags & KGSL_MEMFLAGS_IOCOHERENT) != 0,
            size: info.size.max(aligned),
        })
    }

    /// Synchronously bind or unbind a batch of backing ranges inside a VBO.
    pub fn bind_vbo_ranges(&self, vbo_id: u32, ranges: &[KgslGpumemBindRange]) -> io::Result<()> {
        if ranges.is_empty() {
            return Ok(());
        }
        const MAX_BATCH: usize = 2048;
        for chunk in ranges.chunks(MAX_BATCH) {
            let mut req = KgslGpumemBindRanges {
                ranges: chunk.as_ptr() as u64,
                ranges_nents: chunk.len() as u32,
                ranges_size: core::mem::size_of::<KgslGpumemBindRange>() as u32,
                id: vbo_id,
                flags: 0,
                fence_id: 0,
                padding: 0,
            };
            do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUMEM_BIND_RANGES, &mut req)?;
        }
        Ok(())
    }

    /// Explicitly flush/invalidate CPU caches for a non-I/O-coherent KGSL GPU object.
    pub fn sync_gpuobj(&self, id: u32, offset: u64, length: u64, op: u32) -> io::Result<()> {
        let obj = KgslGpuobjSyncObj {
            offset,
            length,
            id,
            op,
        };
        let mut req = KgslGpuobjSync {
            objs: (&obj as *const KgslGpuobjSyncObj) as u64,
            obj_len: core::mem::size_of::<KgslGpuobjSyncObj>() as u32,
            count: 1,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_SYNC, &mut req)
    }

    pub fn free_gpuobj(&self, obj: HostGpuObject) -> io::Result<()> {
        let id = obj.id;
        drop(obj);
        self.free_gpuobj_id(id)
    }

    fn free_gpuobj_id(&self, id: u32) -> io::Result<()> {
        let mut req = KgslGpuobjFree {
            flags: 0,
            ptr: 0,
            obj_type: 0,
            id,
            len: 0,
            padding: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_FREE, &mut req)
    }

    /// Submit a single PM4 Indirect Buffer to the physical Adreno 830 GPU and return its timestamp.
    pub fn submit_ib(&mut self, gpuaddr: u64, size_bytes: u64) -> io::Result<u32> {
        self.submit_ib_list(&[(gpuaddr, size_bytes)])
    }

    /// Submit a list of PM4 Indirect Buffers `(gpuaddr, size_bytes)` to the physical Adreno 830 GPU.
    pub fn submit_ib_list(&mut self, ibs: &[(u64, u64)]) -> io::Result<u32> {
        let ctx_id = self.ensure_draw_context()?;
        self.submit_ib_list_ctx(ctx_id, ibs)
    }

    /// Submit a list of PM4 Indirect Buffers `(gpuaddr, size_bytes)` to a specific host draw context.
    pub fn submit_ib_list_ctx(&self, ctx_id: u32, ibs: &[(u64, u64)]) -> io::Result<u32> {
        if ibs.is_empty() {
            return Ok(0);
        }
        let mut cmds: Vec<KgslCommandObject> = ibs
            .iter()
            .map(|&(gpuaddr, size)| KgslCommandObject {
                offset: 0,
                gpuaddr,
                size,
                flags: KGSL_CMDLIST_IB,
                id: 0,
            })
            .collect();
        let mut cmd = KgslGpuCommand {
            flags: KGSL_CMDBATCH_SUBMIT_IB_LIST,
            cmdlist: cmds.as_mut_ptr() as u64,
            cmdsize: core::mem::size_of::<KgslCommandObject>() as u32,
            numcmds: cmds.len() as u32,
            objlist: 0,
            objsize: 0,
            numobjs: 0,
            synclist: 0,
            syncsize: 0,
            numsyncs: 0,
            context_id: ctx_id,
            timestamp: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPU_COMMAND, &mut cmd)?;
        Ok(cmd.timestamp)
    }

    /// Wait for the physical Adreno 830 GPU to retire `timestamp` on the default context.
    pub fn wait_timestamp(&self, timestamp: u32, timeout_ms: u32) -> io::Result<()> {
        let Some(ctx_id) = self.default_ctx_id else {
            return Ok(());
        };
        self.wait_timestamp_ctx(ctx_id, timestamp, timeout_ms)
    }

    /// Wait for the physical Adreno 830 GPU to retire `timestamp` on a specific draw context.
    pub fn wait_timestamp_ctx(&self, ctx_id: u32, timestamp: u32, timeout_ms: u32) -> io::Result<()> {
        let mut req = KgslDeviceWaittimestampCtxtid {
            context_id: ctx_id,
            timestamp,
            timeout: timeout_ms,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID, &mut req)
    }

    /// Rewrite a guest PM4 dword stream via `Pm4StreamRewriter`, upload to a host GPU IB,
    /// submit to the physical Adreno 830, and wait for retirement.
    pub fn submit_rewritten_guest_stream(
        &mut self,
        dwords: &mut [u32],
        va_table: &ShadowGpuVaTable,
    ) -> io::Result<u32> {
        Pm4StreamRewriter::rewrite(dwords, va_table)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let byte_len = dwords.len() * 4;
        let mut ib_obj = self.alloc_gpuobj(byte_len)?;
        for (i, &w) in dwords.iter().enumerate() {
            ib_obj.write_u32_at(i * 4, w);
        }
        let ts = self.submit_ib(ib_obj.gpuaddr, byte_len as u64)?;
        self.wait_timestamp(ts, 1000)?;
        let _ = self.free_gpuobj(ib_obj);
        Ok(ts)
    }

    /// End-to-end live hardware self-test on the physical Adreno 830:
    ///   1. Allocates a 4 KiB host GPU object (`gpuaddr`).
    ///   2. Writes a real Adreno PM4 Type-7 `CP_MEM_WRITE` packet instructing the GPU
    ///      Command Processor to write `0x511C_A830` into `gpuaddr + 0x100`.
    ///   3. Submits the IB via `IOCTL_KGSL_GPU_COMMAND` and waits for GPU completion.
    ///   4. Verifies the physical Adreno 830 wrote `0x511C_A830` into GPU memory.
    pub fn self_test_pm4_memwrite(&mut self) -> io::Result<(u32, u32)> {
        const SENTINEL: u32 = 0x511C_A830;
        const SCRATCH_OFF: usize = 0x100;

        let mut obj = self.alloc_gpuobj(4096)?;
        obj.write_u32_at(SCRATCH_OFF, 0xDEAD_BEEF);

        let target_va = obj.gpuaddr + SCRATCH_OFF as u64;
        let ib_dwords: [u32; 5] = [
            pm4_type7_header(CP_NOP, 0),
            pm4_type7_header(CP_MEM_WRITE, 3),
            target_va as u32,
            (target_va >> 32) as u32,
            SENTINEL,
        ];
        for (i, &w) in ib_dwords.iter().enumerate() {
            obj.write_u32_at(i * 4, w);
        }

        let ts = self.submit_ib(obj.gpuaddr, (ib_dwords.len() * 4) as u64)?;
        self.wait_timestamp(ts, 1000)?;
        let observed = obj.read_u32_at(SCRATCH_OFF);
        let _ = self.free_gpuobj(obj);

        if observed != SENTINEL {
            return Err(io::Error::other(format!(
                "Adreno PM4 CP_MEM_WRITE mismatch: expected 0x{SENTINEL:08x}, got 0x{observed:08x}"
            )));
        }
        Ok((ts, observed))
    }
}

impl Drop for HostKgslDevice {
    fn drop(&mut self) {
        if let Some(ctx_id) = self.default_ctx_id.take() {
            let mut req = KgslDrawctxtDestroy { drawctxt_id: ctx_id };
            let _ = do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_DRAWCTXT_DESTROY, &mut req);
        }
    }
}

/// Shared 1:1 GPU virtual address mirror backed by the host process's physical
/// `/dev/kgsl-3d0` `kgsl_process_private` address space and per-guest-context
/// Adreno 830 draw contexts.
///
/// Primary mode (**Zero-Copy Direct-DMA VBO**):
///   - Reserves up to 256 GiB of sparse Virtual Buffer Object(s) (`KGSL_MEMFLAGS_VBO`, 0 bytes
///     physical RAM) starting at `0x40_0000_0000` (covering the full 39-bit guest non-SVM GPU VA
///     aperture while guaranteeing headroom for imported guest RAM chunks).
///   - Lazily imports 32 MiB chunks of `crosvm`'s Gunyah-shared guest RAM via
///     `IOCTL_KGSL_GPUOBJ_IMPORT(KGSL_USER_MEM_TYPE_ADDR, KGSL_MEMFLAGS_IOCOHERENT)`.
///   - Dynamically binds guest SMMU VA->PA spans into the VBO via batched
///     `IOCTL_KGSL_GPUMEM_BIND_RANGES` so the physical Adreno 830 executes directly against
///     guest DRAM with hardware I/O coherency (zero CPU copy-in, zero writeback, zero hashing).
///   - Periodically unbinds stale VBO ranges to prevent unbounded host SMMU PTE / interval-tree
///     growth across long-running sessions.
///
/// Fallback mode (legacy shadow arena):
///   - Contiguous `IOCTL_KGSL_GPUOBJ_ALLOC` arena if VBO allocation is unavailable.
pub struct HostKgslContextMirror {
    dev: HostKgslDevice,
    non_svm_arena: Option<HostGpuObject>,
    vbos: Vec<HostVboObject>,
    ram_regions: Vec<(u64, u64, u64)>,
    ram_chunks: HashMap<(usize, u64), HostImportedRam>,
    /// Active VBO bindings keyed by guest GPU VA: `(len, pa, vbo_idx, last_used_seq)`.
    bound_vbo: BTreeMap<u64, (u64, u64, usize, u64)>,
    bound_vbo_bytes: u64,
    vbo_seq: u64,
    vbo_unbind_supported: bool,
    last_vbo_ttbr0: u64,
    last_vbo_spans: Vec<(u64, u64, u64)>,
    svm_regions: BTreeMap<u64, HostGpuObject>,
    svm_lru: HashMap<u64, u64>,
    svm_total_bytes: usize,
    svm_seq: u64,
    guest_ctxs: HashMap<(u64, u32), u32>,
    ctx_lru: HashMap<(u64, u32), u64>,
    ctx_seq: u64,
}

impl HostKgslContextMirror {
    /// Hard cap on host KGSL shmem pinned for guest SVM ranges (`KGSL_MEMFLAGS_USE_CPU_MAP`).
    /// Without bounded LRU eviction, ASLR SVM allocations across short-lived Android guest
    /// processes accumulate indefinitely into gigabytes of unevictable `KgslShmemUsage`,
    /// starving the host kernel of non-CMA RAM and triggering `System is deadlocked on memory`.
    const MAX_SVM_BYTES: usize = 96 * 1024 * 1024;
    /// Target byte budget after an LRU eviction sweep (gives headroom before the next sweep).
    const SVM_EVICT_TARGET_BYTES: usize = 48 * 1024 * 1024;
    /// Proactively free SVM objects that have not been referenced in this many GPU submissions
    /// so dead guest processes release host `KgslShmemUsage` promptly even below `MAX_SVM_BYTES`.
    const SVM_IDLE_EVICT_SUBMISSIONS: u64 = 512;
    /// Maximum number of host Adreno draw contexts kept alive concurrently.
    const MAX_GUEST_CTXS: usize = 64;
    /// Target sparse VBO coverage matching the full 39-bit guest non-SVM aperture
    /// (`0x40_0000_0000 .. 0x80_0000_0000` = 256 GiB) at zero physical RAM cost.
    const TARGET_VBO_TOTAL_BYTES: u64 = 256 * 1024 * 1024 * 1024;
    /// Maximum number of sparse VBOs chained if host KGSL caps a single VBO below 256 GiB.
    const MAX_CHUNKS_VBO: usize = 16;
    /// Preferred sparse VBO window sizes (240 GiB -> 2 GiB) at zero RAM cost.
    /// On SM8750 Adreno 830 the host non-SVM GPU VA aperture is 256 GiB (`0x40_0000_0000 ..
    /// 0x80_0000_0000`), so starting at 240 GiB reserves `0x40_0000_0000 .. 0x7C_0000_0000`
    /// in a single contiguous VBO while leaving 16 GiB of clean headroom for `import_useraddr`
    /// guest-RAM chunks.
    const VBO_FALLBACK_SIZES: [u64; 10] = [
        240 * 1024 * 1024 * 1024,
        224 * 1024 * 1024 * 1024,
        192 * 1024 * 1024 * 1024,
        128 * 1024 * 1024 * 1024,
        64 * 1024 * 1024 * 1024,
        32 * 1024 * 1024 * 1024,
        16 * 1024 * 1024 * 1024,
        8 * 1024 * 1024 * 1024,
        4 * 1024 * 1024 * 1024,
        2 * 1024 * 1024 * 1024,
    ];
    /// Extra host non-SVM GPU VA headroom reserved beyond total guest RAM so lazy
    /// `import_useraddr` chunks can never exhaust the host's non-SVM aperture.
    const VBO_EXTRA_HEADROOM_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    /// Soft cap on bound VBO bytes / interval-tree entries before pruning stale VBO bindings.
    const MAX_BOUND_VBO_BYTES: u64 = 2 * 1024 * 1024 * 1024;
    const MAX_BOUND_VBO_ENTRIES: usize = 24_576;
    const VBO_IDLE_UNBIND_SUBMISSIONS: u64 = 2048;
    /// Lazy guest-RAM import chunk size (32 MiB): balances one-time `get_user_pages` latency
    /// (~7 ms/chunk) with minimal pinned footprint.
    const RAM_CHUNK_BYTES: u64 = 32 * 1024 * 1024;

    /// Preferred contiguous 1:1 non-SVM mirror arena sizes for legacy fallback mode.
    pub const NON_SVM_ARENA_BYTES: usize = 768 * 1024 * 1024;
    const ARENA_FALLBACK_SIZES: [usize; 4] = [
        768 * 1024 * 1024,
        512 * 1024 * 1024,
        384 * 1024 * 1024,
        256 * 1024 * 1024,
    ];

    /// Probe whether the host KGSL non-SVM aperture still has at least `headroom` bytes free
    /// (needed for `import_useraddr` backing chunks after VBO reservation).
    fn has_non_svm_headroom(dev: &HostKgslDevice, headroom: u64) -> bool {
        match dev.alloc_vbo(headroom) {
            Ok(probe) => {
                let _ = dev.free_gpuobj_id(probe.id);
                true
            }
            Err(_) => false,
        }
    }

    /// Construct a zero-copy VBO mirror over `ram_regions` (`(guest_pa_start, host_va_start, size)`)
    /// using the full default VBO window (up to 240 GiB).
    pub fn new_zero_copy_vbo(ram_regions: Vec<(u64, u64, u64)>) -> io::Result<Self> {
        Self::new_zero_copy_vbo_with_cap(ram_regions, Self::TARGET_VBO_TOTAL_BYTES)
    }

    /// Construct a zero-copy VBO mirror capped at `max_vbo_bytes` (e.g. 64 GiB per isolated
    /// multi-process worker so 3 workers stay below a single 240 GiB kernel VBO footprint).
    pub fn new_zero_copy_vbo_with_cap(
        mut ram_regions: Vec<(u64, u64, u64)>,
        max_vbo_bytes: u64,
    ) -> io::Result<Self> {
        ram_regions.retain(|&(_, hva, sz)| hva != 0 && sz >= 4096);
        ram_regions.sort_by_key(|&(gpa, _, _)| gpa);
        if ram_regions.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "no guest RAM regions provided for zero-copy VBO",
            ));
        }
        let target_vbo_bytes = max_vbo_bytes
            .clamp(2 * 1024 * 1024 * 1024, Self::TARGET_VBO_TOTAL_BYTES);
        let total_ram_bytes: u64 = ram_regions
            .iter()
            .fold(0u64, |acc, &(_, _, sz)| acc.saturating_add(sz));
        let ram_headroom = total_ram_bytes
            .div_ceil(Self::RAM_CHUNK_BYTES)
            .saturating_mul(Self::RAM_CHUNK_BYTES)
            .saturating_add(Self::VBO_EXTRA_HEADROOM_BYTES);

        let mut dev = HostKgslDevice::open()?;
        let mut last_err = None;
        let mut vbos: Vec<HostVboObject> = Vec::new();
        let mut total_vbo_bytes = 0u64;

        // Allocate the primary sparse VBO at the largest size <= `target_vbo_bytes` that still
        // leaves `ram_headroom` bytes free in the host non-SVM aperture for `import_useraddr`.
        for &sz in &Self::VBO_FALLBACK_SIZES {
            if sz > target_vbo_bytes {
                continue;
            }
            match dev.alloc_vbo(sz) {
                Ok(obj) => {
                    if Self::has_non_svm_headroom(&dev, ram_headroom) || sz <= 2 * 1024 * 1024 * 1024 {
                        total_vbo_bytes = total_vbo_bytes.saturating_add(obj.size);
                        vbos.push(obj);
                        break;
                    } else {
                        let _ = dev.free_gpuobj_id(obj.id);
                    }
                }
                Err(e) => last_err = Some(e),
            }
        }
        if vbos.is_empty() {
            return Err(last_err.unwrap_or_else(|| {
                io::Error::new(io::ErrorKind::Unsupported, "failed to allocate KGSL VBO")
            }));
        }

        // If host KGSL capped the first single VBO below `target_vbo_bytes` (e.g. 16/32 GiB
        // per-object cap), opportunistically chain additional sparse VBOs up to `target_vbo_bytes`.
        let chain_threshold = (128 * 1024 * 1024 * 1024).min(target_vbo_bytes);
        if total_vbo_bytes < chain_threshold {
            while total_vbo_bytes < target_vbo_bytes && vbos.len() < Self::MAX_CHUNKS_VBO {
                let remaining = target_vbo_bytes - total_vbo_bytes;
                let mut added = false;
                for &sz in &Self::VBO_FALLBACK_SIZES {
                    if sz > remaining {
                        continue;
                    }
                    if let Ok(obj) = dev.alloc_vbo(sz) {
                        if Self::has_non_svm_headroom(&dev, ram_headroom) {
                            total_vbo_bytes = total_vbo_bytes.saturating_add(obj.size);
                            vbos.push(obj);
                            added = true;
                            break;
                        } else {
                            let _ = dev.free_gpuobj_id(obj.id);
                        }
                    }
                }
                if !added {
                    break;
                }
            }
        }
        vbos.sort_by_key(|v| v.gpuaddr);

        let _ = dev.ensure_draw_context()?;
        Ok(Self {
            dev,
            non_svm_arena: None,
            vbos,
            ram_regions,
            ram_chunks: HashMap::with_capacity(64),
            bound_vbo: BTreeMap::new(),
            bound_vbo_bytes: 0,
            vbo_seq: 0,
            vbo_unbind_supported: true,
            last_vbo_ttbr0: 0,
            last_vbo_spans: Vec::new(),
            svm_regions: BTreeMap::new(),
            svm_lru: HashMap::new(),
            svm_total_bytes: 0,
            svm_seq: 0,
            guest_ctxs: HashMap::new(),
            ctx_lru: HashMap::new(),
            ctx_seq: 0,
        })
    }

    pub fn new() -> io::Result<Self> {
        let mut dev = HostKgslDevice::open()?;
        let mut last_err = None;
        let mut non_svm_arena = None;
        for &sz in &Self::ARENA_FALLBACK_SIZES {
            match dev.alloc_gpuobj(sz) {
                Ok(obj) => {
                    non_svm_arena = Some(obj);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let non_svm_arena = match non_svm_arena {
            Some(obj) => obj,
            None => {
                return Err(last_err.unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::OutOfMemory, "failed to allocate KGSL arena")
                }))
            }
        };
        let _ = dev.ensure_draw_context()?;
        Ok(Self {
            dev,
            non_svm_arena: Some(non_svm_arena),
            vbos: Vec::new(),
            ram_regions: Vec::new(),
            ram_chunks: HashMap::new(),
            bound_vbo: BTreeMap::new(),
            bound_vbo_bytes: 0,
            vbo_seq: 0,
            vbo_unbind_supported: false,
            last_vbo_ttbr0: 0,
            last_vbo_spans: Vec::new(),
            svm_regions: BTreeMap::new(),
            svm_lru: HashMap::new(),
            svm_total_bytes: 0,
            svm_seq: 0,
            guest_ctxs: HashMap::new(),
            ctx_lru: HashMap::new(),
            ctx_seq: 0,
        })
    }

    pub fn is_zero_copy_vbo(&self) -> bool {
        !self.vbos.is_empty()
    }

    pub fn vbo_count(&self) -> usize {
        self.vbos.len()
    }

    pub fn vbo_total_bytes(&self) -> u64 {
        self.vbos.iter().fold(0u64, |acc, v| acc.saturating_add(v.size))
    }

    pub fn bound_vbo_entries(&self) -> usize {
        self.bound_vbo.len()
    }

    pub fn bound_vbo_bytes(&self) -> u64 {
        self.bound_vbo_bytes
    }

    pub fn imported_ram_chunks(&self) -> usize {
        self.ram_chunks.len()
    }

    pub fn svm_total_bytes(&self) -> usize {
        self.svm_total_bytes
    }

    pub fn svm_region_count(&self) -> usize {
        self.svm_regions.len()
    }

    pub fn guest_ctx_count(&self) -> usize {
        self.guest_ctxs.len()
    }

    pub fn non_svm_base(&self) -> u64 {
        if let Some(vbo) = self.vbos.first() {
            vbo.gpuaddr
        } else if let Some(ref arena) = self.non_svm_arena {
            arena.gpuaddr
        } else {
            0x40_0000_0000
        }
    }

    pub fn non_svm_end(&self) -> u64 {
        if let Some(vbo) = self.vbos.last() {
            vbo.gpuaddr.saturating_add(vbo.size)
        } else if let Some(ref arena) = self.non_svm_arena {
            arena.gpuaddr + arena.size as u64
        } else {
            0x40_0000_0000
        }
    }

    pub fn arena_flags(&self) -> u64 {
        if let Some(vbo) = self.vbos.first() {
            vbo.flags
        } else if let Some(ref arena) = self.non_svm_arena {
            arena.flags
        } else {
            0
        }
    }

    pub fn arena_coherent(&self) -> bool {
        if !self.vbos.is_empty() {
            self.ram_chunks.values().all(|c| c.coherent)
        } else if let Some(ref arena) = self.non_svm_arena {
            arena.coherent
        } else {
            false
        }
    }

    /// Return the index of the VBO containing `va` and the contiguous bytes available within it.
    fn find_vbo_segment(&self, va: u64) -> Option<(usize, u32, u64, u64)> {
        for (idx, v) in self.vbos.iter().enumerate() {
            let end = v.gpuaddr.saturating_add(v.size);
            if va >= v.gpuaddr && va < end {
                return Some((idx, v.id, v.gpuaddr, end - va));
            }
        }
        None
    }

    /// Return `true` iff `[va, va + len)` is completely covered by our allocated sparse VBO(s).
    pub fn is_vbo_covered(&self, va: u64, len: u64) -> bool {
        if len == 0 {
            return true;
        }
        let mut cur = va;
        let Some(end) = va.checked_add(len) else {
            return false;
        };
        while cur < end {
            let Some((_, _, _, avail)) = self.find_vbo_segment(cur) else {
                return false;
            };
            cur = cur.saturating_add(avail.min(end - cur));
        }
        true
    }

    /// Inspect guest SMMU spans and return the first non-SVM span (`va >= non_svm_base`) that
    /// falls outside our sparse VBO(s). Executing an IB with an uncovered non-SVM span would let
    /// the host GPU dereference addresses allocated to `ram_chunks` (`>= non_svm_end`), corrupting
    /// guest kernel DRAM.
    pub fn find_uncovered_non_svm_span(&self, spans: &[(u64, u64, u64, bool)]) -> Option<(u64, u64)> {
        if self.vbos.is_empty() {
            return None;
        }
        let base = self.non_svm_base();
        for &(va, _, sz, _) in spans {
            if va >= base && !self.is_vbo_covered(va, sz) {
                return Some((va, sz));
            }
        }
        None
    }

    fn ensure_ram_chunk(&mut self, pa: u64) -> Option<(u32, u64, u64)> {
        let mut found = None;
        for (idx, &(gpa, hva, sz)) in self.ram_regions.iter().enumerate() {
            if pa >= gpa && pa < gpa + sz {
                found = Some((idx, gpa, hva, sz));
                break;
            }
        }
        let (reg_idx, gpa, hva, reg_sz) = found?;
        let reg_off = pa - gpa;
        let chunk_off = (reg_off / Self::RAM_CHUNK_BYTES) * Self::RAM_CHUNK_BYTES;
        let chunk_len = Self::RAM_CHUNK_BYTES.min(reg_sz - chunk_off);
        let key = (reg_idx, chunk_off);
        if !self.ram_chunks.contains_key(&key) {
            let imp = self.dev.import_useraddr(hva + chunk_off, chunk_len).ok()?;
            self.ram_chunks.insert(key, imp);
        }
        let obj = self.ram_chunks.get(&key)?;
        let in_chunk_off = reg_off - chunk_off;
        let avail = chunk_len - in_chunk_off;
        Some((obj.id, in_chunk_off, avail))
    }

    fn vbo_is_bound_and_touch(&mut self, va: u64, len: u64, pa: u64, cur_seq: u64) -> bool {
        if let Some((&k, entry)) = self.bound_vbo.range_mut(..=va).next_back() {
            let off = va - k;
            if off + len <= entry.0 && entry.1 + off == pa {
                entry.3 = cur_seq;
                return true;
            }
        }
        false
    }

    fn record_vbo_bound(&mut self, va: u64, len: u64, pa: u64, vbo_idx: usize, cur_seq: u64) {
        let end = va + len;
        let mut overlap: Vec<(u64, u64, u64, usize, u64)> = Vec::new();
        if let Some((&k, &(k_len, k_pa, k_vbo, k_seq))) = self.bound_vbo.range(..va).next_back() {
            if k + k_len > va {
                overlap.push((k, k_len, k_pa, k_vbo, k_seq));
            }
        }
        for (&k, &(k_len, k_pa, k_vbo, k_seq)) in self.bound_vbo.range(va..end) {
            overlap.push((k, k_len, k_pa, k_vbo, k_seq));
        }
        for (k, k_len, k_pa, k_vbo, k_seq) in overlap {
            self.bound_vbo.remove(&k);
            self.bound_vbo_bytes = self.bound_vbo_bytes.saturating_sub(k_len);
            if k < va {
                let left_len = va - k;
                self.bound_vbo.insert(k, (left_len, k_pa, k_vbo, k_seq));
                self.bound_vbo_bytes = self.bound_vbo_bytes.saturating_add(left_len);
            }
            let k_end = k + k_len;
            if k_end > end {
                let tail_off = end - k;
                let right_len = k_end - end;
                self.bound_vbo
                    .insert(end, (right_len, k_pa + tail_off, k_vbo, k_seq));
                self.bound_vbo_bytes = self.bound_vbo_bytes.saturating_add(right_len);
            }
        }
        self.bound_vbo.insert(va, (len, pa, vbo_idx, cur_seq));
        self.bound_vbo_bytes = self.bound_vbo_bytes.saturating_add(len);
    }

    /// Opportunistically unbind stale VBO ranges that have not been touched in
    /// `VBO_IDLE_UNBIND_SUBMISSIONS` submissions so host SMMU page tables and kernel
    /// interval-tree nodes stay bounded over hours of GPU VA churn.
    fn prune_stale_vbo_bindings(&mut self, cur_seq: u64) {
        if !self.vbo_unbind_supported {
            return;
        }
        if self.bound_vbo_bytes <= Self::MAX_BOUND_VBO_BYTES
            && self.bound_vbo.len() <= Self::MAX_BOUND_VBO_ENTRIES
        {
            return;
        }
        let mut stale: Vec<(u64, u64, u64, usize)> = self
            .bound_vbo
            .iter()
            .filter_map(|(&va, &(len, _pa, vbo_idx, last_seq))| {
                if cur_seq.saturating_sub(last_seq) >= Self::VBO_IDLE_UNBIND_SUBMISSIONS {
                    Some((last_seq, va, len, vbo_idx))
                } else {
                    None
                }
            })
            .collect();
        if stale.is_empty() {
            return;
        }
        stale.sort_unstable_by_key(|&(last_seq, va, _, _)| (last_seq, va));
        stale.truncate(2048);

        let mut ops_by_vbo: Vec<Vec<KgslGpumemBindRange>> = vec![Vec::new(); self.vbos.len()];
        let mut removed_keys: Vec<(u64, u64)> = Vec::with_capacity(stale.len());
        for (_, va, len, vbo_idx) in stale {
            if let Some(vbo) = self.vbos.get(vbo_idx) {
                ops_by_vbo[vbo_idx].push(KgslGpumemBindRange {
                    child_offset: 0,
                    target_offset: va - vbo.gpuaddr,
                    length: len,
                    child_id: 0,
                    op: KGSL_GPUMEM_RANGE_OP_UNBIND,
                });
                removed_keys.push((va, len));
            }
        }
        for (vbo_idx, ops) in ops_by_vbo.iter().enumerate() {
            if ops.is_empty() {
                continue;
            }
            if self.dev.bind_vbo_ranges(self.vbos[vbo_idx].id, ops).is_err() {
                self.vbo_unbind_supported = false;
                return;
            }
        }
        for (va, len) in removed_keys {
            if self.bound_vbo.remove(&va).is_some() {
                self.bound_vbo_bytes = self.bound_vbo_bytes.saturating_sub(len);
            }
        }
    }

    /// Synchronize guest SMMU VA->PA spans into the sparse VBO(s) via batched
    /// `IOCTL_KGSL_GPUMEM_BIND_RANGES`. Only spans that differ from currently bound VBO
    /// ranges are rebound; unchanged submissions perform zero ioctls and zero memory copies.
    ///
    /// Returns `(rebound_range_ops, missed_pages)`.
    pub fn sync_vbo_spans(
        &mut self,
        pt_ttbr0: u64,
        spans: &[(u64, u64, u64, bool)],
    ) -> io::Result<(usize, usize)> {
        if self.vbos.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "sync_vbo_spans called on non-VBO mirror",
            ));
        }
        self.vbo_seq = self.vbo_seq.wrapping_add(1).max(1);
        let cur_seq = self.vbo_seq;
        let vbo_base = self.non_svm_base();

        // Ultra-fast path: identical ttbr0 and identical non-SVM spans -> 0 ioctls!
        if self.last_vbo_ttbr0 == pt_ttbr0 && !self.last_vbo_spans.is_empty() {
            let mut idx = 0usize;
            let mut same = true;
            for &(va, pa, sz, _wr) in spans {
                if va >= vbo_base && self.is_vbo_covered(va, sz) {
                    if self.last_vbo_spans.get(idx) != Some(&(va, pa, sz)) {
                        same = false;
                        break;
                    }
                    idx += 1;
                }
            }
            if same && idx == self.last_vbo_spans.len() {
                return Ok((0, 0));
            }
        }

        let mut ops_by_vbo: Vec<Vec<KgslGpumemBindRange>> = vec![Vec::new(); self.vbos.len()];
        let mut bound_to_record: Vec<(u64, u64, u64, usize)> = Vec::new();
        let mut new_spans: Vec<(u64, u64, u64)> = Vec::with_capacity(spans.len());
        let mut missed_pages = 0usize;

        for &(va, pa, sz, _wr) in spans {
            if va < vbo_base || !self.is_vbo_covered(va, sz) {
                continue;
            }
            new_spans.push((va, pa, sz));
            if self.vbo_is_bound_and_touch(va, sz, pa, cur_seq) {
                continue;
            }
            let mut cur_off = 0u64;
            while cur_off < sz {
                let cur_va = va + cur_off;
                let cur_pa = pa + cur_off;
                let Some((vbo_idx, _vbo_id, seg_vbo_base, max_vbo_seg)) =
                    self.find_vbo_segment(cur_va)
                else {
                    missed_pages += ((sz - cur_off) / 4096) as usize;
                    break;
                };
                let Some((child_id, child_off, max_ram_seg)) = self.ensure_ram_chunk(cur_pa) else {
                    missed_pages += ((sz - cur_off) / 4096) as usize;
                    break;
                };
                let seg = (sz - cur_off).min(max_ram_seg).min(max_vbo_seg);
                ops_by_vbo[vbo_idx].push(KgslGpumemBindRange {
                    child_offset: child_off,
                    target_offset: cur_va - seg_vbo_base,
                    length: seg,
                    child_id,
                    op: KGSL_GPUMEM_RANGE_OP_BIND,
                });
                bound_to_record.push((cur_va, seg, cur_pa, vbo_idx));
                cur_off += seg;
            }
        }

        let mut total_ops = 0usize;
        for (vbo_idx, bind_ops) in ops_by_vbo.iter().enumerate() {
            if bind_ops.is_empty() {
                continue;
            }
            total_ops += bind_ops.len();
            if let Err(e) = self.dev.bind_vbo_ranges(self.vbos[vbo_idx].id, bind_ops) {
                self.bound_vbo.clear();
                self.bound_vbo_bytes = 0;
                self.last_vbo_spans.clear();
                self.last_vbo_ttbr0 = 0;
                return Err(e);
            }
        }
        if total_ops > 0 {
            for (cur_va, seg, cur_pa, vbo_idx) in bound_to_record {
                self.record_vbo_bound(cur_va, seg, cur_pa, vbo_idx, cur_seq);
            }
        }

        if (cur_seq % 256) == 0 {
            self.prune_stale_vbo_bindings(cur_seq);
        }

        self.last_vbo_ttbr0 = pt_ttbr0;
        self.last_vbo_spans = new_spans;
        Ok((total_ops, missed_pages))
    }

    pub fn is_va_mapped(&self, va: u64, len: u64) -> bool {
        if !self.vbos.is_empty() && self.is_vbo_covered(va, len) {
            return true;
        }
        if let Some(ref arena) = self.non_svm_arena {
            if va >= arena.gpuaddr && va.saturating_add(len) <= arena.gpuaddr + arena.size as u64 {
                return true;
            }
        }
        if let Some((&k, obj)) = self.svm_regions.range(..=va).next_back() {
            let off = va - k;
            if off.saturating_add(len) <= obj.size as u64 {
                return true;
            }
        }
        false
    }

    fn sync_range_to_gpu(&self, min_va: u64, max_va: u64) {
        fence(Ordering::SeqCst);
        if let Some(ref arena) = self.non_svm_arena {
            if !arena.coherent {
                let base = arena.gpuaddr;
                let end = base + arena.size as u64;
                let lo = min_va.max(base);
                let hi = max_va.min(end);
                if hi > lo {
                    let _ = self
                        .dev
                        .sync_gpuobj(arena.id, lo - base, hi - lo, KGSL_CACHE_OP_FLUSH);
                }
            }
        }
        for chunk in self.ram_chunks.values() {
            if !chunk.coherent {
                let _ = self
                    .dev
                    .sync_gpuobj(chunk.id, 0, chunk.size, KGSL_CACHE_OP_FLUSH);
            }
        }
        for obj in self.svm_regions.values() {
            if !obj.coherent {
                let _ = self
                    .dev
                    .sync_gpuobj(obj.id, 0, obj.size as u64, KGSL_CACHE_OP_FLUSH);
            }
        }
    }

    fn sync_range_from_gpu(&self, min_va: u64, max_va: u64) {
        if let Some(ref arena) = self.non_svm_arena {
            if !arena.coherent {
                let base = arena.gpuaddr;
                let end = base + arena.size as u64;
                let lo = min_va.max(base);
                let hi = max_va.min(end);
                if hi > lo {
                    let _ = self
                        .dev
                        .sync_gpuobj(arena.id, lo - base, hi - lo, KGSL_CACHE_OP_INV);
                }
            }
        }
        for chunk in self.ram_chunks.values() {
            if !chunk.coherent {
                let _ = self
                    .dev
                    .sync_gpuobj(chunk.id, 0, chunk.size, KGSL_CACHE_OP_INV);
            }
        }
        for obj in self.svm_regions.values() {
            if !obj.coherent {
                let _ = self
                    .dev
                    .sync_gpuobj(obj.id, 0, obj.size as u64, KGSL_CACHE_OP_INV);
            }
        }
        fence(Ordering::SeqCst);
    }

    /// Mark all SVM regions overlapped by `active_spans` (`(va, len)`) as live for the
    /// upcoming submission and evict stale/excess host `KgslShmemUsage` objects.
    ///
    /// Safe because `execute_ibs_for_ctx()` waits synchronously for GPU retirement before
    /// returning, so zero GPU commands are in flight when the next submission begins.
    /// Returns `(evicted_count, evicted_bytes)`.
    pub fn begin_svm_submission(&mut self, active_spans: &[(u64, u64)]) -> (usize, usize) {
        self.svm_seq = self.svm_seq.wrapping_add(1).max(1);
        let cur_seq = self.svm_seq;
        for &(va, sz) in active_spans {
            if sz == 0 {
                continue;
            }
            let start = va & !0xfff;
            let end = (va.saturating_add(sz).saturating_add(0xfff)) & !0xfff;
            if let Some((&k, obj)) = self.svm_regions.range(..=start).next_back() {
                if k + obj.size as u64 > start {
                    self.svm_lru.insert(k, cur_seq);
                }
            }
            let keys: Vec<u64> = self.svm_regions.range(start..end).map(|(&k, _)| k).collect();
            for k in keys {
                self.svm_lru.insert(k, cur_seq);
            }
        }
        // Reclaim idle objects from exited guest processes periodically, or immediately when
        // above the hard byte cap.
        if self.svm_total_bytes > Self::MAX_SVM_BYTES {
            self.evict_svm_regions(cur_seq, Self::SVM_EVICT_TARGET_BYTES, false)
        } else if (cur_seq % 64) == 0 && !self.svm_regions.is_empty() {
            self.evict_svm_regions(cur_seq, 0, true)
        } else {
            (0, 0)
        }
    }

    fn evict_svm_regions(
        &mut self,
        cur_seq: u64,
        target_bytes: usize,
        idle_only: bool,
    ) -> (usize, usize) {
        let mut candidates: Vec<(u64, u64)> = self
            .svm_regions
            .keys()
            .filter_map(|&k| {
                let last = self.svm_lru.get(&k).copied().unwrap_or(0);
                if last >= cur_seq {
                    return None;
                }
                if idle_only && cur_seq.saturating_sub(last) < Self::SVM_IDLE_EVICT_SUBMISSIONS {
                    return None;
                }
                Some((last, k))
            })
            .collect();
        candidates.sort_unstable_by_key(|&(last, k)| (last, k));
        let mut evicted_count = 0usize;
        let mut evicted_bytes = 0usize;
        for (_, k) in candidates {
            if !idle_only && self.svm_total_bytes <= target_bytes {
                break;
            }
            if let Some(obj) = self.svm_regions.remove(&k) {
                let sz = obj.size;
                self.svm_lru.remove(&k);
                self.svm_total_bytes = self.svm_total_bytes.saturating_sub(sz);
                let _ = self.dev.free_gpuobj(obj);
                evicted_count += 1;
                evicted_bytes += sz;
            }
        }
        (evicted_count, evicted_bytes)
    }

    /// Ensure an SVM region `[va, va + len)` (`< non_svm_base` or `>= non_svm_end`) is pinned
    /// at 1:1 GPU VA, allocating only unmapped sub-ranges while honoring `MAX_SVM_BYTES`.
    pub fn ensure_svm_range(&mut self, va: u64, len: usize) -> bool {
        let cur_seq = self.svm_seq.max(1);
        let mut cur = va & !0xfff;
        let end = (va + len as u64 + 0xfff) & !0xfff;
        let mut all_ok = true;

        while cur < end {
            if let Some((&k, obj)) = self.svm_regions.range(..=cur).next_back() {
                let reg_end = k + obj.size as u64;
                if reg_end > cur {
                    self.svm_lru.insert(k, cur_seq);
                    cur = reg_end;
                    continue;
                }
            }
            let next_existing = self
                .svm_regions
                .range(cur..)
                .next()
                .map(|(&k, _)| k)
                .unwrap_or(end);
            let seg_end = end.min(next_existing);
            if seg_end <= cur {
                break;
            }
            let seg_len = (seg_end - cur) as usize;
            if self.svm_total_bytes.saturating_add(seg_len) > Self::MAX_SVM_BYTES {
                let target = Self::SVM_EVICT_TARGET_BYTES.saturating_sub(seg_len);
                let _ = self.evict_svm_regions(cur_seq, target, false);
            }
            if let Ok(obj) = self.dev.alloc_gpuobj_at(cur, seg_len) {
                self.svm_total_bytes = self.svm_total_bytes.saturating_add(obj.size);
                self.svm_lru.insert(cur, cur_seq);
                self.svm_regions.insert(cur, obj);
            } else {
                all_ok = false;
            }
            cur = seg_end;
        }
        all_ok
    }

    /// Return a mutable slice into the host shadow mapping for `[va, va + len)`.
    pub fn slice_mut(&mut self, va: u64, len: usize) -> Option<&mut [u8]> {
        if let Some(ref mut arena) = self.non_svm_arena {
            let base = arena.gpuaddr;
            let size = arena.size as u64;
            if va >= base && va + (len as u64) <= base + size {
                let off = (va - base) as usize;
                return Some(&mut arena.as_mut_slice()[off..off + len]);
            }
        }
        if let Some((&k, obj)) = self.svm_regions.range_mut(..=va).next_back() {
            let off = (va - k) as usize;
            if off + len <= obj.size {
                return Some(&mut obj.as_mut_slice()[off..off + len]);
            }
        }
        None
    }

    /// Return a read-only slice into the host shadow mapping for `[va, va + len)`.
    pub fn slice(&self, va: u64, len: usize) -> Option<&[u8]> {
        if let Some(ref arena) = self.non_svm_arena {
            let base = arena.gpuaddr;
            let size = arena.size as u64;
            if va >= base && va + (len as u64) <= base + size {
                let off = (va - base) as usize;
                return Some(&arena.as_slice()[off..off + len]);
            }
        }
        if let Some((&k, obj)) = self.svm_regions.range(..=va).next_back() {
            let off = (va - k) as usize;
            if off + len <= obj.size {
                return Some(&obj.as_slice()[off..off + len]);
            }
        }
        None
    }

    /// Submit guest IBs directly to the physical Adreno 830 on an isolated host draw
    /// context keyed by `(pt_ttbr0, guest_ctxt_id)`, flushing/invalidating caches as
    /// needed, and auto-recreating the draw context if a transient fault poisons it.
    pub fn execute_ibs_for_ctx(
        &mut self,
        key: (u64, u32),
        guest_ctx_flags: u32,
        ibs: &[(u64, u64)],
        min_va: u64,
        max_va: u64,
        timeout_ms: u32,
    ) -> io::Result<u32> {
        for &(addr, sz) in ibs {
            if !self.is_va_mapped(addr, sz) {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    format!(
                        "IB {addr:#x}..{:#x} outside host mirror ({:#x}..{:#x})",
                        addr + sz,
                        self.non_svm_base(),
                        self.non_svm_end()
                    ),
                ));
            }
        }
        self.ctx_seq = self.ctx_seq.wrapping_add(1).max(1);
        let cur_ctx_seq = self.ctx_seq;
        let host_ctx = match self.guest_ctxs.get(&key).copied() {
            Some(id) => {
                self.ctx_lru.insert(key, cur_ctx_seq);
                id
            }
            None => {
                if self.guest_ctxs.len() >= Self::MAX_GUEST_CTXS {
                    if let Some(oldest_key) = self
                        .ctx_lru
                        .iter()
                        .min_by_key(|&(_, &seq)| seq)
                        .map(|(&k, _)| k)
                    {
                        self.ctx_lru.remove(&oldest_key);
                        if let Some(old_id) = self.guest_ctxs.remove(&oldest_key) {
                            self.dev.destroy_draw_context(old_id);
                        }
                    }
                }
                let id = self.dev.create_draw_context_with_flags(guest_ctx_flags)?;
                self.guest_ctxs.insert(key, id);
                self.ctx_lru.insert(key, cur_ctx_seq);
                id
            }
        };
        self.sync_range_to_gpu(min_va, max_va);
        let res = self.dev.submit_ib_list_ctx(host_ctx, ibs).and_then(|ts| {
            self.dev.wait_timestamp_ctx(host_ctx, ts, timeout_ms)?;
            Ok(ts)
        });
        self.sync_range_from_gpu(min_va, max_va);
        if let Err(ref e) = res {
            if matches!(e.raw_os_error(), Some(35) | Some(110)) {
                if let Some(dead) = self.guest_ctxs.remove(&key) {
                    self.ctx_lru.remove(&key);
                    self.dev.destroy_draw_context(dead);
                }
            }
        }
        res
    }

    /// Submit guest IBs directly to the physical Adreno 830 on the default context.
    pub fn execute_ibs(&mut self, ibs: &[(u64, u64)], timeout_ms: u32) -> io::Result<u32> {
        let ts = self.dev.submit_ib_list(ibs)?;
        self.dev.wait_timestamp(ts, timeout_ms)?;
        Ok(ts)
    }
}

impl Drop for HostKgslContextMirror {
    fn drop(&mut self) {
        for &ctx_id in self.guest_ctxs.values() {
            self.dev.destroy_draw_context(ctx_id);
        }
        self.guest_ctxs.clear();
        for vbo in self.vbos.drain(..) {
            let _ = self.dev.free_gpuobj_id(vbo.id);
        }
        for (_, chunk) in self.ram_chunks.drain() {
            let _ = self.dev.free_gpuobj_id(chunk.id);
        }
        if let Some(arena) = self.non_svm_arena.take() {
            let _ = self.dev.free_gpuobj(arena);
        }
        for (_, obj) in std::mem::take(&mut self.svm_regions) {
            let _ = self.dev.free_gpuobj(obj);
        }
    }
}
