// SPDX-License-Identifier: GPL-3.0-only

//! Live host `/dev/kgsl-3d0` ioctl backend for same-silicon Adreno 830 execution.
//!
//! Opens the physical Qualcomm KGSL device on the host Android phone, creates a
//! native draw context, allocates `mmap`-backed shadow GPU objects (`IOCTL_KGSL_GPUOBJ_ALLOC`),
//! rewrites guest PM4 Indirect Buffers via `Pm4StreamRewriter`, and submits them
//! directly to the physical Adreno 830 Command Processor (`IOCTL_KGSL_GPU_COMMAND`).

use crate::pm4::{pm4_type7_header, Pm4StreamRewriter, ShadowGpuVaTable, CP_MEM_WRITE, CP_NOP};
use crate::uapi::*;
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

/// CPU+GPU mapped allocation backed by a physical host `/dev/kgsl-3d0` GPU object.
pub struct HostGpuObject {
    pub id: u32,
    pub gpuaddr: u64,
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
        let mut req = KgslDrawctxtCreate {
            flags: KGSL_CONTEXT_NO_GMEM_ALLOC
                | KGSL_CONTEXT_SUBMIT_IB_LIST
                | KGSL_CONTEXT_PREAMBLE
                | KGSL_CONTEXT_NO_FAULT_TOLERANCE
                | KGSL_CONTEXT_TYPE_GL,
            drawctxt_id: 0,
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_DRAWCTXT_CREATE, &mut req)?;
        self.default_ctx_id = Some(req.drawctxt_id);
        Ok(req.drawctxt_id)
    }

    /// Allocate a page-aligned GPU object on the host Adreno SMMU and `mmap` it into CPU space.
    pub fn alloc_gpuobj(&self, size: usize) -> io::Result<HostGpuObject> {
        let aligned = size.max(4096).div_ceil(4096) * 4096;
        let mut alloc = KgslGpuobjAlloc {
            size: aligned as u64,
            flags: KGSL_CACHEMODE_WRITEBACK,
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
            size: aligned,
            mmap_size,
            cpu_ptr: cpu_ptr as *mut u8,
        })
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
        };
        do_ioctl(self.file.as_raw_fd(), IOCTL_KGSL_GPUOBJ_FREE, &mut req)
    }

    /// Submit a single PM4 Indirect Buffer to the physical Adreno 830 GPU and return its timestamp.
    pub fn submit_ib(&mut self, gpuaddr: u64, size_bytes: u64) -> io::Result<u32> {
        let ctx_id = self.ensure_draw_context()?;
        let mut ib = KgslCommandObject {
            offset: 0,
            gpuaddr,
            size: size_bytes,
            flags: KGSL_CMDLIST_IB,
            id: 0,
        };
        let mut cmd = KgslGpuCommand {
            flags: KGSL_CMDBATCH_SUBMIT_IB_LIST,
            cmdlist: (&mut ib as *mut KgslCommandObject) as u64,
            cmdsize: core::mem::size_of::<KgslCommandObject>() as u32,
            numcmds: 1,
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

    /// Wait for the physical Adreno 830 GPU to retire `timestamp`.
    pub fn wait_timestamp(&self, timestamp: u32, timeout_ms: u32) -> io::Result<()> {
        let Some(ctx_id) = self.default_ctx_id else {
            return Ok(());
        };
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
