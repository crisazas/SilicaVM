// SPDX-License-Identifier: GPL-3.0-only

//! Linux UAPI definitions for Qualcomm KGSL (`/dev/kgsl-3d0`) on SM8750 / Adreno 830.

pub const KGSL_DEVICE_PATH: &str = "/dev/kgsl-3d0";
pub const KGSL_IOC_TYPE: u32 = 0x09;

/// Authentic Adreno 830v2 chip identifier (`qcom,chipid` from SM8750 Sun v2 DTB).
pub const ADRENO_830V2_CHIP_ID: u32 = 0x4405_0001;

// KGSL property IDs
pub const KGSL_PROP_DEVICE_INFO: u32 = 0x1;
pub const KGSL_PROP_DEVICE_BITNESS: u32 = 0x1e;
pub const KGSL_PROP_GPU_MODEL: u32 = 0x20;
pub const KGSL_PROP_UCHE_GMEM_VADDR: u32 = 0x18;

// KGSL draw context flags
pub const KGSL_CONTEXT_NO_GMEM_ALLOC: u32 = 0x0000_0002;
pub const KGSL_CONTEXT_SUBMIT_IB_LIST: u32 = 0x0000_0010;
pub const KGSL_CONTEXT_PREAMBLE: u32 = 0x0000_0040;
pub const KGSL_CONTEXT_TRASH_STATE: u32 = 0x0000_0080;
pub const KGSL_CONTEXT_TYPE_GL: u32 = 1 << 20;
pub const KGSL_CONTEXT_TYPE_VK: u32 = 5 << 20;
pub const KGSL_CONTEXT_NO_FAULT_TOLERANCE: u32 = 0x0000_0200;

// KGSL memory flags
pub const KGSL_MEMFLAGS_USE_CPU_MAP: u64 = 0x1000_0000;
pub const KGSL_MEMFLAGS_IOCOHERENT: u64 = 0x8000_0000;
pub const KGSL_MEMFLAGS_VBO: u64 = 1u64 << 34;
pub const KGSL_CACHEMODE_WRITECOMBINE: u64 = 0 << 26;
pub const KGSL_CACHEMODE_WRITEBACK: u64 = 3 << 26;

// KGSL GPU object import types
pub const KGSL_USER_MEM_TYPE_ADDR: u32 = 2;
pub const KGSL_USER_MEM_TYPE_DMABUF: u32 = 3;

// KGSL VBO range bind operations
pub const KGSL_GPUMEM_RANGE_OP_BIND: u32 = 1;
pub const KGSL_GPUMEM_RANGE_OP_UNBIND: u32 = 2;

// KGSL GPU object cache sync operations
pub const KGSL_CACHE_OP_INV: u32 = 0x01;
pub const KGSL_CACHE_OP_CLEAN: u32 = 0x02;
pub const KGSL_CACHE_OP_FLUSH: u32 = 0x03;

// KGSL command flags
pub const KGSL_CMDLIST_IB: u32 = 0x0000_0001;
pub const KGSL_CMDLIST_CTXTSWITCH_PREAMBLE: u32 = 0x0000_0002;
pub const KGSL_CMDBATCH_SUBMIT_IB_LIST: u64 = 0x0000_0010;

// Standard Linux _IOWR / _IOW encoding for ARM64
const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> u64 {
    ((dir as u64) << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | (nr as u64)
}

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const IOC_RDWR: u32 = IOC_READ | IOC_WRITE;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslDevinfo {
    pub device_id: u32,
    pub chip_id: u32,
    pub mmu_enabled: u32,
    pub pad: u32,
    pub gmem_gpubaseaddr: u64,
    pub gpu_id: u32,
    pub pad2: u32,
    pub gmem_sizebytes: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslDeviceGetProperty {
    pub prop_type: u32,
    pub pad: u32,
    pub value: u64,
    pub sizebytes: usize,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslDrawctxtCreate {
    pub flags: u32,
    pub drawctxt_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslDrawctxtDestroy {
    pub drawctxt_id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslDeviceWaittimestampCtxtid {
    pub context_id: u32,
    pub timestamp: u32,
    pub timeout: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjAlloc {
    pub size: u64,
    pub flags: u64,
    pub va_len: u64,
    pub mmapsize: u64,
    pub id: u32,
    pub metadata_len: u32,
    pub metadata: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjFree {
    pub flags: u64,
    pub ptr: u64,
    pub obj_type: u32,
    pub id: u32,
    pub len: u32,
    pub padding: u32,
}

const _: () = assert!(core::mem::size_of::<KgslGpuobjFree>() == 32);

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjInfo {
    pub gpuaddr: u64,
    pub flags: u64,
    pub size: u64,
    pub va_len: u64,
    pub va_addr: u64,
    pub id: u32,
    pub pad: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslCommandObject {
    pub offset: u64,
    pub gpuaddr: u64,
    pub size: u64,
    pub flags: u32,
    pub id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuCommand {
    pub flags: u64,
    pub cmdlist: u64,
    pub cmdsize: u32,
    pub numcmds: u32,
    pub objlist: u64,
    pub objsize: u32,
    pub numobjs: u32,
    pub synclist: u64,
    pub syncsize: u32,
    pub numsyncs: u32,
    pub context_id: u32,
    pub timestamp: u32,
}

pub const IOCTL_KGSL_DEVICE_GETPROPERTY: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x02, core::mem::size_of::<KgslDeviceGetProperty>());
pub const IOCTL_KGSL_DEVICE_WAITTIMESTAMP_CTXTID: u64 = ioc(
    IOC_WRITE,
    KGSL_IOC_TYPE,
    0x07,
    core::mem::size_of::<KgslDeviceWaittimestampCtxtid>(),
);
pub const IOCTL_KGSL_DRAWCTXT_CREATE: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x13, core::mem::size_of::<KgslDrawctxtCreate>());
pub const IOCTL_KGSL_DRAWCTXT_DESTROY: u64 =
    ioc(IOC_WRITE, KGSL_IOC_TYPE, 0x14, core::mem::size_of::<KgslDrawctxtDestroy>());
pub const IOCTL_KGSL_GPUOBJ_ALLOC: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x45, core::mem::size_of::<KgslGpuobjAlloc>());
pub const IOCTL_KGSL_GPUOBJ_FREE: u64 =
    ioc(IOC_WRITE, KGSL_IOC_TYPE, 0x46, core::mem::size_of::<KgslGpuobjFree>());
pub const IOCTL_KGSL_GPUOBJ_INFO: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x47, core::mem::size_of::<KgslGpuobjInfo>());
#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjSyncObj {
    pub offset: u64,
    pub length: u64,
    pub id: u32,
    pub op: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjSync {
    pub objs: u64,
    pub obj_len: u32,
    pub count: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjImport {
    pub priv_ptr: u64,
    pub priv_len: u64,
    pub flags: u64,
    pub mem_type: u32,
    pub id: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpuobjImportUseraddr {
    pub virtaddr: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpumemBindRange {
    pub child_offset: u64,
    pub target_offset: u64,
    pub length: u64,
    pub child_id: u32,
    pub op: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct KgslGpumemBindRanges {
    pub ranges: u64,
    pub ranges_nents: u32,
    pub ranges_size: u32,
    pub id: u32,
    pub flags: u32,
    pub fence_id: u32,
    pub padding: u32,
}

pub const IOCTL_KGSL_GPUOBJ_IMPORT: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x48, core::mem::size_of::<KgslGpuobjImport>());
pub const IOCTL_KGSL_GPU_COMMAND: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x4a, core::mem::size_of::<KgslGpuCommand>());
pub const IOCTL_KGSL_GPUOBJ_SYNC: u64 =
    ioc(IOC_WRITE, KGSL_IOC_TYPE, 0x4b, core::mem::size_of::<KgslGpuobjSync>());
pub const IOCTL_KGSL_GPUMEM_BIND_RANGES: u64 = ioc(
    IOC_RDWR,
    KGSL_IOC_TYPE,
    0x56,
    core::mem::size_of::<KgslGpumemBindRanges>(),
);
