// SPDX-License-Identifier: GPL-3.0-only

//! Linux UAPI definitions for Qualcomm KGSL (`/dev/kgsl-3d0`) on SM8750 / Adreno 830.

pub const KGSL_DEVICE_PATH: &str = "/dev/kgsl-3d0";
pub const KGSL_IOC_TYPE: u32 = 0x09;

/// Verified Adreno 830v2 chip identifier on Snapdragon 8 Elite (SM8750).
pub const ADRENO_830V2_CHIP_ID: u32 = 0x4305_0a01;

// KGSL property IDs
pub const KGSL_PROP_DEVICE_INFO: u32 = 0x1;
pub const KGSL_PROP_GPU_MODEL: u32 = 0x20;
pub const KGSL_PROP_DEVICE_BITNESS: u32 = 0x1e;

// Standard Linux _IOWR / _IOW encoding for ARM64
const fn ioc(dir: u32, ty: u32, nr: u32, size: usize) -> u64 {
    ((dir as u64) << 30) | ((size as u64) << 16) | ((ty as u64) << 8) | (nr as u64)
}

const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const IOC_RDWR: u32 = IOC_READ | IOC_WRITE;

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
}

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
pub const IOCTL_KGSL_DRAWCTXT_CREATE: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x13, core::mem::size_of::<KgslDrawctxtCreate>());
pub const IOCTL_KGSL_DRAWCTXT_DESTROY: u64 =
    ioc(IOC_WRITE, KGSL_IOC_TYPE, 0x14, core::mem::size_of::<KgslDrawctxtDestroy>());
pub const IOCTL_KGSL_GPU_COMMAND: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x4a, core::mem::size_of::<KgslGpuCommand>());
pub const IOCTL_KGSL_GPUOBJ_ALLOC: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x45, core::mem::size_of::<KgslGpuobjAlloc>());
pub const IOCTL_KGSL_GPUOBJ_FREE: u64 =
    ioc(IOC_WRITE, KGSL_IOC_TYPE, 0x46, core::mem::size_of::<KgslGpuobjFree>());
pub const IOCTL_KGSL_GPUOBJ_INFO: u64 =
    ioc(IOC_RDWR, KGSL_IOC_TYPE, 0x47, core::mem::size_of::<KgslGpuobjInfo>());
