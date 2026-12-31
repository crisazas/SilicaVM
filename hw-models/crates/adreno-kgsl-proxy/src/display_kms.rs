// SPDX-License-Identifier: GPL-3.0-only

//! Direct Linux DRM/KMS scanout sink for Qualcomm SDE (`/dev/dri/card0`).
//!
//! Enumerates the physical display panel (`1080x2340@120Hz` on Galaxy S25 / SM8750),
//! allocates zero-HAL dumb framebuffers (`DRM_IOCTL_MODE_CREATE_DUMB` + `MAP_DUMB` + `ADDFB`),
//! and presents guest frames directly onto the active CRTC without Android SurfaceFlinger.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;
use std::ptr;

pub const DRM_CARD_PATH: &str = "/dev/dri/card0";

const DRM_IOCTL_BASE: u32 = b'd' as u32;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;
const IOC_RDWR: u32 = IOC_READ | IOC_WRITE;

const fn drm_iowr(nr: u32, size: usize) -> u64 {
    ((IOC_RDWR as u64) << 30) | ((size as u64) << 16) | ((DRM_IOCTL_BASE as u64) << 8) | (nr as u64)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeCardRes {
    fb_id_ptr: u64,
    crtc_id_ptr: u64,
    connector_id_ptr: u64,
    encoder_id_ptr: u64,
    count_fbs: u32,
    count_crtcs: u32,
    count_connectors: u32,
    count_encoders: u32,
    min_width: u32,
    max_width: u32,
    min_height: u32,
    max_height: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct DrmModeModeInfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub mode_type: u32,
    pub name: [u8; 32],
}

impl Default for DrmModeModeInfo {
    fn default() -> Self {
        Self {
            clock: 0,
            hdisplay: 0,
            hsync_start: 0,
            hsync_end: 0,
            htotal: 0,
            hskew: 0,
            vdisplay: 0,
            vsync_start: 0,
            vsync_end: 0,
            vtotal: 0,
            vscan: 0,
            vrefresh: 0,
            flags: 0,
            mode_type: 0,
            name: [0u8; 32],
        }
    }
}

impl DrmModeModeInfo {
    pub fn name_str(&self) -> String {
        let end = self.name.iter().position(|&b| b == 0).unwrap_or(self.name.len());
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeGetConnector {
    encoders_ptr: u64,
    modes_ptr: u64,
    props_ptr: u64,
    prop_values_ptr: u64,
    count_modes: u32,
    count_props: u32,
    count_encoders: u32,
    encoder_id: u32,
    connector_id: u32,
    connector_type: u32,
    connector_type_id: u32,
    connection: u32, // 1 = connected
    mm_width: u32,
    mm_height: u32,
    subpixel: u32,
    pad: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeGetEncoder {
    encoder_id: u32,
    encoder_type: u32,
    crtc_id: u32,
    possible_crtcs: u32,
    possible_clones: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeCreateDumb {
    height: u32,
    width: u32,
    bpp: u32,
    flags: u32,
    handle: u32,
    pitch: u32,
    size: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeMapDumb {
    handle: u32,
    pad: u32,
    offset: u64,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeDestroyDumb {
    handle: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct DrmModeFbCmd {
    fb_id: u32,
    width: u32,
    height: u32,
    pitch: u32,
    bpp: u32,
    depth: u32,
    handle: u32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct DrmModeCrtc {
    set_connectors_ptr: u64,
    count_connectors: u32,
    crtc_id: u32,
    fb_id: u32,
    x: u32,
    y: u32,
    gamma_size: u32,
    mode_valid: u32,
    mode: DrmModeModeInfo,
}

const DRM_IOCTL_MODE_GETRESOURCES: u64 = drm_iowr(0xA0, core::mem::size_of::<DrmModeCardRes>());
const DRM_IOCTL_MODE_SETCRTC: u64 = drm_iowr(0xA2, core::mem::size_of::<DrmModeCrtc>());
const DRM_IOCTL_MODE_GETENCODER: u64 = drm_iowr(0xA6, core::mem::size_of::<DrmModeGetEncoder>());
const DRM_IOCTL_MODE_GETCONNECTOR: u64 = drm_iowr(0xA7, core::mem::size_of::<DrmModeGetConnector>());
const DRM_IOCTL_MODE_ADDFB: u64 = drm_iowr(0xAE, core::mem::size_of::<DrmModeFbCmd>());
const DRM_IOCTL_MODE_RMFB: u64 = drm_iowr(0xAF, core::mem::size_of::<u32>());
const DRM_IOCTL_MODE_CREATE_DUMB: u64 = drm_iowr(0xB2, core::mem::size_of::<DrmModeCreateDumb>());
const DRM_IOCTL_MODE_MAP_DUMB: u64 = drm_iowr(0xB3, core::mem::size_of::<DrmModeMapDumb>());
const DRM_IOCTL_MODE_DESTROY_DUMB: u64 = drm_iowr(0xB4, core::mem::size_of::<DrmModeDestroyDumb>());

#[derive(Debug, Clone)]
pub struct DisplayConnectorSummary {
    pub connector_id: u32,
    pub connector_type: u32,
    pub crtc_id: u32,
    pub mm_width: u32,
    pub mm_height: u32,
    pub preferred_mode: DrmModeModeInfo,
    pub mode_count: usize,
}

pub struct DumbFramebuffer {
    pub fb_id: u32,
    pub handle: u32,
    pub width: u32,
    pub height: u32,
    pub pitch: u32,
    pub size: usize,
    cpu_ptr: *mut u8,
}

unsafe impl Send for DumbFramebuffer {}

impl DumbFramebuffer {
    pub fn pixels_mut(&mut self) -> &mut [u8] {
        unsafe { std::slice::from_raw_parts_mut(self.cpu_ptr, self.size) }
    }
}

impl Drop for DumbFramebuffer {
    fn drop(&mut self) {
        if !self.cpu_ptr.is_null() && self.size > 0 {
            unsafe {
                libc::munmap(self.cpu_ptr as *mut libc::c_void, self.size);
            }
            self.cpu_ptr = ptr::null_mut();
        }
    }
}

fn drm_ioctl<T>(fd: i32, req: u64, arg: &mut T) -> io::Result<()> {
    let rc = unsafe { libc::ioctl(fd, req as libc::c_ulong as _, arg as *mut T) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub struct HostDrmDisplay {
    file: File,
    pub connectors: Vec<DisplayConnectorSummary>,
}

impl HostDrmDisplay {
    pub fn open() -> io::Result<Self> {
        Self::open_path(DRM_CARD_PATH)
    }

    pub fn open_path(path: &str) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        let connectors = Self::enumerate_connected(file.as_raw_fd())?;
        Ok(Self { file, connectors })
    }

    fn enumerate_connected(fd: i32) -> io::Result<Vec<DisplayConnectorSummary>> {
        let mut res = DrmModeCardRes::default();
        drm_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;

        let mut fbs = vec![0u32; res.count_fbs.max(1) as usize];
        let mut crtcs = vec![0u32; res.count_crtcs.max(1) as usize];
        let mut conns = vec![0u32; res.count_connectors.max(1) as usize];
        let mut encs = vec![0u32; res.count_encoders.max(1) as usize];
        res.fb_id_ptr = fbs.as_mut_ptr() as u64;
        res.crtc_id_ptr = crtcs.as_mut_ptr() as u64;
        res.connector_id_ptr = conns.as_mut_ptr() as u64;
        res.encoder_id_ptr = encs.as_mut_ptr() as u64;
        drm_ioctl(fd, DRM_IOCTL_MODE_GETRESOURCES, &mut res)?;

        let mut found = Vec::new();
        for &cid in conns.iter().take(res.count_connectors as usize) {
            let mut c = DrmModeGetConnector {
                connector_id: cid,
                ..Default::default()
            };
            if drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut c).is_err() {
                continue;
            }
            if c.connection != 1 || c.count_modes == 0 {
                continue;
            }
            let mut modes = vec![DrmModeModeInfo::default(); c.count_modes as usize];
            let mut c_encs = vec![0u32; c.count_encoders.max(1) as usize];
            let mut props = vec![0u32; c.count_props.max(1) as usize];
            let mut prop_vals = vec![0u64; c.count_props.max(1) as usize];
            c.modes_ptr = modes.as_mut_ptr() as u64;
            c.encoders_ptr = c_encs.as_mut_ptr() as u64;
            c.props_ptr = props.as_mut_ptr() as u64;
            c.prop_values_ptr = prop_vals.as_mut_ptr() as u64;
            if drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &mut c).is_err() {
                continue;
            }

            let mut crtc_id = crtcs.first().copied().unwrap_or(0);
            let enc_id = if c.encoder_id != 0 {
                c.encoder_id
            } else {
                c_encs.first().copied().unwrap_or(0)
            };
            if enc_id != 0 {
                let mut enc = DrmModeGetEncoder {
                    encoder_id: enc_id,
                    ..Default::default()
                };
                if drm_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &mut enc).is_ok() && enc.crtc_id != 0 {
                    crtc_id = enc.crtc_id;
                }
            }

            found.push(DisplayConnectorSummary {
                connector_id: c.connector_id,
                connector_type: c.connector_type,
                crtc_id,
                mm_width: c.mm_width,
                mm_height: c.mm_height,
                preferred_mode: modes[0],
                mode_count: modes.len(),
            });
        }
        Ok(found)
    }

    /// Return the primary internal DSI panel (`connector_type == 16` DSI, else first connected).
    pub fn primary_panel(&self) -> Option<&DisplayConnectorSummary> {
        self.connectors
            .iter()
            .find(|c| c.connector_type == 16)
            .or_else(|| self.connectors.first())
    }

    /// Create an XRGB8888 dumb framebuffer mapped for zero-copy CPU/GPU blitting.
    pub fn create_dumb_fb(&self, width: u32, height: u32) -> io::Result<DumbFramebuffer> {
        let fd = self.file.as_raw_fd();
        let mut create = DrmModeCreateDumb {
            height,
            width,
            bpp: 32,
            ..Default::default()
        };
        drm_ioctl(fd, DRM_IOCTL_MODE_CREATE_DUMB, &mut create)?;

        let mut fb = DrmModeFbCmd {
            fb_id: 0,
            width,
            height,
            pitch: create.pitch,
            bpp: 32,
            depth: 24,
            handle: create.handle,
        };
        if let Err(e) = drm_ioctl(fd, DRM_IOCTL_MODE_ADDFB, &mut fb) {
            let mut d = DrmModeDestroyDumb { handle: create.handle };
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut d);
            return Err(e);
        }

        let mut map = DrmModeMapDumb {
            handle: create.handle,
            pad: 0,
            offset: 0,
        };
        drm_ioctl(fd, DRM_IOCTL_MODE_MAP_DUMB, &mut map)?;
        let cpu_ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                create.size as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                map.offset as libc::off_t,
            )
        };
        if cpu_ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            let mut id = fb.fb_id;
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut id);
            let mut d = DrmModeDestroyDumb { handle: create.handle };
            let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut d);
            return Err(err);
        }

        Ok(DumbFramebuffer {
            fb_id: fb.fb_id,
            handle: create.handle,
            width,
            height,
            pitch: create.pitch,
            size: create.size as usize,
            cpu_ptr: cpu_ptr as *mut u8,
        })
    }

    /// Scan out `fb` directly onto the active Qualcomm SDE CRTC (requires DRM master, i.e. One UI stopped).
    pub fn present(&self, panel: &DisplayConnectorSummary, fb: &DumbFramebuffer) -> io::Result<()> {
        let mut conn = panel.connector_id;
        let mut crtc = DrmModeCrtc {
            set_connectors_ptr: (&mut conn as *mut u32) as u64,
            count_connectors: 1,
            crtc_id: panel.crtc_id,
            fb_id: fb.fb_id,
            x: 0,
            y: 0,
            gamma_size: 0,
            mode_valid: 1,
            mode: panel.preferred_mode,
        };
        drm_ioctl(self.file.as_raw_fd(), DRM_IOCTL_MODE_SETCRTC, &mut crtc)
    }

    pub fn destroy_fb(&self, fb: DumbFramebuffer) {
        let fd = self.file.as_raw_fd();
        let mut fb_id = fb.fb_id;
        let handle = fb.handle;
        drop(fb);
        let _ = drm_ioctl(fd, DRM_IOCTL_MODE_RMFB, &mut fb_id);
        let mut d = DrmModeDestroyDumb { handle };
        let _ = drm_ioctl(fd, DRM_IOCTL_MODE_DESTROY_DUMB, &mut d);
    }
}
