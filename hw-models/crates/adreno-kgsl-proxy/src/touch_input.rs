// SPDX-License-Identifier: GPL-3.0-only

//! Host Linux evdev multitouch reader (`/dev/input/event*` -> `sec_touchscreen`)
//! for forwarding physical finger contacts into the guest's emulated I2C touch controller.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;

const EV_SYN: u16 = 0x00;
const EV_ABS: u16 = 0x03;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;

// _IOR('E', 0x40 + abs, struct input_absinfo)
const fn eviocgabs(abs: u32) -> u64 {
    (2u64 << 30) | ((core::mem::size_of::<InputAbsInfo>() as u64) << 16) | ((b'E' as u64) << 8) | (0x40 + abs as u64)
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InputAbsInfo {
    pub value: i32,
    pub minimum: i32,
    pub maximum: i32,
    pub fuzz: i32,
    pub flat: i32,
    pub resolution: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct InputEvent {
    pub tv_sec: i64,
    pub tv_usec: i64,
    pub ev_type: u16,
    pub code: u16,
    pub value: i32,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct TouchContact {
    pub tracking_id: i32,
    pub x: u16,
    pub y: u16,
    pub active: bool,
}

#[derive(Debug, Clone)]
pub struct HostTouchInfo {
    pub path: PathBuf,
    pub name: String,
    pub max_x: i32,
    pub max_y: i32,
}

pub struct HostTouchBridge {
    file: File,
    pub info: HostTouchInfo,
    guest_width: u16,
    guest_height: u16,
    active_slot: usize,
    pub slots: [TouchContact; 10],
}

impl HostTouchBridge {
    /// Discover the primary capacitive touchscreen (e.g. `sec_touchscreen`) under `/dev/input/event*`.
    pub fn discover() -> io::Result<HostTouchInfo> {
        let mut best: Option<HostTouchInfo> = None;
        for entry in fs::read_dir("/sys/class/input")?.flatten() {
            let fname = entry.file_name().to_string_lossy().to_string();
            if !fname.starts_with("event") {
                continue;
            }
            let name = fs::read_to_string(entry.path().join("device/name"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let lower = name.to_ascii_lowercase();
            if !(lower.contains("touchscreen") || lower.contains("fts") || lower.contains("goodix") || lower.contains("synaptics")) {
                continue;
            }
            let dev_path = PathBuf::from("/dev/input").join(&fname);
            let Ok(f) = OpenOptions::new().read(true).open(&dev_path) else {
                continue;
            };
            let mut abs_x = InputAbsInfo::default();
            let mut abs_y = InputAbsInfo::default();
            let ok_x = unsafe {
                libc::ioctl(f.as_raw_fd(), eviocgabs(ABS_MT_POSITION_X as u32) as _, &mut abs_x)
            } == 0;
            let ok_y = unsafe {
                libc::ioctl(f.as_raw_fd(), eviocgabs(ABS_MT_POSITION_Y as u32) as _, &mut abs_y)
            } == 0;
            if ok_x && ok_y && abs_x.maximum > 0 && abs_y.maximum > 0 {
                best = Some(HostTouchInfo {
                    path: dev_path,
                    name,
                    max_x: abs_x.maximum,
                    max_y: abs_y.maximum,
                });
                break;
            }
        }
        best.ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no host multitouch screen found"))
    }

    pub fn open(guest_width: u16, guest_height: u16) -> io::Result<Self> {
        let info = Self::discover()?;
        let file = OpenOptions::new().read(true).open(&info.path)?;
        Ok(Self {
            file,
            info,
            guest_width,
            guest_height,
            active_slot: 0,
            slots: [TouchContact::default(); 10],
        })
    }

    /// Read one `InputEvent` and update normalized guest MT Type-B slots; returns `true` on `SYN_REPORT`.
    pub fn poll_event(&mut self) -> io::Result<bool> {
        let mut buf = [0u8; core::mem::size_of::<InputEvent>()];
        self.file.read_exact(&mut buf)?;
        let ev: InputEvent = unsafe { core::ptr::read_unaligned(buf.as_ptr() as *const InputEvent) };
        match (ev.ev_type, ev.code) {
            (EV_ABS, ABS_MT_SLOT) => {
                self.active_slot = (ev.value.clamp(0, 9)) as usize;
            }
            (EV_ABS, ABS_MT_TRACKING_ID) => {
                let s = &mut self.slots[self.active_slot];
                s.tracking_id = ev.value;
                s.active = ev.value >= 0;
            }
            (EV_ABS, ABS_MT_POSITION_X) => {
                let scaled = (ev.value.max(0) as u64 * self.guest_width as u64)
                    / (self.info.max_x.max(1) as u64);
                self.slots[self.active_slot].x = scaled.min(self.guest_width as u64) as u16;
            }
            (EV_ABS, ABS_MT_POSITION_Y) => {
                let scaled = (ev.value.max(0) as u64 * self.guest_height as u64)
                    / (self.info.max_y.max(1) as u64);
                self.slots[self.active_slot].y = scaled.min(self.guest_height as u64) as u16;
            }
            (EV_SYN, 0) => return Ok(true),
            _ => {}
        }
        Ok(false)
    }
}
