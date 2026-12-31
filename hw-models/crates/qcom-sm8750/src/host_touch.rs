// SPDX-License-Identifier: GPL-3.0-only

//! Host Linux evdev touchscreen reader (`/dev/input/event*`) that bridges physical
//! multitouch events (MT Protocol B) directly into `AtmelMxtTouch` over QUPv3 I2C
//! with zero `virtio-input` exposure to the guest.

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::geni_i2c::{AtmelMxtTouch, TouchEventKind};

const SEC_TSP_ENABLED_PATH: &str = "/sys/class/sec/tsp/enabled";

/// Wake Samsung `sec_input` (`stm_ts_spi`) out of AOD/LPM gesture-only mode when host
/// SurfaceFlinger/One UI has been stopped so `/dev/input/event*` emits full MT Protocol B
/// coordinates (`DISPLAY_STATE_ON` = `2,1`, fallback `DISPLAY_STATE_FORCE_ON` = `22,0`).
pub fn wake_host_touchscreen() -> bool {
    let Ok(cur) = std::fs::read_to_string(SEC_TSP_ENABLED_PATH) else {
        return false;
    };
    if cur.trim() == "1" {
        return true;
    }
    for cmd in ["2,1\n", "22,0\n"] {
        if let Ok(mut f) = OpenOptions::new().write(true).open(SEC_TSP_ENABLED_PATH) {
            if f.write_all(cmd.as_bytes()).is_ok() {
                std::thread::sleep(Duration::from_millis(50));
                if let Ok(after) = std::fs::read_to_string(SEC_TSP_ENABLED_PATH) {
                    if after.trim() == "1" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

const EV_SYN: u16 = 0x00;
const EV_ABS: u16 = 0x03;
const SYN_REPORT: u16 = 0x00;
const ABS_MT_SLOT: u16 = 0x2f;
const ABS_MT_POSITION_X: u16 = 0x35;
const ABS_MT_POSITION_Y: u16 = 0x36;
const ABS_MT_TRACKING_ID: u16 = 0x39;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct InputEvent {
    tv_sec: i64,
    tv_usec: i64,
    type_: u16,
    code: u16,
    value: i32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
struct InputAbsinfo {
    value: i32,
    minimum: i32,
    maximum: i32,
    fuzz: i32,
    flat: i32,
    resolution: i32,
}

// `_IOR('E', 0x40 + abs, struct input_absinfo)` = `(2 << 30) | (24 << 16) | (b'E' << 8) | (0x40 + abs)`
const fn eviocgabs(abs: u16) -> u64 {
    (2u64 << 30)
        | ((core::mem::size_of::<InputAbsinfo>() as u64) << 16)
        | ((b'E' as u64) << 8)
        | (0x40 + abs as u64)
}

#[derive(Debug, Clone, Copy, Default)]
struct SlotState {
    active: bool,
    was_active: bool,
    x: i32,
    y: i32,
    dirty: bool,
}

/// Auto-discover the host primary touchscreen `/dev/input/eventN` path.
pub fn discover_host_touchscreen() -> Option<(String, String)> {
    if let Ok(p) = std::env::var("SILICAVM_TOUCH_DEV") {
        let trimmed = p.trim().to_string();
        if !trimmed.is_empty() {
            return Some((trimmed, "SILICAVM_TOUCH_DEV".to_string()));
        }
    }
    let preferred = ["sec_touchscreen", "fts", "goodix", "synaptics", "touchscreen"];
    let mut fallback: Option<(String, String)> = None;
    for idx in 0..32u32 {
        let name_path = format!("/sys/class/input/event{idx}/device/name");
        let Ok(raw) = std::fs::read_to_string(&name_path) else {
            continue;
        };
        let name = raw.trim().to_string();
        let lower = name.to_ascii_lowercase();
        if lower.contains("touchpad") || lower.contains("proximity") {
            continue;
        }
        let dev_path = format!("/dev/input/event{idx}");
        if preferred.iter().any(|kw| lower.contains(kw)) {
            return Some((dev_path, name));
        }
        if lower.contains("touch") && fallback.is_none() {
            fallback = Some((dev_path, name));
        }
    }
    fallback
}

/// Spawn a detached background thread bridging host `/dev/input/event*` MT Protocol B
/// into `touch` and invoking `raise_irq` whenever a `SYN_REPORT` enqueues touch messages.
pub fn spawn_host_touch_bridge<F>(
    touch: Arc<Mutex<AtmelMxtTouch>>,
    raise_irq: F,
) -> Result<(String, String, i32, i32), String>
where
    F: Fn() + Send + 'static,
{
    let (dev_path, dev_name) =
        discover_host_touchscreen().ok_or_else(|| "no host touchscreen evdev found".to_string())?;
    let _ = wake_host_touchscreen();
    let mut file = File::open(&dev_path)
        .map_err(|e| format!("failed to open host touchscreen {dev_path}: {e}"))?;

    // Keep Samsung `sec_input` out of AOD/LPM if host PM transitions while the VM owns the screen.
    if std::path::Path::new(SEC_TSP_ENABLED_PATH).exists() {
        let _ = std::thread::Builder::new()
            .name("silicavm-tsp-keepalive".to_string())
            .spawn(|| loop {
                std::thread::sleep(Duration::from_secs(2));
                if let Ok(cur) = std::fs::read_to_string(SEC_TSP_ENABLED_PATH) {
                    if cur.trim() == "0" {
                        let _ = wake_host_touchscreen();
                    }
                }
            });
    }

    let mut abs_x = InputAbsinfo::default();
    let mut abs_y = InputAbsinfo::default();
    let fd = file.as_raw_fd();
    unsafe {
        let _ = libc::ioctl(fd, eviocgabs(ABS_MT_POSITION_X) as libc::c_ulong as _, &mut abs_x);
        let _ = libc::ioctl(fd, eviocgabs(ABS_MT_POSITION_Y) as libc::c_ulong as _, &mut abs_y);
    }
    let host_max_x = abs_x.maximum.max(1079);
    let host_max_y = abs_y.maximum.max(2339);
    let host_min_x = abs_x.minimum;
    let host_min_y = abs_y.minimum;
    let ret_path = dev_path.clone();
    let ret_name = dev_name.clone();

    std::thread::Builder::new()
        .name("silicavm-touch-bridge".to_string())
        .spawn(move || {
            let mut slots = [SlotState::default(); 10];
            let mut cur_slot: usize = 0;
            let mut raw = [0u8; core::mem::size_of::<InputEvent>()];
            let span_x = (host_max_x - host_min_x).max(1) as i64;
            let span_y = (host_max_y - host_min_y).max(1) as i64;

            while file.read_exact(&mut raw).is_ok() {
                let ev: InputEvent =
                    unsafe { core::ptr::read_unaligned(raw.as_ptr() as *const InputEvent) };
                match (ev.type_, ev.code) {
                    (EV_ABS, ABS_MT_SLOT) => {
                        if (0..10).contains(&ev.value) {
                            cur_slot = ev.value as usize;
                        }
                    }
                    (EV_ABS, ABS_MT_TRACKING_ID) => {
                        let s = &mut slots[cur_slot];
                        s.active = ev.value >= 0;
                        s.dirty = true;
                    }
                    (EV_ABS, ABS_MT_POSITION_X) => {
                        let s = &mut slots[cur_slot];
                        s.x = ev.value;
                        s.dirty = true;
                    }
                    (EV_ABS, ABS_MT_POSITION_Y) => {
                        let s = &mut slots[cur_slot];
                        s.y = ev.value;
                        s.dirty = true;
                    }
                    (EV_SYN, SYN_REPORT) => {
                        let mut pushed = false;
                        if let Ok(mut mxt) = touch.lock() {
                            let gx_max = i64::from(mxt.max_x());
                            let gy_max = i64::from(mxt.max_y());
                            for (idx, s) in slots.iter_mut().enumerate() {
                                if !s.dirty {
                                    continue;
                                }
                                s.dirty = false;
                                let sx = (((i64::from(s.x - host_min_x)) * gx_max) / span_x)
                                    .clamp(0, gx_max) as u16;
                                let sy = (((i64::from(s.y - host_min_y)) * gy_max) / span_y)
                                    .clamp(0, gy_max) as u16;
                                if s.active && !s.was_active {
                                    mxt.push_touch(idx as u8, TouchEventKind::Down, sx, sy);
                                    s.was_active = true;
                                    pushed = true;
                                } else if s.active && s.was_active {
                                    mxt.push_touch(idx as u8, TouchEventKind::Move, sx, sy);
                                    pushed = true;
                                } else if !s.active && s.was_active {
                                    mxt.push_touch(idx as u8, TouchEventKind::Up, sx, sy);
                                    s.was_active = false;
                                    pushed = true;
                                }
                            }
                        }
                        if pushed {
                            raise_irq();
                        }
                    }
                    _ => {}
                }
            }
        })
        .map_err(|e| format!("failed to spawn touch bridge thread: {e}"))?;

    Ok((ret_path, ret_name, host_max_x, host_max_y))
}
