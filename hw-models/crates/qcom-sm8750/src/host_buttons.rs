// SPDX-License-Identifier: GPL-3.0-only

//! Non-grabbing host Linux evdev physical side-button bridge (`Power`, `Vol+`, `Vol-`)
//! for SilicaVM's native SM8750 TLMM `gpio-keys` model (zero `virtio-input` traces).
//!
//! Opens physical key evdev nodes strictly `O_RDONLY | O_NONBLOCK | O_CLOEXEC` without
//! `EVIOCGRAB` so `silicavm-ctl button-sentinel` still receives the `Vol+ + Vol- (1.5 s)`
//! One UI return chord. Suppresses simultaneous `Vol+ + Vol-` presses using a 45 ms
//! disambiguation window so holding the escape chord never spams guest volume changes,
//! and wakes Samsung's `sec_input` touchscreen immediately on `KEY_POWER` press.

use std::ffi::CString;
use std::fs;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::host_touch::wake_host_touchscreen;

const EV_KEY: u16 = 1;
const KEY_VOLUMEDOWN: u16 = 114;
const KEY_VOLUMEUP: u16 = 115;
const KEY_POWER: u16 = 116;
const ABS_MT_POSITION_X: usize = 0x35;
const CHORD_WINDOW: Duration = Duration::from_millis(45);

/// Physical host side buttons mapped onto native SM8750 TLMM `gpio-keys` pins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostButton {
    Power,
    VolumeUp,
    VolumeDown,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxInputEvent {
    tv_sec: libc::c_long,
    tv_usec: libc::c_long,
    type_: u16,
    code: u16,
    value: i32,
}

struct KeyDevice {
    name: String,
    path: PathBuf,
    fd: OwnedFd,
}

fn cap_has_bit(hex_words: &str, bit: usize) -> bool {
    let words: Vec<&str> = hex_words.split_whitespace().collect();
    let word_bits = mem::size_of::<libc::c_ulong>() * 8;
    let word_idx = bit / word_bits;
    let bit_in_word = bit % word_bits;
    if word_idx >= words.len() {
        return false;
    }
    // Linux sysfs prints bitmasks most-significant word first.
    let word_str = words[words.len() - 1 - word_idx];
    let Ok(val) = u64::from_str_radix(word_str, 16) else {
        return false;
    };
    (val & (1u64 << bit_in_word)) != 0
}

fn discover_key_devices() -> Vec<KeyDevice> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/input") else {
        return out;
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|n| n.starts_with("event"))
        .collect();
    names.sort();

    for ev_name in names {
        let base = Path::new("/sys/class/input").join(&ev_name).join("device");
        let Ok(key_caps) = fs::read_to_string(base.join("capabilities/key")) else {
            continue;
        };
        let has_side = cap_has_bit(&key_caps, KEY_VOLUMEUP as usize)
            || cap_has_bit(&key_caps, KEY_VOLUMEDOWN as usize)
            || cap_has_bit(&key_caps, KEY_POWER as usize);
        if !has_side {
            continue;
        }
        // Skip touchscreens/touchpads even if they expose a stray wake/key bit.
        if let Ok(abs_caps) = fs::read_to_string(base.join("capabilities/abs")) {
            if cap_has_bit(&abs_caps, ABS_MT_POSITION_X) {
                continue;
            }
        }
        let dev_path = PathBuf::from("/dev/input").join(&ev_name);
        let Ok(cpath) = CString::new(dev_path.as_os_str().as_encoded_bytes()) else {
            continue;
        };
        // Strictly non-grabbing open so button-sentinel keeps seeing the escape chord.
        let fd = unsafe {
            libc::open(
                cpath.as_ptr(),
                libc::O_RDONLY | libc::O_NONBLOCK | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            continue;
        }
        let dev_name = fs::read_to_string(base.join("name"))
            .unwrap_or_default()
            .trim()
            .to_string();
        out.push(KeyDevice {
            name: dev_name,
            path: dev_path,
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
        });
    }
    out
}

struct ChordState {
    phys_up: bool,
    phys_down: bool,
    sent_up: bool,
    sent_down: bool,
    chord_active: bool,
    pending: Option<(HostButton, Instant)>,
}

impl ChordState {
    fn new() -> Self {
        Self {
            phys_up: false,
            phys_down: false,
            sent_up: false,
            sent_down: false,
            chord_active: false,
            pending: None,
        }
    }

    fn on_volume<F: Fn(HostButton, bool)>(&mut self, btn: HostButton, pressed: bool, emit: &F) {
        if btn == HostButton::VolumeUp {
            self.phys_up = pressed;
        } else {
            self.phys_down = pressed;
        }

        if self.phys_up && self.phys_down {
            self.chord_active = true;
            self.pending = None;
            if self.sent_up {
                emit(HostButton::VolumeUp, false);
                self.sent_up = false;
            }
            if self.sent_down {
                emit(HostButton::VolumeDown, false);
                self.sent_down = false;
            }
            return;
        }

        if self.chord_active {
            if !self.phys_up && !self.phys_down {
                self.chord_active = false;
            }
            return;
        }

        if pressed {
            self.pending = Some((btn, Instant::now()));
        } else {
            if let Some((pbtn, _)) = self.pending {
                if pbtn == btn {
                    // Quick tap released inside the 45 ms window without the other volume key.
                    self.pending = None;
                    emit(btn, true);
                    emit(btn, false);
                    return;
                }
            }
            if btn == HostButton::VolumeUp && self.sent_up {
                emit(HostButton::VolumeUp, false);
                self.sent_up = false;
            } else if btn == HostButton::VolumeDown && self.sent_down {
                emit(HostButton::VolumeDown, false);
                self.sent_down = false;
            }
        }
    }

    fn flush_pending<F: Fn(HostButton, bool)>(&mut self, emit: &F) {
        let Some((btn, since)) = self.pending else {
            return;
        };
        if since.elapsed() >= CHORD_WINDOW {
            self.pending = None;
            emit(btn, true);
            if btn == HostButton::VolumeUp {
                self.sent_up = true;
            } else if btn == HostButton::VolumeDown {
                self.sent_down = true;
            }
        }
    }

    fn next_timeout_ms(&self) -> i32 {
        match self.pending {
            Some((_, since)) => {
                let rem = CHORD_WINDOW.saturating_sub(since.elapsed());
                rem.as_millis().clamp(1, 50) as i32
            }
            None => 250,
        }
    }
}

/// Spawn a detached background thread bridging physical host `Power`, `Vol+`, and `Vol-`
/// buttons into `emit(button, pressed)` while preserving the `Vol+ + Vol-` One UI return chord.
pub fn spawn_host_button_bridge<F>(emit: F) -> Result<Vec<(String, String)>, String>
where
    F: Fn(HostButton, bool) + Send + 'static,
{
    let devices = discover_key_devices();
    if devices.is_empty() {
        return Err("no host key evdev devices found".to_string());
    }
    let summary: Vec<(String, String)> = devices
        .iter()
        .map(|d| (d.path.display().to_string(), d.name.clone()))
        .collect();

    std::thread::Builder::new()
        .name("silicavm-buttons".to_string())
        .spawn(move || {
            let mut chord = ChordState::new();
            let mut ev_buf = [LinuxInputEvent {
                tv_sec: 0,
                tv_usec: 0,
                type_: 0,
                code: 0,
                value: 0,
            }; 32];

            loop {
                let mut pfds: Vec<libc::pollfd> = devices
                    .iter()
                    .map(|d| libc::pollfd {
                        fd: d.fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    })
                    .collect();

                let timeout = chord.next_timeout_ms();
                let ret = unsafe {
                    libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout)
                };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    break;
                }

                for (idx, dev) in devices.iter().enumerate() {
                    if (pfds[idx].revents & libc::POLLIN) == 0 {
                        continue;
                    }
                    loop {
                        let n = unsafe {
                            libc::read(
                                dev.fd.as_raw_fd(),
                                ev_buf.as_mut_ptr() as *mut libc::c_void,
                                mem::size_of_val(&ev_buf),
                            )
                        };
                        if n <= 0 {
                            break;
                        }
                        let count = (n as usize) / mem::size_of::<LinuxInputEvent>();
                        for ev in &ev_buf[..count] {
                            if ev.type_ != EV_KEY || ev.value == 2 {
                                continue;
                            }
                            let pressed = ev.value != 0;
                            match ev.code {
                                KEY_VOLUMEUP => {
                                    chord.on_volume(HostButton::VolumeUp, pressed, &emit);
                                }
                                KEY_VOLUMEDOWN => {
                                    chord.on_volume(HostButton::VolumeDown, pressed, &emit);
                                }
                                KEY_POWER => {
                                    if pressed {
                                        let _ = wake_host_touchscreen();
                                    }
                                    emit(HostButton::Power, pressed);
                                }
                                _ => {}
                            }
                        }
                    }
                }

                chord.flush_pending(&emit);
            }
        })
        .map_err(|e| format!("failed to spawn silicavm-buttons thread: {e}"))?;

    Ok(summary)
}
