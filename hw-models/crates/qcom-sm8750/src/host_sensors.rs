// SPDX-License-Identifier: GPL-3.0-only

//! HAL-free Qualcomm SSC / SEE host sensor hub client over Linux `AF_QIPCRTR`
//! (QRTR service `400` / `SNS_CLIENT_SVC`).
//!
//! Connects directly to the host SM8750 Hexagon Sensors DSP without Android's
//! `sensors-hal-multihal`, lazily initializing only after the guest begins subscribing
//! to sensors (well past Gunyah hugepage-share & `drop_caches` bursts so Hexagon
//! proximity/light drivers never hit real-time SSR). Always subscribes with
//! `DELIVERY_NO_WAKEUP` so idle host CPU stays asleep.

use std::collections::HashMap;
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use crate::ipcc_glink::SensorSubCommand;

const AF_QIPCRTR: libc::c_int = 42;
const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
const QRTR_TYPE_NEW_SERVER: u32 = 4;
const QRTR_TYPE_NEW_LOOKUP: u32 = 10;

const SNS_SERVICE_ID: u32 = 400;
const QMI_CTL_REQ: u8 = 0x00;
const QMI_CTL_IND: u8 = 0x04;
const QMI_SNS_CLIENT_REQ_V01: u16 = 0x0020;
const QMI_SNS_CLIENT_REPORT_IND_V01: u16 = 0x0021;

const SUID_LOOKUP: (u64, u64) = (0xabab_abab_abab_abab, 0xabab_abab_abab_abab);
const SNS_CLIENT_MSGID_DISABLE: u32 = 10;
const SNS_SUID_MSGID_REQ: u32 = 512;
const SNS_STD_SENSOR_MSGID_CONFIG: u32 = 513;
const SNS_STD_SENSOR_MSGID_ON_CHANGE_CONFIG: u32 = 514;
const SNS_SUID_MSGID_EVENT: u32 = 768;
const SNS_PROXIMITY_MSGID_EVENT: u32 = 769;
const SNS_CAL_MSGID_EVENT: u32 = 1022;
const SNS_STD_SENSOR_MSGID_EVENT: u32 = 1025;
const SNS_DELIVERY_NO_WAKEUP: u64 = 1;

const HOST_SENSOR_TYPES: &[&str] = &[
    "accel",
    "gyro",
    "mag",
    "mag_cal",
    "ambient_light",
    "proximity",
    "pressure",
    "gravity",
    "rotv",
    "game_rv",
    "linear_acceleration",
    "device_orient",
];

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrQrtr {
    sq_family: u16,
    sq_node: u32,
    sq_port: u32,
}

/// Calibrated physical sensor sample received from the host SM8750 Hexagon SSC DSP.
#[derive(Debug, Clone)]
pub enum HostSensorSample {
    Std {
        values: Vec<f32>,
        status: u32,
    },
    Proximity {
        near: bool,
        raw_adc: u32,
    },
}

#[derive(Clone, Copy, Debug)]
struct MagCal {
    bias: [f32; 3],
    scale: [f32; 3],
    matrix: Option<[f32; 9]>,
    valid: bool,
}

impl Default for MagCal {
    fn default() -> Self {
        Self {
            bias: [0.0; 3],
            scale: [1.0; 3],
            matrix: None,
            valid: false,
        }
    }
}

impl MagCal {
    fn apply(&self, raw: [f32; 3]) -> [f32; 3] {
        if !self.valid {
            return raw;
        }
        let d = [
            (raw[0] - self.bias[0]) * self.scale[0],
            (raw[1] - self.bias[1]) * self.scale[1],
            (raw[2] - self.bias[2]) * self.scale[2],
        ];
        if let Some(m) = self.matrix {
            [
                m[0] * d[0] + m[1] * d[1] + m[2] * d[2],
                m[3] * d[0] + m[4] * d[1] + m[5] * d[2],
                m[6] * d[0] + m[7] * d[1] + m[8] * d[2],
            ]
        } else {
            d
        }
    }
}

struct QrtrSocket {
    fd: OwnedFd,
    local_node: u32,
}

impl QrtrSocket {
    fn open() -> io::Result<Self> {
        let fd = unsafe {
            libc::socket(
                AF_QIPCRTR,
                libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut addr = SockAddrQrtr::default();
        let mut len = mem::size_of::<SockAddrQrtr>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockname(
                fd.as_raw_fd(),
                (&mut addr as *mut SockAddrQrtr).cast::<libc::sockaddr>(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            local_node: addr.sq_node,
        })
    }

    fn send(&self, node: u32, port: u32, data: &[u8]) -> io::Result<()> {
        let addr = SockAddrQrtr {
            sq_family: AF_QIPCRTR as u16,
            sq_node: node,
            sq_port: port,
        };
        let rc = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                data.as_ptr().cast::<libc::c_void>(),
                data.len(),
                0,
                (&addr as *const SockAddrQrtr).cast::<libc::sockaddr>(),
                mem::size_of::<SockAddrQrtr>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    fn recv_timeout(&self, buf: &mut [u8], timeout_ms: i32) -> io::Result<Option<usize>> {
        let mut pfd = libc::pollfd {
            fd: self.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let prc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if prc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(e);
        }
        if prc == 0 || (pfd.revents & libc::POLLIN) == 0 {
            return Ok(None);
        }
        let n = unsafe {
            libc::recv(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast::<libc::c_void>(),
                buf.len(),
                0,
            )
        };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(e);
        }
        Ok(Some(n as usize))
    }

    fn lookup_service(&self, service: u32, timeout: Duration) -> io::Result<Option<(u32, u32)>> {
        let mut pkt = [0u8; 20];
        pkt[0..4].copy_from_slice(&QRTR_TYPE_NEW_LOOKUP.to_le_bytes());
        pkt[4..8].copy_from_slice(&service.to_le_bytes());
        self.send(self.local_node, QRTR_PORT_CTRL, &pkt)?;

        let mut buf = [0u8; 256];
        let deadline = Instant::now() + timeout;
        let mut found: Option<(u32, u32)> = None;
        while Instant::now() < deadline {
            let rem_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 200) as i32;
            let Some(n) = self.recv_timeout(&mut buf, rem_ms)? else {
                continue;
            };
            if n < 20 {
                continue;
            }
            let cmd = u32::from_le_bytes(buf[0..4].try_into().unwrap());
            let svc = u32::from_le_bytes(buf[4..8].try_into().unwrap());
            let inst = u32::from_le_bytes(buf[8..12].try_into().unwrap());
            let node = u32::from_le_bytes(buf[12..16].try_into().unwrap());
            let port = u32::from_le_bytes(buf[16..20].try_into().unwrap());
            if cmd == QRTR_TYPE_NEW_SERVER {
                if svc == 0 && inst == 0 && node == 0 && port == 0 {
                    break;
                }
                if svc == service && found.is_none() {
                    found = Some((node, port));
                }
            }
        }
        Ok(found)
    }
}

/// Handle to send dynamic guest sensor subscribe/unsubscribe commands to the background
/// host `AF_QIPCRTR` SSC worker thread.
#[derive(Clone)]
pub struct HostSensorBridge {
    tx: Sender<SensorSubCommand>,
}

impl HostSensorBridge {
    /// Spawn a detached background thread that lazily connects to the host SM8750
    /// Hexagon SSC QRTR service (`400`) upon the first guest sensor subscription and
    /// delivers live calibrated physical samples via `on_sample`.
    pub fn spawn<F, L>(on_sample: F, on_log: L) -> Result<Self, String>
    where
        F: Fn(&str, HostSensorSample) + Send + 'static,
        L: Fn(&str) + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<SensorSubCommand>();
        std::thread::Builder::new()
            .name("silicavm-sensors".to_string())
            .spawn(move || {
                // Wait lazily for the first guest sensor command so we never touch Hexagon
                // SSC while crosvm is still in Gunyah hugepage-share / drop_caches.
                let first_cmd = match rx.recv() {
                    Ok(c) => c,
                    Err(_) => return,
                };
                // Brief settle delay before opening host SSC channels (mirrors OneOS prox guard).
                std::thread::sleep(Duration::from_millis(500));

                let sock = match QrtrSocket::open() {
                    Ok(s) => s,
                    Err(e) => {
                        on_log(&format!("host AF_QIPCRTR unavailable ({e}); sensors stay virtual"));
                        return;
                    }
                };
                let (svc_node, svc_port) =
                    match sock.lookup_service(SNS_SERVICE_ID, Duration::from_millis(2000)) {
                        Ok(Some(ep)) => ep,
                        Ok(None) => {
                            on_log("host QRTR service 400 (SNS_CLIENT_SVC) not found");
                            return;
                        }
                        Err(e) => {
                            on_log(&format!("host QRTR service 400 lookup failed: {e}"));
                            return;
                        }
                    };

                let mut txn: u16 = 1;
                let suid_map = discover_host_suids(&sock, svc_node, svc_port, &mut txn);
                let mut names: Vec<&str> = suid_map.keys().copied().collect();
                names.sort_unstable();
                on_log(&format!(
                    "connected host AF_QIPCRTR SSC (node={}, port={}, {} sensors: [{}])",
                    svc_node,
                    svc_port,
                    names.len(),
                    names.join(", ")
                ));
                if suid_map.is_empty() {
                    return;
                }

                let mut suid_to_type: HashMap<(u64, u64), &'static str> = HashMap::new();
                for (&dt, &suid) in &suid_map {
                    suid_to_type.insert(suid, dt);
                }

                let mut mag_cal = MagCal::default();
                let mut mag_cal_subscribed = false;
                let mut active_rates: HashMap<&'static str, f32> = HashMap::new();
                let mut last_emit: HashMap<&'static str, Instant> = HashMap::new();
                let mut last_prox: Option<bool> = None;

                let apply_cmd = |cmd: SensorSubCommand,
                                     sock: &QrtrSocket,
                                     txn: &mut u16,
                                     mag_cal_subscribed: &mut bool,
                                     active_rates: &mut HashMap<&'static str, f32>| {
                    match cmd {
                        SensorSubCommand::EnableStreaming { data_type, rate_hz } => {
                            let Some(&suid) = suid_map.get(data_type.as_str()) else {
                                return;
                            };
                            let Some(&dt_static) = suid_to_type.get(&suid) else {
                                return;
                            };
                            let capped_hz = rate_hz.clamp(1.0, 50.0);
                            let mut payload = Vec::with_capacity(8);
                            pb_write_float(&mut payload, 1, capped_hz);
                            if send_sns_req(
                                sock,
                                svc_node,
                                svc_port,
                                txn,
                                suid,
                                SNS_STD_SENSOR_MSGID_CONFIG,
                                &payload,
                            )
                            .is_ok()
                            {
                                active_rates.insert(dt_static, capped_hz);
                                on_log(&format!(
                                    "subscribed host SSC '{}' @ {:.1} Hz (NO_WAKEUP)",
                                    dt_static, capped_hz
                                ));
                            }
                            if dt_static == "mag" && !*mag_cal_subscribed {
                                if let Some(&cal_suid) = suid_map.get("mag_cal") {
                                    if send_sns_req(
                                        sock,
                                        svc_node,
                                        svc_port,
                                        txn,
                                        cal_suid,
                                        SNS_STD_SENSOR_MSGID_ON_CHANGE_CONFIG,
                                        &[],
                                    )
                                    .is_ok()
                                    {
                                        *mag_cal_subscribed = true;
                                    }
                                }
                            }
                        }
                        SensorSubCommand::EnableOnChange { data_type } => {
                            let Some(&suid) = suid_map.get(data_type.as_str()) else {
                                return;
                            };
                            let Some(&dt_static) = suid_to_type.get(&suid) else {
                                return;
                            };
                            if send_sns_req(
                                sock,
                                svc_node,
                                svc_port,
                                txn,
                                suid,
                                SNS_STD_SENSOR_MSGID_ON_CHANGE_CONFIG,
                                &[],
                            )
                            .is_ok()
                            {
                                active_rates.insert(dt_static, 0.0);
                                on_log(&format!(
                                    "subscribed host SSC '{}' (on-change, NO_WAKEUP)",
                                    dt_static
                                ));
                            }
                        }
                        SensorSubCommand::Disable { data_type } => {
                            let Some(&suid) = suid_map.get(data_type.as_str()) else {
                                return;
                            };
                            let Some(&dt_static) = suid_to_type.get(&suid) else {
                                return;
                            };
                            let _ = send_sns_req(
                                sock,
                                svc_node,
                                svc_port,
                                txn,
                                suid,
                                SNS_CLIENT_MSGID_DISABLE,
                                &[],
                            );
                            active_rates.remove(dt_static);
                        }
                    }
                };

                apply_cmd(
                    first_cmd,
                    &sock,
                    &mut txn,
                    &mut mag_cal_subscribed,
                    &mut active_rates,
                );

                let mut buf = [0u8; 8192];
                loop {
                    while let Ok(cmd) = rx.try_recv() {
                        apply_cmd(
                            cmd,
                            &sock,
                            &mut txn,
                            &mut mag_cal_subscribed,
                            &mut active_rates,
                        );
                    }

                    let timeout_ms = if active_rates.is_empty() { 120 } else { 25 };
                    let Ok(Some(n)) = sock.recv_timeout(&mut buf, timeout_ms) else {
                        continue;
                    };
                    let Some(pb_report) = extract_qmi_ind_payload(&buf[..n]) else {
                        continue;
                    };
                    let Some((ev_suid, events)) = parse_client_event_msg(pb_report) else {
                        continue;
                    };
                    let Some(&dt) = suid_to_type.get(&ev_suid) else {
                        continue;
                    };

                    if dt == "mag_cal" {
                        for (msg_id, payload) in events {
                            if msg_id == SNS_CAL_MSGID_EVENT {
                                if let Some(cal) = parse_mag_cal_event(payload) {
                                    mag_cal = cal;
                                }
                            }
                        }
                        continue;
                    }

                    if !active_rates.contains_key(dt) {
                        continue;
                    }
                    let rate_hz = active_rates.get(dt).copied().unwrap_or(0.0);
                    let min_interval = if rate_hz > 0.0 {
                        Duration::from_secs_f32((0.9 / rate_hz).clamp(0.016, 1.0))
                    } else {
                        Duration::from_millis(0)
                    };

                    for (msg_id, payload) in events {
                        if dt == "proximity" {
                            let parsed = match msg_id {
                                SNS_STD_SENSOR_MSGID_EVENT => parse_prox_std_event(payload),
                                SNS_PROXIMITY_MSGID_EVENT => parse_prox_qcom_event(payload),
                                _ => None,
                            };
                            if let Some((near, raw_adc)) = parsed {
                                if last_prox != Some(near) {
                                    last_prox = Some(near);
                                    on_sample(dt, HostSensorSample::Proximity { near, raw_adc });
                                }
                            }
                            continue;
                        }

                        if msg_id != SNS_STD_SENSOR_MSGID_EVENT {
                            continue;
                        }
                        if !min_interval.is_zero() {
                            if let Some(prev) = last_emit.get(dt) {
                                if prev.elapsed() < min_interval {
                                    continue;
                                }
                            }
                        }
                        let Some((mut vals, status)) = parse_std_sensor_event(payload) else {
                            continue;
                        };
                        if dt == "mag" && vals.len() >= 3 {
                            let cal = mag_cal.apply([vals[0], vals[1], vals[2]]);
                            vals[0] = cal[0];
                            vals[1] = cal[1];
                            vals[2] = cal[2];
                        }
                        last_emit.insert(dt, Instant::now());
                        on_sample(
                            dt,
                            HostSensorSample::Std {
                                values: vals,
                                status: if status == 0 { 3 } else { status },
                            },
                        );
                    }
                }
            })
            .map_err(|e| format!("failed to spawn silicavm-sensors thread: {e}"))?;

        Ok(Self { tx })
    }

    pub fn send_command(&self, cmd: SensorSubCommand) {
        let _ = self.tx.send(cmd);
    }
}

fn discover_host_suids(
    sock: &QrtrSocket,
    svc_node: u32,
    svc_port: u32,
    txn: &mut u16,
) -> HashMap<&'static str, (u64, u64)> {
    for &dt in HOST_SENSOR_TYPES {
        let mut req = Vec::new();
        pb_write_len_delim(&mut req, 1, dt.as_bytes());
        pb_write_varint_field(&mut req, 3, 1); // default_only = true
        let _ = send_sns_req(sock, svc_node, svc_port, txn, SUID_LOOKUP, SNS_SUID_MSGID_REQ, &req);
    }

    let mut found: HashMap<&'static str, (u64, u64)> = HashMap::new();
    let mut buf = [0u8; 8192];
    let deadline = Instant::now() + Duration::from_millis(1200);
    while Instant::now() < deadline && found.len() < HOST_SENSOR_TYPES.len() {
        let rem_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 100) as i32;
        let Ok(Some(n)) = sock.recv_timeout(&mut buf, rem_ms) else {
            continue;
        };
        let Some(pb_report) = extract_qmi_ind_payload(&buf[..n]) else {
            continue;
        };
        let Some((_, events)) = parse_client_event_msg(pb_report) else {
            continue;
        };
        for (msg_id, payload) in events {
            if msg_id != SNS_SUID_MSGID_EVENT {
                continue;
            }
            if let Some((dt_str, suids)) = parse_suid_event(payload) {
                if let Some(&first) = suids.first() {
                    if let Some(&known) = HOST_SENSOR_TYPES.iter().find(|&&s| s == dt_str) {
                        found.entry(known).or_insert(first);
                    }
                }
            }
        }
    }
    found
}

fn send_sns_req(
    sock: &QrtrSocket,
    svc_node: u32,
    svc_port: u32,
    txn: &mut u16,
    suid: (u64, u64),
    msg_id: u32,
    payload: &[u8],
) -> io::Result<()> {
    let mut suid_pb = Vec::with_capacity(18);
    pb_write_fixed64(&mut suid_pb, 1, suid.0);
    pb_write_fixed64(&mut suid_pb, 2, suid.1);

    let mut susp = Vec::with_capacity(8);
    pb_write_varint_field(&mut susp, 1, 0); // SNS_STD_CLIENT_PROCESSOR_APSS
    pb_write_varint_field(&mut susp, 2, SNS_DELIVERY_NO_WAKEUP);

    let mut std_req = Vec::with_capacity(payload.len() + 8);
    if !payload.is_empty() {
        pb_write_len_delim(&mut std_req, 2, payload);
    }

    let mut cli_req = Vec::with_capacity(suid_pb.len() + susp.len() + std_req.len() + 16);
    pb_write_len_delim(&mut cli_req, 1, &suid_pb);
    pb_write_fixed32(&mut cli_req, 2, msg_id);
    pb_write_len_delim(&mut cli_req, 3, &susp);
    pb_write_len_delim(&mut cli_req, 4, &std_req);

    // QMI header (7 bytes) + TLV 0x01 (u16 len + pb) + TLV 0x10 (use_jumbo_report = 1)
    let tlv1_len = (2 + cli_req.len()) as u16;
    let total_tlv_len = 3 + tlv1_len + 4;
    let mut qmi = Vec::with_capacity(7 + total_tlv_len as usize);
    qmi.push(QMI_CTL_REQ);
    qmi.extend_from_slice(&txn.to_le_bytes());
    qmi.extend_from_slice(&QMI_SNS_CLIENT_REQ_V01.to_le_bytes());
    qmi.extend_from_slice(&total_tlv_len.to_le_bytes());
    qmi.push(0x01);
    qmi.extend_from_slice(&tlv1_len.to_le_bytes());
    qmi.extend_from_slice(&(cli_req.len() as u16).to_le_bytes());
    qmi.extend_from_slice(&cli_req);
    qmi.push(0x10);
    qmi.extend_from_slice(&1u16.to_le_bytes());
    qmi.push(1u8); // use_jumbo_report = true

    *txn = txn.wrapping_add(1).max(1);
    sock.send(svc_node, svc_port, &qmi)
}

fn extract_qmi_ind_payload(pkt: &[u8]) -> Option<&[u8]> {
    if pkt.len() < 7 || pkt[0] != QMI_CTL_IND {
        return None;
    }
    let msg_id = u16::from_le_bytes([pkt[3], pkt[4]]);
    let msg_len = u16::from_le_bytes([pkt[5], pkt[6]]) as usize;
    if msg_id != QMI_SNS_CLIENT_REPORT_IND_V01 && msg_id != 0x0022 {
        return None;
    }
    let tlvs = &pkt[7..(7 + msg_len).min(pkt.len())];
    let mut pos = 0usize;
    while pos + 3 <= tlvs.len() {
        let t = tlvs[pos];
        let l = u16::from_le_bytes([tlvs[pos + 1], tlvs[pos + 2]]) as usize;
        pos += 3;
        if pos + l > tlvs.len() {
            break;
        }
        if t == 0x02 && l >= 2 {
            let pb_len = u16::from_le_bytes([tlvs[pos], tlvs[pos + 1]]) as usize;
            return Some(&tlvs[pos + 2..(pos + 2 + pb_len).min(pos + l)]);
        }
        pos += l;
    }
    None
}

fn parse_client_event_msg(data: &[u8]) -> Option<((u64, u64), Vec<(u32, &[u8])>)> {
    let mut pos = 0usize;
    let mut suid = None;
    let mut events = Vec::new();
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                if pos + l > data.len() {
                    break;
                }
                suid = parse_suid(&data[pos..pos + l]);
                pos += l;
            }
            (2, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                if pos + l > data.len() {
                    break;
                }
                if let Some(ev) = parse_single_event(&data[pos..pos + l]) {
                    events.push(ev);
                }
                pos += l;
            }
            _ => skip_field(data, &mut pos, wtype)?,
        }
    }
    Some((suid?, events))
}

fn parse_single_event(data: &[u8]) -> Option<(u32, &[u8])> {
    let mut pos = 0usize;
    let mut msg_id = 0u32;
    let mut payload: &[u8] = &[];
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 5) if pos + 4 <= data.len() => {
                msg_id = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
            }
            (1, 0) => msg_id = pb_read_varint(data, &mut pos)? as u32,
            (3, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                if pos + l <= data.len() {
                    payload = &data[pos..pos + l];
                }
                pos = pos.saturating_add(l);
            }
            _ => skip_field(data, &mut pos, wtype)?,
        }
    }
    Some((msg_id, payload))
}

fn parse_suid(data: &[u8]) -> Option<(u64, u64)> {
    let mut pos = 0usize;
    let mut lo = 0u64;
    let mut hi = 0u64;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 1) if pos + 8 <= data.len() => {
                lo = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
            }
            (2, 1) if pos + 8 <= data.len() => {
                hi = u64::from_le_bytes(data[pos..pos + 8].try_into().unwrap());
                pos += 8;
            }
            _ => skip_field(data, &mut pos, wtype)?,
        }
    }
    Some((lo, hi))
}

fn parse_suid_event(data: &[u8]) -> Option<(String, Vec<(u64, u64)>)> {
    let mut pos = 0usize;
    let mut dtype = String::new();
    let mut suids = Vec::new();
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                if pos + l <= data.len() {
                    dtype = String::from_utf8_lossy(&data[pos..pos + l]).into_owned();
                }
                pos = pos.saturating_add(l);
            }
            (2, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                if pos + l <= data.len() {
                    if let Some(s) = parse_suid(&data[pos..pos + l]) {
                        suids.push(s);
                    }
                }
                pos = pos.saturating_add(l);
            }
            _ => skip_field(data, &mut pos, wtype)?,
        }
    }
    if dtype.is_empty() {
        None
    } else {
        Some((dtype, suids))
    }
}

fn parse_std_sensor_event(data: &[u8]) -> Option<(Vec<f32>, u32)> {
    let mut pos = 0usize;
    let mut vals = Vec::new();
    let mut status = 3u32;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 5) if pos + 4 <= data.len() => {
                vals.push(f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
                pos += 4;
            }
            (1, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                let end = (pos + l).min(data.len());
                while pos + 4 <= end {
                    vals.push(f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
                    pos += 4;
                }
                pos = end;
            }
            (2, 0) => status = pb_read_varint(data, &mut pos)? as u32,
            _ => skip_field(data, &mut pos, wtype)?,
        }
    }
    if vals.is_empty() || !vals.iter().all(|v| v.is_finite()) {
        None
    } else {
        Some((vals, status))
    }
}

fn parse_prox_std_event(data: &[u8]) -> Option<(bool, u32)> {
    let (vals, _) = parse_std_sensor_event(data)?;
    let code = vals.first()?.round() as i32;
    let raw = vals.get(2).copied().unwrap_or(0.0).max(0.0).round() as u32;
    // Samsung TMD4914 Proximity: 1 = NEAR, 2|3|4 = FAR, 5 = calibration heartbeat (ignore)
    match code {
        1 => Some((true, raw)),
        2 | 3 | 4 => Some((false, raw)),
        _ => None,
    }
}

fn parse_prox_qcom_event(data: &[u8]) -> Option<(bool, u32)> {
    let mut pos = 0usize;
    let mut ptype = None;
    let mut raw = 0u32;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 0) => ptype = Some(pb_read_varint(data, &mut pos)?),
            (2, 0) => raw = pb_read_varint(data, &mut pos)? as u32,
            _ => skip_field(data, &mut pos, wtype)?,
        }
    }
    ptype.map(|t| (t == 1, raw))
}

fn parse_mag_cal_event(data: &[u8]) -> Option<MagCal> {
    let mut pos = 0usize;
    let mut bias = Vec::new();
    let mut scale = Vec::new();
    let mut matrix = Vec::new();
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        let target = match fnum {
            1 => Some(&mut bias),
            2 => Some(&mut scale),
            3 => Some(&mut matrix),
            _ => None,
        };
        if let Some(vec) = target {
            match wtype {
                5 if pos + 4 <= data.len() => {
                    vec.push(f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
                    pos += 4;
                }
                2 => {
                    let l = pb_read_varint(data, &mut pos)? as usize;
                    let end = (pos + l).min(data.len());
                    while pos + 4 <= end {
                        vec.push(f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()));
                        pos += 4;
                    }
                    pos = end;
                }
                _ => skip_field(data, &mut pos, wtype)?,
            }
        } else {
            skip_field(data, &mut pos, wtype)?;
        }
    }
    if bias.len() < 3 || !bias[..3].iter().all(|v| v.is_finite()) {
        return None;
    }
    let sc = if scale.len() >= 3
        && scale[..3]
            .iter()
            .all(|v| v.is_finite() && *v > 0.01 && *v < 100.0)
    {
        [scale[0], scale[1], scale[2]]
    } else {
        [1.0; 3]
    };
    let mat = if matrix.len() == 9 && matrix.iter().all(|v| v.is_finite()) {
        let mut arr = [0.0f32; 9];
        arr.copy_from_slice(&matrix);
        if arr[0].abs() + arr[4].abs() + arr[8].abs() > 0.1 {
            Some(arr)
        } else {
            None
        }
    } else {
        None
    };
    Some(MagCal {
        bias: [bias[0], bias[1], bias[2]],
        scale: sc,
        matrix: mat,
        valid: true,
    })
}

fn pb_read_varint(data: &[u8], pos: &mut usize) -> Option<u64> {
    let mut res = 0u64;
    let mut shift = 0u32;
    while *pos < data.len() && shift < 64 {
        let b = data[*pos];
        *pos += 1;
        res |= u64::from(b & 0x7f) << shift;
        if (b & 0x80) == 0 {
            return Some(res);
        }
        shift += 7;
    }
    None
}

fn skip_field(data: &[u8], pos: &mut usize, wtype: u32) -> Option<()> {
    match wtype {
        0 => {
            pb_read_varint(data, pos)?;
        }
        1 => *pos = pos.checked_add(8)?,
        2 => {
            let l = pb_read_varint(data, pos)? as usize;
            *pos = pos.checked_add(l)?;
        }
        5 => *pos = pos.checked_add(4)?,
        _ => return None,
    }
    Some(())
}

fn pb_write_varint(out: &mut Vec<u8>, mut val: u64) {
    loop {
        let mut b = (val & 0x7f) as u8;
        val >>= 7;
        if val != 0 {
            b |= 0x80;
        }
        out.push(b);
        if val == 0 {
            break;
        }
    }
}

fn pb_write_len_delim(out: &mut Vec<u8>, field_num: u32, bytes: &[u8]) {
    pb_write_varint(out, u64::from((field_num << 3) | 2));
    pb_write_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn pb_write_varint_field(out: &mut Vec<u8>, field_num: u32, val: u64) {
    pb_write_varint(out, u64::from(field_num << 3));
    pb_write_varint(out, val);
}

fn pb_write_fixed64(out: &mut Vec<u8>, field_num: u32, val: u64) {
    pb_write_varint(out, u64::from((field_num << 3) | 1));
    out.extend_from_slice(&val.to_le_bytes());
}

fn pb_write_fixed32(out: &mut Vec<u8>, field_num: u32, val: u32) {
    pb_write_varint(out, u64::from((field_num << 3) | 5));
    out.extend_from_slice(&val.to_le_bytes());
}

fn pb_write_float(out: &mut Vec<u8>, field_num: u32, val: f32) {
    pb_write_varint(out, u64::from((field_num << 3) | 5));
    out.extend_from_slice(&val.to_le_bytes());
}
