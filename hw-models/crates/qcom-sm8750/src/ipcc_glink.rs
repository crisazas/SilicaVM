// SPDX-License-Identifier: GPL-3.0-only

//! Clean-room Qualcomm SM8750 IPCC v1 doorbell controller (`qcom,ipcc@406000`),
//! GLINK-SMEM (`IPCRTR`) transport, QRTR v1 router, and Qualcomm Sensor Hub
//! (`SNS_CLIENT_SVC`, QMI service `400` / `0x190`) model.
//!
//! Enables stock `qcom_ipcc.ko` + `glink_probe.ko` + `qcom_glink_smem.ko` +
//! `qrtr_smd.ko` + `vendor.sensors-hal-multihal` (`sensors.qsh.so`) to bind
//! natively with zero `virtio` devices and zero ROM modifications so Android's
//! `SensorService` and `system_server` complete full boot cleanly.

use std::collections::{HashMap, VecDeque};
use std::time::{Duration, Instant};

use core_bus::{AccessWidth, MmioDevice, MmioRange};

/// Live host battery/charger telemetry sampled from Linux `/sys/class/power_supply/*`
/// and cached for ~1.5 s so rapid consecutive `qti_battery_charger` property queries
/// avoid repeated sysfs open/read overhead.
#[derive(Debug, Clone)]
struct HostBatteryCache {
    last_refresh: Option<Instant>,
    status: u32,         // POWER_SUPPLY_STATUS_* (1=Charging, 2=Discharging, 3=Not charging, 4=Full)
    health: u32,         // POWER_SUPPLY_HEALTH_* (1=Good, 2=Overheat, 3=Dead, 4=Overvoltage, 6=Cold)
    present: u32,        // 1
    capacity_100: u32,   // 0..=10000 (100 = 1.00%)
    voltage_uv: u32,     // uV
    current_ua: i32,     // uA
    temp_centi_c: u32,   // hundredths of degC (`qti_battery_charger` divides by 10 -> tenths of degC)
    charge_counter: u32, // uAh
    charge_full: u32,    // uAh
    usb_online: u32,     // 0 or 1
    usb_adap_type: u32,  // 0=none, 1=SDP, 4=DCP
    wls_online: u32,     // 0 or 1
    host_available: bool,
}

impl Default for HostBatteryCache {
    fn default() -> Self {
        Self {
            last_refresh: None,
            status: 4,
            health: 1,
            present: 1,
            capacity_100: 10_000,
            voltage_uv: 4_200_000,
            current_ua: 0,
            temp_centi_c: 2800,
            charge_counter: 5_000_000,
            charge_full: 5_000_000,
            usb_online: 1,
            usb_adap_type: 4,
            wls_online: 0,
            host_available: false,
        }
    }
}

impl HostBatteryCache {
    fn read_str(path: &str) -> Option<String> {
        std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
    }

    fn read_i64(path: &str) -> Option<i64> {
        Self::read_str(path)?.parse::<i64>().ok()
    }

    fn refresh_if_stale(&mut self) {
        if let Some(t) = self.last_refresh {
            if t.elapsed() < Duration::from_millis(1500) {
                return;
            }
        }
        self.last_refresh = Some(Instant::now());

        let Some(cap) = Self::read_i64("/sys/class/power_supply/battery/capacity") else {
            // Build host or container without battery sysfs: keep safe synthetic defaults.
            return;
        };
        self.host_available = true;
        self.capacity_100 = (cap.clamp(0, 100) as u32) * 100;

        let usb_on = Self::read_i64("/sys/class/power_supply/usb/online").unwrap_or(0) > 0;
        let ac_on = Self::read_i64("/sys/class/power_supply/ac/online").unwrap_or(0) > 0;
        let wls_on = Self::read_i64("/sys/class/power_supply/wireless/online").unwrap_or(0) > 0;
        self.usb_online = if usb_on || ac_on { 1 } else { 0 };
        self.usb_adap_type = if ac_on {
            4 // DCP
        } else if usb_on {
            1 // SDP
        } else {
            0
        };
        self.wls_online = if wls_on { 1 } else { 0 };

        if let Some(st) = Self::read_str("/sys/class/power_supply/battery/status") {
            self.status = match st.as_str() {
                "Charging" => 1,
                "Discharging" => 2,
                "Not charging" => 3,
                "Full" => 4,
                _ => {
                    if self.usb_online != 0 || self.wls_online != 0 {
                        1
                    } else {
                        2
                    }
                }
            };
        }

        if let Some(hl) = Self::read_str("/sys/class/power_supply/battery/health") {
            self.health = match hl.as_str() {
                "Good" => 1,
                "Overheat" => 2,
                "Dead" => 3,
                "Over voltage" => 4,
                "Cold" => 6,
                _ => 1,
            };
        }

        self.present = Self::read_i64("/sys/class/power_supply/battery/present")
            .map(|v| if v != 0 { 1 } else { 0 })
            .unwrap_or(1);

        if let Some(v) = Self::read_i64("/sys/class/power_supply/battery/voltage_now") {
            let v_pos = v.max(0) as u32;
            self.voltage_uv = if v_pos > 0 && v_pos < 20_000 {
                v_pos * 1000
            } else if v_pos > 0 {
                v_pos
            } else {
                4_200_000
            };
        }

        if let Some(ua) = Self::read_i64("/sys/class/power_supply/battery/batt_current_ua_now") {
            self.current_ua = ua.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        } else if let Some(c) = Self::read_i64("/sys/class/power_supply/battery/current_now") {
            // Samsung `sec-battery` reports mA in `current_now`; convert to uA if magnitude < 20000.
            let ua = if c.abs() < 20_000 { c * 1000 } else { c };
            self.current_ua = ua.clamp(i32::MIN as i64, i32::MAX as i64) as i32;
        }

        if let Some(t) = Self::read_i64("/sys/class/power_supply/battery/temp") {
            // Linux power_supply `temp` is tenths of degC (e.g., 414 = 41.4C);
            // `qti_battery_charger` divides BC_BATTERY_STATUS_GET prop 12 by 10.
            self.temp_centi_c = (t.clamp(-200, 900) * 10) as u32;
        }

        if let Some(full) = Self::read_i64("/sys/class/power_supply/battery/charge_full") {
            if full > 0 {
                self.charge_full = if full <= 100_000 {
                    (full as u32) * 1000
                } else {
                    full as u32
                };
            }
        }
        if let Some(cnt) = Self::read_i64("/sys/class/power_supply/battery/charge_counter") {
            if cnt >= 0 {
                self.charge_counter = if cnt <= 100_000 {
                    (cnt as u32) * 1000
                } else {
                    cnt as u32
                };
            }
        } else {
            self.charge_counter =
                ((u64::from(self.charge_full) * u64::from(self.capacity_100)) / 10_000) as u32;
        }
    }
}

pub const SM8750_IPCC_BASE: u64 = 0x0040_6000;
pub const SM8750_IPCC_SIZE: u64 = 0x0000_1000;

/// IPCC client ID for LPASS/ADSP on SM8750 (`mboxes = <&ipcc 3 0>`).
pub const IPCC_CLIENT_LPASS: u16 = 3;
pub const IPCC_SIGNAL_GLINK: u16 = 0;

// Qualcomm IPCC v1 register offsets (`drivers/mailbox/qcom-ipcc.c`)
const IPCC_REG_SEND_ID: u64 = 0x000c;
const IPCC_REG_RECV_ID: u64 = 0x0010;
const IPCC_REG_RECV_SIGNAL_ENABLE: u64 = 0x0014;
const IPCC_REG_RECV_SIGNAL_DISABLE: u64 = 0x0018;
const IPCC_REG_RECV_SIGNAL_CLEAR: u64 = 0x001c;
const IPCC_REG_CLIENT_CLEAR: u64 = 0x0038;
const IPCC_NO_PENDING_IRQ: u32 = 0xffff_ffff;

// Qualcomm GLINK native commands (`drivers/rpmsg/qcom_glink_native.c`)
const GLINK_CMD_VERSION: u16 = 0;
const GLINK_CMD_VERSION_ACK: u16 = 1;
const GLINK_CMD_OPEN: u16 = 2;
const GLINK_CMD_CLOSE: u16 = 3;
const GLINK_CMD_OPEN_ACK: u16 = 4;
const GLINK_CMD_INTENT: u16 = 5;
const GLINK_CMD_RX_DONE: u16 = 6;
const GLINK_CMD_RX_INTENT_REQ: u16 = 7;
const GLINK_CMD_RX_INTENT_REQ_ACK: u16 = 8;
const GLINK_CMD_TX_DATA: u16 = 9;
const GLINK_CMD_CLOSE_ACK: u16 = 11;
const GLINK_CMD_TX_DATA_CONT: u16 = 12;
const GLINK_CMD_READ_NOTIF: u16 = 13;
const GLINK_CMD_RX_DONE_W_REUSE: u16 = 14;

// QRTR v1 constants (`net/qrtr/qrtr.c`)
const QRTR_PROTO_VER_1: u32 = 1;
const QRTR_TYPE_DATA: u32 = 1;
const QRTR_TYPE_HELLO: u32 = 2;
const QRTR_TYPE_NEW_SERVER: u32 = 4;
const QRTR_TYPE_RESUME_TX: u32 = 7;
const QRTR_PORT_CTRL: u32 = 0xffff_fffe;
const QRTR_NODE_ADSP: u32 = 2;
const QRTR_PORT_SNS_CLIENT: u32 = 10;
const QRTR_PORT_SERVREG_LOC: u32 = 11;
const QRTR_PORT_SERVREG_NOTIF: u32 = 12;

// Qualcomm QMI Service IDs
const QMI_SVC_SERVREG_LOC: u32 = 0x40; // 64: PDR Service Registry Locator (`pdr_interface.ko`)
const QMI_SVC_SERVREG_NOTIF: u32 = 0x42; // 66: PDR Service Registry Notifier (`pdr_interface.ko`)
const QMI_SVC_SNS_CLIENT: u32 = 400; // 0x190: Qualcomm Sensor Hub (`sensors.qsh.so`)
const QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ: u16 = 0x0021;
const QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ: u16 = 0x0020;
const QMI_SERVREG_NOTIF_STATE_UPDATED_IND: u16 = 0x0022;
const QMI_SERVREG_NOTIF_SET_ACK_REQ: u16 = 0x0023;
const SERVREG_SERVICE_STATE_UP: u32 = 0x1fff_ffff;
const QMI_SNS_CLIENT_REQ_V01: u16 = 0x0020;
const QMI_SNS_CLIENT_REPORT_IND_V01: u16 = 0x0021;

const QMI_CTL_REQ: u8 = 0x00;
const QMI_CTL_RESP: u8 = 0x02;
const QMI_CTL_IND: u8 = 0x04;

// SNS SUID & std message IDs
const SNS_CLIENT_MSGID_DISABLE: u32 = 10;
const SNS_SUID_MSGID_REQ: u32 = 512;
const SNS_RESAMPLER_MSGID_CONFIG: u32 = 512;
const SNS_STD_SENSOR_MSGID_CONFIG: u32 = 513;
const SNS_STD_SENSOR_MSGID_ON_CHANGE_CONFIG: u32 = 514;
const SNS_SUID_MSGID_EVENT: u32 = 768;
const SNS_DEVICE_ORIENT_MSGID_EVENT: u32 = 776; // 0x308 verified in libsnsapi.so
const SNS_PROXIMITY_MSGID_EVENT: u32 = 769;
const SNS_CAL_MSGID_EVENT: u32 = 1022;
const SNS_STD_SENSOR_MSGID_EVENT: u32 = 1025;
const SNS_STD_MSGID_ATTR_REQ: u32 = 1;
const SNS_STD_MSGID_ATTR_EVENT: u32 = 128;

const SUID_RESAMPLER: (u64, u64) = (0x0100_0000_0000_000b, 0x511c_a000_0000_000b);

/// Dynamic guest sensor subscription command forwarded to `HostSensorBridge`.
#[derive(Debug, Clone)]
pub enum SensorSubCommand {
    EnableStreaming { data_type: String, rate_hz: f32 },
    EnableOnChange { data_type: String },
    Disable { data_type: String },
}

/// Parsed Qualcomm AudioReach media format for a GPR port/stream.
#[derive(Debug, Clone, Copy)]
pub struct GprMediaFmt {
    pub sample_rate: u32,
    pub channels: u16,
    pub bit_width: u16,
    pub bits_per_sample: u16,
    pub q_factor: u16,
    pub alignment: u16,
    pub is_compressed: bool,
}

impl Default for GprMediaFmt {
    fn default() -> Self {
        Self {
            sample_rate: 48_000,
            channels: 2,
            bit_width: 16,
            bits_per_sample: 16,
            q_factor: 15,
            alignment: 1,
            is_compressed: false,
        }
    }
}

/// AudioReach GPR v0 data-plane buffer request extracted from `adsp_apps`.
#[derive(Debug, Clone)]
pub enum GprAudioEvent {
    WriteBuffer {
        src_domain: u8,
        dst_domain: u8,
        src_port: u32,
        dst_port: u32,
        token: u32,
        data_addr_lsw: u32,
        data_addr_msw: u32,
        data_handle: u32,
        guest_pa: u64,
        data_size: u32,
        md_addr_lsw: u32,
        md_addr_msw: u32,
        md_handle: u32,
        sample_rate: u32,
        channels: u16,
        bits: u16,
        bits_per_sample: u16,
        q_factor: u16,
        alignment: u16,
        is_compressed: bool,
        gain_q28: u32,
        muted: bool,
    },
    SetCfgOutOfBand {
        src_domain: u8,
        dst_domain: u8,
        src_port: u32,
        dst_port: u32,
        token: u32,
        opcode: u32,
        guest_pa: u64,
        payload_size: u32,
    },
    ReadBuffer {
        src_domain: u8,
        dst_domain: u8,
        src_port: u32,
        dst_port: u32,
        token: u32,
        data_addr_lsw: u32,
        data_addr_msw: u32,
        data_handle: u32,
        guest_pa: u64,
        data_size: u32,
        md_addr_lsw: u32,
        md_addr_msw: u32,
        md_handle: u32,
        sample_rate: u32,
        channels: u16,
        bits: u16,
    },
}

#[derive(Debug, Clone)]
struct GuestSensorSub {
    src_node: u32,
    src_port: u32,
    client_id: u64,
    guest_suid: (u64, u64),
    data_type: &'static str,
    rate_hz: f32,
}

// SNS attribute IDs (`sns_std_sensor_attr_id`, exact SM8750 `libsnsapi.so` enum values)
const ATTR_NAME: i32 = 0;
const ATTR_VENDOR: i32 = 1;
const ATTR_TYPE: i32 = 2;
const ATTR_AVAILABLE: i32 = 3;
const ATTR_VERSION: i32 = 4;
const ATTR_API: i32 = 5;
const ATTR_RATES: i32 = 6;
const ATTR_RESOLUTIONS: i32 = 7;
const ATTR_FIFO_SIZE: i32 = 8;
const ATTR_ACTIVE_CURRENT: i32 = 9;
const ATTR_SLEEP_CURRENT: i32 = 10;
const ATTR_RANGES: i32 = 11;
const ATTR_OP_MODES: i32 = 12;
const ATTR_DRI: i32 = 13;
const ATTR_STREAM_SYNC: i32 = 14;
const ATTR_EVENT_SIZE: i32 = 15;
const ATTR_STREAM_TYPE: i32 = 16;
const ATTR_DYNAMIC: i32 = 17;
const ATTR_RIGID_BODY: i32 = 19;
const ATTR_PHYSICAL_SENSOR: i32 = 21;
const ATTR_SELECTED_RESOLUTION: i32 = 23;
const ATTR_SELECTED_RANGE: i32 = 24;

#[derive(Debug, Clone)]
struct VirtualSensorSpec {
    data_type: &'static str,
    suid_low: u64,
    suid_high: u64,
    name: &'static str,
    vendor: &'static str,
    proto_api: &'static str,
    stream_type: i64, // 0 = STREAMING, 1 = ON_CHANGE
    min_range: f32,
    max_range: f32,
    resolution: f32,
    rate_hz: f32,
    physical: bool,
}

const VIRTUAL_SENSORS: &[VirtualSensorSpec] = &[
    VirtualSensorSpec {
        data_type: "accel",
        suid_low: 0x0100_0000_0000_0001,
        suid_high: 0x511c_a000_0000_0001,
        name: "LSM6DSO Accelerometer",
        vendor: "STMicroelectronics",
        proto_api: "sns_accel.proto",
        stream_type: 0,
        min_range: -78.4532,
        max_range: 78.4532,
        resolution: 0.0023956,
        rate_hz: 100.0,
        physical: true,
    },
    VirtualSensorSpec {
        data_type: "gyro",
        suid_low: 0x0100_0000_0000_0002,
        suid_high: 0x511c_a000_0000_0002,
        name: "LSM6DSO Gyroscope",
        vendor: "STMicroelectronics",
        proto_api: "sns_gyro.proto",
        stream_type: 0,
        min_range: -34.9066,
        max_range: 34.9066,
        resolution: 0.0010653,
        rate_hz: 100.0,
        physical: true,
    },
    VirtualSensorSpec {
        data_type: "mag",
        suid_low: 0x0100_0000_0000_0003,
        suid_high: 0x511c_a000_0000_0003,
        name: "AK09918C Magnetometer",
        vendor: "AKM",
        proto_api: "sns_mag.proto",
        stream_type: 0,
        min_range: -4912.0,
        max_range: 4912.0,
        resolution: 0.15,
        rate_hz: 50.0,
        physical: true,
    },
    VirtualSensorSpec {
        data_type: "ambient_light",
        suid_low: 0x0100_0000_0000_0004,
        suid_high: 0x511c_a000_0000_0004,
        name: "TCS3720 Ambient Light",
        vendor: "ams",
        proto_api: "sns_ambient_light.proto",
        stream_type: 1,
        min_range: 0.0,
        max_range: 65535.0,
        resolution: 1.0,
        rate_hz: 10.0,
        physical: true,
    },
    VirtualSensorSpec {
        data_type: "proximity",
        suid_low: 0x0100_0000_0000_0005,
        suid_high: 0x511c_a000_0000_0005,
        name: "TCS3720 Proximity",
        vendor: "ams",
        proto_api: "sns_proximity.proto",
        stream_type: 1,
        min_range: 0.0,
        max_range: 5.0,
        resolution: 5.0,
        rate_hz: 10.0,
        physical: true,
    },
    VirtualSensorSpec {
        data_type: "gravity",
        suid_low: 0x0100_0000_0000_0006,
        suid_high: 0x511c_a000_0000_0006,
        name: "Gravity",
        vendor: "Qualcomm",
        proto_api: "sns_gravity.proto",
        stream_type: 0,
        min_range: -19.6133,
        max_range: 19.6133,
        resolution: 0.001,
        rate_hz: 50.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "rotv",
        suid_low: 0x0100_0000_0000_0007,
        suid_high: 0x511c_a000_0000_0007,
        name: "Rotation Vector",
        vendor: "Qualcomm",
        proto_api: "sns_rotv.proto",
        stream_type: 0,
        min_range: -1.0,
        max_range: 1.0,
        resolution: 0.0001,
        rate_hz: 50.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "game_rv",
        suid_low: 0x0100_0000_0000_0008,
        suid_high: 0x511c_a000_0000_0008,
        name: "Game Rotation Vector",
        vendor: "Qualcomm",
        proto_api: "sns_game_rv.proto",
        stream_type: 0,
        min_range: -1.0,
        max_range: 1.0,
        resolution: 0.0001,
        rate_hz: 50.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "linear_acceleration",
        suid_low: 0x0100_0000_0000_0009,
        suid_high: 0x511c_a000_0000_0009,
        name: "Linear Acceleration",
        vendor: "Qualcomm",
        proto_api: "sns_std_sensor.proto",
        stream_type: 0,
        min_range: -78.4532,
        max_range: 78.4532,
        resolution: 0.0023956,
        rate_hz: 50.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "device_orient",
        suid_low: 0x0100_0000_0000_000a,
        suid_high: 0x511c_a000_0000_000a,
        name: "Device Orientation",
        vendor: "Qualcomm",
        proto_api: "sns_device_orient.proto",
        stream_type: 1,
        min_range: 0.0,
        max_range: 3.0,
        resolution: 1.0,
        rate_hz: 10.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "resampler",
        suid_low: 0x0100_0000_0000_000b,
        suid_high: 0x511c_a000_0000_000b,
        name: "Resampler",
        vendor: "Qualcomm",
        proto_api: "sns_resampler.proto",
        stream_type: 0,
        min_range: 0.0,
        max_range: 1.0,
        resolution: 1.0,
        rate_hz: 50.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "registry",
        suid_low: 0x0100_0000_0000_000c,
        suid_high: 0x511c_a000_0000_000c,
        name: "Registry",
        vendor: "Qualcomm",
        proto_api: "sns_registry.proto",
        stream_type: 1,
        min_range: 0.0,
        max_range: 1.0,
        resolution: 1.0,
        rate_hz: 1.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "pressure",
        suid_low: 0x0100_0000_0000_000d,
        suid_high: 0x511c_a000_0000_000d,
        name: "LPS22DF Barometer",
        vendor: "STMicroelectronics",
        proto_api: "sns_pressure.proto",
        stream_type: 0,
        min_range: 260.0,
        max_range: 1260.0,
        resolution: 0.00024,
        rate_hz: 25.0,
        physical: true,
    },
    VirtualSensorSpec {
        data_type: "accel_cal",
        suid_low: 0x0100_0000_0000_000e,
        suid_high: 0x511c_a000_0000_000e,
        name: "Accel Calibration",
        vendor: "Qualcomm",
        proto_api: "sns_cal.proto",
        stream_type: 1,
        min_range: -1.0,
        max_range: 1.0,
        resolution: 0.0001,
        rate_hz: 1.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "gyro_cal",
        suid_low: 0x0100_0000_0000_000f,
        suid_high: 0x511c_a000_0000_000f,
        name: "Gyro Calibration",
        vendor: "Qualcomm",
        proto_api: "sns_cal.proto",
        stream_type: 1,
        min_range: -1.0,
        max_range: 1.0,
        resolution: 0.0001,
        rate_hz: 1.0,
        physical: false,
    },
    VirtualSensorSpec {
        data_type: "mag_cal",
        suid_low: 0x0100_0000_0000_0010,
        suid_high: 0x511c_a000_0000_0010,
        name: "Mag Calibration",
        vendor: "Qualcomm",
        proto_api: "sns_cal.proto",
        stream_type: 1,
        min_range: -1.0,
        max_range: 1.0,
        resolution: 0.0001,
        rate_hz: 1.0,
        physical: false,
    },
];

/// Qualcomm SM8750 IPCC v1 MMIO doorbell controller (`qcom,ipcc@406000`).
pub struct Sm8750Ipcc {
    base: u64,
    size: u64,
    enabled_signals: HashMap<u32, bool>,
    pending_recv: VecDeque<u32>,
    last_sent: Option<u32>,
}

impl Sm8750Ipcc {
    pub fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            enabled_signals: HashMap::new(),
            pending_recv: VecDeque::new(),
            last_sent: None,
        }
    }

    pub fn encode_id(client: u16, signal: u16) -> u32 {
        (u32::from(client) << 16) | u32::from(signal)
    }

    /// Queue an incoming doorbell `(client, signal)` from remote subsystem -> guest.
    pub fn queue_recv(&mut self, client: u16, signal: u16) {
        let id = Self::encode_id(client, signal);
        if !self.pending_recv.contains(&id) {
            self.pending_recv.push_back(id);
        }
    }

    pub fn is_enabled(&self, id: u32) -> bool {
        self.enabled_signals.get(&id).copied().unwrap_or(false)
    }

    pub fn has_pending_irq(&self) -> bool {
        self.pending_recv.iter().any(|id| self.is_enabled(*id))
    }

    /// Take the most recent doorbell written by the guest to `IPCC_REG_SEND_ID`.
    pub fn take_sent_doorbell(&mut self) -> Option<(u16, u16)> {
        self.last_sent
            .take()
            .map(|v| ((v >> 16) as u16, (v & 0xffff) as u16))
    }
}

impl MmioDevice for Sm8750Ipcc {
    fn debug_label(&self) -> &'static str {
        "qcom-sm8750-ipcc"
    }

    fn mmio_range(&self) -> MmioRange {
        MmioRange {
            base: self.base,
            size: self.size,
        }
    }

    fn read(&mut self, offset: u64, _width: AccessWidth) -> u64 {
        match offset & !3 {
            IPCC_REG_RECV_ID => {
                if let Some(pos) = self.pending_recv.iter().position(|id| self.is_enabled(*id)) {
                    let id = self.pending_recv.remove(pos).unwrap();
                    u64::from(id)
                } else {
                    u64::from(IPCC_NO_PENDING_IRQ)
                }
            }
            _ => 0,
        }
    }

    fn write(&mut self, offset: u64, _width: AccessWidth, value: u64) {
        let v = value as u32;
        match offset & !3 {
            IPCC_REG_SEND_ID => {
                self.last_sent = Some(v);
            }
            IPCC_REG_RECV_SIGNAL_ENABLE => {
                self.enabled_signals.insert(v, true);
            }
            IPCC_REG_RECV_SIGNAL_DISABLE => {
                self.enabled_signals.insert(v, false);
            }
            IPCC_REG_RECV_SIGNAL_CLEAR | IPCC_REG_CLIENT_CLEAR => {
                self.pending_recv.retain(|&id| id != v);
            }
            _ => {}
        }
    }
}

/// GLINK-SMEM (`IPCRTR` + `adsp_apps` + `PMIC_RTR_ADSP_APPS`) + QRTR v1 +
/// QMI `SNS_CLIENT_SVC` (`0x190`) + GPR Audio SPF + PMIC Battery Charger engine.
pub struct GlinkQrtrSensorHub {
    remote_cid: u16,
    guest_ipcrtr_cid: Option<u16>,
    remote_ipcrtr_opened: bool,
    remote_ipcrtr_acked: bool,
    remote_gpr_cid: u16,
    guest_gpr_cid: Option<u16>,
    remote_gpr_opened: bool,
    remote_gpr_acked: bool,
    remote_pmic_cid: u16,
    guest_pmic_cid: Option<u16>,
    remote_pmic_opened: bool,
    remote_pmic_acked: bool,
    next_remote_liid: u32,
    guest_intents: VecDeque<(u32, u32)>,      // (liid, size) offered by guest for IPCRTR
    guest_intent_sizes: HashMap<u32, u32>,    // liid -> size for GLINK_CMD_RX_DONE_W_REUSE
    guest_gpr_intents: VecDeque<(u32, u32)>,  // (liid, size) offered by guest for adsp_apps
    guest_gpr_intent_sizes: HashMap<u32, u32>,
    guest_pmic_intents: VecDeque<(u32, u32)>, // (liid, size) offered by guest for PMIC_RTR_ADSP_APPS
    guest_pmic_intent_sizes: HashMap<u32, u32>,
    pending_qrtr_tx: VecDeque<Vec<u8>>, // QRTR packets waiting for guest IPCRTR RX intents
    pending_gpr_tx: VecDeque<Vec<u8>>,  // GPR packets waiting for guest adsp_apps RX intents
    pending_pmic_tx: VecDeque<Vec<u8>>, // PMIC GLINK packets waiting for guest RX intents
    rx_reassembly: HashMap<(u16, u32), Vec<u8>>,
    port_client_ids: HashMap<(u32, u32), u64>,
    next_client_id: u64,
    next_ind_txn: u16,
    next_mem_map_handle: u32,
    mem_map_regions: HashMap<u32, (u64, u32)>,
    port_media_fmt: HashMap<u32, GprMediaFmt>,
    port_to_session: HashMap<u32, u32>,
    last_playback_fmt: Option<GprMediaFmt>,
    device_master_gain_q28: u32,
    device_mc_gain_q28: u32,
    device_muted: bool,
    session_master_gain_q28: HashMap<u32, u32>,
    session_mc_gain_q28: HashMap<u32, u32>,
    session_muted: HashMap<u32, bool>,
    pending_audio_events: Vec<GprAudioEvent>,
    moisture_detection_en: u32,
    host_batt: HostBatteryCache,
    boot_instant: Instant,
    active_subs: HashMap<(u32, u32, u64, u64), GuestSensorSub>,
    pending_sensor_cmds: Vec<SensorSubCommand>,
    qrtr_hello_sent: bool,
    qmi_traces: Vec<String>,
    pub total_qmi_reqs: u64,
    pub total_gpr_reqs: u64,
    pub total_pmic_reqs: u64,
}

impl GlinkQrtrSensorHub {
    pub fn new() -> Self {
        Self {
            // Use high remote CIDs (0x10 / 0x11 / 0x12) so remote CIDs can never collide with
            // guest-allocated local CIDs (1, 2, 3, ...) regardless of channel open order.
            remote_cid: 0x10,
            guest_ipcrtr_cid: None,
            remote_ipcrtr_opened: false,
            remote_ipcrtr_acked: false,
            remote_gpr_cid: 0x11,
            guest_gpr_cid: None,
            remote_gpr_opened: false,
            remote_gpr_acked: false,
            remote_pmic_cid: 0x12,
            guest_pmic_cid: None,
            remote_pmic_opened: false,
            remote_pmic_acked: false,
            next_remote_liid: 1,
            guest_intents: VecDeque::new(),
            guest_intent_sizes: HashMap::new(),
            guest_gpr_intents: VecDeque::new(),
            guest_gpr_intent_sizes: HashMap::new(),
            guest_pmic_intents: VecDeque::new(),
            guest_pmic_intent_sizes: HashMap::new(),
            pending_qrtr_tx: VecDeque::new(),
            pending_gpr_tx: VecDeque::new(),
            pending_pmic_tx: VecDeque::new(),
            rx_reassembly: HashMap::new(),
            port_client_ids: HashMap::new(),
            next_client_id: 1,
            next_ind_txn: 1,
            next_mem_map_handle: 0x1000_0001,
            mem_map_regions: HashMap::new(),
            port_media_fmt: HashMap::new(),
            port_to_session: HashMap::new(),
            last_playback_fmt: None,
            device_master_gain_q28: 0x1000_0000,
            device_mc_gain_q28: 0x1000_0000,
            device_muted: false,
            session_master_gain_q28: HashMap::new(),
            session_mc_gain_q28: HashMap::new(),
            session_muted: HashMap::new(),
            pending_audio_events: Vec::new(),
            moisture_detection_en: 0,
            host_batt: HostBatteryCache::default(),
            boot_instant: Instant::now(),
            active_subs: HashMap::new(),
            pending_sensor_cmds: Vec::new(),
            qrtr_hello_sent: false,
            qmi_traces: Vec::new(),
            total_qmi_reqs: 0,
            total_gpr_reqs: 0,
            total_pmic_reqs: 0,
        }
    }

    pub fn take_qmi_traces(&mut self) -> Vec<String> {
        std::mem::take(&mut self.qmi_traces)
    }

    pub fn take_sensor_cmds(&mut self) -> Vec<SensorSubCommand> {
        std::mem::take(&mut self.pending_sensor_cmds)
    }

    pub fn take_audio_events(&mut self) -> Vec<GprAudioEvent> {
        std::mem::take(&mut self.pending_audio_events)
    }

    /// Queue an asynchronously completed AudioReach GPR response packet onto `adsp_apps`.
    pub fn push_gpr_response(&mut self, pkt: Vec<u8>) {
        self.pending_gpr_tx.push_back(pkt);
    }

    fn qtimer_ticks_now(&self) -> u64 {
        // Gunyah exposes the host SM8750's 19.2 MHz ARM generic counter (`CNTVCT_EL0`)
        // directly to the guest (`CNTVOFF_EL2 = 0`), and guest `sensors.qsh.so` converts
        // QSH event timestamps against its own `CNTVCT_EL0` read. Reading `cntvct_el0`
        // directly on aarch64 aligns every sensor timestamp to the exact hardware tick.
        #[cfg(target_arch = "aarch64")]
        {
            let ticks: u64;
            unsafe {
                std::arch::asm!(
                    "mrs {}, cntvct_el0",
                    out(reg) ticks,
                    options(nomem, nostack, preserves_flags)
                );
            }
            if ticks > 0 {
                return ticks;
            }
        }
        let ns = self.boot_instant.elapsed().as_nanos();
        ((ns.saturating_mul(192)) / 10_000).max(1_000_000) as u64
    }

    /// Enqueue a real calibrated physical sample from the host SM8750 Hexagon SSC into
    /// all matching active guest `sensors.qsh.so` subscriptions. Returns `true` if any
    /// QRTR indication was queued for GLINK delivery.
    pub fn push_host_sensor_sample(
        &mut self,
        data_type: &str,
        values: &[f32],
        status: u32,
        proximity: Option<(bool, u32)>,
        device_orient_state: Option<u32>,
    ) -> bool {
        if !self.remote_ipcrtr_acked || self.pending_qrtr_tx.len() >= 48 {
            return false;
        }
        let targets: Vec<(u32, u32, u64, (u64, u64))> = self
            .active_subs
            .values()
            .filter(|sub| sub.data_type == data_type)
            .map(|sub| (sub.src_node, sub.src_port, sub.client_id, sub.guest_suid))
            .collect();
        if targets.is_empty() {
            return false;
        }
        let ts = self.qtimer_ticks_now();
        let (ev_msg_id, ev_payload) = if let Some((near, raw_adc)) = proximity {
            let mut p = Vec::with_capacity(16);
            // `sns_proximity_event`: field 1 = proximity_event_type (0=FAR, 1=NEAR),
            // field 2 = raw_adc, field 3 = status (3=HIGH)
            pb_write_varint_field(&mut p, 1, u64::from(near));
            pb_write_varint_field(&mut p, 2, u64::from(raw_adc));
            pb_write_varint_field(&mut p, 3, 3);
            (SNS_PROXIMITY_MSGID_EVENT, p)
        } else if let Some(state) = device_orient_state {
            let mut p = Vec::with_capacity(8);
            // `sns_device_orient_event`: field 1 = state (sns_device_orient_event_type)
            pb_write_varint_field(&mut p, 1, u64::from(state));
            (SNS_DEVICE_ORIENT_MSGID_EVENT, p)
        } else {
            let mut p = Vec::with_capacity(values.len() * 5 + 4);
            for &v in values {
                pb_write_float(&mut p, 1, v);
            }
            pb_write_varint_field(&mut p, 2, u64::from(status));
            (SNS_STD_SENSOR_MSGID_EVENT, p)
        };

        for (dst_node, dst_port, client_id, (suid_lo, suid_hi)) in targets {
            let ev_pb = encode_sns_client_event_envelope_ts(
                suid_lo,
                suid_hi,
                ev_msg_id,
                ts,
                &ev_payload,
            );
            let ind_txn = self.next_ind_txn;
            self.next_ind_txn = self.next_ind_txn.wrapping_add(1).max(1);
            let ind = encode_sns_client_ind(ind_txn, client_id, &ev_pb);
            self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                QRTR_TYPE_DATA,
                QRTR_NODE_ADSP,
                QRTR_PORT_SNS_CLIENT,
                0,
                dst_node,
                dst_port,
                &ind,
            ));
        }
        true
    }

    /// Flush queued RX frames (async host sensor indications & completed GPR audio
    /// buffers) into the guest GLINK RX FIFO without draining TX.
    pub fn flush_rx_only<R, W>(
        &mut self,
        desc_pa: u64,
        rx_fifo_pa: u64,
        fifo_size: usize,
        read_mem: &R,
        write_mem: &W,
    ) -> bool
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        if self.pending_qrtr_tx.is_empty() && self.pending_gpr_tx.is_empty() {
            return false;
        }
        let mut out_frames: Vec<Vec<u8>> = Vec::new();
        self.flush_pending_qrtr(&mut out_frames);
        self.flush_pending_gpr(&mut out_frames);
        if out_frames.is_empty() {
            return false;
        }
        let mut desc = [0u8; 16];
        if !read_mem(desc_pa, &mut desc) {
            return false;
        }
        let rx_tail = u32::from_le_bytes(desc[8..12].try_into().unwrap()) as usize;
        let mut rx_head = u32::from_le_bytes(desc[12..16].try_into().unwrap()) as usize;
        let mut wrote_any = false;
        for frame in out_frames {
            if fifo_free(rx_head, rx_tail, fifo_size) < frame.len() {
                break;
            }
            fifo_write(rx_fifo_pa, fifo_size, rx_head, &frame, write_mem);
            rx_head = (rx_head + frame.len()) % fifo_size;
            wrote_any = true;
        }
        if wrote_any {
            let _ = write_mem(desc_pa + 12, &(rx_head as u32).to_le_bytes());
        }
        wrote_any
    }

    pub fn guest_intents_available(&self) -> usize {
        self.guest_intents.len()
    }

    /// Process all pending GLINK frames in the guest TX FIFO (`read_mem`) and emit
    /// all resulting GLINK frames into the guest RX FIFO (`write_mem`).
    /// Returns `true` if any bytes were written to the guest RX FIFO (caller should ring IPCC).
    pub fn pump<R, W>(
        &mut self,
        desc_pa: u64,
        tx_fifo_pa: u64,
        rx_fifo_pa: u64,
        fifo_size: usize,
        read_mem: &R,
        write_mem: &W,
    ) -> bool
    where
        R: Fn(u64, &mut [u8]) -> bool,
        W: Fn(u64, &[u8]) -> bool,
    {
        let mut desc = [0u8; 16];
        if !read_mem(desc_pa, &mut desc) {
            return false;
        }
        let mut tx_tail = u32::from_le_bytes(desc[0..4].try_into().unwrap()) as usize;
        let tx_head = u32::from_le_bytes(desc[4..8].try_into().unwrap()) as usize;
        let rx_tail = u32::from_le_bytes(desc[8..12].try_into().unwrap()) as usize;
        let mut rx_head = u32::from_le_bytes(desc[12..16].try_into().unwrap()) as usize;

        let mut out_frames: Vec<Vec<u8>> = Vec::new();

        // Drain guest TX FIFO (`tx_tail..tx_head`)
        let tx_avail = fifo_avail(tx_head, tx_tail, fifo_size);
        if tx_avail >= 8 {
            let mut tx_bytes = vec![0u8; tx_avail];
            fifo_read(tx_fifo_pa, fifo_size, tx_tail, &mut tx_bytes, read_mem);
            let mut pos = 0usize;
            while pos + 8 <= tx_bytes.len() {
                let cmd = u16::from_le_bytes([tx_bytes[pos], tx_bytes[pos + 1]]);
                let p1 = u16::from_le_bytes([tx_bytes[pos + 2], tx_bytes[pos + 3]]);
                let p2 = u32::from_le_bytes(tx_bytes[pos + 4..pos + 8].try_into().unwrap());
                let Some(frame_len) = glink_frame_len_from_slice(&tx_bytes[pos..], cmd, p2) else {
                    break;
                };
                if pos + frame_len > tx_bytes.len() {
                    break;
                }
                let body = &tx_bytes[pos + 8..pos + frame_len];
                self.handle_glink_frame(cmd, p1, p2, body, &mut out_frames);
                pos += frame_len;
            }
            if pos > 0 {
                tx_tail = (tx_tail + pos) % fifo_size;
                let _ = write_mem(desc_pa, &(tx_tail as u32).to_le_bytes());
            }
        }

        // Flush any queued QRTR (`IPCRTR`), GPR (`adsp_apps`), and PMIC (`PMIC_RTR_ADSP_APPS`) packets
        self.flush_pending_qrtr(&mut out_frames);
        self.flush_pending_gpr(&mut out_frames);
        self.flush_pending_pmic(&mut out_frames);

        if out_frames.is_empty() {
            return false;
        }

        let mut wrote_any = false;
        for frame in out_frames {
            let free = fifo_free(rx_head, rx_tail, fifo_size);
            if frame.len() <= free {
                fifo_write(rx_fifo_pa, fifo_size, rx_head, &frame, write_mem);
                rx_head = (rx_head + frame.len()) % fifo_size;
                wrote_any = true;
            }
        }
        if wrote_any {
            let _ = write_mem(desc_pa + 12, &(rx_head as u32).to_le_bytes());
        }
        wrote_any
    }

    fn handle_glink_frame(
        &mut self,
        cmd: u16,
        p1: u16,
        p2: u32,
        body: &[u8],
        out: &mut Vec<Vec<u8>>,
    ) {
        match cmd {
            GLINK_CMD_VERSION => {
                // Acknowledge guest GLINK v1 (features = 0) and send remote VERSION + OPEN("IPCRTR", "adsp_apps")
                out.push(encode_glink_hdr(GLINK_CMD_VERSION_ACK, 1, 0));
                out.push(encode_glink_hdr(GLINK_CMD_VERSION, 1, 0));
                if !self.remote_ipcrtr_opened {
                    self.remote_ipcrtr_opened = true;
                    out.push(encode_glink_open(self.remote_cid, "IPCRTR"));
                }
                if !self.remote_gpr_opened {
                    self.remote_gpr_opened = true;
                    out.push(encode_glink_open(self.remote_gpr_cid, "adsp_apps"));
                }
                if !self.remote_pmic_opened {
                    self.remote_pmic_opened = true;
                    out.push(encode_glink_open(self.remote_pmic_cid, "PMIC_RTR_ADSP_APPS"));
                }
            }
            GLINK_CMD_VERSION_ACK => {}
            GLINK_CMD_OPEN => {
                let name_len = (p2 as usize).min(body.len());
                let name = String::from_utf8_lossy(&body[..name_len])
                    .trim_end_matches('\0')
                    .to_string();
                // Always ACK the guest's channel open
                out.push(encode_glink_hdr(GLINK_CMD_OPEN_ACK, p1, 0));
                if name == "IPCRTR" {
                    self.guest_ipcrtr_cid = Some(p1);
                    if !self.remote_ipcrtr_opened {
                        self.remote_ipcrtr_opened = true;
                        out.push(encode_glink_open(self.remote_cid, "IPCRTR"));
                    }
                    // Pre-post 16 remote RX intents (4096 bytes each) so guest can TX immediately
                    self.post_remote_intents_for(self.remote_cid, 16, 4096, out);
                } else if name == "adsp_apps" {
                    self.guest_gpr_cid = Some(p1);
                    if !self.remote_gpr_opened {
                        self.remote_gpr_opened = true;
                        out.push(encode_glink_open(self.remote_gpr_cid, "adsp_apps"));
                    }
                    self.post_remote_intents_for(self.remote_gpr_cid, 16, 4096, out);
                } else if name == "PMIC_RTR_ADSP_APPS" {
                    self.guest_pmic_cid = Some(p1);
                    if !self.remote_pmic_opened {
                        self.remote_pmic_opened = true;
                        out.push(encode_glink_open(self.remote_pmic_cid, "PMIC_RTR_ADSP_APPS"));
                    }
                    self.post_remote_intents_for(self.remote_pmic_cid, 16, 4096, out);
                }
            }
            GLINK_CMD_OPEN_ACK => {
                // Guest ACKs our remote channel open using our rcid (`p1`).
                if p1 == self.remote_cid {
                    self.remote_ipcrtr_acked = true;
                    if !self.qrtr_hello_sent {
                        self.qrtr_hello_sent = true;
                        self.enqueue_qrtr_hello_and_services();
                    }
                } else if p1 == self.remote_gpr_cid {
                    self.remote_gpr_acked = true;
                } else if p1 == self.remote_pmic_cid {
                    self.remote_pmic_acked = true;
                }
            }
            GLINK_CMD_INTENT => {
                // Guest posts its RX intents using its local channel ID (`lcid = p1`).
                let count = p2 as usize;
                for i in 0..count {
                    let off = i * 8;
                    if off + 8 <= body.len() {
                        let size = u32::from_le_bytes(body[off..off + 4].try_into().unwrap());
                        let liid = u32::from_le_bytes(body[off + 4..off + 8].try_into().unwrap());
                        if Some(p1) == self.guest_ipcrtr_cid {
                            self.guest_intent_sizes.insert(liid, size);
                            self.guest_intents.push_back((liid, size));
                        } else if Some(p1) == self.guest_gpr_cid {
                            self.guest_gpr_intent_sizes.insert(liid, size);
                            self.guest_gpr_intents.push_back((liid, size));
                        } else if Some(p1) == self.guest_pmic_cid {
                            self.guest_pmic_intent_sizes.insert(liid, size);
                            self.guest_pmic_intents.push_back((liid, size));
                        }
                    }
                }
            }
            GLINK_CMD_RX_INTENT_REQ => {
                // Guest requests more remote RX intents using its `lcid = p1`.
                // ACK carries guest `lcid` (`p1`); newly posted intents carry our `rcid`.
                let req_size = p2.max(4096);
                let rcid = if Some(p1) == self.guest_gpr_cid {
                    self.remote_gpr_cid
                } else if Some(p1) == self.guest_pmic_cid {
                    self.remote_pmic_cid
                } else {
                    self.remote_cid
                };
                out.push(encode_glink_hdr(GLINK_CMD_RX_INTENT_REQ_ACK, p1, 1));
                self.post_remote_intents_for(rcid, 4, req_size, out);
            }
            GLINK_CMD_TX_DATA | GLINK_CMD_TX_DATA_CONT => {
                // Guest TX carries guest `lcid = p1` and our remote intent ID `riid = p2`.
                if body.len() < 8 {
                    return;
                }
                let chunk_size = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
                let left_size = u32::from_le_bytes(body[4..8].try_into().unwrap()) as usize;
                let payload = &body[8..(8 + chunk_size).min(body.len())];
                let entry = self.rx_reassembly.entry((p1, p2)).or_default();
                entry.extend_from_slice(payload);
                if left_size == 0 {
                    let full = self.rx_reassembly.remove(&(p1, p2)).unwrap_or_default();
                    let is_gpr = Some(p1) == self.guest_gpr_cid;
                    let is_pmic = Some(p1) == self.guest_pmic_cid;
                    let rcid = if is_gpr {
                        self.remote_gpr_cid
                    } else if is_pmic {
                        self.remote_pmic_cid
                    } else {
                        self.remote_cid
                    };
                    // `qcom_glink_handle_rx_done` looks up `glink->rcids[cid]` (the intent owner's
                    // CID, i.e. our remote CID), so pass `rcid` with remote intent ID `p2`.
                    out.push(encode_glink_hdr(GLINK_CMD_RX_DONE_W_REUSE, rcid, p2));
                    if is_gpr {
                        self.handle_gpr_packet(&full);
                    } else if is_pmic {
                        self.handle_pmic_glink_packet(&full);
                    } else if Some(p1) == self.guest_ipcrtr_cid {
                        self.handle_qrtr_packet(&full);
                    }
                }
            }
            GLINK_CMD_CLOSE => {
                out.push(encode_glink_hdr(GLINK_CMD_CLOSE_ACK, p1, 0));
            }
            GLINK_CMD_RX_DONE_W_REUSE => {
                // Guest recycles its own RX intent (`liid = p2`) using its local channel ID
                // (`lcid = p1`, the intent owner's CID).
                if Some(p1) == self.guest_gpr_cid {
                    if let Some(&size) = self.guest_gpr_intent_sizes.get(&p2) {
                        if !self.guest_gpr_intents.iter().any(|&(id, _)| id == p2) {
                            self.guest_gpr_intents.push_back((p2, size));
                        }
                    }
                } else if Some(p1) == self.guest_pmic_cid {
                    if let Some(&size) = self.guest_pmic_intent_sizes.get(&p2) {
                        if !self.guest_pmic_intents.iter().any(|&(id, _)| id == p2) {
                            self.guest_pmic_intents.push_back((p2, size));
                        }
                    }
                } else if Some(p1) == self.guest_ipcrtr_cid {
                    if let Some(&size) = self.guest_intent_sizes.get(&p2) {
                        if !self.guest_intents.iter().any(|&(id, _)| id == p2) {
                            self.guest_intents.push_back((p2, size));
                        }
                    }
                }
            }
            GLINK_CMD_RX_DONE => {
                if Some(p1) == self.guest_gpr_cid {
                    self.guest_gpr_intent_sizes.remove(&p2);
                } else if Some(p1) == self.guest_pmic_cid {
                    self.guest_pmic_intent_sizes.remove(&p2);
                } else if Some(p1) == self.guest_ipcrtr_cid {
                    self.guest_intent_sizes.remove(&p2);
                }
            }
            GLINK_CMD_READ_NOTIF => {}
            _ => {}
        }
    }

    fn post_remote_intents_for(
        &mut self,
        cid: u16,
        count: usize,
        size: u32,
        out: &mut Vec<Vec<u8>>,
    ) {
        let mut frame = Vec::with_capacity(8 + count * 8);
        frame.extend_from_slice(&GLINK_CMD_INTENT.to_le_bytes());
        frame.extend_from_slice(&cid.to_le_bytes());
        frame.extend_from_slice(&(count as u32).to_le_bytes());
        for _ in 0..count {
            let liid = self.next_remote_liid;
            self.next_remote_liid = self.next_remote_liid.wrapping_add(1).max(1);
            frame.extend_from_slice(&size.to_le_bytes());
            frame.extend_from_slice(&liid.to_le_bytes());
        }
        out.push(frame);
    }

    fn flush_pending_gpr(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.remote_gpr_acked {
            return;
        }
        while let Some(pkt) = self.pending_gpr_tx.front() {
            let needed = pkt.len() as u32;
            let Some(pos) = self.guest_gpr_intents.iter().position(|&(_, sz)| sz >= needed) else {
                out.push(encode_glink_hdr(
                    GLINK_CMD_RX_INTENT_REQ,
                    self.remote_gpr_cid,
                    needed.max(512),
                ));
                break;
            };
            let (liid, _) = self.guest_gpr_intents.remove(pos).unwrap();
            let pkt = self.pending_gpr_tx.pop_front().unwrap();
            out.push(encode_glink_tx_data(self.remote_gpr_cid, liid, &pkt));
        }
    }

    fn handle_gpr_packet(&mut self, pkt: &[u8]) {
        if pkt.len() < 24 {
            return;
        }
        let src_domain = pkt[4];
        let dst_domain = pkt[5];
        let src_port = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let dst_port = u32::from_le_bytes(pkt[12..16].try_into().unwrap());
        let token = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
        let opcode = u32::from_le_bytes(pkt[20..24].try_into().unwrap());
        let body = &pkt[24..];
        self.total_gpr_reqs += 1;

        const APM_CMD_GRAPH_CLOSE: u32 = 0x0100_1004;
        const APM_CMD_SET_CFG: u32 = 0x0100_1006;
        const APM_CMD_GET_CFG: u32 = 0x0100_1007;
        const APM_CMD_SHARED_MEM_MAP_REGIONS: u32 = 0x0100_100c;
        const APM_CMD_SHARED_MEM_UNMAP_REGIONS: u32 = 0x0100_100d;
        const PRM_CMD_REQUEST_HW_RSC: u32 = 0x0100_100f;
        const PRM_CMD_RELEASE_HW_RSC: u32 = 0x0100_1010;
        const APM_CMD_GET_SPF_STATE: u32 = 0x0100_1021;
        const APM_CMD_SHARED_MEM_MAP_REGIONS_V2: u32 = 0x0100_102d;
        const APM_CMD_RSP_SHARED_MEM_MAP_REGIONS: u32 = 0x0200_1001;
        const PRM_CMD_RSP_REQUEST_HW_RSC: u32 = 0x0200_1002;
        const PRM_CMD_RSP_RELEASE_HW_RSC: u32 = 0x0200_1003;
        const GPR_IBASIC_RSP_RESULT: u32 = 0x0200_1005;
        const APM_CMD_RSP_GET_SPF_STATE: u32 = 0x0200_1007;
        const APM_CMD_RSP_SHARED_MEM_MAP_REGIONS_V2: u32 = 0x0200_1009;
        const DATA_CMD_WR_SH_MEM_EP_MEDIA_FORMAT: u32 = 0x0400_1001;
        const DATA_CMD_WR_SH_MEM_EP_DATA_BUFFER_V2: u32 = 0x0400_100a;
        const DATA_CMD_RD_SH_MEM_EP_DATA_BUFFER_V2: u32 = 0x0400_100b;
        const AR_EUNSUPPORTED: u32 = 5;

        let mut rsp_status: u32 = if opcode == APM_CMD_GET_CFG && dst_port == 0x463b {
            // Returning AR_EOK via GPR_IBASIC_RSP_RESULT (without an APM_CMD_RSP_GET_CFG
            // payload) on the SoundTrigger module (`0x463b`) causes `libsoundtriggerhal.qti.so`
            // (`SoundTriggerSession::getModuleVersion`) to free an uninitialized pointer under
            // Scudo and SIGABRT `audiohalservice.qti` during boot.
            AR_EUNSUPPORTED
        } else {
            0
        };

        if opcode == APM_CMD_GRAPH_CLOSE {
            self.session_master_gain_q28.remove(&src_port);
            self.session_mc_gain_q28.remove(&src_port);
            self.session_muted.remove(&src_port);
        }

        if opcode == APM_CMD_SET_CFG && body.len() >= 16 {
            let lsw = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let msw = u32::from_le_bytes(body[4..8].try_into().unwrap());
            let mem_handle = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let payload_sz = u32::from_le_bytes(body[12..16].try_into().unwrap());
            if mem_handle == 0 && lsw == 0 && msw == 0 {
                // In-band `apm_cmd_header_t` followed by `apm_module_param_data_t` list
                if self.apply_audio_set_cfg(src_port, dst_port, &body[16..]) {
                    rsp_status = AR_EUNSUPPORTED;
                }
            } else if mem_handle != 0 && payload_sz > 0 && payload_sz <= 65536 {
                let raw_addr = u64::from(lsw) | (u64::from(msw) << 32);
                let guest_pa = if raw_addr >= 0x4000_0000 {
                    raw_addr
                } else if let Some(&(base, _)) = self.mem_map_regions.get(&mem_handle) {
                    base.wrapping_add(raw_addr)
                } else {
                    raw_addr
                };
                self.pending_audio_events.push(GprAudioEvent::SetCfgOutOfBand {
                    src_domain,
                    dst_domain,
                    src_port,
                    dst_port,
                    token,
                    opcode,
                    guest_pa,
                    payload_size: payload_sz,
                });
                return;
            } else if dst_port != 1 {
                // Direct-to-module in-band `apm_module_param_data_t`
                if self.apply_audio_set_cfg(src_port, dst_port, body) {
                    rsp_status = AR_EUNSUPPORTED;
                }
            }
        }

        if opcode == DATA_CMD_WR_SH_MEM_EP_MEDIA_FORMAT && body.len() >= 12 {
            let df = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let fid = u32::from_le_bytes(body[4..8].try_into().unwrap());
            if let Some(fmt) = Self::parse_media_format_payload(body) {
                if fmt.is_compressed {
                    rsp_status = AR_EUNSUPPORTED;
                }
                self.port_media_fmt.insert(dst_port, fmt);
                self.last_playback_fmt = Some(fmt);
                if self.qmi_traces.len() < 120 {
                    self.qmi_traces.push(format!(
                        "GPR MEDIA_FMT dst={dst_port:#x} df={df:#x} fid={fid:#x} rate={} ch={} bw={} bps={} q={} align={} comp={}",
                        fmt.sample_rate, fmt.channels, fmt.bit_width, fmt.bits_per_sample,
                        fmt.q_factor, fmt.alignment, fmt.is_compressed
                    ));
                }
            }
        }

        if opcode == DATA_CMD_WR_SH_MEM_EP_DATA_BUFFER_V2 && body.len() >= 16 {
            let data_addr_lsw = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let data_addr_msw = u32::from_le_bytes(body[4..8].try_into().unwrap());
            let data_handle = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let data_size = u32::from_le_bytes(body[12..16].try_into().unwrap());
            let (md_addr_lsw, md_addr_msw, md_handle) = if body.len() >= 40 {
                (
                    u32::from_le_bytes(body[28..32].try_into().unwrap()),
                    u32::from_le_bytes(body[32..36].try_into().unwrap()),
                    u32::from_le_bytes(body[36..40].try_into().unwrap()),
                )
            } else {
                (0, 0, 0)
            };
            let raw_addr = u64::from(data_addr_lsw) | (u64::from(data_addr_msw) << 32);
            let guest_pa = if raw_addr >= 0x4000_0000 {
                raw_addr
            } else if let Some(&(base, _)) = self.mem_map_regions.get(&data_handle) {
                base.wrapping_add(raw_addr)
            } else {
                raw_addr
            };
            let fmt = self
                .port_media_fmt
                .get(&dst_port)
                .copied()
                .or(self.last_playback_fmt)
                .unwrap_or_default();
            let (eff_gain_q28, eff_muted) = self.effective_audio_gain(src_port, dst_port);
            self.pending_audio_events.push(GprAudioEvent::WriteBuffer {
                src_domain,
                dst_domain,
                src_port,
                dst_port,
                token,
                data_addr_lsw,
                data_addr_msw,
                data_handle,
                guest_pa,
                data_size,
                md_addr_lsw,
                md_addr_msw,
                md_handle,
                sample_rate: fmt.sample_rate,
                channels: fmt.channels,
                bits: fmt.bit_width,
                bits_per_sample: fmt.bits_per_sample,
                q_factor: fmt.q_factor,
                alignment: fmt.alignment,
                is_compressed: fmt.is_compressed,
                gain_q28: eff_gain_q28,
                muted: eff_muted,
            });
            return;
        }

        if opcode == DATA_CMD_RD_SH_MEM_EP_DATA_BUFFER_V2 && body.len() >= 16 {
            let data_addr_lsw = u32::from_le_bytes(body[0..4].try_into().unwrap());
            let data_addr_msw = u32::from_le_bytes(body[4..8].try_into().unwrap());
            let data_handle = u32::from_le_bytes(body[8..12].try_into().unwrap());
            let data_size = u32::from_le_bytes(body[12..16].try_into().unwrap());
            let (md_addr_lsw, md_addr_msw, md_handle) = if body.len() >= 28 {
                (
                    u32::from_le_bytes(body[16..20].try_into().unwrap()),
                    u32::from_le_bytes(body[20..24].try_into().unwrap()),
                    u32::from_le_bytes(body[24..28].try_into().unwrap()),
                )
            } else {
                (0, 0, 0)
            };
            let raw_addr = u64::from(data_addr_lsw) | (u64::from(data_addr_msw) << 32);
            let guest_pa = if raw_addr >= 0x4000_0000 {
                raw_addr
            } else if let Some(&(base, _)) = self.mem_map_regions.get(&data_handle) {
                base.wrapping_add(raw_addr)
            } else {
                raw_addr
            };
            let fmt = self
                .port_media_fmt
                .get(&dst_port)
                .copied()
                .unwrap_or(GprMediaFmt {
                    channels: 1,
                    ..GprMediaFmt::default()
                });
            self.pending_audio_events.push(GprAudioEvent::ReadBuffer {
                src_domain,
                dst_domain,
                src_port,
                dst_port,
                token,
                data_addr_lsw,
                data_addr_msw,
                data_handle,
                guest_pa,
                data_size,
                md_addr_lsw,
                md_addr_msw,
                md_handle,
                sample_rate: fmt.sample_rate,
                channels: fmt.channels,
                bits: fmt.bit_width,
            });
            return;
        }

        let (rsp_opcode, payload): (u32, Vec<u8>) = if opcode == APM_CMD_GET_SPF_STATE {
            (APM_CMD_RSP_GET_SPF_STATE, 1u32.to_le_bytes().to_vec()) // SPF_STATUS_READY = 1
        } else if opcode == PRM_CMD_REQUEST_HW_RSC || opcode == PRM_CMD_RELEASE_HW_RSC {
            let param_id = if body.len() >= 20 {
                u32::from_le_bytes(body[16..20].try_into().unwrap())
            } else {
                0x0800_102b
            };
            let mut p = Vec::with_capacity(8);
            p.extend_from_slice(&param_id.to_le_bytes());
            p.extend_from_slice(&0u32.to_le_bytes()); // AR_EOK
            let rsp_op = if opcode == PRM_CMD_REQUEST_HW_RSC {
                PRM_CMD_RSP_REQUEST_HW_RSC
            } else {
                PRM_CMD_RSP_RELEASE_HW_RSC
            };
            (rsp_op, p)
        } else if opcode == APM_CMD_SHARED_MEM_MAP_REGIONS
            || opcode == APM_CMD_SHARED_MEM_MAP_REGIONS_V2
        {
            let handle = self.next_mem_map_handle;
            self.next_mem_map_handle = self.next_mem_map_handle.wrapping_add(1).max(1);
            // `apm_cmd_shared_mem_map_regions_t` (`0x0100_100c`) has an 8-byte header
            // (`mem_pool_id: u16`, `num_regions: u16`, `property_flag: u32`) followed
            // immediately by `apm_shared_map_region_payload_t` at `[8..20]`.
            // `V2` (`0x0100_102d`) prepends an 8-byte satellite/master header (`[16..28]`).
            let region_off = if opcode == APM_CMD_SHARED_MEM_MAP_REGIONS_V2 && body.len() >= 28 {
                16usize
            } else {
                8usize
            };
            if body.len() >= region_off + 12 {
                let lsw = u32::from_le_bytes(body[region_off..region_off + 4].try_into().unwrap());
                let msw =
                    u32::from_le_bytes(body[region_off + 4..region_off + 8].try_into().unwrap());
                let sz =
                    u32::from_le_bytes(body[region_off + 8..region_off + 12].try_into().unwrap());
                let addr = u64::from(lsw) | (u64::from(msw) << 32);
                self.mem_map_regions.insert(handle, (addr, sz));
                if self.qmi_traces.len() < 120 {
                    self.qmi_traces.push(format!(
                        "GPR MEM_MAP h={handle} base={addr:#x} size={sz} body={}B",
                        body.len()
                    ));
                }
            }
            let rsp = if opcode == APM_CMD_SHARED_MEM_MAP_REGIONS_V2 {
                APM_CMD_RSP_SHARED_MEM_MAP_REGIONS_V2
            } else {
                APM_CMD_RSP_SHARED_MEM_MAP_REGIONS
            };
            (rsp, handle.to_le_bytes().to_vec())
        } else {
            if opcode == APM_CMD_SHARED_MEM_UNMAP_REGIONS && body.len() >= 4 {
                let h = u32::from_le_bytes(body[0..4].try_into().unwrap());
                self.mem_map_regions.remove(&h);
            }
            let mut p = Vec::with_capacity(8);
            p.extend_from_slice(&opcode.to_le_bytes());
            p.extend_from_slice(&rsp_status.to_le_bytes());
            (GPR_IBASIC_RSP_RESULT, p)
        };

        let rsp = build_gpr_packet(
            dst_domain,
            src_domain,
            dst_port,
            src_port,
            token,
            rsp_opcode,
            &payload,
        );

        if self.qmi_traces.len() < 120 {
            self.qmi_traces.push(format!(
                "GPR #{} op={:#010x} src={}:{:#x} dst={}:{:#x} tok={:#x} -> rsp={:#010x}",
                self.total_gpr_reqs, opcode, src_domain, src_port, dst_domain, dst_port, token, rsp_opcode
            ));
        }
        self.pending_gpr_tx.push_back(rsp);
    }

    fn parse_media_format_payload(body: &[u8]) -> Option<GprMediaFmt> {
        if body.len() < 12 {
            return None;
        }
        let data_format = u32::from_le_bytes(body[0..4].try_into().unwrap());
        let fmt_id = u32::from_le_bytes(body[4..8].try_into().unwrap());
        // Qualcomm AudioReach `media_fmt_api.h`:
        // - `DATA_FORMAT_FIXED_POINT` = 1
        // - `DATA_FORMAT_IEC61937_PACKETIZED` = 2, `DSD_OVER_PCM` = 4,
        //   `GENERIC_COMPRESSED` = 5, `RAW_COMPRESSED` = 6, `COMPR_OVER_PCM` = 7,
        //   `IEC60958_NON_LINEAR` = 8
        // - `MEDIA_FMT_ID_PCM` = `0x0900_1000`, compressed codecs = `0x0900_1001..=0x0900_10ff`
        if matches!(data_format, 2 | 4 | 5 | 6 | 7 | 8)
            || (0x0900_1001..=0x0900_10ff).contains(&fmt_id)
        {
            return Some(GprMediaFmt {
                is_compressed: true,
                ..GprMediaFmt::default()
            });
        }
        // Ignore `INVALID_VALUE` / `DONT_CARE` placeholders (`0` or `0xffff_ffff`)
        if data_format == 0 || data_format == 0xffff_ffff {
            return None;
        }
        if body.len() < 28 {
            return None;
        }
        let sr = u32::from_le_bytes(body[12..16].try_into().unwrap());
        let bw = u16::from_le_bytes(body[16..18].try_into().unwrap());
        let alignment = u16::from_le_bytes(body[18..20].try_into().unwrap());
        let bps = u16::from_le_bytes(body[20..22].try_into().unwrap());
        let q_factor = u16::from_le_bytes(body[22..24].try_into().unwrap());
        let ch = u16::from_le_bytes(body[26..28].try_into().unwrap());
        if !(8000..=192_000).contains(&sr) || !(1..=8).contains(&ch) {
            return None;
        }
        let effective_bps = if matches!(bps, 16 | 24 | 32) {
            bps
        } else if matches!(bw, 16 | 24 | 32) {
            bw
        } else {
            16
        };
        Some(GprMediaFmt {
            sample_rate: sr,
            channels: ch,
            bit_width: if matches!(bw, 16 | 24 | 32) { bw } else { effective_bps },
            bits_per_sample: effective_bps,
            q_factor: if q_factor > 0 { q_factor } else { effective_bps.saturating_sub(1) },
            alignment: if alignment == 0 { 1 } else { alignment },
            is_compressed: false,
        })
    }

    /// Compute effective `(gain_q28, muted)` for a playback stream by multiplying its
    /// per-session `MASTER_GAIN` and `MC_GAIN_V2` stages (e.g., `0x4069` for `deep_buffer`,
    /// `0x40c3` for `low_latency`) with the device RX `VOL_CTRL` stages (`0x404f`/`0x4057`),
    /// matching real Qualcomm AudioReach `VOL_CTRL` DSP behavior where `MASTER_GAIN=0x2000`
    /// (unity) does not overwrite per-channel `MC_GAIN_V2` attenuation.
    pub fn effective_audio_gain(&self, src_port: u32, dst_port: u32) -> (u32, bool) {
        let sess = if self.session_master_gain_q28.contains_key(&src_port)
            || self.session_mc_gain_q28.contains_key(&src_port)
            || self.session_muted.contains_key(&src_port)
        {
            src_port
        } else {
            self.port_to_session.get(&dst_port).copied().unwrap_or(src_port)
        };
        let s_master = self
            .session_master_gain_q28
            .get(&sess)
            .copied()
            .unwrap_or(0x1000_0000);
        let s_mc = self
            .session_mc_gain_q28
            .get(&sess)
            .copied()
            .unwrap_or(0x1000_0000);
        let stream_gain = ((u64::from(s_master) * u64::from(s_mc)) >> 28) as u32;
        let dev_gain =
            ((u64::from(self.device_master_gain_q28) * u64::from(self.device_mc_gain_q28)) >> 28)
                as u32;
        let eff_gain = ((u64::from(stream_gain) * u64::from(dev_gain)) >> 28) as u32;
        let stream_muted = self.session_muted.get(&sess).copied().unwrap_or(false);
        (eff_gain.min(0x1000_0000), stream_muted || self.device_muted)
    }

    fn record_vol_gain(
        &mut self,
        miid: u32,
        src_port: u32,
        gain_q28: u32,
        is_mc: bool,
        tag: &str,
    ) {
        let gain_q28 = gain_q28.min(0x1000_0000);
        let is_device = miid == 0x404f || miid == 0x4057;
        let changed = match (is_device, is_mc) {
            (true, false) => {
                let c = self.device_master_gain_q28 != gain_q28;
                self.device_master_gain_q28 = gain_q28;
                c
            }
            (true, true) => {
                let c = self.device_mc_gain_q28 != gain_q28;
                self.device_mc_gain_q28 = gain_q28;
                c
            }
            (false, false) => self.session_master_gain_q28.insert(src_port, gain_q28) != Some(gain_q28),
            (false, true) => self.session_mc_gain_q28.insert(src_port, gain_q28) != Some(gain_q28),
        };
        if changed && self.qmi_traces.len() < 120 {
            self.qmi_traces.push(format!(
                "GPR SET_CFG {tag} miid={miid:#x} sess={src_port:#x} dev={is_device} gain_q28={gain_q28:#x}"
            ));
        }
    }

    fn record_vol_mute(&mut self, miid: u32, src_port: u32, muted: bool, tag: &str) {
        let is_device = miid == 0x404f || miid == 0x4057;
        let changed = if is_device {
            if self.device_muted != muted {
                self.device_muted = muted;
                true
            } else {
                false
            }
        } else {
            let prev = self.session_muted.insert(src_port, muted);
            prev != Some(muted)
        };
        if changed && self.qmi_traces.len() < 120 {
            self.qmi_traces.push(format!(
                "GPR SET_CFG {tag} miid={miid:#x} sess={src_port:#x} dev={is_device} muted={muted}"
            ));
        }
    }

    /// Parse a sequence of Qualcomm AudioReach `apm_module_param_data_t` entries
    /// (from in-band or out-of-band `APM_CMD_SET_CFG`). Returns `true` if a compressed
    /// media format was encountered.
    pub fn apply_audio_set_cfg(&mut self, src_port: u32, dst_port: u32, buf: &[u8]) -> bool {
        const PARAM_ID_MEDIA_FORMAT: u32 = 0x0800_100c;
        const PARAM_ID_VOL_CTRL_MASTER_GAIN: u32 = 0x0800_1035;
        const PARAM_ID_VOL_CTRL_MUTE_CONFIG: u32 = 0x0800_1036;
        const PARAM_ID_VOL_CTRL_MULTICHANNEL_GAIN_V2: u32 = 0x0800_1038;
        const PARAM_ID_VOL_CTRL_MULTICHANNEL_MUTE_V2: u32 = 0x0800_1039;

        let mut saw_compressed = false;
        let mut off = 0usize;
        while off + 16 <= buf.len() {
            let miid = u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
            let param_id = u32::from_le_bytes(buf[off + 4..off + 8].try_into().unwrap());
            let param_size = u32::from_le_bytes(buf[off + 8..off + 12].try_into().unwrap()) as usize;
            let payload_start = off + 16;
            if payload_start + param_size > buf.len() {
                break;
            }
            let p = &buf[payload_start..payload_start + param_size];
            match param_id {
                PARAM_ID_MEDIA_FORMAT => {
                    let df = if p.len() >= 4 {
                        u32::from_le_bytes(p[0..4].try_into().unwrap())
                    } else {
                        0
                    };
                    let fid = if p.len() >= 8 {
                        u32::from_le_bytes(p[4..8].try_into().unwrap())
                    } else {
                        0
                    };
                    if let Some(fmt) = Self::parse_media_format_payload(p) {
                        if fmt.is_compressed {
                            saw_compressed = true;
                        }
                        let key_port = if miid != 0 { miid } else { dst_port };
                        self.port_media_fmt.insert(key_port, fmt);
                        self.port_to_session.insert(key_port, src_port);
                        self.last_playback_fmt = Some(fmt);
                        if self.qmi_traces.len() < 120 {
                            self.qmi_traces.push(format!(
                                "GPR SET_CFG MEDIA_FMT miid={key_port:#x} sess={src_port:#x} df={df:#x} fid={fid:#x} rate={} ch={} bw={} bps={} q={} align={} comp={}",
                                fmt.sample_rate, fmt.channels, fmt.bit_width, fmt.bits_per_sample,
                                fmt.q_factor, fmt.alignment, fmt.is_compressed
                            ));
                        }
                    }
                }
                PARAM_ID_VOL_CTRL_MASTER_GAIN if p.len() >= 2 => {
                    // Q13 master gain (`0x2000` = 0 dB) converted to Q28 (`0x1000_0000` = 0 dB).
                    let gain_q13 = u16::from_le_bytes([p[0], p[1]]).min(0x2000);
                    let gain_q28 = u32::from(gain_q13) << 15;
                    self.record_vol_gain(miid, src_port, gain_q28, false, "MASTER_GAIN");
                }
                PARAM_ID_VOL_CTRL_MULTICHANNEL_GAIN_V2 if p.len() >= 16 => {
                    // `param_id_vol_ctrl_multichannel_gain_v2_t`:
                    //   u32 num_config;
                    //   repeated { u32 ch_mask_lsw; u32 ch_mask_msw; u32 gain_q28; }
                    // where `0x1000_0000` = unity (0 dB).
                    let num_cfg = u32::from_le_bytes(p[0..4].try_into().unwrap()) as usize;
                    let mut max_gain: u32 = 0;
                    let mut count = 0usize;
                    let mut pos = 4usize;
                    while count < num_cfg && pos + 12 <= p.len() {
                        let g = u32::from_le_bytes(p[pos + 8..pos + 12].try_into().unwrap());
                        max_gain = max_gain.max(g);
                        pos += 12;
                        count += 1;
                    }
                    if count > 0 {
                        self.record_vol_gain(miid, src_port, max_gain, true, "MC_GAIN_V2");
                    }
                }
                PARAM_ID_VOL_CTRL_MULTICHANNEL_MUTE_V2 if p.len() >= 16 => {
                    // `param_id_vol_ctrl_multichannel_mute_v2_t`:
                    //   u32 num_config;
                    //   repeated { u32 ch_mask_lsw; u32 ch_mask_msw; u32 mute_flag; }
                    let num_cfg = u32::from_le_bytes(p[0..4].try_into().unwrap()) as usize;
                    let mut all_muted = true;
                    let mut count = 0usize;
                    let mut pos = 4usize;
                    while count < num_cfg && pos + 12 <= p.len() {
                        let m = u32::from_le_bytes(p[pos + 8..pos + 12].try_into().unwrap()) != 0;
                        all_muted &= m;
                        pos += 12;
                        count += 1;
                    }
                    if count > 0 {
                        self.record_vol_mute(miid, src_port, all_muted, "MC_MUTE_V2");
                    }
                }
                PARAM_ID_VOL_CTRL_MUTE_CONFIG if p.len() >= 4 => {
                    let mute_flag = u32::from_le_bytes(p[0..4].try_into().unwrap()) != 0;
                    self.record_vol_mute(miid, src_port, mute_flag, "MUTE_CFG");
                }
                _ => {}
            }
            let step = (16 + param_size + 7) & !7;
            if step == 0 {
                break;
            }
            off += step;
        }
        saw_compressed
    }

    fn flush_pending_pmic(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.remote_pmic_acked {
            return;
        }
        while let Some(pkt) = self.pending_pmic_tx.front() {
            let needed = pkt.len() as u32;
            let Some(pos) = self.guest_pmic_intents.iter().position(|&(_, sz)| sz >= needed) else {
                out.push(encode_glink_hdr(
                    GLINK_CMD_RX_INTENT_REQ,
                    self.remote_pmic_cid,
                    needed.max(512),
                ));
                break;
            };
            let (liid, _) = self.guest_pmic_intents.remove(pos).unwrap();
            let pkt = self.pending_pmic_tx.pop_front().unwrap();
            out.push(encode_glink_tx_data(self.remote_pmic_cid, liid, &pkt));
        }
    }

    /// Handle Qualcomm PMIC GLINK (`PMIC_RTR_ADSP_APPS`) battery/USB/wireless charger requests
    /// from stock `qti_battery_charger.ko` (`owner = 0x800a` `PMIC_GLINK_MSG_OWNER_BC`).
    /// Eliminates the 5s `/sys/class/qcom-battery/moisture_detection_en` init wait and
    /// provides healthy battery/USB telemetry to `healthd` and `BatteryService`.
    fn handle_pmic_glink_packet(&mut self, pkt: &[u8]) {
        if pkt.len() < 12 {
            return;
        }
        let owner = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
        let msg_type = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let opcode = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
        self.total_pmic_reqs += 1;

        const PMIC_GLINK_MSG_OWNER_BC: u32 = 0x800a;
        const MSG_TYPE_REQ_RESP: u32 = 1;
        const BC_BATTERY_STATUS_GET: u32 = 0x30;
        const BC_BATTERY_STATUS_SET: u32 = 0x31;
        const BC_USB_STATUS_GET: u32 = 0x32;
        const BC_USB_STATUS_SET: u32 = 0x33;
        const BC_WLS_STATUS_GET: u32 = 0x34;
        const BC_WLS_STATUS_SET: u32 = 0x35;
        const BC_SHIP_MODE_REQ_SET: u32 = 0x36;

        let mut rsp = Vec::with_capacity(144);
        rsp.extend_from_slice(&owner.to_le_bytes());
        rsp.extend_from_slice(&MSG_TYPE_REQ_RESP.to_le_bytes());
        rsp.extend_from_slice(&opcode.to_le_bytes());

        if owner == PMIC_GLINK_MSG_OWNER_BC && msg_type == MSG_TYPE_REQ_RESP {
            if matches!(
                opcode,
                BC_BATTERY_STATUS_GET | BC_USB_STATUS_GET | BC_WLS_STATUS_GET
            ) {
                self.host_batt.refresh_if_stale();
            }
            match opcode {
                BC_BATTERY_STATUS_GET if pkt.len() >= 20 => {
                    let prop_id = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
                    if prop_id == 18 {
                        // BATT_MODEL_NAME: 144 bytes = hdr(12) + prop_id(4) + model[128]
                        rsp.extend_from_slice(&prop_id.to_le_bytes());
                        let mut model = [0u8; 128];
                        let name = b"SNY-5000mAh";
                        model[..name.len()].copy_from_slice(name);
                        rsp.extend_from_slice(&model);
                    } else {
                        let b = &self.host_batt;
                        let val: u32 = match prop_id {
                            0 => b.status,
                            1 => b.health,
                            2 => b.present,
                            4 => b.capacity_100,
                            5 => 100, // BATT_SOH = 100%
                            6 | 7 => b.voltage_uv,
                            8 => 4_450_000, // BATT_VOLT_MAX = 4.45V
                            9 => b.current_ua as u32,
                            11 => 12, // BATT_CHG_CTRL_LIM_MAX
                            12 => b.temp_centi_c,
                            13 => 2, // BATT_TECHNOLOGY = LION
                            14 => b.charge_counter,
                            16 | 17 => b.charge_full,
                            _ => 0,
                        };
                        rsp.extend_from_slice(&prop_id.to_le_bytes());
                        rsp.extend_from_slice(&val.to_le_bytes());
                        rsp.extend_from_slice(&0u32.to_le_bytes()); // ret_code = 0
                    }
                }
                BC_USB_STATUS_GET if pkt.len() >= 20 => {
                    let prop_id = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
                    let b = &self.host_batt;
                    let val: u32 = match prop_id {
                        0 => b.usb_online,
                        1 | 2 => if b.usb_online != 0 { 5_000_000 } else { 0 },
                        3 => if b.usb_online != 0 { 500_000 } else { 0 },
                        4 => if b.usb_online != 0 { 3_000_000 } else { 0 },
                        7 => b.usb_adap_type,
                        8 => self.moisture_detection_en,
                        9 => 0, // MOISTURE_DETECTION_STATUS = dry
                        10 => b.temp_centi_c / 10,
                        _ => 0,
                    };
                    rsp.extend_from_slice(&prop_id.to_le_bytes());
                    rsp.extend_from_slice(&val.to_le_bytes());
                    rsp.extend_from_slice(&0u32.to_le_bytes());
                }
                BC_WLS_STATUS_GET if pkt.len() >= 20 => {
                    let prop_id = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
                    let b = &self.host_batt;
                    let val: u32 = match prop_id {
                        0 => b.wls_online,
                        1 | 2 => if b.wls_online != 0 { 9_000_000 } else { 0 },
                        _ => 0,
                    };
                    rsp.extend_from_slice(&prop_id.to_le_bytes());
                    rsp.extend_from_slice(&val.to_le_bytes());
                    rsp.extend_from_slice(&0u32.to_le_bytes());
                }
                BC_BATTERY_STATUS_SET | BC_USB_STATUS_SET | BC_WLS_STATUS_SET
                    if pkt.len() >= 24 =>
                {
                    let prop_id = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
                    let val = u32::from_le_bytes(pkt[20..24].try_into().unwrap());
                    if opcode == BC_USB_STATUS_SET && prop_id == 8 {
                        self.moisture_detection_en = val;
                    }
                    rsp.extend_from_slice(&prop_id.to_le_bytes());
                    rsp.extend_from_slice(&val.to_le_bytes());
                    rsp.extend_from_slice(&0u32.to_le_bytes());
                }
                BC_SHIP_MODE_REQ_SET => {
                    rsp.extend_from_slice(&0u32.to_le_bytes());
                }
                _ => {
                    // 0x04 (BC_SET_NOTIFY_REQ), 0x05, 0x46, 0x47 -> 12-byte header ACK
                }
            }
        }

        if self.qmi_traces.len() < 120 {
            self.qmi_traces.push(format!(
                "PMIC #{} owner={:#x} op={:#x} req={}B -> rsp={}B",
                self.total_pmic_reqs,
                owner,
                opcode,
                pkt.len(),
                rsp.len()
            ));
        }
        self.pending_pmic_tx.push_back(rsp);
    }

    fn flush_pending_qrtr(&mut self, out: &mut Vec<Vec<u8>>) {
        if !self.remote_ipcrtr_acked {
            return;
        }
        while let Some(pkt) = self.pending_qrtr_tx.front() {
            let needed = pkt.len() as u32;
            let Some(pos) = self.guest_intents.iter().position(|&(_, sz)| sz >= needed) else {
                // Request a larger intent from the guest if none fits
                out.push(encode_glink_hdr(
                    GLINK_CMD_RX_INTENT_REQ,
                    self.remote_cid,
                    needed.max(2048),
                ));
                break;
            };
            let (liid, _) = self.guest_intents.remove(pos).unwrap();
            let pkt = self.pending_qrtr_tx.pop_front().unwrap();
            out.push(encode_glink_tx_data(self.remote_cid, liid, &pkt));
        }
    }

    fn enqueue_qrtr_hello_and_services(&mut self) {
        // 1. QRTR HELLO from ADSP node 2 -> broadcast
        let mut hello = [0u8; 20];
        hello[0..4].copy_from_slice(&QRTR_TYPE_HELLO.to_le_bytes());
        self.pending_qrtr_tx.push_back(encode_qrtr_v1(
            QRTR_TYPE_HELLO,
            QRTR_NODE_ADSP,
            QRTR_PORT_CTRL,
            0,
            1,
            QRTR_PORT_CTRL,
            &hello,
        ));
        // 2. Announce ADSP QMI services on QRTR:
        //    - `SNS_CLIENT_SVC` (400, ver=1, inst=0) -> `sensors.qsh.so`
        //    - `SERVREG_LOC`    (64,  ver=1, inst=1) -> `pdr_interface.ko` (audio_pd lookup)
        //    - `SERVREG_NOTIF`  (66,  ver=1, inst=74) -> `pdr_interface.ko` (audio_pd UP -> GPR Q6 UP)
        for (svc, ver_inst, port) in [
            (QMI_SVC_SNS_CLIENT, 1u32, QRTR_PORT_SNS_CLIENT),
            (QMI_SVC_SERVREG_LOC, (1u32 << 8) | 1u32, QRTR_PORT_SERVREG_LOC),
            (QMI_SVC_SERVREG_NOTIF, (74u32 << 8) | 1u32, QRTR_PORT_SERVREG_NOTIF),
        ] {
            let mut ns = [0u8; 20];
            ns[0..4].copy_from_slice(&QRTR_TYPE_NEW_SERVER.to_le_bytes());
            ns[4..8].copy_from_slice(&svc.to_le_bytes());
            ns[8..12].copy_from_slice(&ver_inst.to_le_bytes());
            ns[12..16].copy_from_slice(&QRTR_NODE_ADSP.to_le_bytes());
            ns[16..20].copy_from_slice(&port.to_le_bytes());
            self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                QRTR_TYPE_NEW_SERVER,
                QRTR_NODE_ADSP,
                QRTR_PORT_CTRL,
                0,
                1,
                QRTR_PORT_CTRL,
                &ns,
            ));
        }
    }

    fn handle_qrtr_packet(&mut self, pkt: &[u8]) {
        if pkt.len() < 32 {
            return;
        }
        let ver = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
        if ver != QRTR_PROTO_VER_1 {
            return;
        }
        let ptype = u32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let src_node = u32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let src_port = u32::from_le_bytes(pkt[12..16].try_into().unwrap());
        let confirm_rx = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
        let size = u32::from_le_bytes(pkt[20..24].try_into().unwrap()) as usize;
        let dst_port = u32::from_le_bytes(pkt[28..32].try_into().unwrap());
        let payload = &pkt[32..(32 + size).min(pkt.len())];

        if ptype == QRTR_TYPE_HELLO {
            if !self.qrtr_hello_sent {
                self.qrtr_hello_sent = true;
                self.enqueue_qrtr_hello_and_services();
            }
            return;
        }

        if ptype == QRTR_TYPE_DATA
            && matches!(
                dst_port,
                QRTR_PORT_SNS_CLIENT | QRTR_PORT_SERVREG_LOC | QRTR_PORT_SERVREG_NOTIF
            )
        {
            if confirm_rx != 0 {
                let mut rtx = [0u8; 20];
                rtx[0..4].copy_from_slice(&QRTR_TYPE_RESUME_TX.to_le_bytes());
                rtx[4..8].copy_from_slice(&QRTR_NODE_ADSP.to_le_bytes());
                rtx[8..12].copy_from_slice(&dst_port.to_le_bytes());
                self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                    QRTR_TYPE_RESUME_TX,
                    QRTR_NODE_ADSP,
                    QRTR_PORT_CTRL,
                    0,
                    src_node,
                    QRTR_PORT_CTRL,
                    &rtx,
                ));
            }
            match dst_port {
                QRTR_PORT_SNS_CLIENT => self.handle_sns_qmi_req(src_node, src_port, payload),
                QRTR_PORT_SERVREG_LOC => self.handle_servreg_loc_req(src_node, src_port, payload),
                QRTR_PORT_SERVREG_NOTIF => self.handle_servreg_notif_req(src_node, src_port, payload),
                _ => {}
            }
        }
    }

    /// QMI `SERVREG_LOC` (`0x40`): responds to `GET_DOMAIN_LIST_REQ` (`0x21`) with
    /// `"msm/adsp/audio_pd"` (`instance = 74`, `service_data_valid = 1`) so Linux
    /// `pdr_interface.ko` + `q6_pdr_dlkm.ko` discover our `SERVREG_NOTIF` service.
    fn handle_servreg_loc_req(&mut self, src_node: u32, src_port: u32, qmi: &[u8]) {
        if qmi.len() < 7 || qmi[0] != QMI_CTL_REQ {
            return;
        }
        let txn_id = u16::from_le_bytes([qmi[1], qmi[2]]);
        let msg_id = u16::from_le_bytes([qmi[3], qmi[4]]);
        self.total_qmi_reqs += 1;

        let mut tlvs = Vec::new();
        // TLV 0x02: qmi_response_type_v01 (result=0, error=0)
        tlvs.push(0x02);
        tlvs.extend_from_slice(&4u16.to_le_bytes());
        tlvs.extend_from_slice(&0u32.to_le_bytes());
        if msg_id == QMI_SERVREG_LOC_GET_DOMAIN_LIST_REQ {
            // TLV 0x10: total_domains (u16 = 1)
            tlvs.push(0x10);
            tlvs.extend_from_slice(&2u16.to_le_bytes());
            tlvs.extend_from_slice(&1u16.to_le_bytes());
            // TLV 0x11: db_rev_count (u16 = 1)
            tlvs.push(0x11);
            tlvs.extend_from_slice(&2u16.to_le_bytes());
            tlvs.extend_from_slice(&1u16.to_le_bytes());
            // TLV 0x12: domain_list (u8 count = 1, followed by servreg_location_entry):
            //   string name (u8 len + bytes), u32 instance (74), u8 service_data_valid (1), u32 service_data (0)
            let domain = b"msm/adsp/audio_pd";
            let mut entry = Vec::new();
            entry.push(1u8); // count = 1
            entry.push(domain.len() as u8);
            entry.extend_from_slice(domain);
            entry.extend_from_slice(&74u32.to_le_bytes()); // instance = 74
            entry.push(1u8); // service_data_valid = 1
            entry.extend_from_slice(&0u32.to_le_bytes()); // service_data = 0
            tlvs.push(0x12);
            tlvs.extend_from_slice(&(entry.len() as u16).to_le_bytes());
            tlvs.extend_from_slice(&entry);
        }
        let mut resp = Vec::with_capacity(7 + tlvs.len());
        resp.push(QMI_CTL_RESP);
        resp.extend_from_slice(&txn_id.to_le_bytes());
        resp.extend_from_slice(&msg_id.to_le_bytes());
        resp.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
        resp.extend_from_slice(&tlvs);

        if self.qmi_traces.len() < 120 {
            self.qmi_traces.push(format!(
                "PDR SERVREG_LOC port={} msg={:#x} -> msm/adsp/audio_pd (inst=74)",
                src_port, msg_id
            ));
        }
        self.pending_qrtr_tx.push_back(encode_qrtr_v1(
            QRTR_TYPE_DATA,
            QRTR_NODE_ADSP,
            QRTR_PORT_SERVREG_LOC,
            0,
            src_node,
            src_port,
            &resp,
        ));
    }

    /// QMI `SERVREG_NOTIF` (`0x42`, inst=74): responds to `REGISTER_LISTENER_REQ` (`0x20`)
    /// with `curr_state = SERVREG_SERVICE_STATE_UP (0x1fff_ffff)` AND emits an immediate
    /// `STATE_UPDATED_IND` (`0x22`, UP) so `q6_notifier_dlkm` notifies `gpr_dlkm` -> Q6 UP!
    fn handle_servreg_notif_req(&mut self, src_node: u32, src_port: u32, qmi: &[u8]) {
        if qmi.len() < 7 || qmi[0] != QMI_CTL_REQ {
            return;
        }
        let txn_id = u16::from_le_bytes([qmi[1], qmi[2]]);
        let msg_id = u16::from_le_bytes([qmi[3], qmi[4]]);
        self.total_qmi_reqs += 1;

        let mut tlvs = Vec::new();
        // TLV 0x02: qmi_response_type_v01 (result=0, error=0)
        tlvs.push(0x02);
        tlvs.extend_from_slice(&4u16.to_le_bytes());
        tlvs.extend_from_slice(&0u32.to_le_bytes());
        if msg_id == QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ {
            // TLV 0x10: curr_state (u32 = SERVREG_SERVICE_STATE_UP)
            tlvs.push(0x10);
            tlvs.extend_from_slice(&4u16.to_le_bytes());
            tlvs.extend_from_slice(&SERVREG_SERVICE_STATE_UP.to_le_bytes());
        }
        let mut resp = Vec::with_capacity(7 + tlvs.len());
        resp.push(QMI_CTL_RESP);
        resp.extend_from_slice(&txn_id.to_le_bytes());
        resp.extend_from_slice(&msg_id.to_le_bytes());
        resp.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
        resp.extend_from_slice(&tlvs);

        if self.qmi_traces.len() < 120 {
            self.qmi_traces.push(format!(
                "PDR SERVREG_NOTIF port={} msg={:#x} -> STATE_UP",
                src_port, msg_id
            ));
        }
        self.pending_qrtr_tx.push_back(encode_qrtr_v1(
            QRTR_TYPE_DATA,
            QRTR_NODE_ADSP,
            QRTR_PORT_SERVREG_NOTIF,
            0,
            src_node,
            src_port,
            &resp,
        ));

        if msg_id == QMI_SERVREG_NOTIF_REGISTER_LISTENER_REQ {
            let domain = b"msm/adsp/audio_pd";
            let mut ind_tlvs = Vec::new();
            // TLV 0x01: curr_state (u32 = UP)
            ind_tlvs.push(0x01);
            ind_tlvs.extend_from_slice(&4u16.to_le_bytes());
            ind_tlvs.extend_from_slice(&SERVREG_SERVICE_STATE_UP.to_le_bytes());
            // TLV 0x02: service_path (string, no length prefix for QMI_STRING TLV)
            ind_tlvs.push(0x02);
            ind_tlvs.extend_from_slice(&(domain.len() as u16).to_le_bytes());
            ind_tlvs.extend_from_slice(domain);
            // TLV 0x03: transaction_id (u16 = 1)
            ind_tlvs.push(0x03);
            ind_tlvs.extend_from_slice(&2u16.to_le_bytes());
            ind_tlvs.extend_from_slice(&1u16.to_le_bytes());

            let ind_txn = self.next_ind_txn;
            self.next_ind_txn = self.next_ind_txn.wrapping_add(1).max(1);
            let mut ind = Vec::with_capacity(7 + ind_tlvs.len());
            ind.push(QMI_CTL_IND);
            ind.extend_from_slice(&ind_txn.to_le_bytes());
            ind.extend_from_slice(&QMI_SERVREG_NOTIF_STATE_UPDATED_IND.to_le_bytes());
            ind.extend_from_slice(&(ind_tlvs.len() as u16).to_le_bytes());
            ind.extend_from_slice(&ind_tlvs);

            self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                QRTR_TYPE_DATA,
                QRTR_NODE_ADSP,
                QRTR_PORT_SERVREG_NOTIF,
                0,
                src_node,
                src_port,
                &ind,
            ));
        } else if msg_id == QMI_SERVREG_NOTIF_SET_ACK_REQ {
            // Already answered with QMI_RESULT_SUCCESS above
        }
    }

    fn handle_sns_qmi_req(&mut self, src_node: u32, src_port: u32, qmi: &[u8]) {
        if qmi.len() < 7 {
            return;
        }
        let ctl = qmi[0];
        let txn_id = u16::from_le_bytes([qmi[1], qmi[2]]);
        let msg_id = u16::from_le_bytes([qmi[3], qmi[4]]);
        let msg_len = u16::from_le_bytes([qmi[5], qmi[6]]) as usize;
        if ctl != QMI_CTL_REQ {
            return;
        }
        self.total_qmi_reqs += 1;

        if msg_id != QMI_SNS_CLIENT_REQ_V01 {
            // Generic QMI success response for control/capability queries (e.g. GET_SUPPORTED_MSGS)
            let mut out = Vec::with_capacity(14);
            out.push(QMI_CTL_RESP);
            out.extend_from_slice(&txn_id.to_le_bytes());
            out.extend_from_slice(&msg_id.to_le_bytes());
            out.extend_from_slice(&7u16.to_le_bytes());
            out.push(0x02);
            out.extend_from_slice(&4u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                QRTR_TYPE_DATA,
                QRTR_NODE_ADSP,
                QRTR_PORT_SNS_CLIENT,
                0,
                src_node,
                src_port,
                &out,
            ));
            if self.qmi_traces.len() < 120 {
                self.qmi_traces.push(format!(
                    "port={} qmi_msg={:#06x} len={} (generic OK)",
                    src_port, msg_id, msg_len
                ));
            }
            return;
        }

        let tlvs = &qmi[7..(7 + msg_len).min(qmi.len())];
        let pb_req = extract_qmi_sns_payload(tlvs);

        let client_id = *self
            .port_client_ids
            .entry((src_node, src_port))
            .or_insert_with(|| {
                let id = self.next_client_id;
                self.next_client_id += 1;
                id
            });

        // 1. Always send immediate `SNS_CLIENT_RESP_V01` (QMI_RESULT_SUCCESS, SNS_STD_ERROR_NO_ERROR)
        let resp = encode_sns_client_resp(txn_id, client_id);
        self.pending_qrtr_tx.push_back(encode_qrtr_v1(
            QRTR_TYPE_DATA,
            QRTR_NODE_ADSP,
            QRTR_PORT_SNS_CLIENT,
            0,
            src_node,
            src_port,
            &resp,
        ));

        // 2. Decode protobuf `sns_client_request_msg` and emit `SNS_CLIENT_REPORT_IND_V01`
        if let Some((suid_lo, suid_hi, sns_msg_id, inner_payload)) = parse_sns_client_request(pb_req) {
            if sns_msg_id == SNS_SUID_MSGID_REQ {
                let dtype = parse_suid_req_data_type(inner_payload).unwrap_or_default();
                let suids: Vec<(u64, u64)> = VIRTUAL_SENSORS
                    .iter()
                    .filter(|s| s.data_type == dtype)
                    .map(|s| (s.suid_low, s.suid_high))
                    .collect();
                if self.qmi_traces.len() < 120 {
                    self.qmi_traces.push(format!(
                        "port={} SUID_REQ({:?}) suid={:#x}/{:#x} -> {} match(es) intents={}",
                        src_port,
                        dtype,
                        suid_lo,
                        suid_hi,
                        suids.len(),
                        self.guest_intents.len()
                    ));
                }
                let ev_pb = encode_suid_event_msg(suid_lo, suid_hi, &dtype, &suids);
                let ind_txn = self.next_ind_txn;
                self.next_ind_txn = self.next_ind_txn.wrapping_add(1).max(1);
                let ind = encode_sns_client_ind(ind_txn, client_id, &ev_pb);
                self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                    QRTR_TYPE_DATA,
                    QRTR_NODE_ADSP,
                    QRTR_PORT_SNS_CLIENT,
                    0,
                    src_node,
                    src_port,
                    &ind,
                ));
            } else if sns_msg_id == SNS_STD_MSGID_ATTR_REQ {
                let matched = VIRTUAL_SENSORS
                    .iter()
                    .find(|s| s.suid_low == suid_lo && s.suid_high == suid_hi);
                if self.qmi_traces.len() < 120 {
                    self.qmi_traces.push(format!(
                        "port={} ATTR_REQ suid={:#x}/{:#x} -> {:?} intents={}",
                        src_port,
                        suid_lo,
                        suid_hi,
                        matched.map(|s| s.data_type),
                        self.guest_intents.len()
                    ));
                }
                if let Some(spec) = matched {
                    let ev_pb = encode_attr_event_msg(spec);
                    let ind_txn = self.next_ind_txn;
                    self.next_ind_txn = self.next_ind_txn.wrapping_add(1).max(1);
                    let ind = encode_sns_client_ind(ind_txn, client_id, &ev_pb);
                    self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                        QRTR_TYPE_DATA,
                        QRTR_NODE_ADSP,
                        QRTR_PORT_SNS_CLIENT,
                        0,
                        src_node,
                        src_port,
                        &ind,
                    ));
                }
            } else if sns_msg_id == SNS_STD_SENSOR_MSGID_CONFIG
                || sns_msg_id == SNS_STD_SENSOR_MSGID_ON_CHANGE_CONFIG
                || (sns_msg_id == SNS_RESAMPLER_MSGID_CONFIG
                    && (suid_lo, suid_hi) == SUID_RESAMPLER)
            {
                let (target_dt, req_rate, is_onchange) =
                    if (suid_lo, suid_hi) == SUID_RESAMPLER && sns_msg_id == SNS_RESAMPLER_MSGID_CONFIG {
                        let (inner_suid, rate) = parse_resampler_config(inner_payload);
                        let dt = inner_suid.and_then(|(lo, hi)| {
                            VIRTUAL_SENSORS
                                .iter()
                                .find(|s| s.suid_low == lo && s.suid_high == hi)
                                .map(|s| s.data_type)
                        });
                        (dt, rate.unwrap_or(50.0), false)
                    } else {
                        let dt = VIRTUAL_SENSORS
                            .iter()
                            .find(|s| s.suid_low == suid_lo && s.suid_high == suid_hi)
                            .map(|s| s.data_type);
                        if sns_msg_id == SNS_STD_SENSOR_MSGID_ON_CHANGE_CONFIG {
                            (dt, 0.0, true)
                        } else {
                            let rate = parse_std_sensor_config_rate(inner_payload).unwrap_or(50.0);
                            (dt, rate, false)
                        }
                    };
                if let Some(dt) = target_dt {
                    if matches!(dt, "accel_cal" | "gyro_cal" | "mag_cal") {
                        // Host `HostSensorBridge` already delivers calibrated values; emit an
                        // immediate zero-bias `sns_cal_event` (`status = ACCURACY_HIGH = 3`)
                        // so `sensors.qsh.so` unlocks calibrated Gyro/Accel/Mag immediately.
                        let mut cal_pb = Vec::with_capacity(32);
                        for _ in 0..3 {
                            pb_write_float(&mut cal_pb, 1, 0.0); // bias = [0, 0, 0]
                        }
                        for _ in 0..3 {
                            pb_write_float(&mut cal_pb, 2, 1.0); // scale_factor = [1, 1, 1]
                        }
                        pb_write_varint_field(&mut cal_pb, 4, 3); // status = HIGH
                        let ev_pb = encode_sns_client_event_envelope_ts(
                            suid_lo,
                            suid_hi,
                            SNS_CAL_MSGID_EVENT,
                            self.qtimer_ticks_now(),
                            &cal_pb,
                        );
                        let ind_txn = self.next_ind_txn;
                        self.next_ind_txn = self.next_ind_txn.wrapping_add(1).max(1);
                        let ind = encode_sns_client_ind(ind_txn, client_id, &ev_pb);
                        self.pending_qrtr_tx.push_back(encode_qrtr_v1(
                            QRTR_TYPE_DATA,
                            QRTR_NODE_ADSP,
                            QRTR_PORT_SNS_CLIENT,
                            0,
                            src_node,
                            src_port,
                            &ind,
                        ));
                        return;
                    }
                    self.active_subs.insert(
                        (src_node, src_port, suid_lo, suid_hi),
                        GuestSensorSub {
                            src_node,
                            src_port,
                            client_id,
                            guest_suid: (suid_lo, suid_hi),
                            data_type: dt,
                            rate_hz: req_rate,
                        },
                    );
                    if is_onchange {
                        self.pending_sensor_cmds.push(SensorSubCommand::EnableOnChange {
                            data_type: dt.to_string(),
                        });
                    } else {
                        let max_rate = self
                            .active_subs
                            .values()
                            .filter(|s| s.data_type == dt)
                            .map(|s| s.rate_hz)
                            .fold(req_rate, f32::max);
                        self.pending_sensor_cmds.push(SensorSubCommand::EnableStreaming {
                            data_type: dt.to_string(),
                            rate_hz: max_rate,
                        });
                    }
                    if self.qmi_traces.len() < 120 {
                        self.qmi_traces.push(format!(
                            "port={} SUB '{}' msg={} rate={:.1}Hz onchange={} active_subs={}",
                            src_port,
                            dt,
                            sns_msg_id,
                            req_rate,
                            is_onchange,
                            self.active_subs.len()
                        ));
                    }
                }
            } else if sns_msg_id == SNS_CLIENT_MSGID_DISABLE {
                if let Some(removed) = self.active_subs.remove(&(src_node, src_port, suid_lo, suid_hi)) {
                    let still_used = self
                        .active_subs
                        .values()
                        .any(|s| s.data_type == removed.data_type);
                    if !still_used {
                        self.pending_sensor_cmds.push(SensorSubCommand::Disable {
                            data_type: removed.data_type.to_string(),
                        });
                    }
                }
            } else if self.qmi_traces.len() < 48 {
                self.qmi_traces.push(format!(
                    "port={} SNS_REQ msg_id={} suid={:#x}/{:#x} pb_len={} intents={}",
                    src_port,
                    sns_msg_id,
                    suid_lo,
                    suid_hi,
                    pb_req.len(),
                    self.guest_intents.len()
                ));
            }
        } else if self.qmi_traces.len() < 48 {
            self.qmi_traces.push(format!(
                "port={} SNS_REQ unparsed pb_len={} tlvs_len={}",
                src_port,
                pb_req.len(),
                tlvs.len()
            ));
        }
    }
}

impl Default for GlinkQrtrSensorHub {
    fn default() -> Self {
        Self::new()
    }
}

// --- GLINK / FIFO / QRTR / QMI / GPR / Protobuf wire helpers ---

pub fn build_gpr_packet(
    src_domain: u8,
    dst_domain: u8,
    src_port: u32,
    dst_port: u32,
    token: u32,
    opcode: u32,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (24 + payload.len()) as u32;
    let w0 = (6u32 << 4) | ((total_len & 0xffff) << 8);
    let mut rsp = Vec::with_capacity(total_len as usize);
    rsp.extend_from_slice(&w0.to_le_bytes());
    rsp.push(src_domain);
    rsp.push(dst_domain);
    rsp.extend_from_slice(&0u16.to_le_bytes());
    rsp.extend_from_slice(&src_port.to_le_bytes());
    rsp.extend_from_slice(&dst_port.to_le_bytes());
    rsp.extend_from_slice(&token.to_le_bytes());
    rsp.extend_from_slice(&opcode.to_le_bytes());
    rsp.extend_from_slice(payload);
    rsp
}

/// Build `DATA_CMD_RSP_WR_SH_MEM_EP_DATA_BUFFER_DONE_V2` (`0x0500_1004`).
#[allow(clippy::too_many_arguments)]
pub fn build_gpr_wr_done_v2(
    src_domain: u8,
    dst_domain: u8,
    src_port: u32,
    dst_port: u32,
    token: u32,
    data_addr_lsw: u32,
    data_addr_msw: u32,
    data_handle: u32,
    md_addr_lsw: u32,
    md_addr_msw: u32,
    md_handle: u32,
) -> Vec<u8> {
    const DATA_CMD_RSP_WR_SH_MEM_EP_DATA_BUFFER_DONE_V2: u32 = 0x0500_1004;
    let mut p = Vec::with_capacity(32);
    p.extend_from_slice(&data_addr_lsw.to_le_bytes());
    p.extend_from_slice(&data_addr_msw.to_le_bytes());
    p.extend_from_slice(&data_handle.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes()); // data_status = AR_EOK
    p.extend_from_slice(&md_addr_lsw.to_le_bytes());
    p.extend_from_slice(&md_addr_msw.to_le_bytes());
    p.extend_from_slice(&md_handle.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes()); // md_status = AR_EOK
    build_gpr_packet(
        src_domain,
        dst_domain,
        src_port,
        dst_port,
        token,
        DATA_CMD_RSP_WR_SH_MEM_EP_DATA_BUFFER_DONE_V2,
        &p,
    )
}

/// Build `DATA_CMD_RSP_RD_SH_MEM_EP_DATA_BUFFER_DONE_V2` (`0x0500_1005`).
#[allow(clippy::too_many_arguments)]
pub fn build_gpr_rd_done_v2(
    src_domain: u8,
    dst_domain: u8,
    src_port: u32,
    dst_port: u32,
    token: u32,
    data_addr_lsw: u32,
    data_addr_msw: u32,
    data_handle: u32,
    data_size: u32,
    md_addr_lsw: u32,
    md_addr_msw: u32,
    md_handle: u32,
) -> Vec<u8> {
    const DATA_CMD_RSP_RD_SH_MEM_EP_DATA_BUFFER_DONE_V2: u32 = 0x0500_1005;
    let mut p = Vec::with_capacity(64);
    p.extend_from_slice(&0u32.to_le_bytes()); // status = AR_EOK
    p.extend_from_slice(&0u32.to_le_bytes()); // data_status = AR_EOK
    p.extend_from_slice(&data_addr_lsw.to_le_bytes());
    p.extend_from_slice(&data_addr_msw.to_le_bytes());
    p.extend_from_slice(&data_handle.to_le_bytes());
    p.extend_from_slice(&data_size.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes()); // offset = 0
    p.extend_from_slice(&0u32.to_le_bytes()); // timestamp_lsw
    p.extend_from_slice(&0u32.to_le_bytes()); // timestamp_msw
    p.extend_from_slice(&0u32.to_le_bytes()); // flags
    p.extend_from_slice(&0u32.to_le_bytes()); // num_frames
    p.extend_from_slice(&0u32.to_le_bytes()); // md_status = AR_EOK
    p.extend_from_slice(&md_addr_lsw.to_le_bytes());
    p.extend_from_slice(&md_addr_msw.to_le_bytes());
    p.extend_from_slice(&md_handle.to_le_bytes());
    p.extend_from_slice(&0u32.to_le_bytes()); // md_size = 0
    build_gpr_packet(
        src_domain,
        dst_domain,
        src_port,
        dst_port,
        token,
        DATA_CMD_RSP_RD_SH_MEM_EP_DATA_BUFFER_DONE_V2,
        &p,
    )
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn fifo_avail(head: usize, tail: usize, size: usize) -> usize {
    if head >= tail {
        head - tail
    } else {
        size - tail + head
    }
}

fn fifo_free(head: usize, tail: usize, size: usize) -> usize {
    size.saturating_sub(fifo_avail(head, tail, size) + 8)
}

fn fifo_read<R: Fn(u64, &mut [u8]) -> bool>(
    base_pa: u64,
    fifo_size: usize,
    tail: usize,
    dst: &mut [u8],
    read_mem: &R,
) {
    let first = (fifo_size - tail).min(dst.len());
    let _ = read_mem(base_pa + tail as u64, &mut dst[..first]);
    if first < dst.len() {
        let _ = read_mem(base_pa, &mut dst[first..]);
    }
}

fn fifo_write<W: Fn(u64, &[u8]) -> bool>(
    base_pa: u64,
    fifo_size: usize,
    head: usize,
    src: &[u8],
    write_mem: &W,
) {
    let first = (fifo_size - head).min(src.len());
    let _ = write_mem(base_pa + head as u64, &src[..first]);
    if first < src.len() {
        let _ = write_mem(base_pa, &src[first..]);
    }
}

fn glink_frame_len_from_slice(slice: &[u8], cmd: u16, p2: u32) -> Option<usize> {
    match cmd {
        GLINK_CMD_OPEN => Some(8 + align8(p2 as usize)),
        GLINK_CMD_INTENT => Some(8 + (p2 as usize) * 8),
        GLINK_CMD_TX_DATA | GLINK_CMD_TX_DATA_CONT => {
            if slice.len() < 16 {
                return None;
            }
            let chunk_size = u32::from_le_bytes(slice[8..12].try_into().unwrap()) as usize;
            Some(16 + align8(chunk_size))
        }
        _ => Some(8),
    }
}

fn encode_glink_hdr(cmd: u16, p1: u16, p2: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&cmd.to_le_bytes());
    out.extend_from_slice(&p1.to_le_bytes());
    out.extend_from_slice(&p2.to_le_bytes());
    out
}

fn encode_glink_open(lcid: u16, name: &str) -> Vec<u8> {
    let name_bytes = name.as_bytes();
    let name_len = name_bytes.len() + 1;
    let total = 8 + align8(name_len);
    let mut out = vec![0u8; total];
    out[0..2].copy_from_slice(&GLINK_CMD_OPEN.to_le_bytes());
    out[2..4].copy_from_slice(&lcid.to_le_bytes());
    out[4..8].copy_from_slice(&(name_len as u32).to_le_bytes());
    out[8..8 + name_bytes.len()].copy_from_slice(name_bytes);
    out
}

fn encode_glink_tx_data(cid: u16, liid: u32, payload: &[u8]) -> Vec<u8> {
    let total = 16 + align8(payload.len());
    let mut out = vec![0u8; total];
    out[0..2].copy_from_slice(&GLINK_CMD_TX_DATA.to_le_bytes());
    out[2..4].copy_from_slice(&cid.to_le_bytes());
    out[4..8].copy_from_slice(&liid.to_le_bytes());
    out[8..12].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[12..16].copy_from_slice(&0u32.to_le_bytes()); // left_size = 0
    out[16..16 + payload.len()].copy_from_slice(payload);
    out
}

fn encode_qrtr_v1(
    ptype: u32,
    src_node: u32,
    src_port: u32,
    confirm_rx: u32,
    dst_node: u32,
    dst_port: u32,
    payload: &[u8],
) -> Vec<u8> {
    let total = 32 + align4(payload.len());
    let mut out = vec![0u8; total];
    out[0..4].copy_from_slice(&QRTR_PROTO_VER_1.to_le_bytes());
    out[4..8].copy_from_slice(&ptype.to_le_bytes());
    out[8..12].copy_from_slice(&src_node.to_le_bytes());
    out[12..16].copy_from_slice(&src_port.to_le_bytes());
    out[16..20].copy_from_slice(&confirm_rx.to_le_bytes());
    out[20..24].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    out[24..28].copy_from_slice(&dst_node.to_le_bytes());
    out[28..32].copy_from_slice(&dst_port.to_le_bytes());
    out[32..32 + payload.len()].copy_from_slice(payload);
    out
}

fn extract_qmi_sns_payload(tlvs: &[u8]) -> &[u8] {
    let mut pos = 0usize;
    while pos + 3 <= tlvs.len() {
        let t = tlvs[pos];
        let l = u16::from_le_bytes([tlvs[pos + 1], tlvs[pos + 2]]) as usize;
        pos += 3;
        if pos + l > tlvs.len() {
            break;
        }
        if t == 0x01 && l >= 2 {
            let pb_len = u16::from_le_bytes([tlvs[pos], tlvs[pos + 1]]) as usize;
            return &tlvs[pos + 2..(pos + 2 + pb_len).min(pos + l)];
        }
        pos += l;
    }
    &[]
}

fn encode_sns_client_resp(txn_id: u16, client_id: u64) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(28);
    // TLV 0x02: qmi_response_type_v01 (4 bytes: result=0, error=0)
    tlvs.push(0x02);
    tlvs.extend_from_slice(&4u16.to_le_bytes());
    tlvs.extend_from_slice(&0u32.to_le_bytes());
    // TLV 0x10: client_id (8 bytes)
    tlvs.push(0x10);
    tlvs.extend_from_slice(&8u16.to_le_bytes());
    tlvs.extend_from_slice(&client_id.to_le_bytes());
    // TLV 0x11: result (4 bytes: SNS_STD_ERROR_NO_ERROR = 0)
    tlvs.push(0x11);
    tlvs.extend_from_slice(&4u16.to_le_bytes());
    tlvs.extend_from_slice(&0u32.to_le_bytes());

    let mut out = Vec::with_capacity(7 + tlvs.len());
    out.push(QMI_CTL_RESP);
    out.extend_from_slice(&txn_id.to_le_bytes());
    out.extend_from_slice(&QMI_SNS_CLIENT_REQ_V01.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(&tlvs);
    out
}

fn encode_sns_client_ind(txn_id: u16, client_id: u64, pb_event: &[u8]) -> Vec<u8> {
    let mut tlvs = Vec::with_capacity(16 + pb_event.len());
    // TLV 0x01: client_id (8 bytes)
    tlvs.push(0x01);
    tlvs.extend_from_slice(&8u16.to_le_bytes());
    tlvs.extend_from_slice(&client_id.to_le_bytes());
    // TLV 0x02: payload (2-byte LE count + protobuf bytes)
    let tlv2_len = (2 + pb_event.len()) as u16;
    tlvs.push(0x02);
    tlvs.extend_from_slice(&tlv2_len.to_le_bytes());
    tlvs.extend_from_slice(&(pb_event.len() as u16).to_le_bytes());
    tlvs.extend_from_slice(pb_event);

    let mut out = Vec::with_capacity(7 + tlvs.len());
    out.push(QMI_CTL_IND);
    out.extend_from_slice(&txn_id.to_le_bytes());
    out.extend_from_slice(&QMI_SNS_CLIENT_REPORT_IND_V01.to_le_bytes());
    out.extend_from_slice(&(tlvs.len() as u16).to_le_bytes());
    out.extend_from_slice(&tlvs);
    out
}

// --- Minimal zero-dependency Protobuf wire codec for `sns_client_*` ---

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

fn pb_write_float(out: &mut Vec<u8>, field_num: u32, val: f32) {
    pb_write_varint(out, u64::from((field_num << 3) | 5));
    out.extend_from_slice(&val.to_le_bytes());
}

fn pb_encode_suid(lo: u64, hi: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(18);
    pb_write_fixed64(&mut b, 1, lo);
    pb_write_fixed64(&mut b, 2, hi);
    b
}

fn parse_pb_suid(data: &[u8]) -> Option<(u64, u64)> {
    let mut pos = 0;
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
            (_, 0) => {
                pb_read_varint(data, &mut pos)?;
            }
            (_, 1) => pos += 8,
            (_, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                pos = pos.saturating_add(l);
            }
            (_, 5) => pos += 4,
            _ => break,
        }
    }
    Some((lo, hi))
}

fn parse_sns_client_request(data: &[u8]) -> Option<(u64, u64, u32, &[u8])> {
    let mut pos = 0;
    let mut suid = (0u64, 0u64);
    let mut msg_id = 0u32;
    let mut req_payload: &[u8] = &[];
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
                if let Some(s) = parse_pb_suid(&data[pos..pos + l]) {
                    suid = s;
                }
                pos += l;
            }
            (2, 5) => {
                // `sns_client_request_msg.msg_id` is protobuf `fixed32` (wire type 5, tag 0x15)
                if pos + 4 > data.len() {
                    break;
                }
                msg_id = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                pos += 4;
            }
            (2, 0) => {
                msg_id = pb_read_varint(data, &mut pos)? as u32;
            }
            (4, 2) => {
                // `sns_std_request`: field 2 = `payload` bytes
                let l = pb_read_varint(data, &mut pos)? as usize;
                if pos + l > data.len() {
                    break;
                }
                let sub = &data[pos..pos + l];
                let mut sp = 0;
                while sp < sub.len() {
                    let stag = pb_read_varint(sub, &mut sp)?;
                    let sf = (stag >> 3) as u32;
                    let sw = (stag & 7) as u32;
                    match (sf, sw) {
                        (2, 2) => {
                            let sl = pb_read_varint(sub, &mut sp)? as usize;
                            if sp + sl <= sub.len() {
                                req_payload = &sub[sp..sp + sl];
                            }
                            sp = sp.saturating_add(sl);
                        }
                        (_, 0) => {
                            pb_read_varint(sub, &mut sp)?;
                        }
                        (_, 1) => sp += 8,
                        (_, 2) => {
                            let sl = pb_read_varint(sub, &mut sp)? as usize;
                            sp = sp.saturating_add(sl);
                        }
                        (_, 5) => sp += 4,
                        _ => break,
                    }
                }
                pos += l;
            }
            (_, 0) => {
                pb_read_varint(data, &mut pos)?;
            }
            (_, 1) => pos += 8,
            (_, 2) => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                pos = pos.saturating_add(l);
            }
            (_, 5) => pos += 4,
            _ => break,
        }
    }
    Some((suid.0, suid.1, msg_id, req_payload))
}

fn parse_suid_req_data_type(data: &[u8]) -> Option<String> {
    let mut pos = 0;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        if fnum == 1 && wtype == 2 {
            let l = pb_read_varint(data, &mut pos)? as usize;
            if pos + l <= data.len() {
                return Some(String::from_utf8_lossy(&data[pos..pos + l]).into_owned());
            }
            return None;
        }
        match wtype {
            0 => {
                pb_read_varint(data, &mut pos)?;
            }
            1 => pos += 8,
            2 => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                pos = pos.saturating_add(l);
            }
            5 => pos += 4,
            _ => break,
        }
    }
    None
}

fn encode_suid_event_msg(
    suid_lo: u64,
    suid_hi: u64,
    data_type: &str,
    suids: &[(u64, u64)],
) -> Vec<u8> {
    let mut suid_ev = Vec::new();
    pb_write_len_delim(&mut suid_ev, 1, data_type.as_bytes());
    for &(lo, hi) in suids {
        let sb = pb_encode_suid(lo, hi);
        pb_write_len_delim(&mut suid_ev, 2, &sb);
    }
    encode_sns_client_event_envelope(suid_lo, suid_hi, SNS_SUID_MSGID_EVENT, &suid_ev)
}

fn encode_attr_value_str(s: &str) -> Vec<u8> {
    let mut val = Vec::new();
    pb_write_len_delim(&mut val, 2, s.as_bytes()); // `str` field = 2
    let mut wrap = Vec::new();
    pb_write_len_delim(&mut wrap, 1, &val); // `values` field = 1
    wrap
}

fn pb_write_fixed32(out: &mut Vec<u8>, field_num: u32, v: u32) {
    pb_write_varint(out, ((field_num as u64) << 3) | 5);
    out.extend_from_slice(&v.to_le_bytes());
}

fn encode_attr_value_int(v: i64) -> Vec<u8> {
    let mut val = Vec::new();
    // `sns_std_attr_value.data.sint` is protobuf `sfixed64` (field 4, wire type 1, tag 0x21)
    pb_write_fixed64(&mut val, 4, v as u64);
    let mut wrap = Vec::new();
    pb_write_len_delim(&mut wrap, 1, &val);
    wrap
}

fn encode_attr_value_bool(b: bool) -> Vec<u8> {
    let mut val = Vec::new();
    // `sns_std_attr_value.data.boolean` is protobuf `bool` (field 5, wire type 0, tag 0x28)
    pb_write_varint_field(&mut val, 5, u64::from(b));
    let mut wrap = Vec::new();
    pb_write_len_delim(&mut wrap, 1, &val);
    wrap
}

fn encode_attr_value_float(f: f32) -> Vec<u8> {
    let mut val = Vec::new();
    pb_write_float(&mut val, 3, f); // `flt` field = 3
    let mut wrap = Vec::new();
    pb_write_len_delim(&mut wrap, 1, &val);
    wrap
}

fn encode_attr_value_floats(vals: &[f32]) -> Vec<u8> {
    let mut wrap = Vec::new();
    for &f in vals {
        let mut val = Vec::new();
        pb_write_float(&mut val, 3, f);
        pb_write_len_delim(&mut wrap, 1, &val);
    }
    wrap
}

fn encode_attr_value_range(min_v: f32, max_v: f32) -> Vec<u8> {
    let mut v1 = Vec::new();
    pb_write_float(&mut v1, 3, min_v);
    let mut v2 = Vec::new();
    pb_write_float(&mut v2, 3, max_v);
    let mut inner = Vec::new();
    pb_write_len_delim(&mut inner, 1, &v1);
    pb_write_len_delim(&mut inner, 1, &v2);
    let mut subtype_val = Vec::new();
    pb_write_len_delim(&mut subtype_val, 1, &inner); // `subtype` field = 1
    let mut wrap = Vec::new();
    pb_write_len_delim(&mut wrap, 1, &subtype_val);
    wrap
}

fn push_attr(attrs: &mut Vec<u8>, attr_id: i32, value_bytes: &[u8]) {
    let mut attr = Vec::new();
    pb_write_varint_field(&mut attr, 1, attr_id as u64);
    pb_write_len_delim(&mut attr, 2, value_bytes);
    pb_write_len_delim(attrs, 1, &attr);
}

fn encode_attr_event_msg(spec: &VirtualSensorSpec) -> Vec<u8> {
    let mut attrs = Vec::new();
    push_attr(&mut attrs, ATTR_NAME, &encode_attr_value_str(spec.name));
    push_attr(&mut attrs, ATTR_VENDOR, &encode_attr_value_str(spec.vendor));
    push_attr(&mut attrs, ATTR_TYPE, &encode_attr_value_str(spec.data_type));
    push_attr(&mut attrs, ATTR_AVAILABLE, &encode_attr_value_bool(true));
    push_attr(&mut attrs, ATTR_VERSION, &encode_attr_value_int(1));
    push_attr(&mut attrs, ATTR_API, &encode_attr_value_str(spec.proto_api));
    if spec.stream_type == 0 {
        let rates: Vec<f32> = [5.0, 10.0, 25.0, 50.0, spec.rate_hz]
            .into_iter()
            .filter(|&r| r <= spec.rate_hz)
            .collect();
        push_attr(&mut attrs, ATTR_RATES, &encode_attr_value_floats(&rates));
    } else {
        push_attr(&mut attrs, ATTR_RATES, &encode_attr_value_float(spec.rate_hz));
    }
    push_attr(&mut attrs, ATTR_RESOLUTIONS, &encode_attr_value_float(spec.resolution));
    push_attr(&mut attrs, ATTR_FIFO_SIZE, &encode_attr_value_int(64));
    push_attr(&mut attrs, ATTR_ACTIVE_CURRENT, &encode_attr_value_int(150));
    push_attr(&mut attrs, ATTR_SLEEP_CURRENT, &encode_attr_value_int(5));
    push_attr(
        &mut attrs,
        ATTR_RANGES,
        &encode_attr_value_range(spec.min_range, spec.max_range),
    );
    push_attr(&mut attrs, ATTR_OP_MODES, &encode_attr_value_str("NORMAL"));
    push_attr(&mut attrs, ATTR_DRI, &encode_attr_value_bool(false));
    push_attr(&mut attrs, ATTR_STREAM_SYNC, &encode_attr_value_bool(false));
    push_attr(&mut attrs, ATTR_EVENT_SIZE, &encode_attr_value_int(16));
    push_attr(&mut attrs, ATTR_STREAM_TYPE, &encode_attr_value_int(spec.stream_type));
    push_attr(&mut attrs, ATTR_DYNAMIC, &encode_attr_value_bool(false));
    // `SNS_STD_SENSOR_RIGID_BODY_TYPE_DISPLAY = 0` (mandatory for `sensors.qsh.so` pairing)
    push_attr(&mut attrs, ATTR_RIGID_BODY, &encode_attr_value_int(0));
    push_attr(
        &mut attrs,
        ATTR_PHYSICAL_SENSOR,
        &encode_attr_value_bool(spec.physical),
    );
    push_attr(
        &mut attrs,
        ATTR_SELECTED_RESOLUTION,
        &encode_attr_value_float(spec.resolution),
    );
    push_attr(
        &mut attrs,
        ATTR_SELECTED_RANGE,
        &encode_attr_value_range(spec.min_range, spec.max_range),
    );
    encode_sns_client_event_envelope(spec.suid_low, spec.suid_high, SNS_STD_MSGID_ATTR_EVENT, &attrs)
}

fn parse_std_sensor_config_rate(data: &[u8]) -> Option<f32> {
    let mut pos = 0usize;
    while pos < data.len() {
        let tag = pb_read_varint(data, &mut pos)?;
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        if fnum == 1 && wtype == 5 && pos + 4 <= data.len() {
            let r = f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
            return r.is_finite().then_some(r);
        }
        match wtype {
            0 => {
                pb_read_varint(data, &mut pos)?;
            }
            1 => pos = pos.saturating_add(8),
            2 => {
                let l = pb_read_varint(data, &mut pos)? as usize;
                pos = pos.saturating_add(l);
            }
            5 => pos = pos.saturating_add(4),
            _ => break,
        }
    }
    None
}

fn parse_resampler_config(data: &[u8]) -> (Option<(u64, u64)>, Option<f32>) {
    let mut pos = 0usize;
    let mut suid = None;
    let mut rate = None;
    while pos < data.len() {
        let Some(tag) = pb_read_varint(data, &mut pos) else {
            break;
        };
        let fnum = (tag >> 3) as u32;
        let wtype = (tag & 7) as u32;
        match (fnum, wtype) {
            (1, 2) => {
                let Some(l) = pb_read_varint(data, &mut pos) else {
                    break;
                };
                let l = l as usize;
                if pos + l <= data.len() {
                    suid = parse_pb_suid(&data[pos..pos + l]);
                }
                pos = pos.saturating_add(l);
            }
            (2, 5) if pos + 4 <= data.len() => {
                let r = f32::from_le_bytes(data[pos..pos + 4].try_into().unwrap());
                if r.is_finite() {
                    rate = Some(r);
                }
                pos += 4;
            }
            (_, 0) => {
                if pb_read_varint(data, &mut pos).is_none() {
                    break;
                }
            }
            (_, 1) => pos = pos.saturating_add(8),
            (_, 2) => {
                let Some(l) = pb_read_varint(data, &mut pos) else {
                    break;
                };
                pos = pos.saturating_add(l as usize);
            }
            (_, 5) => pos = pos.saturating_add(4),
            _ => break,
        }
    }
    (suid, rate)
}

fn encode_sns_client_event_envelope(suid_lo: u64, suid_hi: u64, msg_id: u32, payload: &[u8]) -> Vec<u8> {
    encode_sns_client_event_envelope_ts(suid_lo, suid_hi, msg_id, 1_000_000, payload)
}

fn encode_sns_client_event_envelope_ts(
    suid_lo: u64,
    suid_hi: u64,
    msg_id: u32,
    timestamp_ticks: u64,
    payload: &[u8],
) -> Vec<u8> {
    let mut ev = Vec::new();
    // `sns_client_event.msg_id` is protobuf `fixed32` (field 1, wire type 5, tag 0x0d)
    pb_write_fixed32(&mut ev, 1, msg_id);
    // `sns_client_event.timestamp` is protobuf `fixed64` (field 2, wire type 1, tag 0x11)
    pb_write_fixed64(&mut ev, 2, timestamp_ticks);
    pb_write_len_delim(&mut ev, 3, payload);

    let mut msg = Vec::new();
    let suid_pb = pb_encode_suid(suid_lo, suid_hi);
    pb_write_len_delim(&mut msg, 1, &suid_pb);
    pb_write_len_delim(&mut msg, 2, &ev);
    msg
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipcc_doorbell_and_sensor_hub_suid_roundtrip() {
        let mut ipcc = Sm8750Ipcc::new(SM8750_IPCC_BASE, SM8750_IPCC_SIZE);
        ipcc.write(IPCC_REG_SEND_ID, AccessWidth::U32, u64::from(Sm8750Ipcc::encode_id(3, 0)));
        assert_eq!(ipcc.take_sent_doorbell(), Some((3, 0)));
        ipcc.queue_recv(3, 0);
        // Masked signal stays queued until RECV_SIGNAL_ENABLE is written
        assert!(!ipcc.has_pending_irq());
        assert_eq!(ipcc.read(IPCC_REG_RECV_ID, AccessWidth::U32), u64::from(IPCC_NO_PENDING_IRQ));
        ipcc.write(
            IPCC_REG_RECV_SIGNAL_ENABLE,
            AccessWidth::U32,
            u64::from(Sm8750Ipcc::encode_id(3, 0)),
        );
        assert!(ipcc.has_pending_irq());
        assert_eq!(
            ipcc.read(IPCC_REG_RECV_ID, AccessWidth::U32),
            u64::from(Sm8750Ipcc::encode_id(3, 0))
        );
        assert_eq!(ipcc.read(IPCC_REG_RECV_ID, AccessWidth::U32), u64::from(IPCC_NO_PENDING_IRQ));

        // Build a QMI SNS_CLIENT_REQ_V01 querying "accel" SUID (wire-accurate fixed32 msg_id)
        const SUID_LOOKUP_UUID: u64 = 0xabab_abab_abab_abab;
        let mut suid_req = Vec::new();
        pb_write_len_delim(&mut suid_req, 1, b"accel");
        let mut std_req = Vec::new();
        pb_write_len_delim(&mut std_req, 2, &suid_req);
        let mut cli_req = Vec::new();
        pb_write_len_delim(&mut cli_req, 1, &pb_encode_suid(SUID_LOOKUP_UUID, SUID_LOOKUP_UUID));
        pb_write_fixed32(&mut cli_req, 2, SNS_SUID_MSGID_REQ);
        pb_write_len_delim(&mut cli_req, 4, &std_req);

        let mut qmi = Vec::new();
        qmi.push(QMI_CTL_REQ);
        qmi.extend_from_slice(&1u16.to_le_bytes());
        qmi.extend_from_slice(&QMI_SNS_CLIENT_REQ_V01.to_le_bytes());
        let tlv_len = (2 + cli_req.len()) as u16;
        let msg_len = 3 + tlv_len;
        qmi.extend_from_slice(&msg_len.to_le_bytes());
        qmi.push(0x01);
        qmi.extend_from_slice(&tlv_len.to_le_bytes());
        qmi.extend_from_slice(&(cli_req.len() as u16).to_le_bytes());
        qmi.extend_from_slice(&cli_req);

        let mut hub = GlinkQrtrSensorHub::new();
        hub.handle_sns_qmi_req(1, 55, &qmi);
        assert_eq!(hub.total_qmi_reqs, 1);
        // Should enqueue both QMI RESP and QMI IND
        assert_eq!(hub.pending_qrtr_tx.len(), 2);
    }

    #[test]
    fn glink_swapped_guest_cids_do_not_collide_or_leak_intents() {
        let mut hub = GlinkQrtrSensorHub::new();
        let mut out = Vec::new();
        // Guest opens adsp_apps as lcid=1 and IPCRTR as lcid=2 (reverse of remote order)
        hub.handle_glink_frame(GLINK_CMD_OPEN, 1, 10, b"adsp_apps\0", &mut out);
        hub.handle_glink_frame(GLINK_CMD_OPEN, 2, 7, b"IPCRTR\0", &mut out);
        assert_eq!(hub.guest_gpr_cid, Some(1));
        assert_eq!(hub.guest_ipcrtr_cid, Some(2));
        // Guest ACKs our remote CIDs
        hub.handle_glink_frame(GLINK_CMD_OPEN_ACK, hub.remote_cid, 0, &[], &mut out);
        hub.handle_glink_frame(GLINK_CMD_OPEN_ACK, hub.remote_gpr_cid, 0, &[], &mut out);
        assert!(hub.remote_ipcrtr_acked && hub.remote_gpr_acked);
        // Guest posts 1 intent on adsp_apps (lcid=1) and 1 intent on IPCRTR (lcid=2)
        let mut i1 = Vec::new();
        i1.extend_from_slice(&1024u32.to_le_bytes());
        i1.extend_from_slice(&100u32.to_le_bytes());
        hub.handle_glink_frame(GLINK_CMD_INTENT, 1, 1, &i1, &mut out);
        let mut i2 = Vec::new();
        i2.extend_from_slice(&2048u32.to_le_bytes());
        i2.extend_from_slice(&200u32.to_le_bytes());
        hub.handle_glink_frame(GLINK_CMD_INTENT, 2, 1, &i2, &mut out);
        assert_eq!(hub.guest_gpr_intents.len(), 1);
        assert_eq!(hub.guest_intents.len(), 1);
        // Guest recycles its IPCRTR intent using its own lcid (2)
        hub.guest_intents.clear();
        hub.handle_glink_frame(GLINK_CMD_RX_DONE_W_REUSE, 2, 200, &[], &mut out);
        assert_eq!(hub.guest_intents.len(), 1);
        assert_eq!(hub.guest_intents[0], (200, 2048));
    }

    #[test]
    fn audioreach_vol_ctrl_mc_gain_v2_mute_and_soundtrigger_get_cfg() {
        let mut hub = GlinkQrtrSensorHub::new();

        // Build APM_CMD_SET_CFG containing PARAM_ID_VOL_CTRL_MASTER_GAIN (0x0800_1035, 0.5x = 0x1000)
        // and PARAM_ID_VOL_CTRL_MULTICHANNEL_GAIN_V2 (0x0800_1038, 0.5x = 0x0800_0000 Q28)
        // on session src_port=0x2015, dst_port=0x4069 (deep_buffer).
        let mut cfg_master = Vec::new();
        cfg_master.extend_from_slice(&0x4069u32.to_le_bytes()); // miid
        cfg_master.extend_from_slice(&0x0800_1035u32.to_le_bytes()); // MASTER_GAIN
        cfg_master.extend_from_slice(&4u32.to_le_bytes()); // param_size
        cfg_master.extend_from_slice(&0u32.to_le_bytes()); // err_code
        cfg_master.extend_from_slice(&0x1000u32.to_le_bytes()); // Q13 0.5x
        let pkt_master = build_gpr_packet(2, 3, 0x2015, 0x4069, 1, 0x0100_1006, &cfg_master);
        hub.handle_gpr_packet(&pkt_master);

        let mut cfg_mc = Vec::new();
        cfg_mc.extend_from_slice(&0x4069u32.to_le_bytes());
        cfg_mc.extend_from_slice(&0x0800_1038u32.to_le_bytes()); // MC_GAIN_V2
        cfg_mc.extend_from_slice(&16u32.to_le_bytes());
        cfg_mc.extend_from_slice(&0u32.to_le_bytes());
        cfg_mc.extend_from_slice(&1u32.to_le_bytes()); // num_config = 1
        cfg_mc.extend_from_slice(&3u32.to_le_bytes()); // ch_mask_lsw
        cfg_mc.extend_from_slice(&0u32.to_le_bytes()); // ch_mask_msw
        cfg_mc.extend_from_slice(&0x0800_0000u32.to_le_bytes()); // Q28 0.5x
        let pkt_mc = build_gpr_packet(2, 3, 0x2015, 0x4069, 2, 0x0100_1006, &cfg_mc);
        hub.handle_gpr_packet(&pkt_mc);

        // Multiplicative effective gain: 0.5 * 0.5 = 0.25 (0x0400_0000 Q28), unmuted
        let (eff_gain, muted) = hub.effective_audio_gain(0x2015, 0x4069);
        assert_eq!(eff_gain, 0x0400_0000);
        assert!(!muted);

        // PARAM_ID_VOL_CTRL_MULTICHANNEL_MUTE_V2 (0x0800_1039) mutes cleanly
        let mut cfg_mute = Vec::new();
        cfg_mute.extend_from_slice(&0x4069u32.to_le_bytes());
        cfg_mute.extend_from_slice(&0x0800_1039u32.to_le_bytes());
        cfg_mute.extend_from_slice(&16u32.to_le_bytes());
        cfg_mute.extend_from_slice(&0u32.to_le_bytes());
        cfg_mute.extend_from_slice(&1u32.to_le_bytes());
        cfg_mute.extend_from_slice(&3u32.to_le_bytes());
        cfg_mute.extend_from_slice(&0u32.to_le_bytes());
        cfg_mute.extend_from_slice(&1u32.to_le_bytes()); // muted = 1
        let pkt_mute = build_gpr_packet(2, 3, 0x2015, 0x4069, 3, 0x0100_1006, &cfg_mute);
        hub.handle_gpr_packet(&pkt_mute);
        assert!(hub.effective_audio_gain(0x2015, 0x4069).1);

        // APM_CMD_GRAPH_CLOSE (0x0100_1004) clears per-session volume/mute state
        let pkt_close = build_gpr_packet(2, 3, 0x2015, 1, 4, 0x0100_1004, &[]);
        hub.handle_gpr_packet(&pkt_close);
        assert_eq!(hub.effective_audio_gain(0x2015, 0x4069), (0x1000_0000, false));

        // APM_CMD_GET_CFG (0x0100_1007) on SoundTrigger module (0x463b) returns AR_EUNSUPPORTED (5)
        hub.pending_gpr_tx.clear();
        let pkt_st_get = build_gpr_packet(2, 3, 0x2011, 0x463b, 5, 0x0100_1007, &[]);
        hub.handle_gpr_packet(&pkt_st_get);
        let rsp = hub.pending_gpr_tx.pop_front().expect("GPR response expected");
        let status = u32::from_le_bytes(rsp[28..32].try_into().unwrap());
        assert_eq!(status, 5);
    }
}
