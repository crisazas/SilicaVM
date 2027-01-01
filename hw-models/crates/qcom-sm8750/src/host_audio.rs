// SPDX-License-Identifier: GPL-3.0-only

//! HAL-free direct Qualcomm AGM + AudioRoute host audio & LRA haptics bridge for SM8750.
//!
//! Opens `/vendor/lib64/libagm.so` and `/vendor/lib64/libaudioroute.so` directly in-process
//! (talking to `/dev/aud_pasthru_adsp`, `/dev/msm_audio_ion`, `/dev/snd/controlC0`, and
//! `audioadsprpcd`) with ZERO Android audio HALs (`audioserver`, `vendor.audio-hal-aidl`,
//! and `vendor.secaudiohal-aidl` remain stopped on the host).
//!
//! Provides three isolated, lazy-opened, auto-idling hardware streams on Galaxy S25:
//! - Stereo Speaker RX (`TDM-LPAIF-RX-PRIMARY`, route `"speaker"`, session 100)
//! - Main Microphone TX (`CODEC_DMA-LPAIF_RXTX-TX-3`, route `"main-mic"`, session 101)
//! - CS40L26A LRA Haptics (`MI2S-LPAIF-RX-SECONDARY`, route `"haptics-dev"`, session 102)

use std::collections::{BTreeMap, VecDeque};
use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

const AGM_DIR_RX: u32 = 1;
const AGM_DIR_TX: u32 = 2;
const AGM_SESSION_DEFAULT: u32 = 0;
const AGM_DATA_BLOCKING: u32 = 1;
const AGM_FORMAT_PCM_S16_LE: u32 = 2;
const AGM_FORMAT_PCM_S24_LE: u32 = 3;
const AGM_FORMAT_PCM_S32_LE: u32 = 5;
const AGM_DATA_FORMAT_FIXED_POINT: u32 = 1;

// Qualcomm AudioReach KV constants (`kvh2xml.h` / SM8750 `usecaseKvManager.xml`)
const KV_STREAMRX: u32 = 0xA100_0000;
const KV_PCM_LL_PLAYBACK: u32 = 0xA100_000E;
const KV_HAPTICS_PLAYBACK: u32 = 0xA100_0015;
const KV_DEVICERX: u32 = 0xA200_0000;
const KV_SPEAKER: u32 = 0xA200_0001;
const KV_HAPTICS_DEVICE: u32 = 0xA200_0009;
const KV_DEVICETX: u32 = 0xA300_0000;
const KV_SPEAKER_MIC: u32 = 0xA300_0001;
const KV_VOLUME: u32 = 0xA400_0000;
const KV_LEVEL_15: u32 = 15;
const KV_SAMPLINGRATE: u32 = 0xA500_0000;
const KV_BITWIDTH: u32 = 0xA600_0000;
const KV_INSTANCE: u32 = 0xAB00_0000;
const KV_DEVICEPP_RX: u32 = 0xAC00_0000;
const KV_DEVICEPP_RX_AUDIO_MBDRC: u32 = 0xAC00_0002;
const KV_STREAMTX: u32 = 0xB100_0000;
const KV_RAW_RECORD: u32 = 0xB100_0009;
const KV_GAIN: u32 = 0xD200_0000;

// Qualcomm AudioReach module tag & param IDs
const TAG_MUTE: u32 = 0xC000_0007;
const TAG_STREAM_VOLUME: u32 = 0xC000_000D;
const TAG_DEVICE_PP_MFC: u32 = 0xC000_0011;
const PER_STREAM_PER_DEVICE_MFC: u32 = 0xC000_0019;
const TAG_MFC_SPEAKER_SWAP: u32 = 0xC000_0039;
const TAG_DEVICE_MUX: u32 = 0xC000_0040;
const TAG_KEY_SLOT_MASK: u32 = 0xE000_0000;
const PARAM_ID_MFC_OUTPUT_MEDIA_FORMAT: u32 = 0x0800_1024;
const PARAM_ID_VOL_CTRL_MASTER_GAIN: u32 = 0x0800_1035;
const PARAM_ID_VOL_CTRL_MUTE_CONFIG: u32 = 0x0800_1036;
const VOL_CTRL_UNITY_Q13: u16 = 0x2000;

const RX_SESSION_ID: u32 = 100;
const TX_SESSION_ID: u32 = 101;
const HAP_SESSION_ID: u32 = 102;

const SPK_AIF_NAME: &str = "TDM-LPAIF-RX-PRIMARY";
const MIC_AIF_NAME: &str = "CODEC_DMA-LPAIF_RXTX-TX-3";
const HAP_AIF_NAME: &str = "MI2S-LPAIF-RX-SECONDARY";
const MIXER_PATHS_XML: &str = "/vendor/etc/audio/sku_sun/mixer_paths.xml";

#[repr(C)]
#[derive(Clone, Copy)]
struct AifInfo {
    aif_name: [u8; 32],
    dir: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AgmMediaConfig {
    rate: u32,
    channels: u32,
    format: u32,
    data_format: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AgmBufferConfig {
    count: u32,
    size: usize,
    max_metadata_size: usize,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AgmSessionConfig {
    dir: u32,
    sess_mode: u32,
    start_threshold: u32,
    stop_threshold: u32,
    codec: [u8; 32],
    data_mode: u32,
    sess_flags: u32,
}

type FnAgmInit = unsafe extern "C" fn() -> c_int;
type FnAgmDeinit = unsafe extern "C" fn() -> c_int;
type FnAgmGetAifInfoList = unsafe extern "C" fn(*mut AifInfo, *mut usize) -> c_int;
type FnAgmAifSetMediaConfig = unsafe extern "C" fn(u32, *mut AgmMediaConfig) -> c_int;
type FnAgmAifSetMetadata = unsafe extern "C" fn(u32, u32, *mut u8) -> c_int;
type FnAgmSessionSetMetadata = unsafe extern "C" fn(u32, u32, *mut u8) -> c_int;
type FnAgmSessionAifSetMetadata = unsafe extern "C" fn(u32, u32, u32, *mut u8) -> c_int;
type FnAgmSessionAifConnect = unsafe extern "C" fn(u32, u32, bool) -> c_int;
type FnAgmSessionAifGetTagModuleInfo =
    unsafe extern "C" fn(u32, u32, *mut c_void, *mut usize) -> c_int;
type FnAgmSessionAifSetParams = unsafe extern "C" fn(u32, u32, *mut c_void, usize) -> c_int;
type FnAgmSessionSetParams = unsafe extern "C" fn(u32, *mut c_void, usize) -> c_int;
type FnAgmSetParamsWithTag = unsafe extern "C" fn(u32, u32, *mut c_void) -> c_int;
type FnAgmSessionOpen = unsafe extern "C" fn(u32, u32, *mut u64) -> c_int;
type FnAgmSessionSetConfig = unsafe extern "C" fn(
    u64,
    *mut AgmSessionConfig,
    *mut AgmMediaConfig,
    *mut AgmBufferConfig,
) -> c_int;
type FnAgmSessionPrepare = unsafe extern "C" fn(u64) -> c_int;
type FnAgmSessionStart = unsafe extern "C" fn(u64) -> c_int;
type FnAgmSessionWrite = unsafe extern "C" fn(u64, *mut c_void, *mut usize) -> c_int;
type FnAgmSessionRead = unsafe extern "C" fn(u64, *mut c_void, *mut usize) -> c_int;
type FnAgmSessionStop = unsafe extern "C" fn(u64) -> c_int;
type FnAgmSessionClose = unsafe extern "C" fn(u64) -> c_int;

type FnAudioRouteInit = unsafe extern "C" fn(c_uint, *const c_char) -> *mut c_void;
type FnAudioRouteFree = unsafe extern "C" fn(*mut c_void);
type FnAudioRouteApply = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;
type FnAudioRouteReset = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

struct AgmApi {
    _libagm: *mut c_void,
    _libar: *mut c_void,
    ar_handle: *mut c_void,
    agm_deinit: FnAgmDeinit,
    agm_aif_set_media_config: FnAgmAifSetMediaConfig,
    agm_aif_set_metadata: FnAgmAifSetMetadata,
    agm_session_set_metadata: FnAgmSessionSetMetadata,
    agm_session_aif_set_metadata: FnAgmSessionAifSetMetadata,
    agm_session_aif_connect: FnAgmSessionAifConnect,
    agm_session_aif_get_tag_module_info: FnAgmSessionAifGetTagModuleInfo,
    agm_session_aif_set_params: FnAgmSessionAifSetParams,
    agm_session_set_params: FnAgmSessionSetParams,
    agm_set_params_with_tag: FnAgmSetParamsWithTag,
    agm_session_open: FnAgmSessionOpen,
    agm_session_set_config: FnAgmSessionSetConfig,
    agm_session_prepare: FnAgmSessionPrepare,
    agm_session_start: FnAgmSessionStart,
    agm_session_write: FnAgmSessionWrite,
    agm_session_read: FnAgmSessionRead,
    agm_session_stop: FnAgmSessionStop,
    agm_session_close: FnAgmSessionClose,
    audio_route_free: FnAudioRouteFree,
    audio_route_apply: FnAudioRouteApply,
    audio_route_reset: FnAudioRouteReset,
    spk_aif: Option<u32>,
    mic_aif: Option<u32>,
    hap_aif: Option<u32>,
    ctl_lock: Mutex<()>,
}

unsafe impl Send for AgmApi {}
unsafe impl Sync for AgmApi {}

unsafe fn load_sym<T>(lib: *mut c_void, name: &str) -> Result<T, String> {
    let cname = CString::new(name).map_err(|e| e.to_string())?;
    let ptr = libc::dlsym(lib, cname.as_ptr());
    if ptr.is_null() {
        let err = libc::dlerror();
        let msg = if err.is_null() {
            "unknown dlerror".to_string()
        } else {
            CStr::from_ptr(err).to_string_lossy().into_owned()
        };
        return Err(format!("dlsym({name}) failed: {msg}"));
    }
    Ok(std::mem::transmute_copy(&ptr))
}

fn boost_audio_thread() {
    unsafe {
        let param = libc::sched_param { sched_priority: 10 };
        if libc::sched_setscheduler(0, libc::SCHED_FIFO, &param) != 0 {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, -16);
        }
    }
}

fn pack_meta(gkv: &[(u32, u32)], ckv: &[(u32, u32)], include_ckv: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&(gkv.len() as u32).to_le_bytes());
    for &(k, v) in gkv {
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
    if !include_ckv {
        return out;
    }
    out.extend_from_slice(&(ckv.len() as u32).to_le_bytes());
    for &(k, v) in ckv {
        out.extend_from_slice(&k.to_le_bytes());
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out
}

fn bits_to_agm_fmt(bits: u16) -> u32 {
    match bits {
        32 => AGM_FORMAT_PCM_S32_LE,
        24 => AGM_FORMAT_PCM_S24_LE,
        _ => AGM_FORMAT_PCM_S16_LE,
    }
}

impl AgmApi {
    fn open(log: &(dyn Fn(&str) + Send + Sync)) -> Result<Self, String> {
        unsafe {
            let p_agm = CString::new("/vendor/lib64/libagm.so").unwrap();
            let libagm = libc::dlopen(p_agm.as_ptr(), libc::RTLD_NOW | libc::RTLD_GLOBAL);
            if libagm.is_null() {
                let err = libc::dlerror();
                let msg = if err.is_null() {
                    "unknown".to_string()
                } else {
                    CStr::from_ptr(err).to_string_lossy().into_owned()
                };
                return Err(format!("dlopen(libagm.so) failed: {msg}"));
            }
            let p_ar = CString::new("/vendor/lib64/libaudioroute.so").unwrap();
            let libar = libc::dlopen(p_ar.as_ptr(), libc::RTLD_NOW);
            if libar.is_null() {
                let err = libc::dlerror();
                let msg = if err.is_null() {
                    "unknown".to_string()
                } else {
                    CStr::from_ptr(err).to_string_lossy().into_owned()
                };
                return Err(format!("dlopen(libaudioroute.so) failed: {msg}"));
            }

            let agm_init: FnAgmInit = load_sym(libagm, "agm_init")?;
            let agm_deinit: FnAgmDeinit = load_sym(libagm, "agm_deinit")?;
            let agm_get_aif_info_list: FnAgmGetAifInfoList =
                load_sym(libagm, "agm_get_aif_info_list")?;
            let agm_aif_set_media_config: FnAgmAifSetMediaConfig =
                load_sym(libagm, "agm_aif_set_media_config")?;
            let agm_aif_set_metadata: FnAgmAifSetMetadata =
                load_sym(libagm, "agm_aif_set_metadata")?;
            let agm_session_set_metadata: FnAgmSessionSetMetadata =
                load_sym(libagm, "agm_session_set_metadata")?;
            let agm_session_aif_set_metadata: FnAgmSessionAifSetMetadata =
                load_sym(libagm, "agm_session_aif_set_metadata")?;
            let agm_session_aif_connect: FnAgmSessionAifConnect =
                load_sym(libagm, "agm_session_aif_connect")?;
            let agm_session_aif_get_tag_module_info: FnAgmSessionAifGetTagModuleInfo =
                load_sym(libagm, "agm_session_aif_get_tag_module_info")?;
            let agm_session_aif_set_params: FnAgmSessionAifSetParams =
                load_sym(libagm, "agm_session_aif_set_params")?;
            let agm_session_set_params: FnAgmSessionSetParams =
                load_sym(libagm, "agm_session_set_params")?;
            let agm_set_params_with_tag: FnAgmSetParamsWithTag =
                load_sym(libagm, "agm_set_params_with_tag")?;
            let agm_session_open: FnAgmSessionOpen = load_sym(libagm, "agm_session_open")?;
            let agm_session_set_config: FnAgmSessionSetConfig =
                load_sym(libagm, "agm_session_set_config")?;
            let agm_session_prepare: FnAgmSessionPrepare =
                load_sym(libagm, "agm_session_prepare")?;
            let agm_session_start: FnAgmSessionStart = load_sym(libagm, "agm_session_start")?;
            let agm_session_write: FnAgmSessionWrite = load_sym(libagm, "agm_session_write")?;
            let agm_session_read: FnAgmSessionRead = load_sym(libagm, "agm_session_read")?;
            let agm_session_stop: FnAgmSessionStop = load_sym(libagm, "agm_session_stop")?;
            let agm_session_close: FnAgmSessionClose = load_sym(libagm, "agm_session_close")?;

            let audio_route_init: FnAudioRouteInit = load_sym(libar, "audio_route_init")?;
            let audio_route_free: FnAudioRouteFree = load_sym(libar, "audio_route_free")?;
            let audio_route_apply: FnAudioRouteApply =
                load_sym(libar, "audio_route_apply_and_update_path")?;
            let audio_route_reset: FnAudioRouteReset =
                load_sym(libar, "audio_route_reset_and_update_path")?;

            let rc = agm_init();
            if rc != 0 {
                return Err(format!("agm_init() returned {rc}"));
            }

            let mut n_aif: usize = 0;
            let rc = agm_get_aif_info_list(std::ptr::null_mut(), &mut n_aif);
            if rc != 0 || n_aif == 0 {
                let _ = agm_deinit();
                return Err(format!("agm_get_aif_info_list(count) rc={rc} n={n_aif}"));
            }
            let mut list = vec![
                AifInfo {
                    aif_name: [0u8; 32],
                    dir: 0,
                };
                n_aif
            ];
            let rc = agm_get_aif_info_list(list.as_mut_ptr(), &mut n_aif);
            if rc != 0 {
                let _ = agm_deinit();
                return Err(format!("agm_get_aif_info_list(fill) rc={rc}"));
            }

            let mut spk_aif = None;
            let mut mic_aif = None;
            let mut hap_aif = None;
            for (idx, item) in list.iter().enumerate() {
                let end = item.aif_name.iter().position(|&b| b == 0).unwrap_or(32);
                let name = std::str::from_utf8(&item.aif_name[..end]).unwrap_or("");
                if name == SPK_AIF_NAME {
                    spk_aif = Some(idx as u32);
                } else if name == MIC_AIF_NAME {
                    mic_aif = Some(idx as u32);
                } else if name == HAP_AIF_NAME {
                    hap_aif = Some(idx as u32);
                }
            }

            let xml = CString::new(MIXER_PATHS_XML).unwrap();
            let ar_handle = audio_route_init(0, xml.as_ptr());
            log(&format!(
                "HAL-free libagm ready: aifs={n_aif} speaker={spk_aif:?} ({SPK_AIF_NAME}) mic={mic_aif:?} ({MIC_AIF_NAME}) haptics={hap_aif:?} ({HAP_AIF_NAME}) ar={}",
                !ar_handle.is_null()
            ));

            Ok(Self {
                _libagm: libagm,
                _libar: libar,
                ar_handle,
                agm_deinit,
                agm_aif_set_media_config,
                agm_aif_set_metadata,
                agm_session_set_metadata,
                agm_session_aif_set_metadata,
                agm_session_aif_connect,
                agm_session_aif_get_tag_module_info,
                agm_session_aif_set_params,
                agm_session_set_params,
                agm_set_params_with_tag,
                agm_session_open,
                agm_session_set_config,
                agm_session_prepare,
                agm_session_start,
                agm_session_write,
                agm_session_read,
                agm_session_stop,
                agm_session_close,
                audio_route_free,
                audio_route_apply,
                audio_route_reset,
                spk_aif,
                mic_aif,
                hap_aif,
                ctl_lock: Mutex::new(()),
            })
        }
    }

    fn query_tag_modules(&self, sid: u32, aif_id: u32) -> Vec<(u32, u32, u32)> {
        let mut sz: usize = 0;
        let rc = unsafe {
            (self.agm_session_aif_get_tag_module_info)(sid, aif_id, std::ptr::null_mut(), &mut sz)
        };
        if rc != 0 || sz < 4 || sz > 65536 {
            return Vec::new();
        }
        let mut buf = vec![0u8; sz];
        let rc = unsafe {
            (self.agm_session_aif_get_tag_module_info)(
                sid,
                aif_id,
                buf.as_mut_ptr() as *mut c_void,
                &mut sz,
            )
        };
        if rc != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let num_tags = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let mut off = 4usize;
        for _ in 0..num_tags {
            if off + 8 > buf.len() {
                break;
            }
            let tag_id = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
            let n_mods =
                u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]])
                    as usize;
            off += 8;
            for _ in 0..n_mods {
                if off + 8 > buf.len() {
                    break;
                }
                let mid = u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
                let miid =
                    u32::from_le_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
                off += 8;
                out.push((tag_id, mid, miid));
            }
        }
        out
    }

    fn set_mfc_output_fmt(
        &self,
        sid: u32,
        aif_id: u32,
        miid: u32,
        rate: u32,
        bits: u16,
        ch: u16,
    ) -> c_int {
        let param_size = 8 + (ch as usize) * 2;
        let raw_len = 16 + param_size;
        let padded_len = (raw_len + 7) & !7;
        let mut pkt = vec![0u8; padded_len];
        pkt[0..4].copy_from_slice(&miid.to_le_bytes());
        pkt[4..8].copy_from_slice(&PARAM_ID_MFC_OUTPUT_MEDIA_FORMAT.to_le_bytes());
        pkt[8..12].copy_from_slice(&(param_size as u32).to_le_bytes());
        pkt[12..16].copy_from_slice(&0u32.to_le_bytes());
        pkt[16..20].copy_from_slice(&(rate as i32).to_le_bytes());
        pkt[20..22].copy_from_slice(&(bits as i16).to_le_bytes());
        pkt[22..24].copy_from_slice(&(ch as i16).to_le_bytes());
        if ch == 1 {
            pkt[24..26].copy_from_slice(&3u16.to_le_bytes());
        } else {
            for c in 0..(ch as usize) {
                let off = 24 + c * 2;
                pkt[off..off + 2].copy_from_slice(&((c + 1) as u16).to_le_bytes());
            }
        }
        unsafe {
            (self.agm_session_aif_set_params)(
                sid,
                aif_id,
                pkt.as_mut_ptr() as *mut c_void,
                pkt.len(),
            )
        }
    }

    fn set_master_volume_unity(&self, sid: u32, aif_id: u32, miid: u32) {
        let mut pkt = [0u8; 24];
        pkt[0..4].copy_from_slice(&miid.to_le_bytes());
        pkt[4..8].copy_from_slice(&PARAM_ID_VOL_CTRL_MASTER_GAIN.to_le_bytes());
        pkt[8..12].copy_from_slice(&4u32.to_le_bytes());
        pkt[12..16].copy_from_slice(&0u32.to_le_bytes());
        pkt[16..18].copy_from_slice(&VOL_CTRL_UNITY_Q13.to_le_bytes());
        pkt[18..20].copy_from_slice(&0u16.to_le_bytes());
        unsafe {
            let _ = (self.agm_session_set_params)(sid, pkt.as_mut_ptr() as *mut c_void, pkt.len());
            let _ = (self.agm_session_aif_set_params)(
                sid,
                aif_id,
                pkt.as_mut_ptr() as *mut c_void,
                pkt.len(),
            );
        }
    }

    fn set_unmute(&self, sid: u32, miid: u32) {
        let mut pkt = [0u8; 24];
        pkt[0..4].copy_from_slice(&miid.to_le_bytes());
        pkt[4..8].copy_from_slice(&PARAM_ID_VOL_CTRL_MUTE_CONFIG.to_le_bytes());
        pkt[8..12].copy_from_slice(&4u32.to_le_bytes());
        unsafe {
            let _ = (self.agm_session_set_params)(sid, pkt.as_mut_ptr() as *mut c_void, pkt.len());
        }
    }

    fn set_device_mux_slot_mask(&self, sid: u32, aif_id: u32, slot_mask: u32) {
        let mut pkt = [0u8; 16];
        pkt[0..4].copy_from_slice(&TAG_DEVICE_MUX.to_le_bytes());
        pkt[4..8].copy_from_slice(&1u32.to_le_bytes());
        pkt[8..12].copy_from_slice(&TAG_KEY_SLOT_MASK.to_le_bytes());
        pkt[12..16].copy_from_slice(&slot_mask.to_le_bytes());
        unsafe {
            let _ = (self.agm_set_params_with_tag)(sid, aif_id, pkt.as_mut_ptr() as *mut c_void);
        }
    }

    fn apply_route(&self, path: &str) {
        if self.ar_handle.is_null() {
            return;
        }
        let cp = CString::new(path).unwrap();
        let _ = unsafe { (self.audio_route_apply)(self.ar_handle, cp.as_ptr()) };
    }

    fn reset_route(&self, path: &str) {
        if self.ar_handle.is_null() {
            return;
        }
        let cp = CString::new(path).unwrap();
        let _ = unsafe { (self.audio_route_reset)(self.ar_handle, cp.as_ptr()) };
    }

    fn open_speaker_session(&self, rate: u32, channels: u16, bits: u16, period: usize) -> Result<(u64, u32, String), i32> {
        let spk_aif = self.spk_aif.ok_or(-19)?;
        let _ctl = self.ctl_lock.lock().unwrap();
        self.apply_route("speaker");

        let mut be_cfg = AgmMediaConfig {
            rate: 48000,
            channels: 2,
            format: AGM_FORMAT_PCM_S24_LE,
            data_format: AGM_DATA_FORMAT_FIXED_POINT,
        };
        let mut rc = unsafe { (self.agm_aif_set_media_config)(spk_aif, &mut be_cfg) };
        if rc == 0 {
            let mut m = pack_meta(
                &[(KV_DEVICERX, KV_SPEAKER)],
                &[(KV_SAMPLINGRATE, 48000), (KV_BITWIDTH, 24), (KV_GAIN, 0)],
                true,
            );
            rc = unsafe { (self.agm_aif_set_metadata)(spk_aif, m.len() as u32, m.as_mut_ptr()) };
        }
        if rc == 0 {
            let mut m = pack_meta(
                &[(KV_STREAMRX, KV_PCM_LL_PLAYBACK), (KV_INSTANCE, 1)],
                &[(KV_VOLUME, KV_LEVEL_15)],
                true,
            );
            rc = unsafe {
                (self.agm_session_set_metadata)(RX_SESSION_ID, m.len() as u32, m.as_mut_ptr())
            };
        }
        if rc == 0 {
            let mut m = pack_meta(
                &[
                    (KV_STREAMRX, KV_PCM_LL_PLAYBACK),
                    (KV_DEVICEPP_RX, KV_DEVICEPP_RX_AUDIO_MBDRC),
                ],
                &[],
                false,
            );
            rc = unsafe {
                (self.agm_session_aif_set_metadata)(
                    RX_SESSION_ID,
                    spk_aif,
                    m.len() as u32,
                    m.as_mut_ptr(),
                )
            };
        }
        if rc == 0 {
            rc = unsafe { (self.agm_session_aif_connect)(RX_SESSION_ID, spk_aif, true) };
        }
        let tags = if rc == 0 {
            self.query_tag_modules(RX_SESSION_ID, spk_aif)
        } else {
            Vec::new()
        };
        let mut hndl: u64 = 0;
        if rc == 0 {
            for &(tag, _mid, miid) in &tags {
                if tag == PER_STREAM_PER_DEVICE_MFC
                    || tag == TAG_DEVICE_PP_MFC
                    || tag == TAG_MFC_SPEAKER_SWAP
                {
                    let _ = self.set_mfc_output_fmt(RX_SESSION_ID, spk_aif, miid, 48000, 24, 2);
                }
            }
            rc = unsafe { (self.agm_session_open)(RX_SESSION_ID, AGM_SESSION_DEFAULT, &mut hndl) };
        }
        if rc == 0 && hndl != 0 {
            let mut st_media = AgmMediaConfig {
                rate,
                channels: u32::from(channels),
                format: bits_to_agm_fmt(bits),
                data_format: AGM_DATA_FORMAT_FIXED_POINT,
            };
            let mut buf_cfg = AgmBufferConfig {
                count: 8,
                size: period,
                max_metadata_size: 0,
            };
            let mut sess_cfg = AgmSessionConfig {
                dir: AGM_DIR_RX,
                sess_mode: AGM_SESSION_DEFAULT,
                start_threshold: (period * 3) as u32,
                stop_threshold: 0,
                codec: [0u8; 32],
                data_mode: AGM_DATA_BLOCKING,
                sess_flags: 0,
            };
            rc = unsafe {
                (self.agm_session_set_config)(hndl, &mut sess_cfg, &mut st_media, &mut buf_cfg)
            };
            if rc == 0 {
                for &(tag, _mid, _miid) in &tags {
                    if tag == TAG_DEVICE_MUX {
                        self.set_device_mux_slot_mask(RX_SESSION_ID, spk_aif, 3);
                    }
                }
                rc = unsafe { (self.agm_session_prepare)(hndl) };
            }
            if rc == 0 {
                rc = unsafe { (self.agm_session_start)(hndl) };
            }
            if rc == 0 {
                let tag_summary: Vec<String> = tags
                    .iter()
                    .map(|(t, mid, miid)| format!("{t:#x}:{mid:#x}@{miid:#x}"))
                    .collect();
                let mut vol_hits = 0usize;
                let mut mute_hits = 0usize;
                for &(tag, _mid, miid) in &tags {
                    if tag == TAG_STREAM_VOLUME {
                        self.set_master_volume_unity(RX_SESSION_ID, spk_aif, miid);
                        vol_hits += 1;
                    }
                    if tag == TAG_MUTE {
                        self.set_unmute(RX_SESSION_ID, miid);
                        mute_hits += 1;
                    }
                }
                return Ok((hndl, spk_aif, format!("tags={} vol={} mute={} [{}]", tags.len(), vol_hits, mute_hits, tag_summary.join(","))));
            }
        }
        if hndl != 0 {
            let _ = unsafe { (self.agm_session_close)(hndl) };
        }
        let _ = unsafe { (self.agm_session_aif_connect)(RX_SESSION_ID, spk_aif, false) };
        self.reset_route("speaker");
        Err(if rc == 0 { -5 } else { rc })
    }

    fn close_speaker_session(&self, hndl: u64, spk_aif: u32) {
        let _ctl = self.ctl_lock.lock().unwrap();
        let _ = unsafe { (self.agm_session_stop)(hndl) };
        let _ = unsafe { (self.agm_session_close)(hndl) };
        let _ = unsafe { (self.agm_session_aif_connect)(RX_SESSION_ID, spk_aif, false) };
        self.reset_route("speaker");
    }

    fn open_mic_session(&self, rate: u32, channels: u16, bits: u16, period: usize) -> Result<(u64, u32), i32> {
        let mic_aif = self.mic_aif.ok_or(-19)?;
        let _ctl = self.ctl_lock.lock().unwrap();
        self.apply_route("main-mic");

        let mut be_cfg = AgmMediaConfig {
            rate: 48000,
            channels: 1,
            format: AGM_FORMAT_PCM_S16_LE,
            data_format: AGM_DATA_FORMAT_FIXED_POINT,
        };
        let mut rc = unsafe { (self.agm_aif_set_media_config)(mic_aif, &mut be_cfg) };
        if rc == 0 {
            let mut m = pack_meta(
                &[(KV_DEVICETX, KV_SPEAKER_MIC)],
                &[(KV_SAMPLINGRATE, 48000), (KV_BITWIDTH, 16), (KV_GAIN, 0)],
                true,
            );
            rc = unsafe { (self.agm_aif_set_metadata)(mic_aif, m.len() as u32, m.as_mut_ptr()) };
        }
        if rc == 0 {
            let mut m = pack_meta(
                &[(KV_STREAMTX, KV_RAW_RECORD)],
                &[(KV_VOLUME, KV_LEVEL_15)],
                true,
            );
            rc = unsafe {
                (self.agm_session_set_metadata)(TX_SESSION_ID, m.len() as u32, m.as_mut_ptr())
            };
        }
        if rc == 0 {
            rc = unsafe { (self.agm_session_aif_connect)(TX_SESSION_ID, mic_aif, true) };
        }
        let tags = if rc == 0 {
            self.query_tag_modules(TX_SESSION_ID, mic_aif)
        } else {
            Vec::new()
        };
        let mut hndl: u64 = 0;
        if rc == 0 {
            rc = unsafe { (self.agm_session_open)(TX_SESSION_ID, AGM_SESSION_DEFAULT, &mut hndl) };
        }
        if rc == 0 && hndl != 0 {
            let mut st_media = AgmMediaConfig {
                rate,
                channels: u32::from(channels),
                format: bits_to_agm_fmt(bits),
                data_format: AGM_DATA_FORMAT_FIXED_POINT,
            };
            let mut buf_cfg = AgmBufferConfig {
                count: 6,
                size: period,
                max_metadata_size: 0,
            };
            let mut sess_cfg = AgmSessionConfig {
                dir: AGM_DIR_TX,
                sess_mode: AGM_SESSION_DEFAULT,
                start_threshold: 0,
                stop_threshold: 0,
                codec: [0u8; 32],
                data_mode: AGM_DATA_BLOCKING,
                sess_flags: 0,
            };
            rc = unsafe {
                (self.agm_session_set_config)(hndl, &mut sess_cfg, &mut st_media, &mut buf_cfg)
            };
            if rc == 0 {
                rc = unsafe { (self.agm_session_prepare)(hndl) };
            }
            if rc == 0 {
                rc = unsafe { (self.agm_session_start)(hndl) };
            }
            if rc == 0 {
                for &(tag, _mid, miid) in &tags {
                    if tag == TAG_STREAM_VOLUME {
                        self.set_master_volume_unity(TX_SESSION_ID, mic_aif, miid);
                    }
                    if tag == TAG_MUTE {
                        self.set_unmute(TX_SESSION_ID, miid);
                    }
                }
                return Ok((hndl, mic_aif));
            }
        }
        if hndl != 0 {
            let _ = unsafe { (self.agm_session_close)(hndl) };
        }
        let _ = unsafe { (self.agm_session_aif_connect)(TX_SESSION_ID, mic_aif, false) };
        self.reset_route("main-mic");
        Err(if rc == 0 { -5 } else { rc })
    }

    fn close_mic_session(&self, hndl: u64, mic_aif: u32) {
        let _ctl = self.ctl_lock.lock().unwrap();
        let _ = unsafe { (self.agm_session_stop)(hndl) };
        let _ = unsafe { (self.agm_session_close)(hndl) };
        let _ = unsafe { (self.agm_session_aif_connect)(TX_SESSION_ID, mic_aif, false) };
        self.reset_route("main-mic");
    }

    fn open_haptics_session(&self, period: usize) -> Result<(u64, u32), i32> {
        let hap_aif = self.hap_aif.ok_or(-19)?;
        let _ctl = self.ctl_lock.lock().unwrap();
        self.apply_route("haptics-dev");

        let mut be_cfg = AgmMediaConfig {
            rate: 48000,
            channels: 2,
            format: AGM_FORMAT_PCM_S16_LE,
            data_format: AGM_DATA_FORMAT_FIXED_POINT,
        };
        let mut rc = unsafe { (self.agm_aif_set_media_config)(hap_aif, &mut be_cfg) };
        if rc == 0 {
            let mut m = pack_meta(
                &[(KV_DEVICERX, KV_HAPTICS_DEVICE)],
                &[(KV_SAMPLINGRATE, 48000), (KV_BITWIDTH, 16)],
                true,
            );
            rc = unsafe { (self.agm_aif_set_metadata)(hap_aif, m.len() as u32, m.as_mut_ptr()) };
        }
        if rc == 0 {
            let mut m = pack_meta(
                &[(KV_STREAMRX, KV_HAPTICS_PLAYBACK)],
                &[(KV_VOLUME, KV_LEVEL_15)],
                true,
            );
            rc = unsafe {
                (self.agm_session_set_metadata)(HAP_SESSION_ID, m.len() as u32, m.as_mut_ptr())
            };
        }
        if rc == 0 {
            rc = unsafe { (self.agm_session_aif_connect)(HAP_SESSION_ID, hap_aif, true) };
        }
        let tags = if rc == 0 {
            self.query_tag_modules(HAP_SESSION_ID, hap_aif)
        } else {
            Vec::new()
        };
        let mut hndl: u64 = 0;
        if rc == 0 {
            for &(tag, _mid, miid) in &tags {
                if tag == PER_STREAM_PER_DEVICE_MFC || tag == TAG_DEVICE_PP_MFC {
                    let _ = self.set_mfc_output_fmt(HAP_SESSION_ID, hap_aif, miid, 48000, 16, 2);
                }
            }
            rc = unsafe { (self.agm_session_open)(HAP_SESSION_ID, AGM_SESSION_DEFAULT, &mut hndl) };
        }
        if rc == 0 && hndl != 0 {
            let mut st_media = AgmMediaConfig {
                rate: 48000,
                channels: 2,
                format: AGM_FORMAT_PCM_S16_LE,
                data_format: AGM_DATA_FORMAT_FIXED_POINT,
            };
            let mut buf_cfg = AgmBufferConfig {
                count: 4,
                size: period,
                max_metadata_size: 0,
            };
            let mut sess_cfg = AgmSessionConfig {
                dir: AGM_DIR_RX,
                sess_mode: AGM_SESSION_DEFAULT,
                start_threshold: period as u32,
                stop_threshold: 0,
                codec: [0u8; 32],
                data_mode: AGM_DATA_BLOCKING,
                sess_flags: 0,
            };
            rc = unsafe {
                (self.agm_session_set_config)(hndl, &mut sess_cfg, &mut st_media, &mut buf_cfg)
            };
            if rc == 0 {
                rc = unsafe { (self.agm_session_prepare)(hndl) };
            }
            if rc == 0 {
                rc = unsafe { (self.agm_session_start)(hndl) };
            }
            if rc == 0 {
                for &(tag, _mid, miid) in &tags {
                    if tag == TAG_STREAM_VOLUME || tag == TAG_MUTE {
                        self.set_master_volume_unity(HAP_SESSION_ID, hap_aif, miid);
                        self.set_unmute(HAP_SESSION_ID, miid);
                    }
                }
                return Ok((hndl, hap_aif));
            }
        }
        if hndl != 0 {
            let _ = unsafe { (self.agm_session_close)(hndl) };
        }
        let _ = unsafe { (self.agm_session_aif_connect)(HAP_SESSION_ID, hap_aif, false) };
        self.reset_route("haptics-dev");
        Err(if rc == 0 { -5 } else { rc })
    }

    fn close_haptics_session(&self, hndl: u64, hap_aif: u32) {
        let _ctl = self.ctl_lock.lock().unwrap();
        let _ = unsafe { (self.agm_session_stop)(hndl) };
        let _ = unsafe { (self.agm_session_close)(hndl) };
        let _ = unsafe { (self.agm_session_aif_connect)(HAP_SESSION_ID, hap_aif, false) };
        self.reset_route("haptics-dev");
    }
}

impl Drop for AgmApi {
    fn drop(&mut self) {
        unsafe {
            if !self.ar_handle.is_null() {
                (self.audio_route_free)(self.ar_handle);
                self.ar_handle = std::ptr::null_mut();
            }
            let _ = (self.agm_deinit)();
        }
    }
}

/// Guest playback PCM submission delivered to S25 stereo speakers with an async completion hook.
pub struct PlaybackSubmission {
    pub stream_id: u32,
    pub rate: u32,
    pub channels: u16,
    pub bits: u16,
    pub pcm: Vec<u8>,
    pub on_done: Box<dyn FnOnce() + Send + 'static>,
}

/// Guest capture request filled from the S25 main microphone with an async completion hook.
pub struct CaptureRequest {
    pub rate: u32,
    pub channels: u16,
    pub bits: u16,
    pub len: usize,
    pub on_done: Box<dyn FnOnce(Vec<u8>) + Send + 'static>,
}

/// Physical LRA haptic pulse triggered from guest `cs40l25a` mailbox writes.
#[derive(Debug, Clone, Copy)]
pub struct HapticPulse {
    pub duration_ms: u32,
    pub amplitude: f32, // 0.0..=1.0
    pub freq_hz: f32,
}

struct LazyAgm {
    cell: OnceLock<Option<Arc<AgmApi>>>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
}

impl LazyAgm {
    fn get(&self) -> Option<Arc<AgmApi>> {
        self.cell
            .get_or_init(|| match AgmApi::open(&*self.log) {
                Ok(api) => Some(Arc::new(api)),
                Err(e) => {
                    (self.log)(&format!(
                        "host HAL-free libagm unavailable ({e}); audio/haptics paced virtually"
                    ));
                    None
                }
            })
            .clone()
    }
}

/// Canonical hardware speaker format on SM8750 (`TDM-LPAIF-RX-PRIMARY` 4 ms period):
/// `768 B` (192 stereo frames @ 48 kHz) matches Android `low_latency` 1:1 with zero silence
/// padding and evenly divides Sony `deep_buffer` (`15360 B` = 20 x 768 B = 80 ms).
const HOST_SPK_RATE: u32 = 48_000;
const HOST_SPK_CHANNELS: u16 = 2;
const HOST_SPK_PERIOD_BYTES: usize = 768; // 192 frames = 4 ms @ 48 kHz stereo S16_LE
const MAX_STREAM_QUEUED_BYTES: usize = HOST_SPK_PERIOD_BYTES * 160; // 640 ms cap per guest stream

/// Resample interleaved `S16_LE` audio from `(src_rate, src_ch)` into canonical
/// `48000 Hz, 2 ch, S16_LE` so concurrent guest streams (`48 kHz` UI low-latency +
/// `96 kHz` / `44.1 kHz` music deep-buffer) mix cleanly without ever closing/reopening AGM.
fn resample_s16le_to_48k_stereo(pcm: &[u8], src_rate: u32, src_ch: u16) -> Vec<u8> {
    let ch = (src_ch as usize).clamp(1, 2);
    let in_frame_bytes = ch * 2;
    let in_frames = pcm.len() / in_frame_bytes;
    if in_frames == 0 {
        return Vec::new();
    }
    let read_lr = |idx: usize| -> (i32, i32) {
        let base = idx * in_frame_bytes;
        let l = i32::from(i16::from_le_bytes([pcm[base], pcm[base + 1]]));
        let r = if ch == 2 {
            i32::from(i16::from_le_bytes([pcm[base + 2], pcm[base + 3]]))
        } else {
            l
        };
        (l, r)
    };

    if src_rate == HOST_SPK_RATE && ch == 2 {
        return pcm[..in_frames * 4].to_vec();
    }
    if src_rate == HOST_SPK_RATE && ch == 1 {
        let mut out = Vec::with_capacity(in_frames * 4);
        for i in 0..in_frames {
            let (l, r) = read_lr(i);
            out.extend_from_slice(&(l as i16).to_le_bytes());
            out.extend_from_slice(&(r as i16).to_le_bytes());
        }
        return out;
    }
    if src_rate == 96_000 {
        // Exact 2:1 box-filter decimation (96 kHz -> 48 kHz) for Sony hi-res deep_buffer
        let out_frames = (in_frames / 2).max(1);
        let mut out = Vec::with_capacity(out_frames * 4);
        for i in 0..out_frames {
            let idx0 = (i * 2).min(in_frames - 1);
            let idx1 = (idx0 + 1).min(in_frames - 1);
            let (l0, r0) = read_lr(idx0);
            let (l1, r1) = read_lr(idx1);
            let l = ((l0 + l1) >> 1) as i16;
            let r = ((r0 + r1) >> 1) as i16;
            out.extend_from_slice(&l.to_le_bytes());
            out.extend_from_slice(&r.to_le_bytes());
        }
        return out;
    }

    let rate = src_rate.clamp(8_000, 192_000) as u64;
    let out_frames = (((in_frames as u64) * u64::from(HOST_SPK_RATE) + rate / 2) / rate).max(1) as usize;
    let mut out = Vec::with_capacity(out_frames * 4);
    for o in 0..out_frames {
        let num = (o as u64) * rate;
        let idx0 = ((num / u64::from(HOST_SPK_RATE)) as usize).min(in_frames - 1);
        let idx1 = (idx0 + 1).min(in_frames - 1);
        let frac = ((num % u64::from(HOST_SPK_RATE)) * 1024 / u64::from(HOST_SPK_RATE)) as i32;
        let (l0, r0) = read_lr(idx0);
        let (l1, r1) = read_lr(idx1);
        let l = (l0 + (((l1 - l0) * frac) >> 10)).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        let r = (r0 + (((r1 - r0) * frac) >> 10)).clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
        out.extend_from_slice(&l.to_le_bytes());
        out.extend_from_slice(&r.to_le_bytes());
    }
    out
}

struct StreamChunk {
    pcm: Vec<u8>,
    off: usize,
    on_done: Option<Box<dyn FnOnce() + Send + 'static>>,
}

struct StreamBuf {
    chunks: VecDeque<StreamChunk>,
    queued_bytes: usize,
}

impl StreamBuf {
    fn new() -> Self {
        Self {
            chunks: VecDeque::with_capacity(16),
            queued_bytes: 0,
        }
    }
}

struct PlaybackQueue {
    streams: BTreeMap<u32, StreamBuf>,
    /// Callbacks scheduled for immediate asynchronous completion on `silicavm-agm-rx`.
    /// Never invoke `on_done` synchronously inside `submit_playback` because the caller
    /// (`IpccGlinkAdapter::write`) holds the device mutex that `on_done` re-acquires.
    early_done: Vec<Box<dyn FnOnce() + Send + 'static>>,
}

impl PlaybackQueue {
    fn max_stream_bytes(&self) -> usize {
        self.streams
            .values()
            .map(|s| s.queued_bytes)
            .max()
            .unwrap_or(0)
    }

    fn any_ready(&self) -> bool {
        self.streams.values().any(|s| s.queued_bytes > 0)
    }

    fn has_pending(&self) -> bool {
        !self.early_done.is_empty() || self.any_ready()
    }
}

/// Shared handle to the HAL-free host SM8750 stereo speaker, microphone, and LRA haptics engine.
#[derive(Clone)]
pub struct HostAudioBridge {
    rx_queue: Arc<(Mutex<PlaybackQueue>, Condvar)>,
    tx_req_tx: Sender<CaptureRequest>,
    hap_tx: Sender<HapticPulse>,
}

impl HostAudioBridge {
    pub fn spawn<L>(on_log: L) -> Result<Self, String>
    where
        L: Fn(&str) + Send + Sync + 'static,
    {
        let log: Arc<dyn Fn(&str) + Send + Sync> = Arc::new(on_log);
        let lazy = Arc::new(LazyAgm {
            cell: OnceLock::new(),
            log: Arc::clone(&log),
        });

        let rx_queue = Arc::new((
            Mutex::new(PlaybackQueue {
                streams: BTreeMap::new(),
                early_done: Vec::new(),
            }),
            Condvar::new(),
        ));
        let (tx_req_tx, tx_req_rx) = mpsc::channel::<CaptureRequest>();
        let (hap_tx, hap_rx) = mpsc::channel::<HapticPulse>();

        // 1. Stereo Speaker RX thread (hardware ADSP-paced via `agm_session_write`)
        {
            let q = Arc::clone(&rx_queue);
            let lazy_c = Arc::clone(&lazy);
            let log_c = Arc::clone(&log);
            std::thread::Builder::new()
                .name("silicavm-agm-rx".to_string())
                .spawn(move || speaker_worker(q, lazy_c, log_c))
                .map_err(|e| format!("spawn silicavm-agm-rx failed: {e}"))?;
        }

        // 2. Main Microphone TX thread (`agm_session_read`)
        {
            let lazy_c = Arc::clone(&lazy);
            let log_c = Arc::clone(&log);
            std::thread::Builder::new()
                .name("silicavm-agm-tx".to_string())
                .spawn(move || mic_worker(tx_req_rx, lazy_c, log_c))
                .map_err(|e| format!("spawn silicavm-agm-tx failed: {e}"))?;
        }

        // 3. CS40L26A LRA Haptics thread (`MI2S-LPAIF-RX-SECONDARY`, `"haptics-dev"`)
        {
            let lazy_c = Arc::clone(&lazy);
            let log_c = Arc::clone(&log);
            std::thread::Builder::new()
                .name("silicavm-agm-hap".to_string())
                .spawn(move || haptics_worker(hap_rx, lazy_c, log_c))
                .map_err(|e| format!("spawn silicavm-agm-hap failed: {e}"))?;
        }

        Ok(Self {
            rx_queue,
            tx_req_tx,
            hap_tx,
        })
    }

    pub fn submit_playback(&self, sub: PlaybackSubmission) {
        let pcm_48k = resample_s16le_to_48k_stereo(&sub.pcm, sub.rate, sub.channels);
        let (lock, cv) = &*self.rx_queue;
        let mut g = lock.lock().unwrap();
        if pcm_48k.is_empty() {
            g.early_done.push(sub.on_done);
            cv.notify_one();
            return;
        }
        let mut evicted_done: Vec<Box<dyn FnOnce() + Send + 'static>> = Vec::new();
        {
            let stream = g.streams.entry(sub.stream_id).or_insert_with(StreamBuf::new);
            while stream.queued_bytes + pcm_48k.len() > MAX_STREAM_QUEUED_BYTES {
                let Some(mut old) = stream.chunks.pop_front() else {
                    break;
                };
                stream.queued_bytes = stream
                    .queued_bytes
                    .saturating_sub(old.pcm.len().saturating_sub(old.off));
                if let Some(cb) = old.on_done.take() {
                    evicted_done.push(cb);
                }
            }
            // Keep `on_done` attached to the chunk until `speaker_worker` finishes draining it
            // into `agm_session_write`, pacing guest AudioFlinger at exact 1.0x ADSP wall-clock
            // speed (Android double-buffers `2 x 80 ms` for `deep_buffer` and `2 x 4 ms` for
            // `low_latency`, so buffer #2 is already queued while buffer #1 drains).
            stream.queued_bytes += pcm_48k.len();
            stream.chunks.push_back(StreamChunk {
                pcm: pcm_48k,
                off: 0,
                on_done: Some(sub.on_done),
            });
        }
        g.early_done.extend(evicted_done);
        cv.notify_one();
    }

    pub fn submit_capture(&self, req: CaptureRequest) {
        let _ = self.tx_req_tx.send(req);
    }

    pub fn trigger_haptic(&self, pulse: HapticPulse) {
        let _ = self.hap_tx.send(pulse);
    }
}

fn speaker_worker(
    queue: Arc<(Mutex<PlaybackQueue>, Condvar)>,
    lazy: Arc<LazyAgm>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) {
    boost_audio_thread();
    const IDLE_CLOSE: Duration = Duration::from_millis(1500);
    const PREFILL_BYTES: usize = HOST_SPK_PERIOD_BYTES * 2; // 8 ms prefill before starting ADSP DMA
    const PREFILL_MAX_WAIT: Duration = Duration::from_millis(16);

    let mut active: Option<(Arc<AgmApi>, u64, u32)> = None;
    let mut last_audio = Instant::now();
    let mut periods_written: u64 = 0;
    let mut underruns: u64 = 0;
    let mut session_max_peak: i32 = 0;
    let mut nonzero_periods: u64 = 0;
    let mut mix_acc = vec![0i32; HOST_SPK_PERIOD_BYTES / 2];
    let mut out_pcm = vec![0u8; HOST_SPK_PERIOD_BYTES];

    loop {
        let mut completed: Vec<Box<dyn FnOnce() + Send + 'static>> = Vec::new();
        let mut got_real_audio = false;

        if active.is_none() {
            // Wait until any guest stream queues audio (or an early_done callback arrives),
            // fire any early_done callbacks OUTSIDE the queue lock so the guest can immediately
            // refill buffer #2, and allow up to 60 ms to gather 30 ms prefill.
            let (lock, cv) = &*queue;
            let mut early: Vec<Box<dyn FnOnce() + Send + 'static>> = Vec::new();
            let has_audio = {
                let mut g = lock.lock().unwrap();
                while !g.has_pending() {
                    let (ng, _) = cv.wait_timeout(g, Duration::from_secs(60)).unwrap();
                    g = ng;
                }
                early.append(&mut g.early_done);
                g.any_ready()
            };
            for cb in early.drain(..) {
                cb();
            }
            if !has_audio {
                continue;
            }
            let deadline = Instant::now() + PREFILL_MAX_WAIT;
            loop {
                let (ready_enough, mut more_early) = {
                    let mut g = lock.lock().unwrap();
                    let ev = std::mem::take(&mut g.early_done);
                    if g.max_stream_bytes() >= PREFILL_BYTES {
                        (true, ev)
                    } else if let Some(rem) = deadline.checked_duration_since(Instant::now()) {
                        let (mut ng, _) = cv.wait_timeout(g, rem.min(Duration::from_millis(10))).unwrap();
                        let mut ev2 = ev;
                        ev2.append(&mut ng.early_done);
                        (ng.max_stream_bytes() >= PREFILL_BYTES, ev2)
                    } else {
                        (true, ev)
                    }
                };
                for cb in more_early.drain(..) {
                    cb();
                }
                if ready_enough {
                    break;
                }
            }

            if let Some(agm) = lazy.get() {
                match agm.open_speaker_session(
                    HOST_SPK_RATE,
                    HOST_SPK_CHANNELS,
                    16,
                    HOST_SPK_PERIOD_BYTES,
                ) {
                    Ok((hndl, spk_aif, tag_info)) => {
                        log(&format!(
                            "speaker ON: {HOST_SPK_RATE} Hz {HOST_SPK_CHANNELS} ch 16-bit agm_period={HOST_SPK_PERIOD_BYTES} B x8 (4ms mixer) {tag_info}"
                        ));
                        active = Some((agm, hndl, spk_aif));
                        last_audio = Instant::now();
                        periods_written = 0;
                        underruns = 0;
                        session_max_peak = 0;
                        nonzero_periods = 0;
                    }
                    Err(rc) => {
                        log(&format!("speaker open failed rc={rc}; pacing virtually"));
                    }
                }
            }
        }

        // Pull one 4 ms period (`768 B` = 192 stereo frames) from EVERY active stream and mix in i32.
        // If no stream has data yet, wait up to 4 ms before feeding a clean silence period (soft underrun)
        // so ADSP DMA never starves or pops between bursty guest writes.
        mix_acc.fill(0);
        {
            let (lock, cv) = &*queue;
            let mut g = lock.lock().unwrap();
            if !g.has_pending() {
                let (ng, _) = cv.wait_timeout(g, Duration::from_millis(4)).unwrap();
                g = ng;
            }
            completed.append(&mut g.early_done);
            for stream in g.streams.values_mut() {
                if stream.queued_bytes == 0 {
                    continue;
                }
                got_real_audio = true;
                let mut filled_bytes = 0usize;
                while filled_bytes < HOST_SPK_PERIOD_BYTES {
                    let Some(front) = stream.chunks.front_mut() else {
                        break;
                    };
                    let avail = front.pcm.len().saturating_sub(front.off);
                    let need = HOST_SPK_PERIOD_BYTES - filled_bytes;
                    let take = avail.min(need) & !1;
                    let src = &front.pcm[front.off..front.off + take];
                    let dst_off = filled_bytes / 2;
                    for (i, c) in src.chunks_exact(2).enumerate() {
                        mix_acc[dst_off + i] += i32::from(i16::from_le_bytes([c[0], c[1]]));
                    }
                    front.off += take;
                    stream.queued_bytes = stream.queued_bytes.saturating_sub(take);
                    filled_bytes += take;
                    if front.off + 1 >= front.pcm.len() {
                        if let Some(mut done_chunk) = stream.chunks.pop_front() {
                            if let Some(cb) = done_chunk.on_done.take() {
                                completed.push(cb);
                            }
                        }
                    }
                }
                // Hardware DMA near-end IRQ: release ONLY the front chunk's `on_done` when it
                // nears completion (`<= 16 ms` for 80 ms deep_buffer, `<= half` for 4–10 ms),
                // giving guest AudioFlinger time to refill buffer #2 before buffer #1 hits 0
                // while keeping pacing locked to 1.000x real ADSP wall-clock speed.
                if let Some(front) = stream.chunks.front_mut() {
                    let rem = front.pcm.len().saturating_sub(front.off);
                    let lead = (front.pcm.len() / 2).min(HOST_SPK_PERIOD_BYTES * 4);
                    if rem <= lead {
                        if let Some(cb) = front.on_done.take() {
                            completed.push(cb);
                        }
                    }
                }
            }
            g.streams.retain(|_, s| s.queued_bytes > 0 || !s.chunks.is_empty());
        }

        // Release completed guest AudioReach WR_BUF buffers BEFORE blocking on the next AGM write
        // so the guest DSP pipeline always stays double-buffered without stalling!
        for cb in completed {
            cb();
        }

        if got_real_audio {
            last_audio = Instant::now();
        } else {
            underruns += 1;
            if let Some((ref agm, hndl, spk_aif)) = active {
                if last_audio.elapsed() >= IDLE_CLOSE {
                    agm.close_speaker_session(hndl, spk_aif);
                    log(&format!(
                        "speaker OFF (idle after {periods_written} periods, nonzero={nonzero_periods}, max_peak={session_max_peak}, underruns={underruns})"
                    ));
                    active = None;
                    continue;
                }
            } else {
                continue;
            }
        }

        let mut chunk_peak: i32 = 0;
        for (i, &s) in mix_acc.iter().enumerate() {
            let clamped = s.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16;
            let a = i32::from(clamped).abs();
            if a > chunk_peak {
                chunk_peak = a;
            }
            out_pcm[i * 2..i * 2 + 2].copy_from_slice(&clamped.to_le_bytes());
        }
        if chunk_peak > 0 {
            nonzero_periods += 1;
            if chunk_peak > session_max_peak {
                session_max_peak = chunk_peak;
            }
        }

        if let Some((ref agm, hndl, spk_aif)) = active {
            let mut cnt = HOST_SPK_PERIOD_BYTES;
            let rc = unsafe {
                (agm.agm_session_write)(hndl, out_pcm.as_mut_ptr() as *mut c_void, &mut cnt)
            };
            if rc != 0 {
                log(&format!("agm_session_write error {rc}; resetting speaker"));
                agm.close_speaker_session(hndl, spk_aif);
                active = None;
            } else {
                periods_written += 1;
            }
        } else {
            std::thread::sleep(Duration::from_millis(4));
        }
    }
}

fn mic_worker(
    rx: Receiver<CaptureRequest>,
    lazy: Arc<LazyAgm>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) {
    boost_audio_thread();
    const IDLE_CLOSE: Duration = Duration::from_millis(1200);
    let mut active: Option<(Arc<AgmApi>, u64, u32, u32, u16, u16, usize)> = None;
    let mut last_read = Instant::now();
    let mut periods_read: u64 = 0;

    loop {
        let req = match if active.is_some() {
            rx.recv_timeout(Duration::from_millis(150))
        } else {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        } {
            Ok(r) => r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some((agm, hndl, mic_aif, _, _, _, _)) = active.as_ref() {
                    if last_read.elapsed() >= IDLE_CLOSE {
                        agm.close_mic_session(*hndl, *mic_aif);
                        log(&format!("mic OFF (idle after {periods_read} periods)"));
                        active = None;
                        periods_read = 0;
                    }
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        let rate = req.rate.clamp(8000, 48000);
        let ch = req.channels.clamp(1, 2);
        let bits = 16u16;
        let frame_bytes = (ch as usize) * 2;
        let want = req.len.max(frame_bytes);
        let ten_ms_bytes = ((rate as usize) / 100) * frame_bytes;
        let agm_period = ten_ms_bytes.max(960);

        if let Some((_, _, _, cur_r, cur_c, cur_b, _)) = active {
            if cur_r != rate || cur_c != ch || cur_b != bits {
                let (agm, hndl, mic_aif, _, _, _, _) = active.take().unwrap();
                agm.close_mic_session(hndl, mic_aif);
            }
        }

        if active.is_none() {
            if let Some(agm) = lazy.get() {
                match agm.open_mic_session(rate, ch, bits, agm_period) {
                    Ok((hndl, mic_aif)) => {
                        log(&format!(
                            "mic ON: {rate} Hz {ch} ch {bits}-bit agm_period={agm_period} B"
                        ));
                        active = Some((agm, hndl, mic_aif, rate, ch, bits, agm_period));
                        periods_read = 0;
                    }
                    Err(rc) => {
                        log(&format!("mic open failed rc={rc}; returning silence"));
                    }
                }
            }
        }

        last_read = Instant::now();
        let mut out = vec![0u8; want];
        if let Some((ref agm, hndl, mic_aif, _, _, _, period)) = active {
            let mut filled = 0usize;
            let mut tmp = vec![0u8; period];
            let mut failed = false;
            while filled < want {
                let mut cnt = period;
                let rc = unsafe {
                    (agm.agm_session_read)(hndl, tmp.as_mut_ptr() as *mut c_void, &mut cnt)
                };
                if rc != 0 {
                    log(&format!("agm_session_read error {rc}; resetting mic"));
                    failed = true;
                    break;
                }
                let take = cnt.min(want - filled);
                out[filled..filled + take].copy_from_slice(&tmp[..take]);
                filled += take;
                periods_read += 1;
            }
            if failed {
                agm.close_mic_session(hndl, mic_aif);
                active = None;
            }
        } else {
            let dur_us = ((want as u64) * 1_000_000) / (u64::from(rate) * (frame_bytes as u64));
            std::thread::sleep(Duration::from_micros(dur_us.clamp(5_000, 40_000)));
        }
        (req.on_done)(out);
    }
}

fn haptics_worker(
    rx: Receiver<HapticPulse>,
    lazy: Arc<LazyAgm>,
    log: Arc<dyn Fn(&str) + Send + Sync>,
) {
    boost_audio_thread();
    // CS40L26A ASP runs 48 kHz 2 ch S16_LE (4 B/frame): 10 ms = 1920 B.
    const SAMPLE_RATE: f32 = 48_000.0;
    const PERIOD_BYTES: usize = 1920; // 10 ms
    const IDLE_CLOSE: Duration = Duration::from_millis(1800);

    let mut active: Option<(Arc<AgmApi>, u64, u32)> = None;
    let mut last_pulse = Instant::now();
    let mut pulse_count: u64 = 0;

    loop {
        let pulse = match if active.is_some() {
            rx.recv_timeout(Duration::from_millis(150))
        } else {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        } {
            Ok(p) => p,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if let Some((agm, hndl, hap_aif)) = active.take() {
                    if last_pulse.elapsed() >= IDLE_CLOSE {
                        agm.close_haptics_session(hndl, hap_aif);
                    } else {
                        active = Some((agm, hndl, hap_aif));
                    }
                }
                continue;
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        };

        // Coalesce bursty queued haptic events so rapid taps stay crisp
        let mut latest = pulse;
        while let Ok(newer) = rx.try_recv() {
            latest = newer;
        }

        if active.is_none() {
            if let Some(agm) = lazy.get() {
                match agm.open_haptics_session(PERIOD_BYTES) {
                    Ok((hndl, hap_aif)) => {
                        if pulse_count == 0 {
                            log("haptics ON (CS40L26A MI2S-LPAIF-RX-SECONDARY 48kHz stereo)");
                        }
                        active = Some((agm, hndl, hap_aif));
                    }
                    Err(rc) => {
                        if pulse_count == 0 {
                            log(&format!("haptics session open failed rc={rc}"));
                        }
                        pulse_count += 1;
                        continue;
                    }
                }
            } else {
                continue;
            }
        }

        last_pulse = Instant::now();
        pulse_count += 1;
        let dur_ms = latest.duration_ms.clamp(10, 400);
        let freq = latest.freq_hz.clamp(110.0, 240.0);
        let amp = latest.amplitude.clamp(0.15, 0.95);
        let total_frames = ((dur_ms as usize) * 48).max(480);
        let padded_frames = ((total_frames + 479) / 480) * 480;
        let mut pcm = vec![0u8; padded_frames * 4];
        let attack_frames = 144usize.min(total_frames / 3).max(1); // 3 ms crisp attack
        let release_frames = 288usize.min(total_frames / 2).max(1); // 6 ms clean brake

        for i in 0..total_frames {
            let env = if i < attack_frames {
                (i as f32) / (attack_frames as f32)
            } else if i + release_frames > total_frames {
                ((total_frames - i) as f32) / (release_frames as f32)
            } else {
                1.0
            };
            let phase = 2.0 * std::f32::consts::PI * freq * (i as f32) / SAMPLE_RATE;
            let s = (phase.sin() * env * amp * 26000.0).clamp(-32767.0, 32767.0) as i16;
            let le = s.to_le_bytes();
            let off = i * 4;
            pcm[off..off + 2].copy_from_slice(&le);
            pcm[off + 2..off + 4].copy_from_slice(&le);
        }

        if let Some((ref agm, hndl, hap_aif)) = active {
            let mut failed = false;
            for chunk in pcm.chunks_mut(PERIOD_BYTES) {
                let mut cnt = chunk.len();
                let rc = unsafe {
                    (agm.agm_session_write)(hndl, chunk.as_mut_ptr() as *mut c_void, &mut cnt)
                };
                if rc != 0 {
                    log(&format!("haptics agm_session_write error {rc}"));
                    failed = true;
                    break;
                }
            }
            if failed {
                agm.close_haptics_session(hndl, hap_aif);
                active = None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resample_s16le_96k_decimation_and_mono_upmix() {
        // 4 stereo frames @ 96 kHz -> 2 stereo frames @ 48 kHz via exact 2:1 box-filter average
        let mut pcm_96k = Vec::new();
        for &(l, r) in &[(1000i16, -2000i16), (3000, -4000), (400, 800), (600, 1200)] {
            pcm_96k.extend_from_slice(&l.to_le_bytes());
            pcm_96k.extend_from_slice(&r.to_le_bytes());
        }
        let out_48k = resample_s16le_to_48k_stereo(&pcm_96k, 96_000, 2);
        assert_eq!(out_48k.len(), 8);
        assert_eq!(i16::from_le_bytes([out_48k[0], out_48k[1]]), 2000);
        assert_eq!(i16::from_le_bytes([out_48k[2], out_48k[3]]), -3000);
        assert_eq!(i16::from_le_bytes([out_48k[4], out_48k[5]]), 500);
        assert_eq!(i16::from_le_bytes([out_48k[6], out_48k[7]]), 1000);

        // 2 mono frames @ 48 kHz -> 2 stereo frames with identical L/R channels
        let mut pcm_mono = Vec::new();
        for &s in &[1234i16, -5678i16] {
            pcm_mono.extend_from_slice(&s.to_le_bytes());
        }
        let out_stereo = resample_s16le_to_48k_stereo(&pcm_mono, 48_000, 1);
        assert_eq!(out_stereo.len(), 8);
        assert_eq!(i16::from_le_bytes([out_stereo[0], out_stereo[1]]), 1234);
        assert_eq!(i16::from_le_bytes([out_stereo[2], out_stereo[3]]), 1234);
        assert_eq!(i16::from_le_bytes([out_stereo[4], out_stereo[5]]), -5678);
        assert_eq!(i16::from_le_bytes([out_stereo[6], out_stereo[7]]), -5678);
    }
}
