// SPDX-License-Identifier: GPL-3.0-only
//! Host physical KeyMint / StrongBox AIDL Binder bridge (`SVSB` v1 + v2 daemon)
//! and live capability probe for `silicavm-ctl`.
//!
//! Dynamically loads Android's standard `/system/lib64/libbinder_ndk.so` at runtime
//! and speaks the stable `android.hardware.security.keymint.IKeyMintDevice` (V1-V5)
//! AIDL wire protocol to the host device's physical StrongBox (`/strongbox`) and
//! TEE (`/default`) HAL services.
//!
//! Zero private keys ever leave the physical host TEE/StrongBox: `generateKey`
//! returns an opaque hardware-wrapped key blob + real Google-rooted DER certificate
//! chain, and `sign` (`begin` + `finish`) executes inside host hardware.

use security::{
    encode_svsb_v2_response, HostBridgeStrongBox, HostKeyGenRequest, HostKeyGenResponse,
    HostProbeInfo, HostSignRequest, HOST_STRONGBOX_MAGIC, HOST_STRONGBOX_VERSION,
    HOST_STRONGBOX_VERSION_V2, SVSB_OP_DELETE_KEY, SVSB_OP_GENERATE_ATTESTED_KEY, SVSB_OP_PROBE,
    SVSB_OP_SIGN,
};
use std::ffi::{c_char, c_void, CStr, CString};
use std::io::{self, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::ptr;

const SERVICE_STRONGBOX: &str = "android.hardware.security.keymint.IKeyMintDevice/strongbox";
const SERVICE_TEE: &str = "android.hardware.security.keymint.IKeyMintDevice/default";
const DESC_KEYMINT_DEVICE: &str = "android.hardware.security.keymint.IKeyMintDevice";
const DESC_KEYMINT_OPERATION: &str = "android.hardware.security.keymint.IKeyMintOperation";

// Stable AIDL transaction codes (FIRST_CALL_TRANSACTION = 1)
const TX_GET_HARDWARE_INFO: u32 = 1;
const TX_GENERATE_KEY: u32 = 3;
const TX_DELETE_KEY: u32 = 7;
const TX_BEGIN: u32 = 10;

const TX_OP_FINISH: u32 = 3;
const TX_OP_ABORT: u32 = 4;

const FLAG_CLEAR_BUF: u32 = 0x20;

// KeyMint Tag constants
const TAG_PURPOSE: i32 = 0x2000_0001u32 as i32;
const TAG_ALGORITHM: i32 = 0x1000_0002u32 as i32;
const TAG_KEY_SIZE: i32 = 0x3000_0003u32 as i32;
const TAG_DIGEST: i32 = 0x2000_0005u32 as i32;
const TAG_PADDING: i32 = 0x2000_0006u32 as i32;
const TAG_EC_CURVE: i32 = 0x1000_000au32 as i32;
const TAG_RSA_PUBLIC_EXPONENT: i32 = 0x5000_00c8u32 as i32;
const TAG_NO_AUTH_REQUIRED: i32 = 0x7000_01f7u32 as i32;
const TAG_CREATION_DATETIME: i32 = 0x6000_02bdu32 as i32;
const TAG_ATTESTATION_CHALLENGE: i32 = 0x9000_02c4u32 as i32;
const TAG_ATTESTATION_APPLICATION_ID: i32 = 0x9000_02c5u32 as i32;
const TAG_CERTIFICATE_SERIAL: i32 = 0x8000_03eeu32 as i32;
const TAG_CERTIFICATE_SUBJECT: i32 = 0x9000_03efu32 as i32;
const TAG_CERTIFICATE_NOT_BEFORE: i32 = 0x6000_03f0u32 as i32;
const TAG_CERTIFICATE_NOT_AFTER: i32 = 0x6000_03f1u32 as i32;

const KM_ALGORITHM_RSA: u32 = 1;
const KM_ALGORITHM_EC: u32 = 3;
const KM_PURPOSE_SIGN: i32 = 2;
const KM_DIGEST_SHA_2_256: u32 = 4;

// KeyParameterValue AIDL union tags (verified against android.hardware.security.keymint-V3-ndk.so)
const KPV_ALGORITHM: i32 = 1;
const KPV_PADDING_MODE: i32 = 3;
const KPV_DIGEST: i32 = 4;
const KPV_EC_CURVE: i32 = 5;
const KPV_KEY_PURPOSE: i32 = 7;
const KPV_BOOL_VALUE: i32 = 10;
const KPV_INTEGER: i32 = 11;
const KPV_LONG_INTEGER: i32 = 12;
const KPV_DATE_TIME: i32 = 13;
const KPV_BLOB: i32 = 14;

/// DER-encoded `SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String "Android Keystore Key" } } }`
const DER_DEFAULT_SUBJECT: &[u8] = &[
    0x30, 0x1f, 0x31, 0x1d, 0x30, 0x1b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x0c, 0x14, b'A', b'n',
    b'd', b'r', b'o', b'i', b'd', b' ', b'K', b'e', b'y', b's', b't', b'o', b'r', b'e', b' ',
    b'K', b'e', b'y',
];

/// Minimal valid DER-encoded KeyMint `AttestationApplicationId` used for self-tests
/// or if a caller supplies `ATTESTATION_CHALLENGE` without `ATTESTATION_APPLICATION_ID`:
///   `SEQUENCE { SET { SEQUENCE { OCTET STRING "org.silicavm", INTEGER 1 } }, SET { OCTET STRING (32B) } }`
const DER_DEFAULT_APP_ID: &[u8] = &[
    0x30, 0x39,
    0x31, 0x13, 0x30, 0x11, 0x04, 0x0c, b'o', b'r', b'g', b'.', b's', b'i', b'l', b'i', b'c', b'a', b'v', b'm', 0x02, 0x01, 0x01,
    0x31, 0x22, 0x04, 0x20,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BridgeBackend {
    Auto,
    StrongBox,
    Tee,
}

impl BridgeBackend {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" | "" => Ok(Self::Auto),
            "strongbox" | "spu" => Ok(Self::StrongBox),
            "tee" | "default" => Ok(Self::Tee),
            other => Err(format!(
                "invalid --backend '{other}' (expected auto, strongbox, or tee)"
            )),
        }
    }
}

#[repr(C)]
struct AIBinder {
    _unused: [u8; 0],
}
#[repr(C)]
struct AIBinderClass {
    _unused: [u8; 0],
}
#[repr(C)]
struct AParcel {
    _unused: [u8; 0],
}
#[repr(C)]
struct AStatus {
    _unused: [u8; 0],
}

type FnOnCreate = extern "C" fn(*mut c_void) -> *mut c_void;
type FnOnDestroy = extern "C" fn(*mut c_void);
type FnOnTransact = extern "C" fn(*mut AIBinder, u32, *const AParcel, *mut AParcel) -> i32;

type FnByteArrayAlloc = extern "C" fn(*mut c_void, i32, *mut *mut i8) -> bool;
type FnStringAlloc = extern "C" fn(*mut c_void, i32, *mut *mut c_char) -> bool;
type FnWriteParcelableElem = extern "C" fn(*mut AParcel, *const c_void, usize) -> i32;
type FnParcelableArrayAlloc = extern "C" fn(*mut c_void, i32) -> bool;
type FnReadParcelableElem = extern "C" fn(*const AParcel, *mut c_void, usize) -> i32;

extern "C" fn dummy_on_create(_args: *mut c_void) -> *mut c_void {
    ptr::null_mut()
}
extern "C" fn dummy_on_destroy(_user_data: *mut c_void) {}
extern "C" fn dummy_on_transact(
    _binder: *mut AIBinder,
    _code: u32,
    _in_p: *const AParcel,
    _out_p: *mut AParcel,
) -> i32 {
    -38 // ENOSYS
}

struct BinderNdk {
    _dl_handle: *mut c_void,
    check_service: unsafe extern "C" fn(*const c_char) -> *mut AIBinder,
    dec_strong: unsafe extern "C" fn(*mut AIBinder),
    associate_class: unsafe extern "C" fn(*mut AIBinder, *const AIBinderClass) -> bool,
    prepare_transaction: unsafe extern "C" fn(*mut AIBinder, *mut *mut AParcel) -> i32,
    transact:
        unsafe extern "C" fn(*mut AIBinder, u32, *mut *mut AParcel, *mut *mut AParcel, u32) -> i32,
    parcel_delete: unsafe extern "C" fn(*mut AParcel),
    parcel_get_pos: unsafe extern "C" fn(*const AParcel) -> i32,
    parcel_set_pos: unsafe extern "C" fn(*const AParcel, i32) -> i32,
    parcel_write_i32: unsafe extern "C" fn(*mut AParcel, i32) -> i32,
    parcel_write_i64: unsafe extern "C" fn(*mut AParcel, i64) -> i32,
    parcel_write_bool: unsafe extern "C" fn(*mut AParcel, bool) -> i32,
    parcel_write_bytes: unsafe extern "C" fn(*mut AParcel, *const i8, i32) -> i32,
    parcel_write_parcelable_array:
        unsafe extern "C" fn(*mut AParcel, *const c_void, i32, FnWriteParcelableElem) -> i32,
    parcel_read_i32: unsafe extern "C" fn(*const AParcel, *mut i32) -> i32,
    parcel_read_i64: unsafe extern "C" fn(*const AParcel, *mut i64) -> i32,
    parcel_read_bytes: unsafe extern "C" fn(*const AParcel, *mut c_void, FnByteArrayAlloc) -> i32,
    parcel_read_string: unsafe extern "C" fn(*const AParcel, *mut c_void, FnStringAlloc) -> i32,
    parcel_read_strong_binder: unsafe extern "C" fn(*const AParcel, *mut *mut AIBinder) -> i32,
    parcel_read_parcelable_array: unsafe extern "C" fn(
        *const AParcel,
        *mut c_void,
        FnParcelableArrayAlloc,
        FnReadParcelableElem,
    ) -> i32,
    parcel_read_status: unsafe extern "C" fn(*const AParcel, *mut *mut AStatus) -> i32,
    status_is_ok: unsafe extern "C" fn(*const AStatus) -> bool,
    status_get_exception: unsafe extern "C" fn(*const AStatus) -> i32,
    status_get_service_error: unsafe extern "C" fn(*const AStatus) -> i32,
    status_get_message: unsafe extern "C" fn(*const AStatus) -> *const c_char,
    status_delete: unsafe extern "C" fn(*mut AStatus),
    cls_device: *mut AIBinderClass,
    cls_op: *mut AIBinderClass,
}

unsafe fn load_sym<T: Copy>(handle: *mut c_void, name: &str) -> Result<T, String> {
    let cname = CString::new(name).map_err(|e| e.to_string())?;
    let ptr = libc::dlsym(handle, cname.as_ptr());
    if ptr.is_null() {
        return Err(format!("missing symbol '{name}' in libbinder_ndk.so"));
    }
    Ok(core::mem::transmute_copy(&ptr))
}

impl BinderNdk {
    fn load() -> Result<Self, String> {
        let candidates = [
            "/system/lib64/libbinder_ndk.so",
            "libbinder_ndk.so",
        ];
        let mut handle = ptr::null_mut();
        for path in candidates {
            let cpath = CString::new(path).unwrap();
            handle = unsafe { libc::dlopen(cpath.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
            if !handle.is_null() {
                break;
            }
        }
        if handle.is_null() {
            return Err(
                "failed to dlopen libbinder_ndk.so (not running on an Android host?)".to_string(),
            );
        }

        unsafe {
            let class_define: unsafe extern "C" fn(
                *const c_char,
                FnOnCreate,
                FnOnDestroy,
                FnOnTransact,
            ) -> *mut AIBinderClass = load_sym(handle, "AIBinder_Class_define")?;

            let desc_dev = CString::new(DESC_KEYMINT_DEVICE).unwrap();
            let desc_op = CString::new(DESC_KEYMINT_OPERATION).unwrap();
            let cls_device = class_define(
                desc_dev.as_ptr(),
                dummy_on_create,
                dummy_on_destroy,
                dummy_on_transact,
            );
            let cls_op = class_define(
                desc_op.as_ptr(),
                dummy_on_create,
                dummy_on_destroy,
                dummy_on_transact,
            );
            if cls_device.is_null() || cls_op.is_null() {
                return Err("AIBinder_Class_define returned null".to_string());
            }

            Ok(Self {
                _dl_handle: handle,
                check_service: load_sym(handle, "AServiceManager_checkService")?,
                dec_strong: load_sym(handle, "AIBinder_decStrong")?,
                associate_class: load_sym(handle, "AIBinder_associateClass")?,
                prepare_transaction: load_sym(handle, "AIBinder_prepareTransaction")?,
                transact: load_sym(handle, "AIBinder_transact")?,
                parcel_delete: load_sym(handle, "AParcel_delete")?,
                parcel_get_pos: load_sym(handle, "AParcel_getDataPosition")?,
                parcel_set_pos: load_sym(handle, "AParcel_setDataPosition")?,
                parcel_write_i32: load_sym(handle, "AParcel_writeInt32")?,
                parcel_write_i64: load_sym(handle, "AParcel_writeInt64")?,
                parcel_write_bool: load_sym(handle, "AParcel_writeBool")?,
                parcel_write_bytes: load_sym(handle, "AParcel_writeByteArray")?,
                parcel_write_parcelable_array: load_sym(handle, "AParcel_writeParcelableArray")?,
                parcel_read_i32: load_sym(handle, "AParcel_readInt32")?,
                parcel_read_i64: load_sym(handle, "AParcel_readInt64")?,
                parcel_read_bytes: load_sym(handle, "AParcel_readByteArray")?,
                parcel_read_string: load_sym(handle, "AParcel_readString")?,
                parcel_read_strong_binder: load_sym(handle, "AParcel_readStrongBinder")?,
                parcel_read_parcelable_array: load_sym(handle, "AParcel_readParcelableArray")?,
                parcel_read_status: load_sym(handle, "AParcel_readStatusHeader")?,
                status_is_ok: load_sym(handle, "AStatus_isOk")?,
                status_get_exception: load_sym(handle, "AStatus_getExceptionCode")?,
                status_get_service_error: load_sym(handle, "AStatus_getServiceSpecificError")?,
                status_get_message: load_sym(handle, "AStatus_getMessage")?,
                status_delete: load_sym(handle, "AStatus_delete")?,
                cls_device,
                cls_op,
            })
        }
    }

    fn check_keymint_service(&self, instance: &str) -> Result<*mut AIBinder, String> {
        let cname = CString::new(instance).map_err(|e| e.to_string())?;
        let binder = unsafe { (self.check_service)(cname.as_ptr()) };
        if binder.is_null() {
            return Err(format!("Binder service '{instance}' not found or unreachable"));
        }
        let ok = unsafe { (self.associate_class)(binder, self.cls_device) };
        if !ok {
            unsafe { (self.dec_strong)(binder) };
            return Err(format!("AIBinder_associateClass failed for '{instance}'"));
        }
        Ok(binder)
    }

    fn check_status(&self, out_p: *const AParcel, op_name: &str) -> Result<(), (i32, String)> {
        let mut status: *mut AStatus = ptr::null_mut();
        let rc = unsafe { (self.parcel_read_status)(out_p, &mut status) };
        if rc != 0 || status.is_null() {
            return Err((rc, format!("{op_name}: AParcel_readStatusHeader failed ({rc})")));
        }
        let is_ok = unsafe { (self.status_is_ok)(status) };
        if is_ok {
            unsafe { (self.status_delete)(status) };
            return Ok(());
        }
        let exc = unsafe { (self.status_get_exception)(status) };
        let svc_err = unsafe { (self.status_get_service_error)(status) };
        let msg_ptr = unsafe { (self.status_get_message)(status) };
        let msg = if msg_ptr.is_null() {
            String::new()
        } else {
            unsafe { CStr::from_ptr(msg_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        unsafe { (self.status_delete)(status) };
        let code = if svc_err != 0 { svc_err } else { exc };
        Err((
            code,
            format!("{op_name}: AIDL status error (exc={exc}, svc={svc_err}, msg='{msg}')"),
        ))
    }

    fn read_bytes(&self, p: *const AParcel) -> Result<Vec<u8>, String> {
        extern "C" fn alloc(array_data: *mut c_void, len: i32, out_buf: *mut *mut i8) -> bool {
            let v = unsafe { &mut *(array_data as *mut Vec<u8>) };
            if len <= 0 {
                v.clear();
                unsafe { *out_buf = ptr::null_mut() };
                return true;
            }
            v.resize(len as usize, 0);
            unsafe { *out_buf = v.as_mut_ptr() as *mut i8 };
            true
        }
        let mut out = Vec::new();
        let rc = unsafe { (self.parcel_read_bytes)(p, (&mut out as *mut Vec<u8>) as *mut c_void, alloc) };
        if rc != 0 {
            return Err(format!("AParcel_readByteArray failed ({rc})"));
        }
        Ok(out)
    }

    fn read_string(&self, p: *const AParcel) -> Result<String, String> {
        extern "C" fn alloc(str_data: *mut c_void, len: i32, out_buf: *mut *mut c_char) -> bool {
            let v = unsafe { &mut *(str_data as *mut Vec<u8>) };
            if len <= 0 {
                v.clear();
                unsafe { *out_buf = ptr::null_mut() };
                return true;
            }
            v.resize(len as usize, 0);
            unsafe { *out_buf = v.as_mut_ptr() as *mut c_char };
            true
        }
        let mut buf = Vec::new();
        let rc = unsafe {
            (self.parcel_read_string)(p, (&mut buf as *mut Vec<u8>) as *mut c_void, alloc)
        };
        if rc != 0 {
            return Err(format!("AParcel_readString failed ({rc})"));
        }
        while buf.last() == Some(&0) {
            buf.pop();
        }
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    fn skip_parcelable(&self, p: *const AParcel) -> Result<(), String> {
        let start = unsafe { (self.parcel_get_pos)(p) };
        let mut size = 0i32;
        let rc = unsafe { (self.parcel_read_i32)(p, &mut size) };
        if rc != 0 || size < 4 {
            return Err(format!("invalid parcelable size {size} (rc={rc})"));
        }
        let rc2 = unsafe { (self.parcel_set_pos)(p, start.saturating_add(size)) };
        if rc2 != 0 {
            return Err(format!("AParcel_setDataPosition failed ({rc2})"));
        }
        Ok(())
    }
}

#[derive(Clone)]
enum KpVal {
    I32(i32, i32), // (union_tag, value)
    I64(i32, i64),
    Bool(bool),
    Blob(Vec<u8>),
}

#[derive(Clone)]
struct KpItem {
    tag: i32,
    val: KpVal,
}

struct KpWriteCtx<'a> {
    ndk: &'a BinderNdk,
    items: &'a [KpItem],
}

extern "C" fn write_kp_elem(parcel: *mut AParcel, array_data: *const c_void, idx: usize) -> i32 {
    let ctx = unsafe { &*(array_data as *const KpWriteCtx<'_>) };
    let item = &ctx.items[idx];
    let ndk = ctx.ndk;
    unsafe {
        // Stable AIDL NDK parcelable arrays write a non-null marker (1) per element
        let mut rc = (ndk.parcel_write_i32)(parcel, 1);
        if rc != 0 {
            return rc;
        }
        let start = (ndk.parcel_get_pos)(parcel);
        rc = (ndk.parcel_write_i32)(parcel, 0);
        if rc != 0 {
            return rc;
        }
        rc = (ndk.parcel_write_i32)(parcel, item.tag);
        if rc != 0 {
            return rc;
        }
        // KeyParameter::writeToParcel writes non-null i32(1) before KeyParameterValue union
        rc = (ndk.parcel_write_i32)(parcel, 1);
        if rc != 0 {
            return rc;
        }
        rc = match &item.val {
            KpVal::I32(utag, v) => {
                let r1 = (ndk.parcel_write_i32)(parcel, *utag);
                if r1 != 0 {
                    r1
                } else {
                    (ndk.parcel_write_i32)(parcel, *v)
                }
            }
            KpVal::I64(utag, v) => {
                let r1 = (ndk.parcel_write_i32)(parcel, *utag);
                if r1 != 0 {
                    r1
                } else {
                    (ndk.parcel_write_i64)(parcel, *v)
                }
            }
            KpVal::Bool(b) => {
                let r1 = (ndk.parcel_write_i32)(parcel, KPV_BOOL_VALUE);
                if r1 != 0 {
                    r1
                } else {
                    (ndk.parcel_write_bool)(parcel, *b)
                }
            }
            KpVal::Blob(bytes) => {
                let r1 = (ndk.parcel_write_i32)(parcel, KPV_BLOB);
                if r1 != 0 {
                    r1
                } else {
                    (ndk.parcel_write_bytes)(
                        parcel,
                        bytes.as_ptr() as *const i8,
                        bytes.len() as i32,
                    )
                }
            }
        };
        if rc != 0 {
            return rc;
        }
        let end = (ndk.parcel_get_pos)(parcel);
        rc = (ndk.parcel_set_pos)(parcel, start);
        if rc != 0 {
            return rc;
        }
        rc = (ndk.parcel_write_i32)(parcel, end - start);
        if rc != 0 {
            return rc;
        }
        (ndk.parcel_set_pos)(parcel, end)
    }
}

struct SkipArrayCtx<'a> {
    ndk: &'a BinderNdk,
}
extern "C" fn skip_alloc(_data: *mut c_void, _len: i32) -> bool {
    true
}
extern "C" fn skip_elem(parcel: *const AParcel, data: *mut c_void, _idx: usize) -> i32 {
    let ctx = unsafe { &*(data as *const SkipArrayCtx<'_>) };
    let mut non_null = 0i32;
    let rc = unsafe { (ctx.ndk.parcel_read_i32)(parcel, &mut non_null) };
    if rc != 0 {
        return rc;
    }
    if non_null == 0 {
        return 0;
    }
    match ctx.ndk.skip_parcelable(parcel) {
        Ok(()) => 0,
        Err(_) => -22,
    }
}

struct CertArrayCtx<'a> {
    ndk: &'a BinderNdk,
    certs: Vec<Vec<u8>>,
}
extern "C" fn cert_alloc(data: *mut c_void, len: i32) -> bool {
    let ctx = unsafe { &mut *(data as *mut CertArrayCtx<'_>) };
    if len < 0 || len > 32 {
        return false;
    }
    ctx.certs = vec![Vec::new(); len as usize];
    true
}
extern "C" fn cert_elem(parcel: *const AParcel, data: *mut c_void, idx: usize) -> i32 {
    let ctx = unsafe { &mut *(data as *mut CertArrayCtx<'_>) };
    let ndk = ctx.ndk;
    unsafe {
        let mut non_null = 0i32;
        let rc_nn = (ndk.parcel_read_i32)(parcel, &mut non_null);
        if rc_nn != 0 {
            return rc_nn;
        }
        if non_null == 0 {
            return 0;
        }
        let start = (ndk.parcel_get_pos)(parcel);
        let mut size = 0i32;
        let rc = (ndk.parcel_read_i32)(parcel, &mut size);
        if rc != 0 || size < 4 {
            return -22;
        }
        let bytes = match ndk.read_bytes(parcel) {
            Ok(b) => b,
            Err(_) => return -22,
        };
        if idx < ctx.certs.len() {
            ctx.certs[idx] = bytes;
        }
        (ndk.parcel_set_pos)(parcel, start.saturating_add(size))
    }
}

/// Live handle to one physical host `IKeyMintDevice` Binder service (`/strongbox` or `/default`).
struct HostKeyMintClient<'a> {
    ndk: &'a BinderNdk,
    binder: *mut AIBinder,
    tag_byte: u8, // b'S' for StrongBox, b'T' for TEE
    info: HostProbeInfo,
}

impl<'a> Drop for HostKeyMintClient<'a> {
    fn drop(&mut self) {
        if !self.binder.is_null() {
            unsafe { (self.ndk.dec_strong)(self.binder) };
        }
    }
}

impl<'a> HostKeyMintClient<'a> {
    fn connect(ndk: &'a BinderNdk, service_name: &str, tag_byte: u8) -> Result<Self, String> {
        let binder = ndk.check_keymint_service(service_name)?;
        let mut cli = Self {
            ndk,
            binder,
            tag_byte,
            info: HostProbeInfo {
                security_level: 0,
                version_number: 0,
                name: String::new(),
                author: String::new(),
            },
        };
        cli.info = cli.get_hardware_info()?;
        Ok(cli)
    }

    fn get_hardware_info(&self) -> Result<HostProbeInfo, String> {
        let mut in_p: *mut AParcel = ptr::null_mut();
        let mut out_p: *mut AParcel = ptr::null_mut();
        let rc = unsafe { (self.ndk.prepare_transaction)(self.binder, &mut in_p) };
        if rc != 0 {
            return Err(format!("prepareTransaction(getHardwareInfo) failed ({rc})"));
        }
        let rc = unsafe {
            (self.ndk.transact)(self.binder, TX_GET_HARDWARE_INFO, &mut in_p, &mut out_p, 0)
        };
        if rc != 0 || out_p.is_null() {
            if !out_p.is_null() {
                unsafe { (self.ndk.parcel_delete)(out_p) };
            }
            return Err(format!("transact(getHardwareInfo) failed ({rc})"));
        }
        let res = (|| {
            self.ndk
                .check_status(out_p, "getHardwareInfo")
                .map_err(|(_, m)| m)?;
            let mut non_null = 0i32;
            unsafe { (self.ndk.parcel_read_i32)(out_p, &mut non_null) };
            if non_null == 0 {
                return Err("getHardwareInfo returned null parcelable".to_string());
            }
            let start = unsafe { (self.ndk.parcel_get_pos)(out_p) };
            let mut size = 0i32;
            unsafe { (self.ndk.parcel_read_i32)(out_p, &mut size) };
            let mut version_number = 0i32;
            let mut security_level = 0i32;
            unsafe {
                (self.ndk.parcel_read_i32)(out_p, &mut version_number);
                (self.ndk.parcel_read_i32)(out_p, &mut security_level);
            }
            let name = self.ndk.read_string(out_p)?;
            let author = self.ndk.read_string(out_p)?;
            if size >= 4 {
                unsafe { (self.ndk.parcel_set_pos)(out_p, start.saturating_add(size)) };
            }
            Ok(HostProbeInfo {
                security_level: security_level as u32,
                version_number: version_number as u32,
                name,
                author,
            })
        })();
        unsafe { (self.ndk.parcel_delete)(out_p) };
        res
    }

    fn generate_key(&self, req: &HostKeyGenRequest) -> Result<HostKeyGenResponse, (i32, String)> {
        let mut params = Vec::with_capacity(16);
        params.push(KpItem {
            tag: TAG_ALGORITHM,
            val: KpVal::I32(KPV_ALGORITHM, req.algorithm as i32),
        });
        params.push(KpItem {
            tag: TAG_KEY_SIZE,
            val: KpVal::I32(KPV_INTEGER, req.key_size as i32),
        });
        if req.algorithm == KM_ALGORITHM_EC {
            params.push(KpItem {
                tag: TAG_EC_CURVE,
                val: KpVal::I32(KPV_EC_CURVE, req.ec_curve.unwrap_or(1) as i32),
            });
        } else if req.algorithm == KM_ALGORITHM_RSA {
            params.push(KpItem {
                tag: TAG_RSA_PUBLIC_EXPONENT,
                val: KpVal::I64(KPV_LONG_INTEGER, 65537),
            });
        }
        if req.purposes.is_empty() {
            params.push(KpItem {
                tag: TAG_PURPOSE,
                val: KpVal::I32(KPV_KEY_PURPOSE, KM_PURPOSE_SIGN),
            });
        } else {
            for p in &req.purposes {
                params.push(KpItem {
                    tag: TAG_PURPOSE,
                    val: KpVal::I32(KPV_KEY_PURPOSE, *p as i32),
                });
            }
        }
        if req.digests.is_empty() {
            params.push(KpItem {
                tag: TAG_DIGEST,
                val: KpVal::I32(KPV_DIGEST, KM_DIGEST_SHA_2_256 as i32),
            });
        } else {
            for d in &req.digests {
                params.push(KpItem {
                    tag: TAG_DIGEST,
                    val: KpVal::I32(KPV_DIGEST, *d as i32),
                });
            }
        }
        for pad in &req.paddings {
            params.push(KpItem {
                tag: TAG_PADDING,
                val: KpVal::I32(KPV_PADDING_MODE, *pad as i32),
            });
        }
        // Always set NO_AUTH_REQUIRED so the host TEE/StrongBox never demands a host Gatekeeper HAT
        params.push(KpItem {
            tag: TAG_NO_AUTH_REQUIRED,
            val: KpVal::Bool(true),
        });
        if let Some(dt) = req.creation_datetime_ms {
            params.push(KpItem {
                tag: TAG_CREATION_DATETIME,
                val: KpVal::I64(KPV_DATE_TIME, dt as i64),
            });
        }
        params.push(KpItem {
            tag: TAG_ATTESTATION_CHALLENGE,
            val: KpVal::Blob(req.challenge.clone()),
        });
        let app_id_bytes = if req.app_id.is_empty() {
            DER_DEFAULT_APP_ID.to_vec()
        } else {
            req.app_id.clone()
        };
        params.push(KpItem {
            tag: TAG_ATTESTATION_APPLICATION_ID,
            val: KpVal::Blob(app_id_bytes),
        });
        // Required KeyMint v1-v5 X.509 certificate metadata tags
        params.push(KpItem {
            tag: TAG_CERTIFICATE_SERIAL,
            val: KpVal::Blob(vec![0x01]),
        });
        params.push(KpItem {
            tag: TAG_CERTIFICATE_SUBJECT,
            val: KpVal::Blob(DER_DEFAULT_SUBJECT.to_vec()),
        });
        params.push(KpItem {
            tag: TAG_CERTIFICATE_NOT_BEFORE,
            val: KpVal::I64(KPV_DATE_TIME, 0),
        });
        params.push(KpItem {
            tag: TAG_CERTIFICATE_NOT_AFTER,
            val: KpVal::I64(KPV_DATE_TIME, 2_524_608_000_000), // 2050-01-01
        });

        let mut in_p: *mut AParcel = ptr::null_mut();
        let mut out_p: *mut AParcel = ptr::null_mut();
        let rc = unsafe { (self.ndk.prepare_transaction)(self.binder, &mut in_p) };
        if rc != 0 {
            return Err((rc, format!("prepareTransaction(generateKey) failed ({rc})")));
        }

        let ctx = KpWriteCtx {
            ndk: self.ndk,
            items: &params,
        };
        let rc = unsafe {
            (self.ndk.parcel_write_parcelable_array)(
                in_p,
                (&ctx as *const KpWriteCtx<'_>) as *const c_void,
                params.len() as i32,
                write_kp_elem,
            )
        };
        if rc != 0 {
            unsafe { (self.ndk.parcel_delete)(in_p) };
            return Err((rc, format!("writeParcelableArray(generateKey) failed ({rc})")));
        }
        // optional<AttestationKey> = null (0)
        let rc = unsafe { (self.ndk.parcel_write_i32)(in_p, 0) };
        if rc != 0 {
            unsafe { (self.ndk.parcel_delete)(in_p) };
            return Err((rc, format!("writeInt32(null attestationKey) failed ({rc})")));
        }

        let rc = unsafe {
            (self.ndk.transact)(
                self.binder,
                TX_GENERATE_KEY,
                &mut in_p,
                &mut out_p,
                FLAG_CLEAR_BUF,
            )
        };
        if rc != 0 || out_p.is_null() {
            if !out_p.is_null() {
                unsafe { (self.ndk.parcel_delete)(out_p) };
            }
            return Err((rc, format!("transact(generateKey) failed ({rc})")));
        }

        let res = (|| {
            self.ndk.check_status(out_p, "generateKey")?;
            let mut non_null = 0i32;
            unsafe { (self.ndk.parcel_read_i32)(out_p, &mut non_null) };
            if non_null == 0 {
                return Err((-1, "generateKey returned null KeyCreationResult".to_string()));
            }
            let start = unsafe { (self.ndk.parcel_get_pos)(out_p) };
            let mut size = 0i32;
            unsafe { (self.ndk.parcel_read_i32)(out_p, &mut size) };

            let raw_blob = self.ndk.read_bytes(out_p).map_err(|e| (-1, e))?;

            let mut skip_ctx = SkipArrayCtx { ndk: self.ndk };
            let rc_kc = unsafe {
                (self.ndk.parcel_read_parcelable_array)(
                    out_p,
                    (&mut skip_ctx as *mut SkipArrayCtx<'_>) as *mut c_void,
                    skip_alloc,
                    skip_elem,
                )
            };
            if rc_kc != 0 {
                return Err((rc_kc, format!("read KeyCharacteristics failed ({rc_kc})")));
            }

            let mut cert_ctx = CertArrayCtx {
                ndk: self.ndk,
                certs: Vec::new(),
            };
            let rc_cc = unsafe {
                (self.ndk.parcel_read_parcelable_array)(
                    out_p,
                    (&mut cert_ctx as *mut CertArrayCtx<'_>) as *mut c_void,
                    cert_alloc,
                    cert_elem,
                )
            };
            if rc_cc != 0 {
                return Err((rc_cc, format!("read certificateChain failed ({rc_cc})")));
            }

            if size >= 4 {
                unsafe { (self.ndk.parcel_set_pos)(out_p, start.saturating_add(size)) };
            }

            // Prefix the opaque host blob with 1-byte backend tag ('S' or 'T') so
            // subsequent sign/delete calls always route back to the exact HAL that minted it.
            let mut tagged_blob = Vec::with_capacity(1 + raw_blob.len());
            tagged_blob.push(self.tag_byte);
            tagged_blob.extend_from_slice(&raw_blob);

            Ok(HostKeyGenResponse {
                security_level: self.info.security_level,
                key_blob: tagged_blob,
                cert_chain_der: cert_ctx.certs,
            })
        })();

        unsafe { (self.ndk.parcel_delete)(out_p) };
        res
    }

    fn sign(&self, raw_blob: &[u8], req: &HostSignRequest) -> Result<Vec<u8>, (i32, String)> {
        let mut params = Vec::with_capacity(4);
        params.push(KpItem {
            tag: TAG_DIGEST,
            val: KpVal::I32(KPV_DIGEST, req.digest as i32),
        });
        if req.algorithm == KM_ALGORITHM_RSA && req.padding != 0 {
            params.push(KpItem {
                tag: TAG_PADDING,
                val: KpVal::I32(KPV_PADDING_MODE, req.padding as i32),
            });
        }

        // 1. IKeyMintDevice::begin(SIGN, raw_blob, params, null HAT)
        let mut in_p: *mut AParcel = ptr::null_mut();
        let mut out_p: *mut AParcel = ptr::null_mut();
        let rc = unsafe { (self.ndk.prepare_transaction)(self.binder, &mut in_p) };
        if rc != 0 {
            return Err((rc, format!("prepareTransaction(begin) failed ({rc})")));
        }

        let ctx = KpWriteCtx {
            ndk: self.ndk,
            items: &params,
        };
        let wr_rc = unsafe {
            let r1 = (self.ndk.parcel_write_i32)(in_p, KM_PURPOSE_SIGN);
            let r2 = if r1 == 0 {
                (self.ndk.parcel_write_bytes)(
                    in_p,
                    raw_blob.as_ptr() as *const i8,
                    raw_blob.len() as i32,
                )
            } else {
                r1
            };
            let r3 = if r2 == 0 {
                (self.ndk.parcel_write_parcelable_array)(
                    in_p,
                    (&ctx as *const KpWriteCtx<'_>) as *const c_void,
                    params.len() as i32,
                    write_kp_elem,
                )
            } else {
                r2
            };
            if r3 == 0 {
                (self.ndk.parcel_write_i32)(in_p, 0) // null HardwareAuthToken
            } else {
                r3
            }
        };
        if wr_rc != 0 {
            unsafe { (self.ndk.parcel_delete)(in_p) };
            return Err((wr_rc, format!("parcel write(begin) failed ({wr_rc})")));
        }

        let rc = unsafe {
            (self.ndk.transact)(self.binder, TX_BEGIN, &mut in_p, &mut out_p, FLAG_CLEAR_BUF)
        };
        if rc != 0 || out_p.is_null() {
            if !out_p.is_null() {
                unsafe { (self.ndk.parcel_delete)(out_p) };
            }
            return Err((rc, format!("transact(begin) failed ({rc})")));
        }

        let op_binder = (|| {
            self.ndk.check_status(out_p, "begin")?;
            let mut non_null = 0i32;
            unsafe { (self.ndk.parcel_read_i32)(out_p, &mut non_null) };
            if non_null == 0 {
                return Err((-1, "begin returned null BeginResult".to_string()));
            }
            let start = unsafe { (self.ndk.parcel_get_pos)(out_p) };
            let mut size = 0i32;
            unsafe { (self.ndk.parcel_read_i32)(out_p, &mut size) };
            let mut _challenge = 0i64;
            unsafe { (self.ndk.parcel_read_i64)(out_p, &mut _challenge) };

            let mut skip_ctx = SkipArrayCtx { ndk: self.ndk };
            let rc_p = unsafe {
                (self.ndk.parcel_read_parcelable_array)(
                    out_p,
                    (&mut skip_ctx as *mut SkipArrayCtx<'_>) as *mut c_void,
                    skip_alloc,
                    skip_elem,
                )
            };
            if rc_p != 0 {
                return Err((rc_p, format!("read BeginResult.params failed ({rc_p})")));
            }
            let mut op: *mut AIBinder = ptr::null_mut();
            let rc_b = unsafe { (self.ndk.parcel_read_strong_binder)(out_p, &mut op) };
            if rc_b != 0 || op.is_null() {
                return Err((rc_b, format!("read BeginResult.operation failed ({rc_b})")));
            }
            if size >= 4 {
                unsafe { (self.ndk.parcel_set_pos)(out_p, start.saturating_add(size)) };
            }
            let assoc = unsafe { (self.ndk.associate_class)(op, self.ndk.cls_op) };
            if !assoc {
                unsafe { (self.ndk.dec_strong)(op) };
                return Err((-1, "associateClass(IKeyMintOperation) failed".to_string()));
            }
            Ok(op)
        })();
        unsafe { (self.ndk.parcel_delete)(out_p) };
        let op = op_binder?;

        // 2. IKeyMintOperation::finish(Some(input), None, None, None, None)
        let mut fin_in: *mut AParcel = ptr::null_mut();
        let mut fin_out: *mut AParcel = ptr::null_mut();
        let rc = unsafe { (self.ndk.prepare_transaction)(op, &mut fin_in) };
        if rc != 0 {
            self.abort_op(op);
            unsafe { (self.ndk.dec_strong)(op) };
            return Err((rc, format!("prepareTransaction(finish) failed ({rc})")));
        }

        let wr_fin = unsafe {
            let r1 = (self.ndk.parcel_write_bytes)(
                fin_in,
                req.data.as_ptr() as *const i8,
                req.data.len() as i32,
            );
            let r2 = if r1 == 0 {
                (self.ndk.parcel_write_bytes)(fin_in, ptr::null(), -1) // null signature
            } else {
                r1
            };
            let r3 = if r2 == 0 {
                (self.ndk.parcel_write_i32)(fin_in, 0) // null HardwareAuthToken
            } else {
                r2
            };
            let r4 = if r3 == 0 {
                (self.ndk.parcel_write_i32)(fin_in, 0) // null TimeStampToken
            } else {
                r3
            };
            if r4 == 0 {
                (self.ndk.parcel_write_bytes)(fin_in, ptr::null(), -1) // null confirmationToken
            } else {
                r4
            }
        };
        if wr_fin != 0 {
            unsafe { (self.ndk.parcel_delete)(fin_in) };
            self.abort_op(op);
            unsafe { (self.ndk.dec_strong)(op) };
            return Err((wr_fin, format!("parcel write(finish) failed ({wr_fin})")));
        }

        let rc = unsafe {
            (self.ndk.transact)(op, TX_OP_FINISH, &mut fin_in, &mut fin_out, FLAG_CLEAR_BUF)
        };
        unsafe { (self.ndk.dec_strong)(op) };
        if rc != 0 || fin_out.is_null() {
            if !fin_out.is_null() {
                unsafe { (self.ndk.parcel_delete)(fin_out) };
            }
            return Err((rc, format!("transact(finish) failed ({rc})")));
        }

        let sig_res = (|| {
            self.ndk.check_status(fin_out, "finish")?;
            self.ndk.read_bytes(fin_out).map_err(|e| (-1, e))
        })();
        unsafe { (self.ndk.parcel_delete)(fin_out) };
        sig_res
    }

    fn abort_op(&self, op: *mut AIBinder) {
        let mut in_p: *mut AParcel = ptr::null_mut();
        let mut out_p: *mut AParcel = ptr::null_mut();
        if unsafe { (self.ndk.prepare_transaction)(op, &mut in_p) } == 0 {
            let _ = unsafe { (self.ndk.transact)(op, TX_OP_ABORT, &mut in_p, &mut out_p, 0) };
            if !out_p.is_null() {
                unsafe { (self.ndk.parcel_delete)(out_p) };
            }
        }
    }

    fn delete_key(&self, raw_blob: &[u8]) -> Result<(), (i32, String)> {
        let mut in_p: *mut AParcel = ptr::null_mut();
        let mut out_p: *mut AParcel = ptr::null_mut();
        let rc = unsafe { (self.ndk.prepare_transaction)(self.binder, &mut in_p) };
        if rc != 0 {
            return Err((rc, format!("prepareTransaction(deleteKey) failed ({rc})")));
        }
        let wr = unsafe {
            (self.ndk.parcel_write_bytes)(
                in_p,
                raw_blob.as_ptr() as *const i8,
                raw_blob.len() as i32,
            )
        };
        if wr != 0 {
            unsafe { (self.ndk.parcel_delete)(in_p) };
            return Err((wr, format!("writeByteArray(deleteKey) failed ({wr})")));
        }
        let rc = unsafe {
            (self.ndk.transact)(
                self.binder,
                TX_DELETE_KEY,
                &mut in_p,
                &mut out_p,
                FLAG_CLEAR_BUF,
            )
        };
        if rc != 0 || out_p.is_null() {
            if !out_p.is_null() {
                unsafe { (self.ndk.parcel_delete)(out_p) };
            }
            return Err((rc, format!("transact(deleteKey) failed ({rc})")));
        }
        let res = self.ndk.check_status(out_p, "deleteKey");
        unsafe { (self.ndk.parcel_delete)(out_p) };
        res
    }
}

struct BridgeDispatcher<'a> {
    backend: BridgeBackend,
    strongbox: Option<HostKeyMintClient<'a>>,
    tee: Option<HostKeyMintClient<'a>>,
}

impl<'a> BridgeDispatcher<'a> {
    fn open(ndk: &'a BinderNdk, backend: BridgeBackend) -> Result<Self, String> {
        let strongbox = match backend {
            BridgeBackend::Tee => None,
            BridgeBackend::StrongBox | BridgeBackend::Auto => {
                HostKeyMintClient::connect(ndk, SERVICE_STRONGBOX, b'S').ok()
            }
        };
        let tee = match backend {
            BridgeBackend::StrongBox => None,
            BridgeBackend::Tee | BridgeBackend::Auto => {
                HostKeyMintClient::connect(ndk, SERVICE_TEE, b'T').ok()
            }
        };
        if strongbox.is_none() && tee.is_none() {
            return Err(format!(
                "no host IKeyMintDevice HAL available for backend '{backend:?}'"
            ));
        }
        Ok(Self {
            backend,
            strongbox,
            tee,
        })
    }

    fn primary_info(&self) -> HostProbeInfo {
        if let Some(ref tee) = self.tee {
            return tee.info.clone();
        }
        if let Some(ref sb) = self.strongbox {
            return sb.info.clone();
        }
        HostProbeInfo {
            security_level: 0,
            version_number: 0,
            name: "unavailable".into(),
            author: String::new(),
        }
    }

    fn generate_key(&self, req: &HostKeyGenRequest) -> Result<HostKeyGenResponse, (i32, String)> {
        // Guest `keymaster64` backs `IKeyMintDevice/default` (SecurityLevel::TRUSTED_ENVIRONMENT = 1)
        // and receives SHA-512 / RSA / EC requests. Prefer host TEE (`sec_level=1`) first in Auto mode
        // so the returned certificate's `attestationSecurityLevel` matches the guest HAL cleanly,
        // falling back to StrongBox only if TEE is unavailable or rejects a parameter set.
        let order: [Option<&HostKeyMintClient<'a>>; 2] = match self.backend {
            BridgeBackend::StrongBox => [self.strongbox.as_ref(), None],
            BridgeBackend::Tee => [self.tee.as_ref(), None],
            BridgeBackend::Auto => [self.tee.as_ref(), self.strongbox.as_ref()],
        };
        let mut last_err = (-1, "no host KeyMint backend available".to_string());
        for cand in order.into_iter().flatten() {
            match cand.generate_key(req) {
                Ok(resp) => return Ok(resp),
                Err(e) => {
                    eprintln!(
                        "[strongbox-bridge] backend '{}' generateKey failed ({}): {}",
                        cand.info.name, e.0, e.1
                    );
                    last_err = e;
                }
            }
        }
        Err(last_err)
    }

    fn client_for_blob<'s, 'b>(
        &'s self,
        tagged_blob: &'b [u8],
    ) -> Option<(&'s HostKeyMintClient<'a>, &'b [u8])> {
        let (&tag, raw) = tagged_blob.split_first()?;
        match tag {
            b'S' => self.strongbox.as_ref().map(|c| (c, raw)),
            b'T' => self.tee.as_ref().map(|c| (c, raw)),
            _ => self
                .strongbox
                .as_ref()
                .or(self.tee.as_ref())
                .map(|c| (c, tagged_blob)),
        }
    }

    fn sign(&self, req: &HostSignRequest) -> Result<Vec<u8>, (i32, String)> {
        let Some((cli, raw_blob)) = self.client_for_blob(&req.key_blob) else {
            return Err((-33, "no matching host KeyMint backend for key blob".to_string()));
        };
        cli.sign(raw_blob, req)
    }

    fn delete_key(&self, tagged_blob: &[u8]) -> Result<(), (i32, String)> {
        let Some((cli, raw_blob)) = self.client_for_blob(tagged_blob) else {
            return Ok(());
        };
        cli.delete_key(raw_blob)
    }
}

/// Minimal ASN.1 DER helper to extract non-secret public X.509 attestation metadata
/// (attestationVersion, attestationSecurityLevel, keymintVersion, keymintSecurityLevel,
/// deviceLocked, verifiedBootState, osVersion, osPatchLevel) for live diagnostics.
fn parse_der_tlv<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u8, &'a [u8])> {
    let tag = *buf.get(*pos)?;
    *pos += 1;
    if (tag & 0x1f) == 0x1f {
        while let Some(&b) = buf.get(*pos) {
            *pos += 1;
            if (b & 0x80) == 0 {
                break;
            }
        }
    }
    let lb = *buf.get(*pos)?;
    *pos += 1;
    let len = if (lb & 0x80) == 0 {
        usize::from(lb)
    } else {
        let nb = usize::from(lb & 0x7f);
        if nb == 0 || nb > 4 || *pos + nb > buf.len() {
            return None;
        }
        let mut l = 0usize;
        for _ in 0..nb {
            l = (l << 8) | usize::from(buf[*pos]);
            *pos += 1;
        }
        l
    };
    let val = buf.get(*pos..*pos + len)?;
    *pos += len;
    Some((tag, val))
}

fn der_read_int(val: &[u8]) -> i64 {
    let mut acc = 0i64;
    for &b in val {
        acc = (acc << 8) | i64::from(b);
    }
    acc
}

fn extract_dn_strings(dn_der: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < dn_der.len() {
        let Some((tag, val)) = parse_der_tlv(dn_der, &mut pos) else {
            break;
        };
        match tag {
            0x30 | 0x31 => out.extend(extract_dn_strings(val)),
            0x0c | 0x13 | 0x16 => {
                if let Ok(s) = std::str::from_utf8(val) {
                    if !s.is_empty() {
                        out.push(s.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn inspect_cert_summary(cert_der: &[u8]) -> serde_json::Value {
    use sha2::{Digest, Sha256};
    let mut pos = 0;
    let Some((0x30, outer)) = parse_der_tlv(cert_der, &mut pos) else {
        return serde_json::json!({ "err": "not_seq" });
    };
    let mut opos = 0;
    let Some((0x30, tbs)) = parse_der_tlv(outer, &mut opos) else {
        return serde_json::json!({ "err": "no_tbs" });
    };
    let mut tp = 0;
    let Some((t0, _)) = parse_der_tlv(tbs, &mut tp) else {
        return serde_json::json!({ "err": "empty_tbs" });
    };
    if t0 == 0xa0 {
        let _serial = parse_der_tlv(tbs, &mut tp);
    }
    let _sig_alg = parse_der_tlv(tbs, &mut tp);
    let issuer = parse_der_tlv(tbs, &mut tp).map(|(_, v)| extract_dn_strings(v)).unwrap_or_default();
    let validity = parse_der_tlv(tbs, &mut tp).map(|(_, v)| {
        let mut vp = 0;
        let nb = parse_der_tlv(v, &mut vp)
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        let na = parse_der_tlv(v, &mut vp)
            .map(|(_, b)| String::from_utf8_lossy(b).into_owned())
            .unwrap_or_default();
        (nb, na)
    }).unwrap_or_default();
    let subject = parse_der_tlv(tbs, &mut tp).map(|(_, v)| extract_dn_strings(v)).unwrap_or_default();
    let digest = Sha256::digest(cert_der);
    let sha_prefix: String = digest.iter().take(8).map(|b| format!("{b:02x}")).collect();
    serde_json::json!({
        "bytes": cert_der.len(),
        "sha256_prefix": sha_prefix,
        "issuer": issuer,
        "subject": subject,
        "not_before": validity.0,
        "not_after": validity.1,
    })
}

fn inspect_attestation_leaf(cert_der: &[u8]) -> serde_json::Value {
    // OID 1.3.6.1.4.1.11129.2.1.17 (Android Key Attestation)
    const ATT_OID: &[u8] = &[0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0xd6, 0x79, 0x02, 0x01, 0x11];
    let Some(idx) = cert_der.windows(ATT_OID.len()).position(|w| w == ATT_OID) else {
        return serde_json::json!({ "has_attestation_ext": false });
    };
    let mut pos = idx + ATT_OID.len();
    // Optional critical BOOLEAN, then OCTET STRING wrapping KeyDescription SEQUENCE
    let Some((t1, v1)) = parse_der_tlv(cert_der, &mut pos) else {
        return serde_json::json!({ "has_attestation_ext": true, "parse_err": "no_ext_val" });
    };
    let oct = if t1 == 0x01 {
        match parse_der_tlv(cert_der, &mut pos) {
            Some((0x04, v)) => v,
            _ => return serde_json::json!({ "has_attestation_ext": true, "parse_err": "no_oct" }),
        }
    } else if t1 == 0x04 {
        v1
    } else {
        return serde_json::json!({ "has_attestation_ext": true, "parse_err": "unexpected_tag" });
    };
    let mut kpos = 0;
    let Some((0x30, kd)) = parse_der_tlv(oct, &mut kpos) else {
        return serde_json::json!({ "has_attestation_ext": true, "parse_err": "no_seq" });
    };
    let mut p = 0;
    let att_ver = parse_der_tlv(kd, &mut p).map(|(_, v)| der_read_int(v)).unwrap_or(-1);
    let att_sec = parse_der_tlv(kd, &mut p).map(|(_, v)| der_read_int(v)).unwrap_or(-1);
    let km_ver = parse_der_tlv(kd, &mut p).map(|(_, v)| der_read_int(v)).unwrap_or(-1);
    let km_sec = parse_der_tlv(kd, &mut p).map(|(_, v)| der_read_int(v)).unwrap_or(-1);
    let _chal = parse_der_tlv(kd, &mut p);
    let _uid = parse_der_tlv(kd, &mut p);
    let _sw = parse_der_tlv(kd, &mut p);
    let tee_enforced = parse_der_tlv(kd, &mut p).map(|(_, v)| v).unwrap_or(&[]);

    let mut device_locked: Option<bool> = None;
    let mut vb_state: Option<i64> = None;
    let mut os_version: Option<i64> = None;
    let mut os_patch: Option<i64> = None;
    let mut boot_patch: Option<i64> = None;
    let mut vendor_patch: Option<i64> = None;

    let mut tp = 0;
    while tp < tee_enforced.len() {
        let start = tp;
        let b0 = tee_enforced[tp];
        let mut tag_num = u32::from(b0 & 0x1f);
        tp += 1;
        if tag_num == 0x1f {
            tag_num = 0;
            while tp < tee_enforced.len() {
                let nb = tee_enforced[tp];
                tp += 1;
                tag_num = (tag_num << 7) | u32::from(nb & 0x7f);
                if (nb & 0x80) == 0 {
                    break;
                }
            }
        }
        // Re-parse length from start using parse_der_tlv
        let mut tmp_p = start;
        let Some((_, field_val)) = parse_der_tlv(tee_enforced, &mut tmp_p) else {
            break;
        };
        tp = tmp_p;
        match tag_num {
            704 => {
                // RootOfTrust SEQUENCE { verifiedBootKey OCTET STRING, deviceLocked BOOLEAN, verifiedBootState ENUMERATED, ... }
                let mut rp = 0;
                if let Some((0x30, rot)) = parse_der_tlv(field_val, &mut rp) {
                    let mut fp = 0;
                    let _vbk = parse_der_tlv(rot, &mut fp);
                    if let Some((0x01, bv)) = parse_der_tlv(rot, &mut fp) {
                        device_locked = Some(bv.first().copied().unwrap_or(0) != 0);
                    }
                    if let Some((0x0a, ev)) = parse_der_tlv(rot, &mut fp) {
                        vb_state = Some(der_read_int(ev));
                    }
                }
            }
            705 => {
                let mut ip = 0;
                if let Some((0x02, iv)) = parse_der_tlv(field_val, &mut ip) {
                    os_version = Some(der_read_int(iv));
                }
            }
            706 => {
                let mut ip = 0;
                if let Some((0x02, iv)) = parse_der_tlv(field_val, &mut ip) {
                    os_patch = Some(der_read_int(iv));
                }
            }
            718 => {
                let mut ip = 0;
                if let Some((0x02, iv)) = parse_der_tlv(field_val, &mut ip) {
                    vendor_patch = Some(der_read_int(iv));
                }
            }
            719 => {
                let mut ip = 0;
                if let Some((0x02, iv)) = parse_der_tlv(field_val, &mut ip) {
                    boot_patch = Some(der_read_int(iv));
                }
            }
            _ => {}
        }
    }

    serde_json::json!({
        "has_attestation_ext": true,
        "attestation_version": att_ver,
        "attestation_security_level": att_sec,
        "keymint_version": km_ver,
        "keymint_security_level": km_sec,
        "device_locked": device_locked,
        "verified_boot_state": vb_state,
        "os_version": os_version,
        "os_patchlevel": os_patch,
        "vendor_patchlevel": vendor_patch,
        "boot_patchlevel": boot_patch,
    })
}

/// Live end-to-end probe of host physical KeyMint/StrongBox (`getHardwareInfo` +
/// attested EC P-256 `generateKey` + `begin`/`finish` sign + `deleteKey`).
pub fn cmd_strongbox_probe(backend: BridgeBackend, json: bool) -> io::Result<()> {
    let ndk = BinderNdk::load().map_err(io::Error::other)?;
    let sb = HostKeyMintClient::connect(&ndk, SERVICE_STRONGBOX, b'S');
    let tee = HostKeyMintClient::connect(&ndk, SERVICE_TEE, b'T');

    let test_req = HostKeyGenRequest {
        algorithm: KM_ALGORITHM_EC,
        key_size: 256,
        ec_curve: Some(1),
        purposes: vec![KM_PURPOSE_SIGN as u32],
        digests: vec![KM_DIGEST_SHA_2_256],
        paddings: vec![],
        challenge: b"silicavm-strongbox-probe-v2".to_vec(),
        app_id: Vec::new(),
        no_auth_required: true,
        creation_datetime_ms: None,
    };

    let probe_one = |res: Result<HostKeyMintClient<'_>, String>, run_crypto: bool| {
        match res {
            Err(e) => serde_json::json!({
                "available": false,
                "error": e,
            }),
            Ok(cli) => {
                let mut obj = serde_json::json!({
                    "available": true,
                    "security_level": cli.info.security_level,
                    "version": cli.info.version_number,
                    "name": cli.info.name,
                    "author": cli.info.author,
                });
                if run_crypto {
                    match cli.generate_key(&test_req) {
                        Ok(kg) => {
                            let sign_res = cli.sign(
                                &kg.key_blob[1..],
                                &HostSignRequest {
                                    algorithm: KM_ALGORITHM_EC,
                                    digest: KM_DIGEST_SHA_2_256,
                                    padding: 0,
                                    key_blob: kg.key_blob.clone(),
                                    data: b"silicavm-sign-test".to_vec(),
                                },
                            );
                            let del_res = cli.delete_key(&kg.key_blob[1..]);
                            obj["attest_ok"] = serde_json::json!(true);
                            obj["cert_chain_len"] = serde_json::json!(kg.cert_chain_der.len());
                            obj["leaf_cert_bytes"] = serde_json::json!(
                                kg.cert_chain_der.first().map(|c| c.len()).unwrap_or(0)
                            );
                            obj["cert_chain_summary"] = serde_json::json!(
                                kg.cert_chain_der.iter().map(|c| inspect_cert_summary(c)).collect::<Vec<_>>()
                            );
                            if let Some(leaf) = kg.cert_chain_der.first() {
                                obj["attestation_ext"] = inspect_attestation_leaf(leaf);
                            }
                            obj["key_blob_bytes"] = serde_json::json!(kg.key_blob.len());
                            match sign_res {
                                Ok(sig) => {
                                    obj["sign_ok"] = serde_json::json!(true);
                                    obj["signature_bytes"] = serde_json::json!(sig.len());
                                }
                                Err((code, msg)) => {
                                    obj["sign_ok"] = serde_json::json!(false);
                                    obj["sign_error"] = serde_json::json!(format!("{code}: {msg}"));
                                }
                            }
                            obj["delete_ok"] = serde_json::json!(del_res.is_ok());
                        }
                        Err((code, msg)) => {
                            obj["attest_ok"] = serde_json::json!(false);
                            obj["attest_error"] = serde_json::json!(format!("{code}: {msg}"));
                        }
                    }
                }
                obj
            }
        }
    };

    let run_sb = matches!(backend, BridgeBackend::Auto | BridgeBackend::StrongBox);
    let run_tee = matches!(backend, BridgeBackend::Auto | BridgeBackend::Tee);
    let sb_json = probe_one(sb, run_sb);
    let tee_json = probe_one(tee, run_tee);

    let overall_ok = (sb_json["attest_ok"] == true && sb_json["sign_ok"] == true)
        || (tee_json["attest_ok"] == true && tee_json["sign_ok"] == true);

    let out = serde_json::json!({
        "ok": overall_ok,
        "backend": format!("{backend:?}").to_ascii_lowercase(),
        "strongbox": sb_json,
        "tee": tee_json,
    });

    if json {
        println!("{}", serde_json::to_string_pretty(&out).unwrap());
    } else {
        println!("=== SilicaVM Host Physical KeyMint / StrongBox Probe ===");
        println!("Overall   : {}", if overall_ok { "PASS" } else { "FAIL" });
        println!(
            "StrongBox : {}",
            serde_json::to_string_pretty(&out["strongbox"]).unwrap()
        );
        println!(
            "TEE       : {}",
            serde_json::to_string_pretty(&out["tee"]).unwrap()
        );
    }

    if overall_ok {
        Ok(())
    } else {
        Err(io::Error::other(
            "host KeyMint/StrongBox attestation or sign self-test failed",
        ))
    }
}

fn handle_client(mut conn: UnixStream, disp: &BridgeDispatcher<'_>) {
    let io_timeout = Some(std::time::Duration::from_secs(10));
    let _ = conn.set_read_timeout(io_timeout);
    let _ = conn.set_write_timeout(io_timeout);

    let mut prefix = [0u8; 8];
    if conn.read_exact(&mut prefix).is_err() {
        return;
    }
    if prefix[0..4] != HOST_STRONGBOX_MAGIC {
        return;
    }
    let version = u32::from_le_bytes(prefix[4..8].try_into().unwrap());

    if version == HOST_STRONGBOX_VERSION {
        // Legacy SVSB v1: algo(u32) | ch_len(u32) | app_len(u32) | challenge | app_id
        let mut rest_hdr = [0u8; 12];
        if conn.read_exact(&mut rest_hdr).is_err() {
            return;
        }
        let algo = u32::from_le_bytes(rest_hdr[0..4].try_into().unwrap());
        let ch_len = u32::from_le_bytes(rest_hdr[4..8].try_into().unwrap()) as usize;
        let app_len = u32::from_le_bytes(rest_hdr[8..12].try_into().unwrap()) as usize;
        if ch_len > 16 * 1024 || app_len > 64 * 1024 {
            let _ = conn.write_all(&HostBridgeStrongBox::encode_response_frame(1, &[]));
            return;
        }
        let mut body = vec![0u8; ch_len + app_len];
        if conn.read_exact(&mut body).is_err() {
            return;
        }
        let kg_req = HostKeyGenRequest {
            algorithm: if algo == 1 { KM_ALGORITHM_RSA } else { KM_ALGORITHM_EC },
            key_size: if algo == 1 { 2048 } else { 256 },
            ec_curve: if algo == 1 { None } else { Some(1) },
            purposes: vec![KM_PURPOSE_SIGN as u32],
            digests: vec![KM_DIGEST_SHA_2_256],
            paddings: vec![],
            challenge: body[..ch_len].to_vec(),
            app_id: body[ch_len..].to_vec(),
            no_auth_required: true,
            creation_datetime_ms: None,
        };
        match disp.generate_key(&kg_req) {
            Ok(resp) => {
                let _ = disp.delete_key(&resp.key_blob);
                let refs: Vec<&[u8]> = resp.cert_chain_der.iter().map(|c| c.as_slice()).collect();
                let _ = conn.write_all(&HostBridgeStrongBox::encode_response_frame(0, &refs));
            }
            Err(_) => {
                let _ = conn.write_all(&HostBridgeStrongBox::encode_response_frame(1, &[]));
            }
        }
        return;
    }

    if version != HOST_STRONGBOX_VERSION_V2 {
        let _ = conn.write_all(&encode_svsb_v2_response(-1, b"unsupported SVSB version"));
        return;
    }

    let mut hdr2 = [0u8; 8];
    if conn.read_exact(&mut hdr2).is_err() {
        return;
    }
    let op = u32::from_le_bytes(hdr2[0..4].try_into().unwrap());
    let plen = u32::from_le_bytes(hdr2[4..8].try_into().unwrap()) as usize;
    if plen > 2 * 1024 * 1024 {
        let _ = conn.write_all(&encode_svsb_v2_response(-22, b"payload too large"));
        return;
    }
    let mut payload = vec![0u8; plen];
    if plen > 0 && conn.read_exact(&mut payload).is_err() {
        return;
    }

    let rsp = match op {
        SVSB_OP_PROBE => {
            let info = disp.primary_info();
            encode_svsb_v2_response(0, &info.encode())
        }
        SVSB_OP_GENERATE_ATTESTED_KEY => match HostKeyGenRequest::decode(&payload) {
            Ok(req) => match disp.generate_key(&req) {
                Ok(resp) => {
                    println!(
                        "[STRONGBOX-BRIDGE] GENERATE OK alg={} sec_level={} certs={} blob={}B ch={}B app_id={}B purposes={:?} digests={:?}",
                        req.algorithm,
                        resp.security_level,
                        resp.cert_chain_der.len(),
                        resp.key_blob.len(),
                        req.challenge.len(),
                        req.app_id.len(),
                        req.purposes,
                        req.digests,
                    );
                    encode_svsb_v2_response(0, &resp.encode())
                }
                Err((code, msg)) => {
                    eprintln!("[STRONGBOX-BRIDGE] GENERATE ERR ({code}): {msg}");
                    encode_svsb_v2_response(code, msg.as_bytes())
                }
            },
            Err(e) => encode_svsb_v2_response(-22, e.as_bytes()),
        },
        SVSB_OP_SIGN => match HostSignRequest::decode(&payload) {
            Ok(req) => match disp.sign(&req) {
                Ok(sig) => {
                    println!(
                        "[STRONGBOX-BRIDGE] SIGN OK alg={} digest={} in={}B sig={}B",
                        req.algorithm,
                        req.digest,
                        req.data.len(),
                        sig.len()
                    );
                    let mut body = Vec::with_capacity(4 + sig.len());
                    body.extend_from_slice(&(sig.len() as u32).to_le_bytes());
                    body.extend_from_slice(&sig);
                    encode_svsb_v2_response(0, &body)
                }
                Err((code, msg)) => {
                    eprintln!("[STRONGBOX-BRIDGE] SIGN ERR ({code}): {msg}");
                    encode_svsb_v2_response(code, msg.as_bytes())
                }
            },
            Err(e) => encode_svsb_v2_response(-22, e.as_bytes()),
        },
        SVSB_OP_DELETE_KEY => {
            if payload.len() < 4 {
                encode_svsb_v2_response(-22, b"truncated delete key")
            } else {
                let len = u32::from_le_bytes(payload[0..4].try_into().unwrap()) as usize;
                if payload.len() < 4 + len {
                    encode_svsb_v2_response(-22, b"truncated delete key blob")
                } else {
                    match disp.delete_key(&payload[4..4 + len]) {
                        Ok(()) => encode_svsb_v2_response(0, &[]),
                        Err((code, msg)) => encode_svsb_v2_response(code, msg.as_bytes()),
                    }
                }
            }
        }
        other => encode_svsb_v2_response(-38, format!("unknown SVSB v2 op {other}").as_bytes()),
    };

    let _ = conn.write_all(&rsp);
    let _ = conn.flush();
}

/// Long-running Unix-socket server exposing host physical KeyMint/StrongBox over SVSB v2.
pub fn cmd_strongbox_bridge(socket_path: &Path, backend: BridgeBackend) -> io::Result<()> {
    let ndk = BinderNdk::load().map_err(io::Error::other)?;
    let disp = BridgeDispatcher::open(&ndk, backend).map_err(io::Error::other)?;

    if socket_path.exists() {
        let _ = std::fs::remove_file(socket_path);
    }
    if let Some(parent) = socket_path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Create socket with umask(0o077) so it is never momentarily world-accessible
    #[cfg(unix)]
    let prev_umask = unsafe { libc::umask(0o077) };
    let bind_res = UnixListener::bind(socket_path);
    #[cfg(unix)]
    unsafe {
        libc::umask(prev_umask);
    }
    let listener = bind_res?;
    // Restrict socket to owner (root) so untrusted apps cannot mint attested keys
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(socket_path, std::fs::Permissions::from_mode(0o600));
    }

    let primary = disp.primary_info();
    println!(
        "[STRONGBOX-BRIDGE] Listening on {} (backend={:?}, primary='{}' sec_level={}, tee={}, strongbox={})",
        socket_path.display(),
        backend,
        primary.name,
        primary.security_level,
        disp.tee.is_some(),
        disp.strongbox.is_some()
    );

    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => handle_client(stream, &disp),
            Err(e) => eprintln!("[STRONGBOX-BRIDGE] accept error: {e}"),
        }
    }
    Ok(())
}
