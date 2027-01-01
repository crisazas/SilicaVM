// SPDX-License-Identifier: GPL-3.0-only

//! HAL-free Host SM8750 Wi-Fi (`wlan0`) Radio Controller & DHCPv4 Client.
//!
//! Drives the physical host Galaxy S25 Qualcomm WCN7850 `wlan0` interface directly
//! from `crosvm` via a dedicated `/vendor/bin/hw/wpa_supplicant` control socket
//! (`AF_UNIX` `SOCK_DGRAM`) + minimal pure-Rust DHCPv4 (`SIOCSIFADDR` / `SIOCADDRT`),
//! enabling unmodified guest Android ROMs (Sony Xperia 1 VII, etc.) to scan real
//! nearby Wi-Fi networks, enter WPA2/WPA3 credentials directly in guest Settings,
//! and obtain native Wi-Fi Internet with ZERO One UI dependency.

use std::ffi::CString;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WPA_CTRL_DIR: &str = "/data/vendor/wifi/wpa/sockets";
const WPA_CLIENT_SOCK: &str = "/data/vendor/wifi/wpa/sockets/silicavm_cli";
const HOST_WLAN_IFACE: &str = "wlan0";

/// Wi-Fi security capability advertised by a scanned AP or requested for association.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostWifiSecurity {
    Open,
    Wpa2Psk,
    Wpa3Sae,
    Wpa2Wpa3Transition,
}

/// Authentication credential forwarded from the guest Wi-Fi driver (`qca_cld3`)
/// via 4-way PMK offload (WPA2) or SAE offload (WPA3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostWifiAuth {
    Open,
    /// Raw 32-byte PMK (`PBKDF2-HMAC-SHA1(passphrase, ssid, 4096)`), accepted natively
    /// by `wpa_supplicant` as 64 hex chars without ever needing the plaintext passphrase.
    Wpa2Pmk([u8; 32]),
    Wpa2Passphrase(String),
    Wpa3Sae(String),
}

/// One scanned BSS returned by the physical host S25 WCN7850 radio.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostWifiBss {
    pub bssid: [u8; 6],
    pub freq_mhz: u16,
    pub rssi_dbm: i8,
    pub flags: String,
    pub ssid: String,
    pub security: HostWifiSecurity,
}

/// Live association and IPv4 status of the host S25 `wlan0` interface.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostWifiStatus {
    pub connected: bool,
    pub wpa_state: String,
    pub ssid: String,
    pub bssid: [u8; 6],
    pub freq_mhz: u16,
    pub ipv4: Option<Ipv4Addr>,
    pub gateway: Option<Ipv4Addr>,
    pub dns: Option<Ipv4Addr>,
}

/// Thread-safe handle to the HAL-free host S25 Wi-Fi radio bridge.
#[derive(Clone)]
pub struct HostWifiBridge {
    inner: Arc<Mutex<HostWifiInner>>,
    /// Lock-free-from-vCPU cached scan snapshot updated by background scanner thread.
    scan_cache: Arc<Mutex<Vec<HostWifiBss>>>,
    scanner_started: Arc<AtomicBool>,
    refresh_requested: Arc<AtomicBool>,
}

struct HostWifiInner {
    iface: String,
    sock: Option<UnixDatagram>,
    last_scan: Vec<HostWifiBss>,
    status: HostWifiStatus,
}

impl HostWifiBridge {
    /// Create a lazy host Wi-Fi bridge (does not touch host `wlan0` until the guest
    /// Wi-Fi driver actually issues a scan or association request).
    pub fn new_lazy() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HostWifiInner {
                iface: HOST_WLAN_IFACE.to_string(),
                sock: None,
                last_scan: Vec::new(),
                status: HostWifiStatus::default(),
            })),
            scan_cache: Arc::new(Mutex::new(Vec::new())),
            scanner_started: Arc::new(AtomicBool::new(false)),
            refresh_requested: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Spawn a lightweight background thread that talks to host `wpa_supplicant` and keeps
    /// `scan_cache` populated with live nearby 2.4/5/6 GHz APs without EVER blocking a Gunyah
    /// vCPU thread or forking `crosvm`.
    pub fn warm_scan_async(&self) {
        self.refresh_requested.store(true, Ordering::Release);
        if self
            .scanner_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let bridge = self.clone();
        let _ = std::thread::Builder::new()
            .name("silicavm-wifi-scan".to_string())
            .spawn(move || {
                let mut last_sweep = Instant::now() - Duration::from_secs(30);
                loop {
                    let want = bridge.refresh_requested.swap(false, Ordering::AcqRel);
                    let cache_empty = bridge
                        .scan_cache
                        .lock()
                        .map(|c| c.is_empty())
                        .unwrap_or(true);
                    if want || (cache_empty && last_sweep.elapsed() >= Duration::from_secs(2)) {
                        if let Ok(mut guard) = bridge.inner.lock() {
                            if guard.ensure_connected().is_ok() {
                                // First read any already-completed BSS table (instant if pre-warmed!)
                                if let Ok(raw) = guard.ctrl_cmd("SCAN_RESULTS") {
                                    let res = parse_scan_results(&raw);
                                    if !res.is_empty() {
                                        guard.last_scan = res.clone();
                                        if let Ok(mut c) = bridge.scan_cache.lock() {
                                            *c = res;
                                        }
                                    }
                                }
                                // Trigger a fresh hardware sweep at most once every 5s
                                if last_sweep.elapsed() >= Duration::from_secs(5) {
                                    last_sweep = Instant::now();
                                    let _ = guard.ctrl_cmd("SCAN");
                                    drop(guard);
                                    // Poll SCAN_RESULTS off the vCPU thread while WCN7850 sweeps 2.4/5/6 GHz
                                    for _ in 0..8 {
                                        std::thread::sleep(Duration::from_millis(400));
                                        if let Ok(mut g) = bridge.inner.lock() {
                                            if let Ok(raw) = g.ctrl_cmd("SCAN_RESULTS") {
                                                let res = parse_scan_results(&raw);
                                                if !res.is_empty() {
                                                    g.last_scan = res.clone();
                                                    if let Ok(mut c) = bridge.scan_cache.lock() {
                                                        *c = res;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    continue;
                                }
                            }
                        }
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
            });
    }

    /// Return the latest live nearby AP list immediately (non-blocking, <0.5 ms on vCPU thread)
    /// and schedule an asynchronous hardware refresh on the host S25 WCN7850 radio.
    pub fn scan(&self) -> Result<Vec<HostWifiBss>, String> {
        self.warm_scan_async();
        let results = self
            .scan_cache
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default();
        if !results.is_empty() {
            return Ok(results);
        }
        // Fast non-blocking fallback if background thread hasn't populated scan_cache yet:
        // read the already-cached wpa_supplicant BSS table (<1ms, never calls SCAN/sleep).
        if let Ok(mut guard) = self.inner.try_lock() {
            if guard.ensure_connected().is_ok() {
                if let Ok(raw) = guard.ctrl_cmd("SCAN_RESULTS") {
                    let parsed = parse_scan_results(&raw);
                    if !parsed.is_empty() {
                        guard.last_scan = parsed.clone();
                        if let Ok(mut c) = self.scan_cache.lock() {
                            *c = parsed.clone();
                        }
                        return Ok(parsed);
                    }
                }
            }
        }
        Ok(results)
    }

    /// Return the most recently cached scan results without blocking on a new sweep.
    pub fn cached_scan(&self) -> Vec<HostWifiBss> {
        self.scan_cache
            .lock()
            .map(|c| c.clone())
            .unwrap_or_default()
    }

    /// Associate the host S25 physical `wlan0` to the requested AP and bring up IPv4
    /// via DHCPv4 (zero One UI / `netd` dependency).
    pub fn connect(
        &self,
        ssid: &str,
        bssid: Option<[u8; 6]>,
        auth: &HostWifiAuth,
    ) -> Result<HostWifiStatus, String> {
        let mut guard = self.inner.lock().map_err(|_| "wifi mutex poisoned".to_string())?;
        guard.ensure_connected()?;

        let _ = guard.ctrl_cmd("REMOVE_NETWORK all");
        let net_id = guard.ctrl_cmd("ADD_NETWORK")?.trim().to_string();
        if net_id.is_empty() || net_id.starts_with("FAIL") {
            return Err(format!("wpa_supplicant ADD_NETWORK failed: {net_id}"));
        }

        let quoted_ssid = format!("\"{}\"", escape_wpa_str(ssid));
        guard.expect_ok(&format!("SET_NETWORK {net_id} ssid {quoted_ssid}"))?;
        if let Some(mac) = bssid {
            let bssid_str = format_mac(&mac);
            let _ = guard.ctrl_cmd(&format!("SET_NETWORK {net_id} bssid {bssid_str}"));
        }

        match auth {
            HostWifiAuth::Open => {
                guard.expect_ok(&format!("SET_NETWORK {net_id} key_mgmt NONE"))?;
            }
            HostWifiAuth::Wpa2Pmk(pmk) => {
                let hex = bytes_to_hex(pmk);
                guard.expect_ok(&format!("SET_NETWORK {net_id} key_mgmt WPA-PSK"))?;
                guard.expect_ok(&format!("SET_NETWORK {net_id} psk {hex}"))?;
            }
            HostWifiAuth::Wpa2Passphrase(pass) => {
                let q = format!("\"{}\"", escape_wpa_str(pass));
                guard.expect_ok(&format!("SET_NETWORK {net_id} key_mgmt WPA-PSK"))?;
                guard.expect_ok(&format!("SET_NETWORK {net_id} psk {q}"))?;
            }
            HostWifiAuth::Wpa3Sae(pass) => {
                let q = format!("\"{}\"", escape_wpa_str(pass));
                guard.expect_ok(&format!("SET_NETWORK {net_id} key_mgmt SAE WPA-PSK"))?;
                guard.expect_ok(&format!("SET_NETWORK {net_id} ieee80211w 1"))?;
                guard.expect_ok(&format!("SET_NETWORK {net_id} psk {q}"))?;
                let _ = guard.ctrl_cmd(&format!("SET_NETWORK {net_id} sae_password {q}"));
            }
        }

        guard.expect_ok(&format!("SELECT_NETWORK {net_id}"))?;
        let _ = guard.ctrl_cmd("RECONNECT");

        // Poll STATUS up to 12 seconds for COMPLETED
        let deadline = Instant::now() + Duration::from_secs(12);
        let mut st = HostWifiStatus::default();
        while Instant::now() < deadline {
            if let Ok(raw) = guard.ctrl_cmd("STATUS") {
                st = parse_wpa_status(&raw);
                if st.connected {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(250));
        }

        if !st.connected {
            guard.status = st.clone();
            return Err(format!("Wi-Fi association timed out (state={})", st.wpa_state));
        }

        // Obtain IPv4 lease and configure host `wlan0` default route in `main` table
        if let Ok(lease) = run_dhcpv4_on_iface(&guard.iface) {
            let _ = apply_host_ipv4_route(&guard.iface, &lease);
            st.ipv4 = Some(lease.ip);
            st.gateway = Some(lease.gateway);
            st.dns = lease.dns;
        }
        guard.status = st.clone();
        Ok(st)
    }

    /// Disconnect host `wlan0` from the current AP cleanly.
    pub fn disconnect(&self) -> Result<(), String> {
        let mut guard = self.inner.lock().map_err(|_| "wifi mutex poisoned".to_string())?;
        if guard.sock.is_some() {
            let _ = guard.ctrl_cmd("DISCONNECT");
            let _ = guard.ctrl_cmd("REMOVE_NETWORK all");
        }
        guard.status = HostWifiStatus::default();
        Ok(())
    }

    /// Query current host `wlan0` association status.
    pub fn status(&self) -> HostWifiStatus {
        let Ok(mut guard) = self.inner.lock() else {
            return HostWifiStatus::default();
        };
        if guard.sock.is_some() {
            if let Ok(raw) = guard.ctrl_cmd("STATUS") {
                let mut st = parse_wpa_status(&raw);
                st.ipv4 = guard.status.ipv4;
                st.gateway = guard.status.gateway;
                st.dns = guard.status.dns;
                guard.status = st;
            }
        }
        guard.status.clone()
    }
}

impl HostWifiInner {
    fn ensure_connected(&mut self) -> Result<(), String> {
        if self.sock.is_some() {
            return Ok(());
        }
        let target_sock = format!("{WPA_CTRL_DIR}/{}", self.iface);
        if !Path::new(&target_sock).exists() {
            return Err(format!(
                "host wpa_supplicant socket {target_sock} not present (started by runtime.sh)"
            ));
        }

        let _ = fs::remove_file(WPA_CLIENT_SOCK);
        let sock = UnixDatagram::bind(WPA_CLIENT_SOCK)
            .map_err(|e| format!("bind {WPA_CLIENT_SOCK} failed: {e}"))?;
        // Host wpa_supplicant runs as uid=1010 (wifi), whereas crosvm runs as root (uid=0).
        // Transfer ownership to wifi:wifi and restrict mode to 0o660 so wpa_supplicant can
        // sendto() replies back without leaving the datagram socket world-writable.
        if let Ok(c_path) = CString::new(WPA_CLIENT_SOCK) {
            unsafe {
                libc::chown(c_path.as_ptr(), 1010, 1010);
                libc::chmod(c_path.as_ptr(), 0o660);
            }
        }
        sock.set_read_timeout(Some(Duration::from_secs(3)))
            .map_err(|e| format!("set_read_timeout failed: {e}"))?;
        sock.connect(&target_sock)
            .map_err(|e| format!("connect {target_sock} failed: {e}"))?;
        self.sock = Some(sock);
        Ok(())
    }

    fn ctrl_cmd(&mut self, cmd: &str) -> Result<String, String> {
        let Some(ref sock) = self.sock else {
            return Err("wpa control socket not open".to_string());
        };
        sock.send(cmd.as_bytes())
            .map_err(|e| format!("wpa send '{cmd}' failed: {e}"))?;
        let mut buf = vec![0u8; 16384];
        for _ in 0..8 {
            let n = sock
                .recv(&mut buf)
                .map_err(|e| format!("wpa recv '{cmd}' failed: {e}"))?;
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            // Skip asynchronous unsolicited `<3>CTRL-EVENT-...` messages
            if text.starts_with('<') {
                continue;
            }
            return Ok(text);
        }
        Err(format!("wpa '{cmd}' only received async events"))
    }

    fn expect_ok(&mut self, cmd: &str) -> Result<(), String> {
        let rsp = self.ctrl_cmd(cmd)?;
        if rsp.trim() == "OK" {
            Ok(())
        } else {
            Err(format!("wpa '{cmd}' failed: {}", rsp.trim()))
        }
    }
}

impl Drop for HostWifiInner {
    fn drop(&mut self) {
        let _ = fs::remove_file(WPA_CLIENT_SOCK);
    }
}

/// Parse standard `wpa_supplicant` `SCAN_RESULTS` TSV output.
pub fn parse_scan_results(raw: &str) -> Vec<HostWifiBss> {
    let mut out = Vec::new();
    for line in raw.lines().skip(1) {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 5 {
            continue;
        }
        let Some(bssid) = parse_mac(cols[0].trim()) else {
            continue;
        };
        let Ok(freq_mhz) = cols[1].trim().parse::<u16>() else {
            continue;
        };
        let rssi_dbm = cols[2]
            .trim()
            .parse::<i32>()
            .unwrap_or(-65)
            .clamp(-120, 0) as i8;
        let flags = cols[3].trim().to_string();
        let ssid = unescape_wpa_ssid(cols[4].trim());
        if ssid.is_empty() {
            continue;
        }
        let has_sae = flags.contains("SAE");
        let has_psk = flags.contains("PSK");
        let security = match (has_sae, has_psk) {
            (true, true) => HostWifiSecurity::Wpa2Wpa3Transition,
            (true, false) => HostWifiSecurity::Wpa3Sae,
            (false, true) => HostWifiSecurity::Wpa2Psk,
            (false, false) => HostWifiSecurity::Open,
        };
        out.push(HostWifiBss {
            bssid,
            freq_mhz,
            rssi_dbm,
            flags,
            ssid,
            security,
        });
    }
    out
}

/// Parse `wpa_supplicant` `STATUS` key=value lines.
pub fn parse_wpa_status(raw: &str) -> HostWifiStatus {
    let mut st = HostWifiStatus::default();
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "wpa_state" => {
                st.wpa_state = v.trim().to_string();
                st.connected = st.wpa_state == "COMPLETED";
            }
            "ssid" => st.ssid = unescape_wpa_ssid(v.trim()),
            "bssid" => {
                if let Some(m) = parse_mac(v.trim()) {
                    st.bssid = m;
                }
            }
            "freq" => {
                if let Ok(f) = v.trim().parse::<u16>() {
                    st.freq_mhz = f;
                }
            }
            _ => {}
        }
    }
    st
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DhcpLease {
    pub ip: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub gateway: Ipv4Addr,
    pub dns: Option<Ipv4Addr>,
}

fn read_iface_mac(iface: &str) -> Option<[u8; 6]> {
    let raw = fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?;
    parse_mac(raw.trim())
}

/// Minimal RFC 2131 DHCPv4 client (`DISCOVER -> OFFER -> REQUEST -> ACK`) over
/// UDP port 68/67 bound to `iface` via `SO_BINDTODEVICE` + `SO_BROADCAST`.
fn run_dhcpv4_on_iface(iface: &str) -> io::Result<DhcpLease> {
    let mac = read_iface_mac(iface).unwrap_or([0x02, 0x53, 0x56, 0x00, 0x00, 0x01]);
    let xid: u32 = 0x511c_0042;

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let _guard = FdGuard(fd);

    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BROADCAST,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if let Ok(c_if) = CString::new(iface) {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_if.as_ptr().cast(),
                (iface.len() + 1) as libc::socklen_t,
            );
        }
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );

        let mut bind_addr: libc::sockaddr_in = std::mem::zeroed();
        bind_addr.sin_family = libc::AF_INET as libc::sa_family_t;
        bind_addr.sin_port = 68u16.to_be();
        bind_addr.sin_addr.s_addr = 0;
        if libc::bind(
            fd,
            (&bind_addr as *const libc::sockaddr_in).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        ) < 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    let mut bcast: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    bcast.sin_family = libc::AF_INET as libc::sa_family_t;
    bcast.sin_port = 67u16.to_be();
    bcast.sin_addr.s_addr = u32::MAX;

    let send_pkt = |pkt: &[u8]| -> io::Result<()> {
        let n = unsafe {
            libc::sendto(
                fd,
                pkt.as_ptr().cast(),
                pkt.len(),
                0,
                (&bcast as *const libc::sockaddr_in).cast(),
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    };

    // 1. Send DHCPDISCOVER and wait for DHCPOFFER
    let discover = build_dhcp_packet(1, xid, &mac, None, None);
    let mut offer: Option<(Ipv4Addr, Ipv4Addr)> = None;
    let mut buf = [0u8; 1500];
    for _ in 0..3 {
        send_pkt(&discover)?;
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 244 {
            if let Some((msg_type, lease, server_id)) = parse_dhcp_reply(&buf[..n as usize], xid) {
                if msg_type == 2 {
                    offer = Some((lease.ip, server_id.unwrap_or(lease.gateway)));
                    break;
                }
            }
        }
    }
    let (req_ip, server_ip) = offer.ok_or_else(|| {
        io::Error::new(io::ErrorKind::TimedOut, "DHCPv4 DISCOVER timed out")
    })?;

    // 2. Send DHCPREQUEST and wait for DHCPACK
    let request = build_dhcp_packet(3, xid, &mac, Some(req_ip), Some(server_ip));
    for _ in 0..3 {
        send_pkt(&request)?;
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n >= 244 {
            if let Some((msg_type, lease, _)) = parse_dhcp_reply(&buf[..n as usize], xid) {
                if msg_type == 5 {
                    return Ok(lease);
                }
            }
        }
    }
    Err(io::Error::new(
        io::ErrorKind::TimedOut,
        "DHCPv4 REQUEST timed out",
    ))
}

fn apply_host_ipv4_route(iface: &str, lease: &DhcpLease) -> Result<(), String> {
    let prefix = u32::from(lease.mask).count_ones();
    let cidr = format!("{}/{}", lease.ip, prefix);
    let gw = lease.gateway.to_string();
    let _ = Command::new("/system/bin/ip")
        .args(["addr", "flush", "dev", iface])
        .status();
    let _ = Command::new("/system/bin/ip")
        .args(["addr", "add", &cidr, "dev", iface])
        .status();
    let _ = Command::new("/system/bin/ip")
        .args(["route", "replace", "default", "via", &gw, "dev", iface])
        .status();
    // Ensure root `crosvm` sockets hit `main` routing table even with Android `netd` rules
    let _ = Command::new("/system/bin/ip")
        .args(["rule", "del", "pref", "50", "lookup", "main"])
        .status();
    let _ = Command::new("/system/bin/ip")
        .args(["rule", "add", "pref", "50", "lookup", "main"])
        .status();
    Ok(())
}

pub fn build_dhcp_packet(
    msg_type: u8,
    xid: u32,
    mac: &[u8; 6],
    req_ip: Option<Ipv4Addr>,
    server_id: Option<Ipv4Addr>,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 1; // BOOTREQUEST
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // MAC len
    pkt[4..8].copy_from_slice(&xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // Broadcast flag
    pkt[28..34].copy_from_slice(mac);
    pkt[236..240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie
    pkt.extend_from_slice(&[53, 1, msg_type]);
    if let Some(ip) = req_ip {
        pkt.push(50);
        pkt.push(4);
        pkt.extend_from_slice(&ip.octets());
    }
    if let Some(srv) = server_id {
        pkt.push(54);
        pkt.push(4);
        pkt.extend_from_slice(&srv.octets());
    }
    pkt.extend_from_slice(&[55, 3, 1, 3, 6]); // Request mask, router, DNS
    pkt.push(255); // End
    if pkt.len() < 300 {
        pkt.resize(300, 0);
    }
    pkt
}

pub fn parse_dhcp_reply(pkt: &[u8], expected_xid: u32) -> Option<(u8, DhcpLease, Option<Ipv4Addr>)> {
    if pkt.len() < 244 || pkt[0] != 2 || &pkt[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let xid = u32::from_be_bytes(pkt[4..8].try_into().ok()?);
    if xid != expected_xid {
        return None;
    }
    let ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let mut msg_type = 0u8;
    let mut mask = Ipv4Addr::new(255, 255, 255, 0);
    let mut gateway = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], 1);
    let mut dns = None;
    let mut server_id = None;
    let mut off = 240usize;
    while off < pkt.len() {
        let code = pkt[off];
        off += 1;
        if code == 255 {
            break;
        }
        if code == 0 {
            continue;
        }
        if off >= pkt.len() {
            break;
        }
        let len = pkt[off] as usize;
        off += 1;
        if off + len > pkt.len() {
            break;
        }
        let val = &pkt[off..off + len];
        off += len;
        match code {
            53 if len == 1 => msg_type = val[0],
            1 if len == 4 => mask = Ipv4Addr::new(val[0], val[1], val[2], val[3]),
            3 if len >= 4 => gateway = Ipv4Addr::new(val[0], val[1], val[2], val[3]),
            6 if len >= 4 => dns = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
            54 if len == 4 => server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
            _ => {}
        }
    }
    (msg_type != 0).then_some((
        msg_type,
        DhcpLease {
            ip,
            mask,
            gateway,
            dns,
        },
        server_id,
    ))
}

struct FdGuard(libc::c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.0);
        }
    }
}

fn escape_wpa_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

fn unescape_wpa_ssid(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() && bytes[i + 1] == b'x' {
            if let Ok(v) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 2..i + 4]).unwrap_or(""),
                16,
            ) {
                out.push(v);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut mac = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        mac[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(mac)
}

fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_wpa_scan_results_and_status() {
        let raw = "\
bssid / frequency / signal level / flags / ssid
aa:bb:cc:dd:ee:01\t5180\t-48\t[WPA2-PSK-CCMP][ESS]\tHomeFiber_5G
aa:bb:cc:dd:ee:02\t6115\t-55\t[WPA2-PSK+SAE-CCMP][ESS]\tWiFi7_Mesh
aa:bb:cc:dd:ee:03\t2437\t-72\t[ESS]\tCafe_Free
";
        let list = parse_scan_results(raw);
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].ssid, "HomeFiber_5G");
        assert_eq!(list[0].freq_mhz, 5180);
        assert_eq!(list[0].rssi_dbm, -48);
        assert_eq!(list[0].security, HostWifiSecurity::Wpa2Psk);
        assert_eq!(list[1].security, HostWifiSecurity::Wpa2Wpa3Transition);
        assert_eq!(list[2].security, HostWifiSecurity::Open);

        let st = parse_wpa_status(
            "bssid=aa:bb:cc:dd:ee:01\nfreq=5180\nssid=HomeFiber_5G\nwpa_state=COMPLETED\n",
        );
        assert!(st.connected);
        assert_eq!(st.ssid, "HomeFiber_5G");
        assert_eq!(st.bssid, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
    }

    #[test]
    fn dhcpv4_packet_build_and_reply_parse_roundtrip() {
        let xid = 0x1234_5678;
        let mut reply = build_dhcp_packet(5, xid, &[1, 2, 3, 4, 5, 6], None, None);
        reply[0] = 2; // BOOTREPLY
        reply[16..20].copy_from_slice(&[192, 168, 1, 42]);
        // Replace options with ACK + mask + router + dns + server_id
        reply.truncate(240);
        reply.extend_from_slice(&[
            53, 1, 5, // DHCPACK
            1, 4, 255, 255, 255, 0, // mask
            3, 4, 192, 168, 1, 1, // gateway
            6, 4, 8, 8, 8, 8, // dns
            54, 4, 192, 168, 1, 1, // server_id
            255,
        ]);
        let (ty, lease, srv) = parse_dhcp_reply(&reply, xid).expect("parse DHCPACK");
        assert_eq!(ty, 5);
        assert_eq!(lease.ip, Ipv4Addr::new(192, 168, 1, 42));
        assert_eq!(lease.gateway, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(lease.dns, Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(srv, Some(Ipv4Addr::new(192, 168, 1, 1)));
    }
}
