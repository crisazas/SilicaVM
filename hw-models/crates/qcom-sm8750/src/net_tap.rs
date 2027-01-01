// SPDX-License-Identifier: GPL-3.0-only

//! Host Linux TAP (`silicavm0`) Layer-2 Ethernet backend for `Sm8750WlanPeach`.
//!
//! Keeps 100% Camino A stealth on the guest side (unmodified `qca_cld3_peach_v2.ko`
//! PCIe WCN7851 NIC -> native `wlan0` with zero `virtio`) while delegating all TCP,
//! UDP, QUIC/HTTP3, ICMP, IPv6, and NAT state tracking to the host SM8750 Linux
//! kernel via a standard `IFF_TAP | IFF_NO_PI` device (`silicavm0` + kernel
//! `MASQUERADE` onto host `wlan0`).
//!
//! Responsibilities handled cleanly at the L2 boundary:
//! - Minimal built-in DHCPv4 responder (UDP port 67) handing the guest `10.200.0.2/24`,
//!   gateway `10.200.0.1`, DNS `8.8.8.8` / `1.1.1.1`, MTU `1500` (zero `dnsmasq` needed).
//! - Hardware TX checksum completion (IPv4 header + IPv4/IPv6 TCP & UDP checksums)
//!   because stock `qca_cld3_peach_v2.ko` advertises `NETIF_F_IP_CSUM | NETIF_F_IPV6_CSUM`.
//! - Hardware TX TSO/GSO segmentation for oversized IPv4 TCP frames (`> 1514 B` or
//!   `ip.total_len == 0`) into wire-valid `<= 1514 B` Ethernet frames.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;

pub const TAP_GATEWAY_IP: [u8; 4] = [10, 200, 0, 1];
pub const TAP_GUEST_IP: [u8; 4] = [10, 200, 0, 2];
pub const TAP_SUBNET_MASK: [u8; 4] = [255, 255, 255, 0];
pub const TAP_DNS1_IP: [u8; 4] = [8, 8, 8, 8];
pub const TAP_DNS2_IP: [u8; 4] = [1, 1, 1, 1];
pub const TAP_GATEWAY_MAC: [u8; 6] = [0x02, 0x51, 0x1c, 0xca, 0x00, 0x01];

const ETH_HLEN: usize = 14;
const ETH_MTU_FRAME: usize = 1514;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86dd;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const DHCP_SERVER_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;
const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];

#[cfg(any(target_os = "linux", target_os = "android"))]
const IFF_TAP: libc::c_short = 0x0002;
#[cfg(any(target_os = "linux", target_os = "android"))]
const IFF_NO_PI: libc::c_short = 0x1000;
#[cfg(any(target_os = "linux", target_os = "android"))]
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

#[repr(C)]
#[cfg(any(target_os = "linux", target_os = "android"))]
struct IfReq {
    ifr_name: [u8; 16],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

/// Live Layer-2 bridge to a host Linux TAP device (`silicavm0`).
pub struct HostTapBackend {
    dev_name: String,
    guest_mac: [u8; 6],
    tap_file: File,
    local_rx_queue: VecDeque<Vec<u8>>,
    tx_frames: u64,
    rx_frames: u64,
    tso_segments: u64,
}

impl HostTapBackend {
    /// Open and attach to an existing (or freshly created) host TAP interface in
    /// non-blocking `IFF_TAP | IFF_NO_PI` mode.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn open(dev_name: &str, guest_mac: [u8; 6]) -> io::Result<Self> {
        let tap_file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/tun")
            .or_else(|_| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK)
                    .open("/dev/net/tun")
            })?;

        let mut ifr = IfReq {
            ifr_name: [0u8; 16],
            ifr_flags: IFF_TAP | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        let name_bytes = dev_name.as_bytes();
        let copy_len = name_bytes.len().min(15);
        ifr.ifr_name[..copy_len].copy_from_slice(&name_bytes[..copy_len]);

        // SAFETY: `tap_file` is a valid `/dev/tun` descriptor and `ifr` matches Linux `struct ifreq`.
        let rc = unsafe { libc::ioctl(tap_file.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(Self {
            dev_name: dev_name.to_string(),
            guest_mac,
            tap_file,
            local_rx_queue: VecDeque::new(),
            tx_frames: 0,
            rx_frames: 0,
            tso_segments: 0,
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub fn open(_dev_name: &str, _guest_mac: [u8; 6]) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Linux TAP backend is only supported on Linux hosts",
        ))
    }

    pub fn dev_name(&self) -> &str {
        &self.dev_name
    }

    pub fn tx_frames(&self) -> u64 {
        self.tx_frames
    }

    pub fn rx_frames(&self) -> u64 {
        self.rx_frames
    }

    pub fn tso_segments(&self) -> u64 {
        self.tso_segments
    }

    /// Process one Ethernet frame transmitted by the guest Wi-Fi driver (`wlan0`).
    pub fn rx_guest_frame(&mut self, frame: &[u8]) {
        if frame.len() < ETH_HLEN {
            return;
        }
        // Handle guest DHCPv4 locally so `wlan0` obtains its lease immediately without dnsmasq.
        if let Some(dhcp_reply) = maybe_handle_dhcpv4(frame, self.guest_mac) {
            self.local_rx_queue.push_back(dhcp_reply);
            return;
        }

        let segments = prepare_guest_tx_frames(frame);
        if segments.len() > 1 {
            self.tso_segments = self.tso_segments.wrapping_add(segments.len() as u64);
        }
        for seg in segments {
            match self.tap_file.write(&seg) {
                Ok(_) => self.tx_frames = self.tx_frames.wrapping_add(1),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }

    /// Drain incoming Ethernet frames from the host TAP interface + local DHCP replies.
    pub fn poll_tx_frames(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(f) = self.local_rx_queue.pop_front() {
            out.push(f);
        }
        let mut buf = [0u8; 2048];
        // Bound per-poll drain so a single call never starves vCPU event processing.
        for _ in 0..256 {
            match self.tap_file.read(&mut buf) {
                Ok(n) if n >= ETH_HLEN => {
                    self.rx_frames = self.rx_frames.wrapping_add(1);
                    out.push(buf[..n].to_vec());
                }
                Ok(_) => break,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        out
    }
}

/// Complete hardware-offloaded IPv4/IPv6 checksums and segment oversized IPv4 TCP
/// TSO/GSO frames (`> 1514 B` or `ip.total_len == 0`) into wire-valid Ethernet frames.
pub fn prepare_guest_tx_frames(frame: &[u8]) -> Vec<Vec<u8>> {
    if frame.len() < ETH_HLEN {
        return Vec::new();
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    match ethertype {
        ETHERTYPE_IPV4 => prepare_ipv4_tx(frame),
        ETHERTYPE_IPV6 => {
            let mut pkt = frame.to_vec();
            fix_ipv6_transport_checksum(&mut pkt);
            vec![pkt]
        }
        _ => vec![frame.to_vec()],
    }
}

fn prepare_ipv4_tx(frame: &[u8]) -> Vec<Vec<u8>> {
    if frame.len() < ETH_HLEN + 20 {
        return vec![frame.to_vec()];
    }
    let ver = frame[ETH_HLEN] >> 4;
    let ihl = ((frame[ETH_HLEN] & 0x0f) as usize) * 4;
    if ver != 4 || ihl < 20 || frame.len() < ETH_HLEN + ihl {
        return vec![frame.to_vec()];
    }
    let proto = frame[ETH_HLEN + 9];
    let declared_len = u16::from_be_bytes([frame[ETH_HLEN + 2], frame[ETH_HLEN + 3]]) as usize;
    let actual_ip_len = if declared_len == 0 || declared_len > frame.len() - ETH_HLEN {
        frame.len() - ETH_HLEN
    } else {
        declared_len
    };
    let total_frame_len = ETH_HLEN + actual_ip_len;

    // Segment oversized IPv4 TCP TSO/GSO packets into standard <= 1500B IP packets.
    if proto == IPPROTO_TCP && total_frame_len > ETH_MTU_FRAME && actual_ip_len >= ihl + 20 {
        let tcp_off = ETH_HLEN + ihl;
        let tcp_hlen = ((frame[tcp_off + 12] >> 4) as usize) * 4;
        if tcp_hlen >= 20 && actual_ip_len >= ihl + tcp_hlen {
            let payload_off = tcp_off + tcp_hlen;
            let payload = &frame[payload_off..total_frame_len];
            let max_mss = (1500usize).saturating_sub(ihl + tcp_hlen).max(536);
            let base_id = u16::from_be_bytes([frame[ETH_HLEN + 4], frame[ETH_HLEN + 5]]);
            let base_seq = u32::from_be_bytes([
                frame[tcp_off + 4],
                frame[tcp_off + 5],
                frame[tcp_off + 6],
                frame[tcp_off + 7],
            ]);
            let orig_flags = frame[tcp_off + 13];
            let mut segs = Vec::with_capacity(payload.len().div_ceil(max_mss));
            let mut offset = 0usize;
            let mut idx = 0u16;
            while offset < payload.len() {
                let chunk_len = (payload.len() - offset).min(max_mss);
                let is_last = offset + chunk_len >= payload.len();
                let seg_ip_len = (ihl + tcp_hlen + chunk_len) as u16;
                let mut seg = Vec::with_capacity(ETH_HLEN + seg_ip_len as usize);
                seg.extend_from_slice(&frame[..payload_off]);
                seg.extend_from_slice(&payload[offset..offset + chunk_len]);
                // Update IPv4 total_len and ip_id
                seg[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&seg_ip_len.to_be_bytes());
                seg[ETH_HLEN + 4..ETH_HLEN + 6]
                    .copy_from_slice(&base_id.wrapping_add(idx).to_be_bytes());
                // Update TCP seq and FIN/PSH flags (only set on final segment)
                let seg_seq = base_seq.wrapping_add(offset as u32);
                seg[tcp_off + 4..tcp_off + 8].copy_from_slice(&seg_seq.to_be_bytes());
                if !is_last {
                    // Clear FIN (0x01) and PSH (0x08) on intermediate GSO segments
                    seg[tcp_off + 13] = orig_flags & !0x09;
                }
                fix_ipv4_checksums(&mut seg);
                segs.push(seg);
                offset += chunk_len;
                idx = idx.wrapping_add(1);
            }
            if !segs.is_empty() {
                return segs;
            }
        }
    }

    let mut pkt = frame[..total_frame_len].to_vec();
    if declared_len == 0 && actual_ip_len <= u16::MAX as usize {
        pkt[ETH_HLEN + 2..ETH_HLEN + 4].copy_from_slice(&(actual_ip_len as u16).to_be_bytes());
    }
    fix_ipv4_checksums(&mut pkt);
    vec![pkt]
}

fn fix_ipv4_checksums(pkt: &mut [u8]) {
    if pkt.len() < ETH_HLEN + 20 {
        return;
    }
    let ihl = ((pkt[ETH_HLEN] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ETH_HLEN + ihl {
        return;
    }
    let ip_len = u16::from_be_bytes([pkt[ETH_HLEN + 2], pkt[ETH_HLEN + 3]]) as usize;
    if ip_len < ihl || ETH_HLEN + ip_len > pkt.len() {
        return;
    }
    // Recompute IPv4 header checksum
    pkt[ETH_HLEN + 10] = 0;
    pkt[ETH_HLEN + 11] = 0;
    let ip_csum = ones_complement_checksum(&pkt[ETH_HLEN..ETH_HLEN + ihl]);
    pkt[ETH_HLEN + 10..ETH_HLEN + 12].copy_from_slice(&ip_csum.to_be_bytes());

    let proto = pkt[ETH_HLEN + 9];
    let l4_off = ETH_HLEN + ihl;
    let l4_len = ip_len - ihl;
    let src_ip = [
        pkt[ETH_HLEN + 12],
        pkt[ETH_HLEN + 13],
        pkt[ETH_HLEN + 14],
        pkt[ETH_HLEN + 15],
    ];
    let dst_ip = [
        pkt[ETH_HLEN + 16],
        pkt[ETH_HLEN + 17],
        pkt[ETH_HLEN + 18],
        pkt[ETH_HLEN + 19],
    ];

    if proto == IPPROTO_TCP && l4_len >= 20 {
        pkt[l4_off + 16] = 0;
        pkt[l4_off + 17] = 0;
        let csum = ipv4_l4_checksum(src_ip, dst_ip, IPPROTO_TCP, &pkt[l4_off..l4_off + l4_len]);
        pkt[l4_off + 16..l4_off + 18].copy_from_slice(&csum.to_be_bytes());
    } else if proto == IPPROTO_UDP && l4_len >= 8 {
        pkt[l4_off + 6] = 0;
        pkt[l4_off + 7] = 0;
        let mut csum = ipv4_l4_checksum(src_ip, dst_ip, IPPROTO_UDP, &pkt[l4_off..l4_off + l4_len]);
        if csum == 0 {
            csum = 0xffff;
        }
        pkt[l4_off + 6..l4_off + 8].copy_from_slice(&csum.to_be_bytes());
    }
}

fn fix_ipv6_transport_checksum(pkt: &mut [u8]) {
    if pkt.len() < ETH_HLEN + 40 {
        return;
    }
    if (pkt[ETH_HLEN] >> 4) != 6 {
        return;
    }
    let payload_len = u16::from_be_bytes([pkt[ETH_HLEN + 4], pkt[ETH_HLEN + 5]]) as usize;
    let next_hdr = pkt[ETH_HLEN + 6];
    let l4_off = ETH_HLEN + 40;
    if l4_off + payload_len > pkt.len() {
        return;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&pkt[ETH_HLEN + 8..ETH_HLEN + 24]);
    dst.copy_from_slice(&pkt[ETH_HLEN + 24..ETH_HLEN + 40]);

    if next_hdr == IPPROTO_TCP && payload_len >= 20 {
        pkt[l4_off + 16] = 0;
        pkt[l4_off + 17] = 0;
        let csum = ipv6_l4_checksum(&src, &dst, IPPROTO_TCP, &pkt[l4_off..l4_off + payload_len]);
        pkt[l4_off + 16..l4_off + 18].copy_from_slice(&csum.to_be_bytes());
    } else if next_hdr == IPPROTO_UDP && payload_len >= 8 {
        pkt[l4_off + 6] = 0;
        pkt[l4_off + 7] = 0;
        let mut csum =
            ipv6_l4_checksum(&src, &dst, IPPROTO_UDP, &pkt[l4_off..l4_off + payload_len]);
        if csum == 0 {
            csum = 0xffff;
        }
        pkt[l4_off + 6..l4_off + 8].copy_from_slice(&csum.to_be_bytes());
    }
}

fn sum_bytes(data: &[u8]) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    sum
}

fn fold_checksum(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ones_complement_checksum(data: &[u8]) -> u16 {
    fold_checksum(sum_bytes(data))
}

fn ipv4_l4_checksum(src: [u8; 4], dst: [u8; 4], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += sum_bytes(&src);
    sum += sum_bytes(&dst);
    sum += u32::from(proto);
    sum += l4.len() as u32;
    sum += sum_bytes(l4);
    fold_checksum(sum)
}

fn ipv6_l4_checksum(src: &[u8; 16], dst: &[u8; 16], proto: u8, l4: &[u8]) -> u16 {
    let mut sum = 0u32;
    sum += sum_bytes(src);
    sum += sum_bytes(dst);
    let len = l4.len() as u32;
    sum += (len >> 16) & 0xffff;
    sum += len & 0xffff;
    sum += u32::from(proto);
    sum += sum_bytes(l4);
    fold_checksum(sum)
}

/// Intercept guest DHCPv4 DISCOVER/REQUEST frames (UDP dst port 67) and synthesize a
/// matching DHCP OFFER/ACK leasing `10.200.0.2/24` with gateway `10.200.0.1` and DNS.
fn maybe_handle_dhcpv4(frame: &[u8], guest_mac: [u8; 6]) -> Option<Vec<u8>> {
    if frame.len() < ETH_HLEN + 20 + 8 + 240 {
        return None;
    }
    if u16::from_be_bytes([frame[12], frame[13]]) != ETHERTYPE_IPV4 {
        return None;
    }
    let ihl = ((frame[ETH_HLEN] & 0x0f) as usize) * 4;
    if (frame[ETH_HLEN] >> 4) != 4 || ihl < 20 || frame[ETH_HLEN + 9] != IPPROTO_UDP {
        return None;
    }
    let udp_off = ETH_HLEN + ihl;
    if frame.len() < udp_off + 8 + 240 {
        return None;
    }
    let dst_port = u16::from_be_bytes([frame[udp_off + 2], frame[udp_off + 3]]);
    if dst_port != DHCP_SERVER_PORT {
        return None;
    }
    let bootp = &frame[udp_off + 8..];
    if bootp.len() < 240 || bootp[0] != 1 || bootp[236..240] != DHCP_MAGIC_COOKIE {
        return None;
    }

    // Parse DHCP Message Type option (53)
    let mut msg_type = 0u8;
    let mut i = 240usize;
    while i < bootp.len() {
        let opt = bootp[i];
        if opt == 255 {
            break;
        }
        if opt == 0 {
            i += 1;
            continue;
        }
        if i + 1 >= bootp.len() {
            break;
        }
        let len = bootp[i + 1] as usize;
        if i + 2 + len > bootp.len() {
            break;
        }
        if opt == 53 && len == 1 {
            msg_type = bootp[i + 2];
        }
        i += 2 + len;
    }
    let reply_type = match msg_type {
        1 => 2u8, // DISCOVER -> OFFER
        3 => 5u8, // REQUEST -> ACK
        _ => return None,
    };

    let xid = &bootp[4..8];
    let client_mac = if bootp.len() >= 34 {
        let mut m = [0u8; 6];
        m.copy_from_slice(&bootp[28..34]);
        m
    } else {
        guest_mac
    };
    let flags = u16::from_be_bytes([bootp[10], bootp[11]]);
    let broadcast = (flags & 0x8000) != 0;

    let mut dhcp = vec![0u8; 240];
    dhcp[0] = 2; // BOOTREPLY
    dhcp[1] = 1; // Ethernet
    dhcp[2] = 6; // HLEN
    dhcp[4..8].copy_from_slice(xid);
    dhcp[10..12].copy_from_slice(&flags.to_be_bytes());
    dhcp[16..20].copy_from_slice(&TAP_GUEST_IP); // yiaddr
    dhcp[20..24].copy_from_slice(&TAP_GATEWAY_IP); // siaddr
    dhcp[28..34].copy_from_slice(&client_mac);
    dhcp[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Options
    dhcp.extend_from_slice(&[53, 1, reply_type]); // DHCP Message Type
    dhcp.extend_from_slice(&[54, 4]);
    dhcp.extend_from_slice(&TAP_GATEWAY_IP); // Server Identifier
    dhcp.extend_from_slice(&[51, 4]);
    dhcp.extend_from_slice(&86400u32.to_be_bytes()); // Lease time = 24h
    dhcp.extend_from_slice(&[1, 4]);
    dhcp.extend_from_slice(&TAP_SUBNET_MASK); // Subnet mask
    dhcp.extend_from_slice(&[3, 4]);
    dhcp.extend_from_slice(&TAP_GATEWAY_IP); // Router
    dhcp.extend_from_slice(&[6, 8]);
    dhcp.extend_from_slice(&TAP_DNS1_IP);
    dhcp.extend_from_slice(&TAP_DNS2_IP); // DNS servers
    dhcp.extend_from_slice(&[26, 2, 0x05, 0xdc]); // Interface MTU = 1500
    dhcp.push(255); // End
    while dhcp.len() < 300 {
        dhcp.push(0);
    }

    let udp_len = (8 + dhcp.len()) as u16;
    let ip_len = (20 + udp_len as usize) as u16;
    let mut pkt = vec![0u8; ETH_HLEN + ip_len as usize];
    let dst_mac = if broadcast {
        [0xff; 6]
    } else {
        client_mac
    };
    let dst_ip = if broadcast {
        [255, 255, 255, 255]
    } else {
        TAP_GUEST_IP
    };
    pkt[0..6].copy_from_slice(&dst_mac);
    pkt[6..12].copy_from_slice(&TAP_GATEWAY_MAC);
    pkt[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    // IPv4 header
    pkt[14] = 0x45;
    pkt[16..18].copy_from_slice(&ip_len.to_be_bytes());
    pkt[18..20].copy_from_slice(&0x1234u16.to_be_bytes());
    pkt[22] = 64; // TTL
    pkt[23] = IPPROTO_UDP;
    pkt[26..30].copy_from_slice(&TAP_GATEWAY_IP);
    pkt[30..34].copy_from_slice(&dst_ip);

    // UDP header
    pkt[34..36].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    pkt[36..38].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    pkt[38..40].copy_from_slice(&udp_len.to_be_bytes());
    pkt[42..].copy_from_slice(&dhcp);

    fix_ipv4_checksums(&mut pkt);
    Some(pkt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dhcp_discover_yields_offer_with_tap_subnet() {
        let guest_mac = [0x7a, 0x0a, 0xe1, 0x2d, 0x3e, 0x08];
        let mut req = vec![0u8; 14 + 20 + 8 + 250];
        req[0..6].copy_from_slice(&[0xff; 6]);
        req[6..12].copy_from_slice(&guest_mac);
        req[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        req[14] = 0x45;
        let ip_len = (req.len() - 14) as u16;
        req[16..18].copy_from_slice(&ip_len.to_be_bytes());
        req[23] = IPPROTO_UDP;
        req[34..36].copy_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        req[36..38].copy_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        let udp_len = (req.len() - 34) as u16;
        req[38..40].copy_from_slice(&udp_len.to_be_bytes());
        req[42] = 1; // BOOTREQUEST
        req[46..50].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        req[42 + 28..42 + 34].copy_from_slice(&guest_mac);
        req[42 + 236..42 + 240].copy_from_slice(&DHCP_MAGIC_COOKIE);
        req[42 + 240..42 + 243].copy_from_slice(&[53, 1, 1]); // DISCOVER
        req[42 + 243] = 255;

        let rsp = maybe_handle_dhcpv4(&req, guest_mac).expect("DHCP OFFER expected");
        assert_eq!(&rsp[42 + 16..42 + 20], &TAP_GUEST_IP);
        assert_eq!(&rsp[42 + 20..42 + 24], &TAP_GATEWAY_IP);
        assert_eq!(&rsp[42 + 240..42 + 243], &[53, 1, 2]); // OFFER
        // Verify IPv4 header checksum validates to 0
        assert_eq!(ones_complement_checksum(&rsp[14..34]), 0);
    }

    #[test]
    fn tso_ipv4_tcp_frame_segments_into_mtu_chunks_with_valid_checksums() {
        let payload = vec![0xab; 3200];
        let mut frame = vec![0u8; 14 + 20 + 20 + payload.len()];
        frame[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());
        frame[14] = 0x45;
        // Linux TSO leaves IPv4 total_len == 0
        frame[16..18].copy_from_slice(&0u16.to_be_bytes());
        frame[18..20].copy_from_slice(&100u16.to_be_bytes());
        frame[22] = 64;
        frame[23] = IPPROTO_TCP;
        frame[26..30].copy_from_slice(&TAP_GUEST_IP);
        frame[30..34].copy_from_slice(&[1, 1, 1, 1]);
        // TCP header (20 bytes)
        frame[34..36].copy_from_slice(&40000u16.to_be_bytes());
        frame[36..38].copy_from_slice(&443u16.to_be_bytes());
        frame[38..42].copy_from_slice(&1000u32.to_be_bytes());
        frame[46] = 0x50; // data offset = 5 (20 bytes)
        frame[47] = 0x19; // FIN | PSH | ACK
        frame[54..].copy_from_slice(&payload);

        let segs = prepare_guest_tx_frames(&frame);
        assert_eq!(segs.len(), 3); // 1460 + 1460 + 280
        assert_eq!(segs[0].len(), 1514);
        assert_eq!(segs[1].len(), 1514);
        assert_eq!(segs[2].len(), 14 + 20 + 20 + 280);
        // Only final segment retains FIN | PSH
        assert_eq!(segs[0][47], 0x10);
        assert_eq!(segs[1][47], 0x10);
        assert_eq!(segs[2][47], 0x19);
        // Seq numbers advance by 1460
        assert_eq!(u32::from_be_bytes(segs[0][38..42].try_into().unwrap()), 1000);
        assert_eq!(u32::from_be_bytes(segs[1][38..42].try_into().unwrap()), 2460);
        assert_eq!(u32::from_be_bytes(segs[2][38..42].try_into().unwrap()), 3920);
        // IPv4 + TCP checksums validate to 0 on every segment
        for seg in &segs {
            assert_eq!(ones_complement_checksum(&seg[14..34]), 0);
            let tcp_ok = ipv4_l4_checksum(TAP_GUEST_IP, [1, 1, 1, 1], IPPROTO_TCP, &seg[34..]);
            assert_eq!(tcp_ok, 0);
        }
    }
}
