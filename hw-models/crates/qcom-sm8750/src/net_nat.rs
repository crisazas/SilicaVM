// SPDX-License-Identifier: GPL-3.0-only

//! HAL-free, zero-root userspace Ethernet NAT / SLiRP gateway for `SilicaVM`.
//!
//! Bridges raw guest Ethernet frames (delivered via our stealth USB 2.0 CDC-ECM
//! adapter over `generic-xhci`, with zero `virtio-net` and zero host `iptables`
//! or TUN/TAP setup) to regular host Linux non-blocking TCP & UDP sockets.
//!
//! Virtual subnet (`10.0.2.0/24`):
//!   - Guest IP:   `10.0.2.15` (`255.255.255.0`)
//!   - Gateway IP: `10.0.2.2`  (MAC `02:53:56:00:00:02`)
//!   - DNS proxy:  `10.0.2.2:53` (forwarded to host UDP `8.8.8.8:53` / `1.1.1.1:53`)
//!
//! Supports ARP, DHCPv4 (`DISCOVER -> OFFER -> REQUEST -> ACK`), ICMP Echo,
//! UDP NAT (DNS/QUIC/NTP/STUN), and full TCP NAT (HTTP/HTTPS/Play Integrity).

use std::collections::{HashMap, VecDeque};
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

pub const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];
pub const GUEST_IP: [u8; 4] = [10, 0, 2, 15];
pub const SUBNET_MASK: [u8; 4] = [255, 255, 255, 0];
pub const GATEWAY_MAC: [u8; 6] = [0x02, 0x53, 0x56, 0x00, 0x00, 0x02];

const ETH_TYPE_IPV4: u16 = 0x0800;
const ETH_TYPE_ARP: u16 = 0x0806;

const IP_PROTO_ICMP: u8 = 1;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_PSH: u8 = 0x08;
const TCP_ACK: u8 = 0x10;

const MAX_TCP_FLOWS: usize = 512;
const MAX_UDP_FLOWS: usize = 256;
const TCP_MSS: usize = 1420;
const TCP_MAX_INFLIGHT: usize = 32_768;
const TCP_RTO: Duration = Duration::from_millis(350);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FlowKey {
    guest_port: u16,
    remote_ip: [u8; 4],
    remote_port: u16,
}

#[derive(Debug, PartialEq, Eq)]
enum TcpState {
    Connecting,
    Established,
    Closing,
}

struct TcpFlow {
    stream: TcpStream,
    state: TcpState,
    guest_seq: u32,     // next seq expected from guest (our ACK number)
    host_seq: u32,      // next seq we will send to guest
    acked_host_seq: u32, // highest host seq ACKed by guest
    unacked_to_guest: VecDeque<u8>, // bytes sent [acked_host_seq .. host_seq)
    dup_ack_count: u8,
    last_tx_time: Instant,
    peer_eof: bool,
    guest_window: u16,
    pending_to_host: VecDeque<u8>,
    last_activity: Instant,
}

struct UdpFlow {
    socket: UdpSocket,
    guest_ip: [u8; 4],
    last_activity: Instant,
}

/// Pure-Rust, zero-dependency userspace Ethernet NAT / SLiRP gateway.
pub struct UserspaceNatGateway {
    guest_mac: [u8; 6],
    gateway_mac: [u8; 6],
    dns_upstream: SocketAddrV4,
    ip_id: u16,
    next_isn: u32,
    tx_queue: VecDeque<Vec<u8>>,
    tcp_flows: HashMap<FlowKey, TcpFlow>,
    udp_flows: HashMap<FlowKey, UdpFlow>,
}

impl UserspaceNatGateway {
    pub fn new(guest_mac: [u8; 6]) -> Self {
        Self {
            guest_mac,
            gateway_mac: GATEWAY_MAC,
            dns_upstream: SocketAddrV4::new(Ipv4Addr::new(8, 8, 8, 8), 53),
            ip_id: 1,
            next_isn: 0x511c_0001,
            tx_queue: VecDeque::new(),
            tcp_flows: HashMap::new(),
            udp_flows: HashMap::new(),
        }
    }

    /// Override upstream DNS server (useful for testing or custom host resolver).
    pub fn set_dns_upstream(&mut self, addr: SocketAddrV4) {
        self.dns_upstream = addr;
    }

    pub fn guest_mac(&self) -> [u8; 6] {
        self.guest_mac
    }

    /// Process one raw Ethernet frame transmitted by the guest (`Bulk OUT`).
    pub fn rx_guest_frame(&mut self, frame: &[u8]) {
        if frame.len() < 14 {
            return;
        }
        // Learn the active guest interface MAC dynamically so Android Wi-Fi MAC
        // randomization (which replaces the factory MAC per SSID) still receives
        // all unicast IPv4/UDP/TCP/ICMP replies cleanly.
        let mut src_mac = [0u8; 6];
        src_mac.copy_from_slice(&frame[6..12]);
        if (src_mac[0] & 0x01) == 0 && src_mac != [0u8; 6] {
            self.guest_mac = src_mac;
        }
        let eth_type = u16::from_be_bytes([frame[12], frame[13]]);
        let payload = &frame[14..];
        match eth_type {
            ETH_TYPE_ARP => self.handle_arp(payload),
            ETH_TYPE_IPV4 => self.handle_ipv4(payload),
            _ => {}
        }
    }

    /// Poll all active host TCP & UDP sockets for incoming network data and return
    /// all Ethernet frames ready to deliver to the guest (`Bulk IN`).
    pub fn poll_tx_frames(&mut self) -> Vec<Vec<u8>> {
        self.poll_udp_sockets();
        self.poll_tcp_sockets();
        let mut out = Vec::with_capacity(self.tx_queue.len());
        while let Some(f) = self.tx_queue.pop_front() {
            out.push(f);
        }
        out
    }

    pub fn has_pending_tx(&self) -> bool {
        !self.tx_queue.is_empty()
    }

    pub fn active_tcp_count(&self) -> usize {
        self.tcp_flows.len()
    }

    pub fn active_udp_count(&self) -> usize {
        self.udp_flows.len()
    }

    fn enqueue_eth(&mut self, dst_mac: [u8; 6], eth_type: u16, payload: &[u8]) {
        if self.tx_queue.len() >= 2048 {
            return;
        }
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&self.gateway_mac);
        frame.extend_from_slice(&eth_type.to_be_bytes());
        frame.extend_from_slice(payload);
        if frame.len() < 60 {
            frame.resize(60, 0);
        }
        self.tx_queue.push_back(frame);
    }

    fn enqueue_ipv4(&mut self, dst_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) {
        let total_len = (20 + l4.len()) as u16;
        let id = self.ip_id;
        self.ip_id = self.ip_id.wrapping_add(1);
        let mut ip = Vec::with_capacity(total_len as usize);
        ip.push(0x45); // IPv4, IHL=5
        ip.push(0x00);
        ip.extend_from_slice(&total_len.to_be_bytes());
        ip.extend_from_slice(&id.to_be_bytes());
        ip.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
        ip.push(64); // TTL
        ip.push(proto);
        ip.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        ip.extend_from_slice(&src_ip);
        ip.extend_from_slice(&dst_ip);
        let csum = internet_checksum(&ip[..20]);
        ip[10..12].copy_from_slice(&csum.to_be_bytes());
        ip.extend_from_slice(l4);
        self.enqueue_eth(dst_mac, ETH_TYPE_IPV4, &ip);
    }

    fn handle_arp(&mut self, arp: &[u8]) {
        if arp.len() < 28 {
            return;
        }
        let htype = u16::from_be_bytes([arp[0], arp[1]]);
        let ptype = u16::from_be_bytes([arp[2], arp[3]]);
        let oper = u16::from_be_bytes([arp[6], arp[7]]);
        if htype != 1 || ptype != ETH_TYPE_IPV4 || oper != 1 {
            return;
        }
        let mut sha = [0u8; 6];
        sha.copy_from_slice(&arp[8..14]);
        let mut spa = [0u8; 4];
        spa.copy_from_slice(&arp[14..18]);
        let mut tpa = [0u8; 4];
        tpa.copy_from_slice(&arp[24..28]);

        // Answer ARP for gateway (10.0.2.2) or any off-link target on our virtual LAN
        if tpa == GATEWAY_IP || (tpa[0] == 10 && tpa[1] == 0 && tpa[2] == 2 && tpa != GUEST_IP) {
            let mut reply = [0u8; 28];
            reply[0..2].copy_from_slice(&1u16.to_be_bytes());
            reply[2..4].copy_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
            reply[4] = 6;
            reply[5] = 4;
            reply[6..8].copy_from_slice(&2u16.to_be_bytes()); // ARP Reply
            reply[8..14].copy_from_slice(&self.gateway_mac);
            reply[14..18].copy_from_slice(&tpa);
            reply[18..24].copy_from_slice(&sha);
            reply[24..28].copy_from_slice(&spa);
            self.enqueue_eth(sha, ETH_TYPE_ARP, &reply);
        }
    }

    fn handle_ipv4(&mut self, ip: &[u8]) {
        if ip.len() < 20 || (ip[0] >> 4) != 4 {
            return;
        }
        let ihl = ((ip[0] & 0x0f) as usize) * 4;
        if ihl < 20 || ip.len() < ihl {
            return;
        }
        let raw_total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
        // Linux TSO/GSO TX frames may leave IPv4 total_len=0; fall back to assembled frame len.
        let total_len = if raw_total == 0 {
            ip.len()
        } else {
            raw_total.min(ip.len())
        };
        if total_len < ihl {
            return;
        }
        let proto = ip[9];
        let src_ip: [u8; 4] = ip[12..16].try_into().unwrap();
        let dst_ip: [u8; 4] = ip[16..20].try_into().unwrap();
        let l4 = &ip[ihl..total_len];

        match proto {
            IP_PROTO_ICMP => self.handle_icmp(src_ip, dst_ip, l4),
            IP_PROTO_UDP => self.handle_udp(src_ip, dst_ip, l4),
            IP_PROTO_TCP => self.handle_tcp(src_ip, dst_ip, l4),
            _ => {}
        }
    }

    fn handle_icmp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], icmp: &[u8]) {
        if icmp.len() < 8 || icmp[0] != 8 {
            return; // Only ICMP Echo Request
        }
        let mut reply = icmp.to_vec();
        reply[0] = 0; // Echo Reply
        reply[2] = 0;
        reply[3] = 0;
        let csum = internet_checksum(&reply);
        reply[2..4].copy_from_slice(&csum.to_be_bytes());
        self.enqueue_ipv4(self.guest_mac, dst_ip, src_ip, IP_PROTO_ICMP, &reply);
    }

    fn handle_udp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], udp: &[u8]) {
        if udp.len() < 8 {
            return;
        }
        let src_port = u16::from_be_bytes([udp[0], udp[1]]);
        let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
        let udp_len = (u16::from_be_bytes([udp[4], udp[5]]) as usize).min(udp.len());
        if udp_len < 8 {
            return;
        }
        let payload = &udp[8..udp_len];

        // Built-in DHCPv4 server (guest port 68 -> server port 67)
        if src_port == 68 && dst_port == 67 {
            self.handle_dhcp(payload);
            return;
        }

        // Ignore broadcast/multicast non-DHCP traffic
        if dst_ip[0] >= 224 || dst_ip == [255, 255, 255, 255] {
            return;
        }

        // Forward DNS to 10.0.2.2:53 -> upstream DNS server
        let host_dst = if dst_ip == GATEWAY_IP && dst_port == 53 {
            self.dns_upstream
        } else {
            SocketAddrV4::new(Ipv4Addr::from(dst_ip), dst_port)
        };

        let key = FlowKey {
            guest_port: src_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
        };

        if !self.udp_flows.contains_key(&key) {
            if self.udp_flows.len() >= MAX_UDP_FLOWS {
                self.prune_oldest_udp();
            }
            let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
                return;
            };
            if sock.set_nonblocking(true).is_err() {
                return;
            }
            self.udp_flows.insert(
                key,
                UdpFlow {
                    socket: sock,
                    guest_ip: if src_ip == [0, 0, 0, 0] { GUEST_IP } else { src_ip },
                    last_activity: Instant::now(),
                },
            );
        }

        if let Some(flow) = self.udp_flows.get_mut(&key) {
            flow.last_activity = Instant::now();
            if let Err(err) = flow.socket.send_to(payload, host_dst) {
                if is_android_policy_route_err(&err) {
                    use std::os::fd::AsRawFd;
                    for iface in HOST_UPLINK_IFACES {
                        if bind_fd_to_iface(flow.socket.as_raw_fd(), iface)
                            && flow.socket.send_to(payload, host_dst).is_ok()
                        {
                            break;
                        }
                    }
                }
            }
        }
    }

    fn handle_dhcp(&mut self, bootp: &[u8]) {
        if bootp.len() < 240 || bootp[0] != 1 {
            return; // BOOTREQUEST only
        }
        // Check DHCP magic cookie 99.130.83.99
        if bootp[236..240] != [99, 130, 83, 99] {
            return;
        }
        let xid = &bootp[4..8];
        let mut chaddr = [0u8; 6];
        chaddr.copy_from_slice(&bootp[28..34]);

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
            if opt == 53 && len >= 1 {
                msg_type = bootp[i + 2];
            }
            i += 2 + len;
        }

        let reply_type = match msg_type {
            1 => 2u8, // DHCPDISCOVER -> DHCPOFFER
            3 => 5u8, // DHCPREQUEST  -> DHCPACK
            _ => return,
        };

        let mut resp = vec![0u8; 240];
        resp[0] = 2; // BOOTREPLY
        resp[1] = 1; // Ethernet
        resp[2] = 6; // MAC len
        resp[4..8].copy_from_slice(xid);
        resp[16..20].copy_from_slice(&GUEST_IP); // yiaddr
        resp[20..24].copy_from_slice(&GATEWAY_IP); // siaddr
        resp[28..34].copy_from_slice(&chaddr);
        resp[236..240].copy_from_slice(&[99, 130, 83, 99]);

        // Option 53: DHCP Message Type
        resp.extend_from_slice(&[53, 1, reply_type]);
        // Option 54: Server Identifier
        resp.extend_from_slice(&[54, 4]);
        resp.extend_from_slice(&GATEWAY_IP);
        // Option 51: Lease Time (86400s)
        resp.extend_from_slice(&[51, 4]);
        resp.extend_from_slice(&86_400u32.to_be_bytes());
        // Option 1: Subnet Mask
        resp.extend_from_slice(&[1, 4]);
        resp.extend_from_slice(&SUBNET_MASK);
        // Option 3: Router
        resp.extend_from_slice(&[3, 4]);
        resp.extend_from_slice(&GATEWAY_IP);
        // Option 6: DNS Servers (10.0.2.2 proxy, 8.8.8.8, 1.1.1.1)
        resp.extend_from_slice(&[6, 12]);
        resp.extend_from_slice(&GATEWAY_IP);
        resp.extend_from_slice(&[8, 8, 8, 8]);
        resp.extend_from_slice(&[1, 1, 1, 1]);
        // Option 26: Interface MTU (1500)
        resp.extend_from_slice(&[26, 2, 0x05, 0xdc]);
        // Option 255: End
        resp.push(255);

        let udp = build_udp_segment(GATEWAY_IP, [255, 255, 255, 255], 67, 68, &resp);
        self.enqueue_ipv4(
            [0xff; 6],
            GATEWAY_IP,
            [255, 255, 255, 255],
            IP_PROTO_UDP,
            &udp,
        );
    }

    fn handle_tcp(&mut self, src_ip: [u8; 4], dst_ip: [u8; 4], tcp: &[u8]) {
        if tcp.len() < 20 {
            return;
        }
        let src_port = u16::from_be_bytes([tcp[0], tcp[1]]);
        let dst_port = u16::from_be_bytes([tcp[2], tcp[3]]);
        let seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
        let ack = u32::from_be_bytes(tcp[8..12].try_into().unwrap());
        let data_off = ((tcp[12] >> 4) as usize) * 4;
        if data_off < 20 || data_off > tcp.len() {
            return;
        }
        let flags = tcp[13];
        let window = u16::from_be_bytes([tcp[14], tcp[15]]);
        let payload = &tcp[data_off..];

        let key = FlowKey {
            guest_port: src_port,
            remote_ip: dst_ip,
            remote_port: dst_port,
        };

        if (flags & TCP_RST) != 0 {
            self.tcp_flows.remove(&key);
            return;
        }

        if (flags & TCP_SYN) != 0 && (flags & TCP_ACK) == 0 {
            self.tcp_flows.remove(&key);
            if self.tcp_flows.len() >= MAX_TCP_FLOWS {
                self.prune_oldest_tcp();
            }
            let target = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(dst_ip), dst_port));
            // Open non-blocking host TCP socket directly via libc/std
            let stream = match connect_nonblocking_tcp(target) {
                Ok(s) => s,
                Err(_) => {
                    self.send_tcp_segment(
                        dst_ip,
                        src_ip,
                        dst_port,
                        src_port,
                        0,
                        seq.wrapping_add(1),
                        TCP_RST | TCP_ACK,
                        0,
                        &[],
                        false,
                    );
                    return;
                }
            };
            let isn = self.next_isn;
            self.next_isn = self.next_isn.wrapping_add(64_000);
            let now = Instant::now();
            self.tcp_flows.insert(
                key,
                TcpFlow {
                    stream,
                    state: TcpState::Connecting,
                    guest_seq: seq.wrapping_add(1),
                    host_seq: isn,
                    acked_host_seq: isn,
                    unacked_to_guest: VecDeque::new(),
                    dup_ack_count: 0,
                    last_tx_time: now,
                    peer_eof: false,
                    guest_window: window.max(8192),
                    pending_to_host: VecDeque::new(),
                    last_activity: now,
                },
            );
            return;
        }

        let Some(flow) = self.tcp_flows.get_mut(&key) else {
            if (flags & TCP_ACK) != 0 {
                self.send_tcp_segment(
                    dst_ip,
                    src_ip,
                    dst_port,
                    src_port,
                    ack,
                    seq,
                    TCP_RST,
                    0,
                    &[],
                    false,
                );
            }
            return;
        };

        flow.last_activity = Instant::now();
        flow.guest_window = window.max(1024);

        // Advance host->guest sliding window on guest ACK and trigger fast retransmit on 3 dup-ACKs.
        let mut fast_retx: Option<(u32, u32, Vec<u8>)> = None;
        if (flags & TCP_ACK) != 0 && flow.state != TcpState::Connecting {
            let adv = ack.wrapping_sub(flow.acked_host_seq) as i32;
            let in_flight = flow.host_seq.wrapping_sub(flow.acked_host_seq) as i32;
            if adv > 0 && adv <= in_flight {
                let drop_n = (adv as usize).min(flow.unacked_to_guest.len());
                flow.unacked_to_guest.drain(..drop_n);
                flow.acked_host_seq = ack;
                flow.dup_ack_count = 0;
                flow.last_tx_time = Instant::now();
            } else if adv == 0 && !flow.unacked_to_guest.is_empty() && payload.is_empty() {
                flow.dup_ack_count = flow.dup_ack_count.saturating_add(1);
                if flow.dup_ack_count == 3 {
                    flow.dup_ack_count = 0;
                    flow.last_tx_time = Instant::now();
                    let n = flow.unacked_to_guest.len().min(TCP_MSS);
                    let mut seg_data = Vec::with_capacity(n);
                    for &b in flow.unacked_to_guest.iter().take(n) {
                        seg_data.push(b);
                    }
                    fast_retx = Some((flow.acked_host_seq, flow.guest_seq, seg_data));
                }
            }
        }

        let mut need_ack = false;
        if !payload.is_empty() {
            if seq == flow.guest_seq {
                flow.guest_seq = flow.guest_seq.wrapping_add(payload.len() as u32);
                flow.pending_to_host.extend(payload.iter().copied());
                need_ack = true;
            } else if (seq.wrapping_sub(flow.guest_seq) as i32) < 0 {
                // Retransmission of already-received guest segment: re-ACK so guest advances.
                need_ack = true;
            }
        }

        let mut send_fin = false;
        if (flags & TCP_FIN) != 0 {
            if seq.wrapping_add(payload.len() as u32) == flow.guest_seq {
                flow.guest_seq = flow.guest_seq.wrapping_add(1);
            }
            flow.state = TcpState::Closing;
            need_ack = true;
            send_fin = true;
        }

        // Flush queued guest payload to host TCP socket
        if flow.state != TcpState::Connecting && !flow.pending_to_host.is_empty() {
            let (s1, _) = flow.pending_to_host.as_slices();
            if !s1.is_empty() {
                if let Ok(n) = flow.stream.write(s1) {
                    flow.pending_to_host.drain(..n);
                }
            }
        }

        let hseq = flow.host_seq;
        let gseq = flow.guest_seq;
        if send_fin {
            flow.host_seq = flow.host_seq.wrapping_add(1);
            let _ = flow.stream.shutdown(std::net::Shutdown::Write);
            self.send_tcp_segment(
                dst_ip,
                src_ip,
                dst_port,
                src_port,
                hseq,
                gseq,
                TCP_FIN | TCP_ACK,
                65535,
                &[],
                false,
            );
            self.tcp_flows.remove(&key);
        } else if need_ack {
            self.send_tcp_segment(
                dst_ip,
                src_ip,
                dst_port,
                src_port,
                hseq,
                gseq,
                TCP_ACK,
                65535,
                &[],
                false,
            );
        }
        if let Some((retx_seq, retx_ack, retx_data)) = fast_retx {
            self.send_tcp_segment(
                dst_ip,
                src_ip,
                dst_port,
                src_port,
                retx_seq,
                retx_ack,
                TCP_PSH | TCP_ACK,
                65535,
                &retx_data,
                false,
            );
        }
    }

    fn poll_udp_sockets(&mut self) {
        let now = Instant::now();
        let mut replies: Vec<([u8; 4], [u8; 4], u16, u16, Vec<u8>)> = Vec::new();
        let mut expired: Vec<FlowKey> = Vec::new();
        let mut buf = [0u8; 1500];

        for (&key, flow) in &mut self.udp_flows {
            for _ in 0..8 {
                match flow.socket.recv_from(&mut buf) {
                    Ok((n, _)) if n > 0 => {
                        flow.last_activity = now;
                        replies.push((
                            key.remote_ip,
                            flow.guest_ip,
                            key.remote_port,
                            key.guest_port,
                            buf[..n].to_vec(),
                        ));
                    }
                    _ => break,
                }
            }
            if now.duration_since(flow.last_activity) > Duration::from_secs(60) {
                expired.push(key);
            }
        }
        for k in expired {
            self.udp_flows.remove(&k);
        }
        for (src_ip, dst_ip, src_port, dst_port, data) in replies {
            let udp = build_udp_segment(src_ip, dst_ip, src_port, dst_port, &data);
            self.enqueue_ipv4(self.guest_mac, src_ip, dst_ip, IP_PROTO_UDP, &udp);
        }
    }

    fn poll_tcp_sockets(&mut self) {
        let now = Instant::now();
        let mut outgoing: Vec<([u8; 4], u16, u16, u32, u32, u8, Vec<u8>, bool)> = Vec::new();
        let mut remove_keys: Vec<FlowKey> = Vec::new();
        let mut buf = [0u8; TCP_MSS];

        for (&key, flow) in &mut self.tcp_flows {
            if flow.state == TcpState::Connecting {
                match check_tcp_connected(&flow.stream) {
                    Ok(true) => {
                        flow.state = TcpState::Established;
                        flow.last_activity = now;
                        flow.last_tx_time = now;
                        let hseq = flow.host_seq;
                        flow.host_seq = flow.host_seq.wrapping_add(1);
                        flow.acked_host_seq = flow.host_seq;
                        outgoing.push((
                            key.remote_ip,
                            key.remote_port,
                            key.guest_port,
                            hseq,
                            flow.guest_seq,
                            TCP_SYN | TCP_ACK,
                            Vec::new(),
                            true,
                        ));
                    }
                    Ok(false) => {
                        if now.duration_since(flow.last_activity) > Duration::from_secs(10) {
                            outgoing.push((
                                key.remote_ip,
                                key.remote_port,
                                key.guest_port,
                                0,
                                flow.guest_seq,
                                TCP_RST | TCP_ACK,
                                Vec::new(),
                                false,
                            ));
                            remove_keys.push(key);
                        }
                        continue;
                    }
                    Err(_) => {
                        outgoing.push((
                            key.remote_ip,
                            key.remote_port,
                            key.guest_port,
                            0,
                            flow.guest_seq,
                            TCP_RST | TCP_ACK,
                            Vec::new(),
                            false,
                        ));
                        remove_keys.push(key);
                        continue;
                    }
                }
            }

            // Flush any buffered guest -> host writes
            while !flow.pending_to_host.is_empty() {
                let (s1, _) = flow.pending_to_host.as_slices();
                match flow.stream.write(s1) {
                    Ok(0) => break,
                    Ok(n) => {
                        flow.pending_to_host.drain(..n);
                        flow.last_activity = now;
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        remove_keys.push(key);
                        break;
                    }
                }
            }

            // Retransmit unacked host->guest data if guest ACK stalled (RTO = 350ms)
            if !flow.unacked_to_guest.is_empty() && now.duration_since(flow.last_tx_time) >= TCP_RTO {
                flow.last_tx_time = now;
                let n = flow.unacked_to_guest.len().min(TCP_MSS);
                let mut seg_data = Vec::with_capacity(n);
                for &b in flow.unacked_to_guest.iter().take(n) {
                    seg_data.push(b);
                }
                outgoing.push((
                    key.remote_ip,
                    key.remote_port,
                    key.guest_port,
                    flow.acked_host_seq,
                    flow.guest_seq,
                    TCP_PSH | TCP_ACK,
                    seg_data,
                    false,
                ));
                continue;
            }

            // If remote closed cleanly and all host->guest bytes are ACKed, send FIN|ACK now
            if flow.peer_eof {
                if flow.unacked_to_guest.is_empty() {
                    let hseq = flow.host_seq;
                    flow.host_seq = flow.host_seq.wrapping_add(1);
                    outgoing.push((
                        key.remote_ip,
                        key.remote_port,
                        key.guest_port,
                        hseq,
                        flow.guest_seq,
                        TCP_FIN | TCP_ACK,
                        Vec::new(),
                        false,
                    ));
                    remove_keys.push(key);
                }
                continue;
            }

            // Read host -> guest data bounded by guest receive window & TCP_MAX_INFLIGHT
            for _ in 0..8 {
                let win_cap = (flow.guest_window as usize).min(TCP_MAX_INFLIGHT);
                let in_flight = flow.unacked_to_guest.len();
                if in_flight >= win_cap {
                    break;
                }
                let avail = (win_cap - in_flight).min(TCP_MSS);
                if avail == 0 {
                    break;
                }
                match flow.stream.read(&mut buf[..avail]) {
                    Ok(0) => {
                        flow.peer_eof = true;
                        if flow.unacked_to_guest.is_empty() {
                            let hseq = flow.host_seq;
                            flow.host_seq = flow.host_seq.wrapping_add(1);
                            outgoing.push((
                                key.remote_ip,
                                key.remote_port,
                                key.guest_port,
                                hseq,
                                flow.guest_seq,
                                TCP_FIN | TCP_ACK,
                                Vec::new(),
                                false,
                            ));
                            remove_keys.push(key);
                        }
                        break;
                    }
                    Ok(n) => {
                        flow.last_activity = now;
                        flow.last_tx_time = now;
                        let hseq = flow.host_seq;
                        flow.host_seq = flow.host_seq.wrapping_add(n as u32);
                        flow.unacked_to_guest.extend(buf[..n].iter().copied());
                        outgoing.push((
                            key.remote_ip,
                            key.remote_port,
                            key.guest_port,
                            hseq,
                            flow.guest_seq,
                            TCP_PSH | TCP_ACK,
                            buf[..n].to_vec(),
                            false,
                        ));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        outgoing.push((
                            key.remote_ip,
                            key.remote_port,
                            key.guest_port,
                            flow.host_seq,
                            flow.guest_seq,
                            TCP_RST | TCP_ACK,
                            Vec::new(),
                            false,
                        ));
                        remove_keys.push(key);
                        break;
                    }
                }
            }

            if now.duration_since(flow.last_activity) > Duration::from_secs(180) {
                remove_keys.push(key);
            }
        }

        for k in remove_keys {
            self.tcp_flows.remove(&k);
        }
        for (src_ip, src_port, dst_port, seq, ack, flags, data, include_mss) in outgoing {
            self.send_tcp_segment(
                src_ip,
                GUEST_IP,
                src_port,
                dst_port,
                seq,
                ack,
                flags,
                65535,
                &data,
                include_mss,
            );
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_tcp_segment(
        &mut self,
        src_ip: [u8; 4],
        dst_ip: [u8; 4],
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
        payload: &[u8],
        include_mss: bool,
    ) {
        let hdr_len = if include_mss { 24usize } else { 20usize };
        let mut seg = Vec::with_capacity(hdr_len + payload.len());
        seg.extend_from_slice(&src_port.to_be_bytes());
        seg.extend_from_slice(&dst_port.to_be_bytes());
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&ack.to_be_bytes());
        seg.push(((hdr_len / 4) as u8) << 4);
        seg.push(flags);
        seg.extend_from_slice(&window.to_be_bytes());
        seg.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
        seg.extend_from_slice(&0u16.to_be_bytes()); // urgent pointer
        if include_mss {
            seg.extend_from_slice(&[0x02, 0x04, (TCP_MSS >> 8) as u8, (TCP_MSS & 0xff) as u8]);
        }
        seg.extend_from_slice(payload);
        let csum = tcp_udp_checksum(src_ip, dst_ip, IP_PROTO_TCP, &seg);
        seg[16..18].copy_from_slice(&csum.to_be_bytes());
        self.enqueue_ipv4(self.guest_mac, src_ip, dst_ip, IP_PROTO_TCP, &seg);
    }

    fn prune_oldest_udp(&mut self) {
        if let Some((&oldest, _)) = self
            .udp_flows
            .iter()
            .min_by_key(|(_, f)| f.last_activity)
        {
            self.udp_flows.remove(&oldest);
        }
    }

    fn prune_oldest_tcp(&mut self) {
        if let Some((&oldest, _)) = self
            .tcp_flows
            .iter()
            .min_by_key(|(_, f)| f.last_activity)
        {
            self.tcp_flows.remove(&oldest);
        }
    }
}

fn build_udp_segment(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let len = (8 + payload.len()) as u16;
    let mut seg = Vec::with_capacity(len as usize);
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&len.to_be_bytes());
    seg.extend_from_slice(&0u16.to_be_bytes());
    seg.extend_from_slice(payload);
    let csum = tcp_udp_checksum(src_ip, dst_ip, IP_PROTO_UDP, &seg);
    let csum = if csum == 0 { 0xffff } else { csum };
    seg[6..8].copy_from_slice(&csum.to_be_bytes());
    seg
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn tcp_udp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, seg: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + seg.len());
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(seg);
    internet_checksum(&pseudo)
}

const HOST_UPLINK_IFACES: &[&[u8]] = &[
    b"wlan0\0",
    b"rmnet_data8\0",
    b"rmnet_data0\0",
    b"rmnet_data1\0",
    b"rmnet_data2\0",
];

fn is_android_policy_route_err(err: &std::io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::ENETUNREACH) | Some(libc::EHOSTUNREACH) | Some(libc::EACCES)
    )
}

fn bind_fd_to_iface(fd: libc::c_int, iface_nul: &[u8]) -> bool {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            iface_nul.as_ptr().cast::<libc::c_void>(),
            iface_nul.len() as libc::socklen_t,
        )
    };
    rc == 0
}

fn connect_nonblocking_tcp(addr: SocketAddr) -> std::io::Result<TcpStream> {
    use std::os::fd::FromRawFd;
    let SocketAddr::V4(v4) = addr else {
        return Err(std::io::Error::new(ErrorKind::InvalidInput, "IPv4 only"));
    };
    let fd = unsafe {
        libc::socket(
            libc::AF_INET,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let ip_u32 = u32::from_ne_bytes(v4.ip().octets());
    let sin = libc::sockaddr_in {
        sin_family: libc::AF_INET as u16,
        sin_port: v4.port().to_be(),
        sin_addr: libc::in_addr { s_addr: ip_u32 },
        sin_zero: [0; 8],
    };
    let mut rc = unsafe {
        libc::connect(
            fd,
            (&sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let mut err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) && is_android_policy_route_err(&err) {
            for iface in HOST_UPLINK_IFACES {
                if bind_fd_to_iface(fd, iface) {
                    rc = unsafe {
                        libc::connect(
                            fd,
                            (&sin as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        )
                    };
                    if rc == 0 {
                        break;
                    }
                    err = std::io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EINPROGRESS) {
                        break;
                    }
                }
            }
        }
        if rc < 0 && err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe { libc::close(fd) };
            return Err(err);
        }
    }
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

fn check_tcp_connected(stream: &TcpStream) -> std::io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut pfd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLOUT,
        revents: 0,
    };
    let prc = unsafe { libc::poll(&mut pfd, 1, 0) };
    if prc <= 0 {
        return Ok(false);
    }
    let mut so_err: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if so_err != 0 {
        return Err(std::io::Error::from_raw_os_error(so_err));
    }
    Ok((pfd.revents & libc::POLLOUT) != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn wrap_eth_ipv4(src_mac: [u8; 6], src_ip: [u8; 4], dst_ip: [u8; 4], proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        frame.extend_from_slice(&GATEWAY_MAC);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&ETH_TYPE_IPV4.to_be_bytes());
        let total = (20 + l4.len()) as u16;
        let mut ip = vec![0x45, 0, (total >> 8) as u8, total as u8, 0, 1, 0, 0, 64, proto, 0, 0];
        ip.extend_from_slice(&src_ip);
        ip.extend_from_slice(&dst_ip);
        let c = internet_checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        frame.extend_from_slice(&ip);
        frame.extend_from_slice(l4);
        frame
    }

    #[test]
    fn nat_answers_arp_dhcp_and_icmp_echo() {
        let guest_mac = [0x20, 0x54, 0x76, 0x11, 0x22, 0x33];
        let mut nat = UserspaceNatGateway::new(guest_mac);

        // 1. ARP request for 10.0.2.2
        let mut arp = vec![0xff; 6];
        arp.extend_from_slice(&guest_mac);
        arp.extend_from_slice(&ETH_TYPE_ARP.to_be_bytes());
        arp.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 1]);
        arp.extend_from_slice(&guest_mac);
        arp.extend_from_slice(&GUEST_IP);
        arp.extend_from_slice(&[0; 6]);
        arp.extend_from_slice(&GATEWAY_IP);
        nat.rx_guest_frame(&arp);
        let frames = nat.poll_tx_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(&frames[0][12..14], &ETH_TYPE_ARP.to_be_bytes());
        assert_eq!(&frames[0][20..22], &[0, 2]); // ARP Reply
        assert_eq!(&frames[0][22..28], &GATEWAY_MAC);

        // 2. DHCPDISCOVER -> DHCPOFFER (yiaddr = 10.0.2.15)
        let mut bootp = vec![0u8; 244];
        bootp[0] = 1;
        bootp[1] = 1;
        bootp[2] = 6;
        bootp[4..8].copy_from_slice(&0x1234_5678u32.to_be_bytes());
        bootp[28..34].copy_from_slice(&guest_mac);
        bootp[236..240].copy_from_slice(&[99, 130, 83, 99]);
        bootp[240..244].copy_from_slice(&[53, 1, 1, 255]); // DISCOVER
        let udp = build_udp_segment([0; 4], [255; 4], 68, 67, &bootp);
        let dhcp_eth = wrap_eth_ipv4(guest_mac, [0; 4], [255; 4], IP_PROTO_UDP, &udp);
        nat.rx_guest_frame(&dhcp_eth);
        let frames = nat.poll_tx_frames();
        assert_eq!(frames.len(), 1);
        let dhcp_reply = &frames[0][14 + 20 + 8..];
        assert_eq!(dhcp_reply[0], 2); // BOOTREPLY
        assert_eq!(&dhcp_reply[16..20], &GUEST_IP);
        assert_eq!(dhcp_reply[242], 2); // DHCPOFFER

        // 3. ICMP Echo Request -> Echo Reply
        let mut icmp = vec![8, 0, 0, 0, 0x00, 0x01, 0x00, 0x01, b'h', b'i'];
        let c = internet_checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        let ping_eth = wrap_eth_ipv4(guest_mac, GUEST_IP, GATEWAY_IP, IP_PROTO_ICMP, &icmp);
        nat.rx_guest_frame(&ping_eth);
        let frames = nat.poll_tx_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][14 + 20], 0); // Echo Reply
    }

    #[test]
    fn nat_proxies_live_tcp_connection_over_loopback() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let n = conn.read(&mut buf).unwrap();
            assert_eq!(&buf[..n], b"GET /ok");
            conn.write_all(b"HTTP/1.1 200 OK").unwrap();
        });

        let guest_mac = [0x20, 0x54, 0x76, 0xaa, 0xbb, 0xcc];
        let mut nat = UserspaceNatGateway::new(guest_mac);

        // Send TCP SYN to 127.0.0.1:port
        let mut syn = vec![0u8; 20];
        syn[0..2].copy_from_slice(&40000u16.to_be_bytes());
        syn[2..4].copy_from_slice(&port.to_be_bytes());
        syn[4..8].copy_from_slice(&1000u32.to_be_bytes());
        syn[12] = 0x50;
        syn[13] = TCP_SYN;
        syn[14..16].copy_from_slice(&65535u16.to_be_bytes());
        nat.rx_guest_frame(&wrap_eth_ipv4(guest_mac, GUEST_IP, [127, 0, 0, 1], IP_PROTO_TCP, &syn));

        let mut syn_ack_seq = 0u32;
        for _ in 0..40 {
            let frames = nat.poll_tx_frames();
            if let Some(f) = frames.first() {
                let tcp = &f[34..];
                assert_eq!(tcp[13] & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
                syn_ack_seq = u32::from_be_bytes(tcp[4..8].try_into().unwrap());
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_ne!(syn_ack_seq, 0);

        // Send TCP PSH/ACK with payload "GET /ok"
        let mut psh = vec![0u8; 20];
        psh[0..2].copy_from_slice(&40000u16.to_be_bytes());
        psh[2..4].copy_from_slice(&port.to_be_bytes());
        psh[4..8].copy_from_slice(&1001u32.to_be_bytes());
        psh[8..12].copy_from_slice(&syn_ack_seq.wrapping_add(1).to_be_bytes());
        psh[12] = 0x50;
        psh[13] = TCP_PSH | TCP_ACK;
        psh[14..16].copy_from_slice(&65535u16.to_be_bytes());
        psh.extend_from_slice(b"GET /ok");
        nat.rx_guest_frame(&wrap_eth_ipv4(guest_mac, GUEST_IP, [127, 0, 0, 1], IP_PROTO_TCP, &psh));

        let mut got_http = Vec::new();
        for _ in 0..40 {
            for f in nat.poll_tx_frames() {
                let ip_len = u16::from_be_bytes([f[16], f[17]]) as usize;
                let tcp = &f[34..(14 + ip_len).min(f.len())];
                let doff = ((tcp[12] >> 4) as usize) * 4;
                if tcp.len() > doff {
                    got_http.extend_from_slice(&tcp[doff..]);
                }
            }
            if got_http.len() >= 15 {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(&got_http[..15], b"HTTP/1.1 200 OK");
        server.join().unwrap();
    }

    #[test]
    fn nat_handles_tso_zero_ip_total_len_frame() {
        let guest_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
        let mut nat = UserspaceNatGateway::new(guest_mac);
        let mut echo = vec![8u8, 0, 0, 0, 0x22, 0x33, 0, 1, b't', b's', b'o'];
        let cs = internet_checksum(&echo);
        echo[2..4].copy_from_slice(&cs.to_be_bytes());
        let mut frame = wrap_eth_ipv4(guest_mac, GUEST_IP, GATEWAY_IP, IP_PROTO_ICMP, &echo);
        // Simulate Linux TSO/GSO leaving IPv4 total_len == 0
        frame[16] = 0;
        frame[17] = 0;
        nat.rx_guest_frame(&frame);
        let replies = nat.poll_tx_frames();
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0][34], 0); // ICMP echo reply
    }
}
