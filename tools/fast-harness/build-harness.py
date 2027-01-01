#!/usr/bin/env python3
"""Build a 3-second ARM64 Linux kernel-module test initramfs for SilicaVM.

Extracts only the required stock Xperia 1 VII kernel modules (and their exact
transitive dependencies in topological load order) from:
  - out/fast-harness/vendor_initrd.img (first-stage vendor_boot ramdisk)
  - /tmp/vendor_dlkm_a.img
  - /tmp/system_dlkm_a.img

Bundles static ARM64 busybox + a minimal static BT UART probe + `/init` test
profiles (`bt`, `pci`, `wifi`) so VMM hardware models can be tested on the
Galaxy S25 over Gunyah in ~3 seconds instead of a 75-second full Android boot.
"""

from __future__ import annotations

import gzip
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path("/home/console/SilicaVM")
OUT = ROOT / "out" / "fast-harness"
POOL = OUT / "modpool"
ROOTFS = OUT / "rootfs"
BUSYBOX = OUT / "busybox"
VENDOR_INITRD = OUT / "vendor_initrd.img"
VENDOR_DLKM = Path("/tmp/vendor_dlkm_a.img")
SYSTEM_DLKM = Path("/tmp/system_dlkm_a.img")
HARNESS_CPIO_GZ = OUT / "harness.cpio.gz"

# Target root modules for each harness mode (transitive deps resolved automatically)
TARGETS = {
    "bt": [
        "qcom-pdc",
        "pinctrl-sun",
        "msm_geni_serial",
        "btpower",
    ],
    "pci": [
        "qcom-pdc",
        "pinctrl-sun",
        "pci-msm-drv",
        "mhi",
        "qrtr-mhi",
        "wlan_firmware_service",
        "cnss2",
    ],
    "wifi": [
        "qcom-pdc",
        "pinctrl-sun",
        "pci-msm-drv",
        "mhi",
        "qrtr-mhi",
        "wlan_firmware_service",
        "cnss2",
        "qca_cld3_peach_v2",
    ],
}

# Normalize kernel module names (`-` and `_` are interchangeable in Linux modinfo)
def norm(name: str) -> str:
    return name.removesuffix(".ko").replace("-", "_")


def populate_modpool() -> dict[str, Path]:
    POOL.mkdir(parents=True, exist_ok=True)

    # 1) First-stage vendor_boot ramdisk (LZ4 legacy cpio, may have trailing bootconfig)
    vboot_stamp = POOL / ".extracted_vboot"
    if not vboot_stamp.exists() and VENDOR_INITRD.exists():
        tmp_vboot = OUT / "vboot_extract"
        tmp_cpio = OUT / "vboot.cpio"
        shutil.rmtree(tmp_vboot, ignore_errors=True)
        tmp_vboot.mkdir(parents=True, exist_ok=True)
        with open(tmp_cpio, "wb") as out_f:
            subprocess.run(
                ["lz4", "-dc", str(VENDOR_INITRD)],
                stdout=out_f,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        with open(tmp_cpio, "rb") as in_f:
            subprocess.run(
                ["cpio", "-idmu", "--quiet"],
                cwd=tmp_vboot,
                stdin=in_f,
                stderr=subprocess.DEVNULL,
                check=False,
            )
        tmp_cpio.unlink(missing_ok=True)
        for ko in tmp_vboot.rglob("*.ko"):
            shutil.copy2(ko, POOL / ko.name)
        shutil.rmtree(tmp_vboot, ignore_errors=True)
        vboot_stamp.touch()

    # 2) vendor_dlkm & system_dlkm ext2 images via debugfs
    for tag, img in [("vdlkm", VENDOR_DLKM), ("sdlkm", SYSTEM_DLKM)]:
        stamp = POOL / f".extracted_{tag}"
        if stamp.exists() or not img.exists():
            continue
        out = subprocess.check_output(
            ["debugfs", "-R", "ls -p /lib/modules", str(img)],
            text=True,
            stderr=subprocess.DEVNULL,
        )
        cmds = []
        for line in out.splitlines():
            parts = line.split("/")
            if len(parts) >= 6 and parts[5].endswith(".ko"):
                name = parts[5]
                dst = POOL / name
                if not dst.exists():
                    cmds.append(f"dump /lib/modules/{name} {dst}")
        if cmds:
            cmd_file = OUT / f"debugfs_{tag}.cmd"
            cmd_file.write_text("\n".join(cmds) + "\n")
            subprocess.run(
                ["debugfs", "-f", str(cmd_file), str(img)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
            )
            cmd_file.unlink(missing_ok=True)
        stamp.touch()

    index: dict[str, Path] = {}
    for ko in sorted(POOL.glob("*.ko")):
        index[norm(ko.name)] = ko
    return index


def resolve_deps(roots: list[str], index: dict[str, Path]) -> list[Path]:
    deps_cache: dict[str, list[str]] = {}

    def get_deps(key: str) -> list[str]:
        if key in deps_cache:
            return deps_cache[key]
        p = index.get(key)
        if not p:
            deps_cache[key] = []
            return []
        raw = subprocess.check_output(
            ["modinfo", "-F", "depends", str(p)], text=True, stderr=subprocess.DEVNULL
        ).strip()
        d = [norm(x) for x in raw.split(",") if x.strip()]
        deps_cache[key] = d
        return d

    visited: set[str] = set()
    order: list[Path] = []
    missing: list[str] = []

    def dfs(key: str) -> None:
        if key in visited:
            return
        visited.add(key)
        if key not in index:
            missing.append(key)
            return
        for dep in get_deps(key):
            dfs(dep)
        order.append(index[key])

    for r in roots:
        dfs(norm(r))

    if missing:
        print(f"  [note] built-in or absent modules skipped: {sorted(set(missing))}")
    return order


BT_PROBE_C = r"""
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <termios.h>
#include <unistd.h>

static int read_exact(int fd, uint8_t *buf, int max_len, int timeout_ms) {
    fd_set rfds;
    struct timeval tv;
    FD_ZERO(&rfds);
    FD_SET(fd, &rfds);
    tv.tv_sec = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;
    int r = select(fd + 1, &rfds, NULL, NULL, &tv);
    if (r <= 0) return r;
    return (int)read(fd, buf, (size_t)max_len);
}

static void dump_hex(const char *tag, const uint8_t *b, int n) {
    printf("  %s (%dB):", tag, n);
    for (int i = 0; i < n && i < 32; i++) printf(" %02x", b[i]);
    printf("\n");
}

static int txrx(int fd, const char *name, const uint8_t *tx, int txlen, int min_rx) {
    uint8_t rx[128];
    int w = (int)write(fd, tx, (size_t)txlen);
    if (w != txlen) {
        printf("[FAIL] %s: write=%d errno=%d\n", name, w, errno);
        return -1;
    }
    int got = 0;
    for (int tries = 0; tries < 5 && got < min_rx; tries++) {
        int n = read_exact(fd, rx + got, (int)sizeof(rx) - got, 400);
        if (n <= 0) break;
        got += n;
    }
    if (got < min_rx) {
        printf("[FAIL] %s: rx timeout (got=%d < %d)\n", name, got, min_rx);
        return -1;
    }
    dump_hex(name, rx, got);
    return got;
}

int main(void) {
    int fd = open("/dev/ttyHS0", O_RDWR | O_NOCTTY);
    if (fd < 0) {
        printf("[FAIL] open /dev/ttyHS0 errno=%d (%s)\n", errno, strerror(errno));
        return 1;
    }
    struct termios tio;
    memset(&tio, 0, sizeof(tio));
    tcgetattr(fd, &tio);
    cfmakeraw(&tio);
    tio.c_cflag |= (CLOCAL | CREAD | CRTSCTS);
    cfsetispeed(&tio, B115200);
    cfsetospeed(&tio, B115200);
    if (tcsetattr(fd, TCSANOW, &tio) != 0) {
        printf("[FAIL] tcsetattr errno=%d\n", errno);
        return 2;
    }
    printf("[OK] /dev/ttyHS0 opened & configured (115200 + CRTSCTS)\n");

    const uint8_t wake[] = {0xfd};
    const uint8_t peri_ver[] = {0x31, 0x00, 0xf0, 0xff, 0x02, 0x05, 0x00};
    const uint8_t peri_baud[] = {0x31, 0x00, 0xf1, 0xff, 0x02, 0x02, 0x15};
    const uint8_t peri_arb[] = {0x31, 0x00, 0xf0, 0xff, 0x03, 0x08, 0x00, 0x00};
    const uint8_t peri_act[] = {0x31, 0x00, 0xf1, 0xff, 0x03, 0x00, 0x01, 0x01};
    const uint8_t edl_ver[] = {0x01, 0x00, 0xfc, 0x01, 0x19};
    const uint8_t hci_rst[] = {0x01, 0x03, 0x0c, 0x00};
    const uint8_t rd_bda[]  = {0x01, 0x09, 0x10, 0x00};

    if (txrx(fd, "WAKE_IND", wake, sizeof(wake), 1) < 0) return 3;
    if (txrx(fd, "PERI_GETVER", peri_ver, sizeof(peri_ver), 24) < 0) return 4;
    if (txrx(fd, "PERI_BAUD", peri_baud, sizeof(peri_baud), 11) < 0) return 5;
    if (txrx(fd, "PERI_ARBITRATE", peri_arb, sizeof(peri_arb), 12) < 0) return 6;
    if (txrx(fd, "PERI_ACTIVATE", peri_act, sizeof(peri_act), 18) < 0) return 7;
    if (txrx(fd, "EDL_GETVER", edl_ver, sizeof(edl_ver), 18) < 0) return 8;
    if (txrx(fd, "HCI_RESET", hci_rst, sizeof(hci_rst), 7) < 0) return 9;
    if (txrx(fd, "READ_BD_ADDR", rd_bda, sizeof(rd_bda), 13) < 0) return 10;

    printf("[PASS] Full BT UART + Peri + EDL + H4 probe succeeded!\n");
    close(fd);
    return 0;
}
"""

WIFI_PROBE_C = r"""
#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <linux/genetlink.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <linux/netlink.h>

#define NL80211_CMD_GET_SCAN     32
#define NL80211_CMD_TRIGGER_SCAN 33
#define NL80211_CMD_CONNECT      46
#define NL80211_ATTR_IFINDEX     3
#define NL80211_ATTR_MAC         6
#define NL80211_ATTR_WIPHY_FREQ  38
#define NL80211_ATTR_BSS         47
#define NL80211_ATTR_SSID        52
#define NL80211_ATTR_AUTH_TYPE   53
#define NL80211_BSS_BSSID        1
#define NL80211_BSS_FREQUENCY    2
#define NL80211_BSS_INFORMATION_ELEMENTS 6
#define NL80211_BSS_SIGNAL_MBM   7

static uint8_t g_first_bssid[6];
static uint32_t g_first_freq;
static char g_first_ssid[64];
static int g_have_first;

struct nl_msg {
    struct nlmsghdr nlh;
    struct genlmsghdr genl;
    uint8_t buf[2048];
};

static uint8_t *nla_put(uint8_t *p, uint16_t type, const void *data, uint16_t len) {
    struct nlattr *nla = (struct nlattr *)p;
    nla->nla_len = NLA_HDRLEN + len;
    nla->nla_type = type;
    if (len && data) memcpy(p + NLA_HDRLEN, data, len);
    return p + NLA_ALIGN(nla->nla_len);
}

static int resolve_nl80211_id(int fd) {
    struct nl_msg m;
    memset(&m, 0, sizeof(m));
    m.nlh.nlmsg_type = GENL_ID_CTRL;
    m.nlh.nlmsg_flags = NLM_F_REQUEST;
    m.nlh.nlmsg_seq = 1;
    m.genl.cmd = CTRL_CMD_GETFAMILY;
    m.genl.version = 1;
    uint8_t *end = nla_put(m.buf, CTRL_ATTR_FAMILY_NAME, "nl80211", 8);
    m.nlh.nlmsg_len = (uint32_t)(end - (uint8_t *)&m);
    if (send(fd, &m, m.nlh.nlmsg_len, 0) < 0) return -1;
    uint8_t rx[4096];
    ssize_t n = recv(fd, rx, sizeof(rx), 0);
    if (n < (ssize_t)(NLMSG_HDRLEN + GENL_HDRLEN)) return -1;
    struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
    uint8_t *p = rx + NLMSG_HDRLEN + GENL_HDRLEN;
    uint8_t *e = rx + nlh->nlmsg_len;
    while (p + NLA_HDRLEN <= e) {
        struct nlattr *a = (struct nlattr *)p;
        if (a->nla_len < NLA_HDRLEN) break;
        if ((a->nla_type & NLA_TYPE_MASK) == CTRL_ATTR_FAMILY_ID && a->nla_len >= NLA_HDRLEN + 2) {
            uint16_t id;
            memcpy(&id, p + NLA_HDRLEN, 2);
            return id;
        }
        p += NLA_ALIGN(a->nla_len);
    }
    return -1;
}

static void parse_bss(const uint8_t *p, const uint8_t *e, int *count) {
    uint8_t bssid[6] = {0};
    uint32_t freq = 0;
    int32_t sig_mbm = 0;
    char ssid[64] = "(hidden)";
    while (p + NLA_HDRLEN <= e) {
        struct nlattr *a = (struct nlattr *)p;
        if (a->nla_len < NLA_HDRLEN) break;
        uint16_t t = a->nla_type & NLA_TYPE_MASK;
        const uint8_t *d = p + NLA_HDRLEN;
        uint16_t dl = a->nla_len - NLA_HDRLEN;
        if (t == NL80211_BSS_BSSID && dl >= 6) memcpy(bssid, d, 6);
        else if (t == NL80211_BSS_FREQUENCY && dl >= 4) memcpy(&freq, d, 4);
        else if (t == NL80211_BSS_SIGNAL_MBM && dl >= 4) memcpy(&sig_mbm, d, 4);
        else if (t == NL80211_BSS_INFORMATION_ELEMENTS && dl >= 2) {
            size_t o = 0;
            while (o + 2 <= dl) {
                uint8_t id = d[o], len = d[o + 1];
                if (o + 2 + len > dl) break;
                if (id == 0 && len > 0 && len < sizeof(ssid)) {
                    memcpy(ssid, d + o + 2, len);
                    ssid[len] = 0;
                    break;
                }
                o += 2 + len;
            }
        }
        p += NLA_ALIGN(a->nla_len);
    }
    (*count)++;
    if (!g_have_first && ssid[0] && strcmp(ssid, "(hidden)") != 0) {
        memcpy(g_first_bssid, bssid, 6);
        g_first_freq = freq;
        strncpy(g_first_ssid, ssid, sizeof(g_first_ssid) - 1);
        g_have_first = 1;
    }
    if (*count <= 15) {
        printf("  BSS #%d: %02x:%02x:%02x:%02x:%02x:%02x freq=%u rssi=%d ssid='%s'\n",
               *count, bssid[0], bssid[1], bssid[2], bssid[3], bssid[4], bssid[5],
               freq, sig_mbm / 100, ssid);
    }
}

int main(void) {
    unsigned int ifidx = if_nametoindex("wlan0");
    if (!ifidx) { printf("wifi_probe: no wlan0\n"); return 1; }
    int fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
    if (fd < 0) { perror("socket"); return 2; }
    struct timeval tv = { .tv_sec = 2, .tv_usec = 0 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_nl sa = { .nl_family = AF_NETLINK };
    bind(fd, (struct sockaddr *)&sa, sizeof(sa));

    int fam = resolve_nl80211_id(fd);
    printf("wifi_probe: wlan0 ifidx=%u nl80211_fam=%d\n", ifidx, fam);
    if (fam < 0) return 3;

    // 1) Trigger scan
    struct nl_msg m;
    memset(&m, 0, sizeof(m));
    m.nlh.nlmsg_type = (uint16_t)fam;
    m.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
    m.nlh.nlmsg_seq = 2;
    m.genl.cmd = NL80211_CMD_TRIGGER_SCAN;
    m.genl.version = 1;
    uint32_t idx32 = ifidx;
    uint8_t *end = nla_put(m.buf, NL80211_ATTR_IFINDEX, &idx32, 4);
    m.nlh.nlmsg_len = (uint32_t)(end - (uint8_t *)&m);
    send(fd, &m, m.nlh.nlmsg_len, 0);
    uint8_t rx[16384];
    ssize_t n = recv(fd, rx, sizeof(rx), 0);
    if (n >= (ssize_t)(NLMSG_HDRLEN + 4)) {
        struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
        int err = 0;
        if (nlh->nlmsg_type == NLMSG_ERROR) memcpy(&err, rx + NLMSG_HDRLEN, 4);
        printf("wifi_probe: TRIGGER_SCAN ack err=%d\n", err);
    }
    usleep(600000);

    // 2) Dump scan results
    memset(&m, 0, sizeof(m));
    m.nlh.nlmsg_type = (uint16_t)fam;
    m.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
    m.nlh.nlmsg_seq = 3;
    m.genl.cmd = NL80211_CMD_GET_SCAN;
    m.genl.version = 1;
    end = nla_put(m.buf, NL80211_ATTR_IFINDEX, &idx32, 4);
    m.nlh.nlmsg_len = (uint32_t)(end - (uint8_t *)&m);
    send(fd, &m, m.nlh.nlmsg_len, 0);

    int count = 0;
    for (int iter = 0; iter < 64; iter++) {
        n = recv(fd, rx, sizeof(rx), 0);
        if (n <= 0) break;
        struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
        int done = 0;
        while (NLMSG_OK(nlh, (unsigned int)n)) {
            if (nlh->nlmsg_type == NLMSG_DONE || nlh->nlmsg_type == NLMSG_ERROR) {
                done = 1;
                break;
            }
            uint8_t *p = (uint8_t *)nlh + NLMSG_HDRLEN + GENL_HDRLEN;
            uint8_t *e = (uint8_t *)nlh + nlh->nlmsg_len;
            while (p + NLA_HDRLEN <= e) {
                struct nlattr *a = (struct nlattr *)p;
                if (a->nla_len < NLA_HDRLEN) break;
                if ((a->nla_type & NLA_TYPE_MASK) == NL80211_ATTR_BSS) {
                    parse_bss(p + NLA_HDRLEN, p + a->nla_len, &count);
                }
                p += NLA_ALIGN(a->nla_len);
            }
            nlh = NLMSG_NEXT(nlh, n);
        }
        if (done) break;
    }
    printf("wifi_probe: total BSS found = %d\n", count);
    if (g_have_first) {
        printf("wifi_probe: CONNECTING to '%s' (%02x:%02x:%02x:%02x:%02x:%02x freq=%u)...\n",
               g_first_ssid, g_first_bssid[0], g_first_bssid[1], g_first_bssid[2],
               g_first_bssid[3], g_first_bssid[4], g_first_bssid[5], g_first_freq);
        memset(&m, 0, sizeof(m));
        m.nlh.nlmsg_type = (uint16_t)fam;
        m.nlh.nlmsg_flags = NLM_F_REQUEST | NLM_F_ACK;
        m.nlh.nlmsg_seq = 4;
        m.genl.cmd = NL80211_CMD_CONNECT;
        m.genl.version = 1;
        uint32_t auth_open = 0;
        end = nla_put(m.buf, NL80211_ATTR_IFINDEX, &idx32, 4);
        end = nla_put(end, NL80211_ATTR_SSID, g_first_ssid, (uint16_t)strlen(g_first_ssid));
        end = nla_put(end, NL80211_ATTR_MAC, g_first_bssid, 6);
        end = nla_put(end, NL80211_ATTR_WIPHY_FREQ, &g_first_freq, 4);
        end = nla_put(end, NL80211_ATTR_AUTH_TYPE, &auth_open, 4);
        m.nlh.nlmsg_len = (uint32_t)(end - (uint8_t *)&m);
        send(fd, &m, m.nlh.nlmsg_len, 0);
        n = recv(fd, rx, sizeof(rx), 0);
        if (n >= (ssize_t)(NLMSG_HDRLEN + 4)) {
            struct nlmsghdr *nlh = (struct nlmsghdr *)rx;
            int err = 0;
            if (nlh->nlmsg_type == NLMSG_ERROR) memcpy(&err, rx + NLMSG_HDRLEN, 4);
            printf("wifi_probe: CONNECT ack err=%d\n", err);
        }
        usleep(800000);
        FILE *cf = fopen("/sys/class/net/wlan0/carrier", "r");
        int carrier = -1;
        if (cf) { if (fscanf(cf, "%d", &carrier) != 1) carrier = -1; fclose(cf); }
        printf("wifi_probe: wlan0 carrier=%d\n", carrier);

        if (carrier == 1) {
            int pfd = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
            if (pfd < 0) {
                perror("AF_PACKET");
            } else {
                struct timeval ptv = { .tv_sec = 0, .tv_usec = 300000 };
                setsockopt(pfd, SOL_SOCKET, SO_RCVTIMEO, &ptv, sizeof(ptv));
                struct ifreq ifr;
                memset(&ifr, 0, sizeof(ifr));
                strncpy(ifr.ifr_name, "wlan0", IFNAMSIZ - 1);
                ioctl(pfd, SIOCGIFHWADDR, &ifr);
                uint8_t my_mac[6];
                memcpy(my_mac, ifr.ifr_hwaddr.sa_data, 6);

                struct sockaddr_ll sll;
                memset(&sll, 0, sizeof(sll));
                sll.sll_family = AF_PACKET;
                sll.sll_ifindex = (int)ifidx;
                sll.sll_protocol = htons(ETH_P_ALL);
                bind(pfd, (struct sockaddr *)&sll, sizeof(sll));

                // Build ARP Request: who-has 10.0.2.2 tell 10.0.2.15
                uint8_t arp[42];
                memset(arp, 0, sizeof(arp));
                memset(arp, 0xff, 6);                 // dst = broadcast
                memcpy(arp + 6, my_mac, 6);           // src = wlan0 MAC
                arp[12] = 0x08; arp[13] = 0x06;       // EtherType = ARP
                arp[14] = 0x00; arp[15] = 0x01;       // HTYPE = Ethernet
                arp[16] = 0x08; arp[17] = 0x00;       // PTYPE = IPv4
                arp[18] = 6; arp[19] = 4;             // HLEN=6, PLEN=4
                arp[20] = 0x00; arp[21] = 0x01;       // OPER = Request
                memcpy(arp + 22, my_mac, 6);          // SHA
                arp[28] = 10; arp[29] = 0; arp[30] = 2; arp[31] = 15; // SPA = 10.0.2.15
                arp[38] = 10; arp[39] = 0; arp[40] = 2; arp[41] = 2;  // TPA = 10.0.2.2

                ssize_t sent = sendto(pfd, arp, sizeof(arp), 0, (struct sockaddr *)&sll, sizeof(sll));
                printf("wifi_probe: sent ARP request len=%zd (src=%02x:%02x:%02x:%02x:%02x:%02x)\n",
                       sent, my_mac[0], my_mac[1], my_mac[2], my_mac[3], my_mac[4], my_mac[5]);

                int got_arp = 0;
                uint8_t rbuf[2048];
                for (int tries = 0; tries < 8; tries++) {
                    ssize_t rlen = recv(pfd, rbuf, sizeof(rbuf), 0);
                    if (rlen < 0) break;
                    if (rlen >= 14) {
                        uint16_t et = (uint16_t)((rbuf[12] << 8) | rbuf[13]);
                        printf("wifi_probe: rx frame len=%zd eth=0x%04x\n", rlen, et);
                        if (et == 0x0806 && rlen >= 42 && rbuf[20] == 0x00 && rbuf[21] == 0x02) {
                            printf("[PASS] wifi_probe: received ARP REPLY from %u.%u.%u.%u (%02x:%02x:%02x:%02x:%02x:%02x)!\n",
                                   rbuf[28], rbuf[29], rbuf[30], rbuf[31],
                                   rbuf[22], rbuf[23], rbuf[24], rbuf[25], rbuf[26], rbuf[27]);
                            got_arp = 1;
                            break;
                        }
                    }
                }
                if (!got_arp) {
                    long rxp = -1, rxd = -1;
                    FILE *sf;
                    if ((sf = fopen("/sys/class/net/wlan0/statistics/rx_packets", "r"))) { if (fscanf(sf, "%ld", &rxp) != 1) rxp = -1; fclose(sf); }
                    if ((sf = fopen("/sys/class/net/wlan0/statistics/rx_dropped", "r"))) { if (fscanf(sf, "%ld", &rxd) != 1) rxd = -1; fclose(sf); }
                    printf("[FAIL] wifi_probe: NO ARP reply received on wlan0 (rx_packets=%ld rx_dropped=%ld)\n", rxp, rxd);
                }
                close(pfd);
            }
        }
    }
    close(fd);
    return count > 0 ? 0 : 4;
}
"""


INIT_SCRIPT = r"""#!/bin/sh
export PATH=/bin:/sbin:/usr/bin:/usr/sbin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev 2>/dev/null || mount -t tmpfs tmpfs /dev
mkdir -p /dev/pts /run /tmp /lib/firmware
echo "=== SILICAVM FAST HARNESS BOOTED ==="
cat /proc/uptime
MODE=$(sed -n 's/.*silicavm\.harness=\([^ ]*\).*/\1/p' /proc/cmdline)
[ -z "$MODE" ] && MODE=pci
echo "HARNESS_MODE=$MODE"

populate_dev() {
    for d in /sys/class/*/*/dev /sys/devices/virtual/*/*/dev; do
        [ -r "$d" ] || continue
        dir="${d%/dev}"
        name="${dir##*/}"
        [ -e "/dev/$name" ] && continue
        mm=$(cat "$d" 2>/dev/null || true)
        maj="${mm%%:*}"
        min="${mm##*:}"
        [ -n "$maj" ] && [ -n "$min" ] && mknod "/dev/$name" c "$maj" "$min" 2>/dev/null || true
    done
}

load_list() {
    LIST="/etc/modules.$1"
    if [ ! -f "$LIST" ]; then
        echo "[ERR] missing $LIST"
        return 1
    fi
    while read -r mod; do
        [ -z "$mod" ] && continue
        insmod "/lib/modules/$mod" 2>&1 || echo "  [warn] insmod $mod rc=$?"
    done < "$LIST"
    populate_dev
}

case "$MODE" in
  bt)
    load_list bt
    sleep 0.2
    ls -la /dev/ttyHS* /dev/btpower 2>&1 || true
    /bin/bt_probe 2>&1 || true
    ;;
  pci)
    load_list pci
    sleep 0.5
    echo "--- /sys/bus/pci/devices ---"
    ls -la /sys/bus/pci/devices/ 2>&1 || true
    for d in /sys/bus/pci/devices/*; do
      [ -e "$d/vendor" ] && echo "  PCI $(basename "$d"): $(cat "$d/vendor"):$(cat "$d/device") class=$(cat "$d/class")"
    done
    echo "--- /sys/bus/mhi/devices ---"
    ls -la /sys/bus/mhi/devices/ 2>&1 || true
    echo "--- /sys/bus/platform/devices (pcie/cnss) ---"
    ls -d /sys/bus/platform/devices/*pci* /sys/bus/platform/devices/*cnss* 2>&1 || true
    ;;
  wifi)
    load_list wifi
    sleep 0.4
    echo "--- cnss / dev/wlan ---"
    ls -la /dev/wlan* /sys/devices/platform/soc/b0000000.qcom,cnss-peach/ 2>&1 | head -n 30 || true
    [ -e /sys/devices/platform/soc/b0000000.qcom,cnss-peach/fs_ready ] && echo 1 > /sys/devices/platform/soc/b0000000.qcom,cnss-peach/fs_ready 2>&1 || true
    [ -e /dev/wlan ] && echo -n "ON" > /dev/wlan 2>&1 || true
    sleep 1.0
    echo "--- /sys/bus/pci/devices ---"
    for d in /sys/bus/pci/devices/*; do
      [ -e "$d/vendor" ] && echo "  PCI $(basename "$d"): $(cat "$d/vendor"):$(cat "$d/device")"
    done
    echo "--- /sys/class/net ---"
    ls -la /sys/class/net/ 2>&1 || true
    echo "--- bringing wlan0 UP ---"
    ip link set wlan0 up 2>&1 || true
    sleep 1.2
    ip link show wlan0 p2p0 2>&1 || ip link show 2>&1 || true
    ls -la /sys/class/ieee80211/ 2>&1 || true
    echo "--- running nl80211 real-AP scan probe ---"
    /bin/wifi_probe 2>&1 || true
    echo "--- dp_trace & wlan0 sysfs ---"
    for f in $(find /sys -name "dump_dp_trace" 2>/dev/null); do
      echo "dumping $f"
      echo 1 > "$f" 2>&1 || true
    done
    grep -H . /sys/class/net/wlan0/statistics/* 2>/dev/null | grep -v ":0$" || true
    echo "--- /proc/interrupts (wlan/msi) ---"
    grep -iE "msi|ce|dp|wlan|peach|mhi" /proc/interrupts 2>&1 || true
    ;;
  *)
    echo "[ERR] unknown mode: $MODE"
    ;;
esac

echo "=== HARNESS DMESG TAIL ==="
dmesg | grep -iE "pci|msi|mhi|cnss|wlan|peach|qrtr|qmi|ttyHS|geni|btpower|err|fail|probe" | tail -n 80
echo "=== SILICAVM FAST HARNESS DONE ==="
cat /proc/uptime
sync
reboot -f 2>/dev/null || echo o > /proc/sysrq-trigger 2>/dev/null || exit 0
"""


def main() -> int:
    if not BUSYBOX.exists():
        print(f"Missing static ARM64 busybox at {BUSYBOX}", file=sys.stderr)
        return 1

    print("==> Indexing stock Xperia kernel modules...")
    index = populate_modpool()
    print(f"  indexed {len(index)} .ko modules")

    resolved: dict[str, list[Path]] = {}
    all_needed: dict[str, Path] = {}
    for mode, roots in TARGETS.items():
        mods = resolve_deps(roots, index)
        resolved[mode] = mods
        print(f"  mode={mode}: {len(mods)} modules")
        for m in mods:
            all_needed[m.name] = m

    print("==> Building minimal rootfs...")
    shutil.rmtree(ROOTFS, ignore_errors=True)
    for d in ["bin", "sbin", "etc", "proc", "sys", "dev", "run", "tmp", "lib/modules", "lib/firmware"]:
        (ROOTFS / d).mkdir(parents=True, exist_ok=True)

    # Install busybox + symlinks
    bb_dst = ROOTFS / "bin" / "busybox"
    shutil.copy2(BUSYBOX, bb_dst)
    bb_dst.chmod(0o755)
    for applet in [
        "sh", "ash", "insmod", "rmmod", "lsmod", "ip", "ifconfig", "dmesg",
        "cat", "ls", "mkdir", "mount", "mknod", "mdev", "sleep", "usleep",
        "grep", "sed", "awk", "head", "tail", "find", "chmod", "cp", "ln",
        "sync", "poweroff", "reboot", "basename", "dirname", "tr", "dd", "stty", "xxd",
    ]:
        (ROOTFS / "bin" / applet).symlink_to("busybox")

    # Compile static ARM64 bt_probe and wifi_probe helpers
    bt_src = OUT / "bt_probe.c"
    bt_bin = ROOTFS / "bin" / "bt_probe"
    bt_src.write_text(BT_PROBE_C)
    subprocess.run(
        ["aarch64-linux-gnu-gcc", "-O2", "-static", str(bt_src), "-o", str(bt_bin)],
        check=True,
    )
    bt_bin.chmod(0o755)

    wifi_src = OUT / "wifi_probe.c"
    wifi_bin = ROOTFS / "bin" / "wifi_probe"
    wifi_src.write_text(WIFI_PROBE_C)
    subprocess.run(
        ["aarch64-linux-gnu-gcc", "-O2", "-static", str(wifi_src), "-o", str(wifi_bin)],
        check=True,
    )
    wifi_bin.chmod(0o755)

    # Copy required .ko modules and write ordered load lists
    for name, src in sorted(all_needed.items()):
        shutil.copy2(src, ROOTFS / "lib" / "modules" / name)
    for mode, mods in resolved.items():
        (ROOTFS / "etc" / f"modules.{mode}").write_text(
            "\n".join(m.name for m in mods) + "\n"
        )

    # Extract real stock Xperia WLAN BDF/REGDB/INI firmware files into /lib/firmware
    fw_peach = ROOTFS / "lib" / "firmware" / "peach"
    fw_cld = ROOTFS / "lib" / "firmware" / "wlan" / "qca_cld" / "peach_v2"
    fw_peach.mkdir(parents=True, exist_ok=True)
    fw_cld.mkdir(parents=True, exist_ok=True)
    vendor_img = Path("/tmp/vendor_a.img")
    fw_cache = ROOTFS.parent / "fw_cache"
    if vendor_img.exists():
        for src_path, dst_path in [
            ("etc/wifi/bdwlan.e26", fw_peach / "bdwlan.e26"),
            ("etc/wifi/bdwlan.elf", fw_peach / "bdwlan.elf"),
            ("etc/wifi/regdb.bin", fw_peach / "regdb.bin"),
            ("etc/wifi/peach_v2/WCNSS_qcom_cfg.ini", fw_cld / "WCNSS_qcom_cfg.ini"),
        ]:
            subprocess.run(
                ["debugfs", "-R", f"dump {src_path} {dst_path}", str(vendor_img)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    elif fw_cache.exists():
        for src_name, dst_path in [
            ("bdwlan.e26", fw_peach / "bdwlan.e26"),
            ("bdwlan.elf", fw_peach / "bdwlan.elf"),
            ("regdb.bin", fw_peach / "regdb.bin"),
            ("WCNSS_qcom_cfg.ini", fw_cld / "WCNSS_qcom_cfg.ini"),
        ]:
            src = fw_cache / src_name
            if src.exists():
                shutil.copy2(src, dst_path)
    if (fw_peach / "bdwlan.e26").exists():
        if not (fw_cld / "WCNSS_qcom_cfg.ini").exists() and vendor_img.exists():
            subprocess.run(
                ["debugfs", "-R", f"dump etc/wifi/peach/WCNSS_qcom_cfg.ini {fw_cld / 'WCNSS_qcom_cfg.ini'}", str(vendor_img)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        # Provide M3 PHY ucode stub for fast harness (`cnss2` sends its DMA addr via QMI M3_INFO_REQ)
        m3_path = fw_peach / "phy_ucode20.elf"
        if not m3_path.exists():
            m3_path.write_bytes(b"\x7fELF" + b"\x00" * 4092)
        print(f"  bundled stock peach firmware files: {[p.name for p in fw_peach.glob('*') if p.stat().st_size > 0]}")

    # Write /init
    init_path = ROOTFS / "init"
    init_path.write_text(INIT_SCRIPT)
    init_path.chmod(0o755)

    # Pack newc cpio.gz
    print(f"==> Packing {HARNESS_CPIO_GZ}...")
    file_list = sorted(
        str(p.relative_to(ROOTFS)) for p in ROOTFS.rglob("*")
    )
    p = subprocess.Popen(
        ["cpio", "-o", "-H", "newc", "--quiet"],
        cwd=ROOTFS,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
    )
    cpio_bytes, _ = p.communicate(("\n".join(file_list) + "\n").encode())
    assert p.returncode == 0
    with gzip.open(HARNESS_CPIO_GZ, "wb", compresslevel=6) as gz:
        gz.write(cpio_bytes)

    size_mb = HARNESS_CPIO_GZ.stat().st_size / (1024 * 1024)
    print(f"[OK] Built {HARNESS_CPIO_GZ} ({size_mb:.2f} MiB, {len(all_needed)} .ko modules)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
