// bsrelay: lets Benstore (Snowstore) install apps WITHOUT a VPN app on the iPhone.
//
// Benstore talks to the iPhone's own pairing service at 10.7.0.1. LocalDevVPN works by catching packets to 10.7.0.1 on the
// phone and sending them straight back with source and destination swapped. bsrelay does the same thing one hop away, on a
// Mac or Linux computer on the same Wi-Fi: the router (or this computer) sends 10.7.0.1 here, bsrelay swaps the addresses and
// the packet goes back to the iPhone over Wi-Fi. Same approach as xddxdd/sidestore-vpn (Linux) and SideStore's StosVPN.
//
// Swapping the two IPv4 addresses changes neither the IP header checksum nor the TCP/UDP checksum (both are ones'-complement
// sums, which don't depend on order), so packets are sent back untouched otherwise.
//
// Build:  cc -O2 -o bsrelay bsrelay.c         (macOS or Linux)
// Run:    sudo ./bsrelay [address]             (default 10.7.0.1; must match Benstore → Settings → Connection → Relay Address)
// See README.md next to this file for the router route / no-router (proxy ARP) setup.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#ifdef __APPLE__
#include <sys/kern_control.h>
#include <sys/sys_domain.h>
#include <net/if_utun.h>
#else
#include <fcntl.h>
#include <linux/if_tun.h>
#endif

static char g_ifname[IFNAMSIZ];
static char g_addr[64] = "10.7.0.1";

static int sh(const char *fmt, const char *a, const char *b) {
  char cmd[512]; snprintf(cmd, sizeof cmd, fmt, a, b);
  fprintf(stderr, "bsrelay: %s\n", cmd);
  return system(cmd);
}

#ifdef __APPLE__
#define HDR 4   // utun prepends the address family (network byte order)
static int open_tun(void) {
  int fd = socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL); if (fd < 0) { perror("socket(PF_SYSTEM)"); return -1; }
  struct ctl_info ci = {0}; strncpy(ci.ctl_name, UTUN_CONTROL_NAME, sizeof ci.ctl_name - 1);
  if (ioctl(fd, CTLIOCGINFO, &ci) < 0) { perror("CTLIOCGINFO"); close(fd); return -1; }
  struct sockaddr_ctl sc = {0}; sc.sc_len = sizeof sc; sc.sc_family = AF_SYSTEM; sc.ss_sysaddr = AF_SYS_CONTROL; sc.sc_id = ci.ctl_id; sc.sc_unit = 0;   // 0 = next free utunN
  if (connect(fd, (struct sockaddr *)&sc, sizeof sc) < 0) { perror("connect(utun) (run with sudo)"); close(fd); return -1; }
  socklen_t l = sizeof g_ifname; if (getsockopt(fd, SYSPROTO_CONTROL, UTUN_OPT_IFNAME, g_ifname, &l) < 0) { perror("UTUN_OPT_IFNAME"); close(fd); return -1; }
  return fd;
}
static void setup_routes(void) {
  // a point-to-point utun needs a local and a peer address; use link-local ones that clash with nothing
  sh("ifconfig %s 169.254.71.1 169.254.71.2 up%s", g_ifname, "");
  sh("route -n add -host %s -interface %s", g_addr, g_ifname);
  sh("sysctl -w net.inet.ip.forwarding=1%s%s", "", "");
}
static void teardown(void) { sh("route -n delete -host %s%s", g_addr, ""); }
#else
#define HDR 0
static int open_tun(void) {
  int fd = open("/dev/net/tun", O_RDWR); if (fd < 0) { perror("open /dev/net/tun (run with sudo)"); return -1; }
  struct ifreq ifr; memset(&ifr, 0, sizeof ifr); ifr.ifr_flags = IFF_TUN | IFF_NO_PI; strncpy(ifr.ifr_name, "bsrelay%d", IFNAMSIZ - 1);
  if (ioctl(fd, TUNSETIFF, &ifr) < 0) { perror("TUNSETIFF"); close(fd); return -1; }
  snprintf(g_ifname, sizeof g_ifname, "%s", ifr.ifr_name);
  return fd;
}
static void setup_routes(void) {
  sh("ip link set %s up%s", g_ifname, "");
  sh("ip route replace %s/32 dev %s", g_addr, g_ifname);
  sh("sysctl -w net.ipv4.ip_forward=1%s%s", "", "");
  // the swapped packets come back in on the tun with a source of 10.7.0.1: don't let reverse-path filtering drop them
  sh("sysctl -w net.ipv4.conf.%s.rp_filter=0%s", g_ifname, "");
  sh("sysctl -w net.ipv4.conf.all.rp_filter=0%s%s", "", "");
}
static void teardown(void) { sh("ip route del %s/32%s", g_addr, ""); }
#endif

static volatile sig_atomic_t g_stop;
static void on_sig(int s) { (void)s; g_stop = 1; }

// Swap source and destination of an IPv4 packet in place. Returns 0 if it should be sent back.
int bsrelay_reflect(uint8_t *ip, size_t n, uint32_t target) {
  if (n < 20 || (ip[0] >> 4) != 4) return -1;                  // IPv4 only (Benstore uses 10.7.0.1)
  size_t ihl = (size_t)(ip[0] & 15) * 4; if (ihl < 20 || ihl > n) return -1;
  uint32_t src, dst; memcpy(&src, ip + 12, 4); memcpy(&dst, ip + 16, 4);
  if (dst != target) return -1;                                 // only packets for the relay address
  memcpy(ip + 12, &dst, 4); memcpy(ip + 16, &src, 4);
  return 0;
}

#ifndef BSRELAY_NO_MAIN
int main(int argc, char **argv) {
  if (argc > 1) snprintf(g_addr, sizeof g_addr, "%s", argv[1]);
  uint32_t target; if (inet_pton(AF_INET, g_addr, &target) != 1) { fprintf(stderr, "bsrelay: bad address %s\n", g_addr); return 2; }
  int fd = open_tun(); if (fd < 0) return 1;
  setup_routes();
  signal(SIGINT, on_sig); signal(SIGTERM, on_sig);
  fprintf(stderr, "bsrelay: reflecting %s on %s. Point your router's route for %s/32 at this computer (see README). Ctrl-C to stop.\n", g_addr, g_ifname, g_addr);
  uint8_t buf[65536 + HDR]; unsigned long count = 0;
  while (!g_stop) {
    ssize_t n = read(fd, buf, sizeof buf);
    if (n < 0) { if (errno == EINTR) continue; perror("read"); break; }
    if ((size_t)n <= HDR || bsrelay_reflect(buf + HDR, (size_t)n - HDR, target)) continue;
    if (write(fd, buf, (size_t)n) < 0 && errno != EINTR) perror("write");
    if (++count == 1 || count % 1000 == 0) fprintf(stderr, "bsrelay: %lu packets reflected\n", count);
  }
  teardown(); close(fd);
  return 0;
}
#endif
