// SPDX-License-Identifier: GPL-2.0-or-later
// Verkehrsselektor-Prüfung, IP_XFRM_POLICY-Bindung und isolierter DNS-Tunneltest.
#ifndef LAB_TUNNEL_CHECK_H
#define LAB_TUNNEL_CHECK_H

#include <linux/xfrm.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <selectors/traffic_selector.h>
#include "dns_attr.h"

#ifndef IP_XFRM_POLICY
#define IP_XFRM_POLICY 17
#endif

typedef struct {
    uint32_t reqid;
    uint32_t local_outer_be;
    uint32_t remote_outer_be;
    uint16_t local_port_from;
    uint16_t local_port_to;
} xfrm_tunnel_cfg_t;

typedef struct {
    uint32_t id;
    struct in_addr vip;
    xfrm_tunnel_cfg_t xfrm;
    bool has_vip;
    bool has_xfrm;
    bool full_tunnel;
    bool target_in_ts;
} tunnel_info_t;

static bool ts_is_full_ipv4(traffic_selector_t *ts)
{
    static const uint8_t lo[4] = {0, 0, 0, 0};
    static const uint8_t hi[4] = {255, 255, 255, 255};
    if (ts->get_type(ts) != TS_IPV4_ADDR_RANGE) return false;
    chunk_t from = ts->get_from_address(ts);
    chunk_t to = ts->get_to_address(ts);
    return from.len == 4 && to.len == 4 &&
           memcmp(from.ptr, lo, 4) == 0 && memcmp(to.ptr, hi, 4) == 0;
}

static bool ts_allows_dns_udp(traffic_selector_t *ts, host_t *target)
{
    uint8_t proto = ts->get_protocol(ts);
    return ts->includes(ts, target) &&
           (proto == 0 || proto == IPPROTO_UDP) &&
           ts->get_from_port(ts) <= 53 && ts->get_to_port(ts) >= 53;
}

static bool set_socket_xfrm_dir(int sock, uint8_t dir, uint32_t saddr,
                                uint32_t daddr, uint32_t reqid)
{
    struct {
        struct xfrm_userpolicy_info pol;
        struct xfrm_user_tmpl tmpl;
    } req;
    memset(&req, 0, sizeof(req));
    req.pol.action = XFRM_POLICY_ALLOW;
    req.pol.dir = dir;
    req.pol.sel.family = AF_INET;
    req.tmpl.id.proto = IPPROTO_ESP;
    req.tmpl.id.daddr.a4 = daddr;
    req.tmpl.family = AF_INET;
    req.tmpl.saddr.a4 = saddr;
    req.tmpl.reqid = reqid;
    req.tmpl.mode = XFRM_MODE_TUNNEL;
    req.tmpl.aalgos = req.tmpl.ealgos = req.tmpl.calgos = ~0u;
    req.tmpl.optional = 0;
    return setsockopt(sock, SOL_IP, IP_XFRM_POLICY, &req, sizeof(req)) == 0;
}

static bool apply_socket_ipsec_policy(int sock, const xfrm_tunnel_cfg_t *cfg)
{
    // Kernel erzwingt ESP-Tunnel für diese CHILD_SA in beide Richtungen; sonst kein Versand.
    return cfg && cfg->reqid != 0 &&
           set_socket_xfrm_dir(sock, XFRM_POLICY_OUT,
                               cfg->local_outer_be, cfg->remote_outer_be, cfg->reqid) &&
           set_socket_xfrm_dir(sock, XFRM_POLICY_IN,
                               cfg->remote_outer_be, cfg->local_outer_be, cfg->reqid);
}

static size_t build_dns_root_query(uint8_t out[17], uint16_t txid)
{
    memset(out, 0, 17);
    out[0] = (uint8_t)(txid >> 8);
    out[1] = (uint8_t)(txid & 0xFFu);
    out[2] = 0x01;
    out[5] = 0x01;
    out[12] = 0x00;
    out[14] = 0x02;
    out[16] = 0x01;
    return 17;
}

static bool skip_dns_name(const uint8_t *buf, size_t len, size_t *pos)
{
    size_t i = *pos;
    size_t limit = len;
    bool jumped = false;
    for (size_t steps = 0; steps < 128 && i < limit; steps++)
    {
        uint8_t tag = buf[i];
        if (tag == 0)
        {
            if (!jumped) *pos = i + 1;
            return true;
        }
        if ((tag & 0xC0u) == 0xC0u)
        {
            if (limit - i < 2) return false;
            size_t ptr = (size_t)(((tag & 0x3Fu) << 8) | buf[i + 1]);
            // Im Frageabschnitt (12..16) ist nur Offset 12 (QNAME) ein gueltiges Namensziel.
            if (ptr < 12 || (ptr > 12 && ptr < 17) || ptr >= i) return false;
            if (!jumped)
            {
                *pos = i + 2;
                jumped = true;
            }
            limit = i;
            i = ptr;
            continue;
        }
        if ((tag & 0xC0u) != 0 || limit - i < (size_t)tag + 1) return false;
        i += (size_t)tag + 1;
    }
    return false;
}

static bool skip_dns_rrs(const uint8_t *buf, size_t len, size_t pos, uint32_t count)
{
    for (uint32_t r = 0; r < count; r++)
    {
        if (!skip_dns_name(buf, len, &pos) || len - pos < 10) return false;
        uint16_t rdlen = (uint16_t)(((uint16_t)buf[pos + 8] << 8) | buf[pos + 9]);
        pos += 10;
        if (rdlen > len - pos) return false;
        pos += rdlen;
    }
    return pos == len;
}

static bool is_valid_dns_response(const uint8_t *buf, size_t len, uint16_t txid)
{
    static const uint8_t question[5] = {0x00, 0x00, 0x02, 0x00, 0x01};
    if (!buf || len < 17) return false;
    uint16_t got = (uint16_t)(((uint16_t)buf[0] << 8) | buf[1]);
    if (got != txid || (buf[2] & 0x80u) == 0 || (buf[2] & 0x78u) != 0 ||
        buf[4] != 0x00 || buf[5] != 0x01 || memcmp(buf + 12, question, 5) != 0)
    {
        return false;
    }
    uint32_t rrs = (uint32_t)(((uint16_t)buf[6] << 8) | buf[7]) +
                   (uint32_t)(((uint16_t)buf[8] << 8) | buf[9]) +
                   (uint32_t)(((uint16_t)buf[10] << 8) | buf[11]);
    return skip_dns_rrs(buf, len, 17, rrs);
}

static int64_t monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wait_dns_reply(int sock, int cancel_fd, uint16_t txid, int timeout_ms)
{
    struct pollfd fds[2] = {
        { .fd = sock, .events = POLLIN },
        { .fd = cancel_fd, .events = POLLIN },
    };
    nfds_t count = cancel_fd >= 0 ? 2 : 1;
    int64_t deadline = monotonic_ms() + timeout_ms;
    for (int seen = 0; seen < 4; seen++)
    {
        int64_t left = deadline - monotonic_ms();
        if (left <= 0) return 0;
        int ready = poll(fds, count, (int)left);
        if (ready <= 0) return 0;
        if (count == 2 && (fds[1].revents & (POLLIN | POLLHUP | POLLERR))) return -1;
        if (!(fds[0].revents & POLLIN)) return 0;
        uint8_t reply[1280];
        ssize_t n = recv(sock, reply, sizeof(reply), MSG_DONTWAIT | MSG_TRUNC);
        bool valid = n >= 17 && (size_t)n <= sizeof(reply) &&
                     is_valid_dns_response(reply, (size_t)n, txid);
        memwipe(reply, sizeof(reply));
        if (valid) return 1;
    }
    return 0;
}

static bool bind_and_secure_socket(int sock, struct in_addr src_ip, struct in_addr dst_ip,
                                   uint16_t port, const xfrm_tunnel_cfg_t *xfrm)
{
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_addr = src_ip };
    struct sockaddr_in remote = {
        .sin_family = AF_INET, .sin_port = htons(port), .sin_addr = dst_ip,
    };
    if (xfrm && !apply_socket_ipsec_policy(sock, xfrm)) return false;
    if (bind(sock, (struct sockaddr*)&local, sizeof(local)) != 0) return false;
    if (xfrm)
    {
        socklen_t len = sizeof(local);
        if (getsockname(sock, (struct sockaddr*)&local, &len) != 0) return false;
        uint16_t assigned = ntohs(local.sin_port);
        if (assigned < xfrm->local_port_from || assigned > xfrm->local_port_to) return false;
    }
    return connect(sock, (struct sockaddr*)&remote, sizeof(remote)) == 0;
}

static int probe_dns_over_tunnel(struct in_addr src_ip, struct in_addr dst_ip,
                                 uint16_t port, int cancel_fd, int attempts,
                                 int timeout_ms, const xfrm_tunnel_cfg_t *xfrm)
{
    uint16_t txid = 0;
    if (getrandom(&txid, sizeof(txid), 0) != sizeof(txid)) return 0;
    if (cancel_fd >= 0)
    {
        struct pollfd cancel = { .fd = cancel_fd, .events = POLLIN };
        if (poll(&cancel, 1, 0) != 0) return -1;
    }
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) return 0;
    int result = 0;
    if (bind_and_secure_socket(sock, src_ip, dst_ip, port, xfrm))
    {
        uint8_t req[17];
        size_t len = build_dns_root_query(req, txid);
        for (int i = 0; i < attempts && result == 0; i++)
        {
            if (send(sock, req, len, 0) != (ssize_t)len) break;
            result = wait_dns_reply(sock, cancel_fd, txid, timeout_ms);
        }
    }
    close(sock);
    return result;
}

#endif
