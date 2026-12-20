// SPDX-License-Identifier: GPL-2.0-or-later
// Produktiver strongSwan-Worker für eine Sitzung auf einem eigenen XFRM-Interface.
#include <arpa/inet.h>
#include <daemon.h>
#include <encoding/payloads/id_payload.h>
#include <poll.h>
#include <signal.h>
#include <stdatomic.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include "../lab/dns_attr.h"
#include "worker_peer.h"

static _Atomic bool g_stop = false;

static void on_stop_signal(int sig)
{
    (void)sig;
    atomic_store(&g_stop, true);
}

static bool progress(listener_t *listener, ike_sa_t *sa, message_t *msg,
                     bool incoming, bool plain)
{
    if (!plain) return true;
    if (msg->get_exchange_type(msg) == IKE_SA_INIT)
    {
        return write(1, incoming ? "r" : "s", 1) == 1;
    }
    if (msg->get_exchange_type(msg) != IKE_AUTH || msg->get_message_id(msg) != 1) return true;
    if (!incoming) return write(1, "h", 1) == 1;
    id_payload_t *idr = (id_payload_t*)msg->get_payload(msg, PLV2_ID_RESPONDER);
    if (idr)
    {
        identification_t *id = idr->get_identification(idr);
        bool match = id->equals(id, sa->get_other_id(sa));
        id->destroy(id);
        if (!match) return write(1, "i", 1) == 1;
    }
    return write(1, "a", 1) == 1;
}

static bool alert(listener_t *listener, ike_sa_t *sa, alert_t type, va_list args)
{
    switch (type)
    {
        case ALERT_PEER_AUTH_FAILED: return write(1, "p", 1) == 1;
        case ALERT_LOCAL_AUTH_FAILED: return write(1, "l", 1) == 1;
        case ALERT_PROPOSAL_MISMATCH_IKE: return write(1, "k", 1) == 1;
        case ALERT_PROPOSAL_MISMATCH_CHILD: return write(1, "c", 1) == 1;
        case ALERT_PARSE_ERROR_BODY: return write(1, "b", 1) == 1;
        case ALERT_INSTALL_CHILD_SA_FAILED:
        case ALERT_INSTALL_CHILD_POLICY_FAILED: return write(1, "x", 1) == 1;
        case ALERT_PEER_ADDR_FAILED: return write(1, "n", 1) == 1;
        case ALERT_TS_MISMATCH: return write(1, "t", 1) == 1;
        case ALERT_RETRANSMIT_SEND_TIMEOUT: return write(1, "o", 1) == 1;
        case ALERT_IKE_SA_EXPIRED: return write(1, "e", 1) == 1;
        default: return true;
    }
}

static bool receive_worker_profile(char *fields[6], char *buffer, size_t size, uint32_t *if_id)
{
    struct pollfd fd = { .fd = 0, .events = POLLIN };
    if (poll(&fd, 1, 15000) != 1) return false;
    int sock_type = 0;
    socklen_t opt_len = sizeof(sock_type);
    if (getsockopt(0, SOL_SOCKET, SO_TYPE, &sock_type, &opt_len) != 0 ||
        sock_type != SOCK_SEQPACKET) return false;
    ssize_t len = recv(0, buffer, size, MSG_TRUNC);
    if (len <= 0 || (size_t)len >= size)
    {
        memwipe(buffer, size);
        return false;
    }
    char *cursor = buffer;
    char *end = buffer + len;
    for (int i = 0; i < 6; i++)
    {
        fields[i] = cursor;
        char *nul = memchr(cursor, 0, end - cursor);
        if (!nul || nul == cursor || nul - cursor > 1024)
        {
            memwipe(buffer, size);
            return false;
        }
        cursor = nul + 1;
    }
    struct in_addr addr;
    bool ok = cursor == end && inet_pton(AF_INET, fields[0], &addr) == 1 &&
              addr.s_addr != INADDR_ANY && strlen(fields[1]) <= 253 &&
              strlen(fields[2]) <= 253 && parse_if_id(fields[5], if_id);
    if (!ok) memwipe(buffer, size);
    return ok;
}

static bool append_str(char *dst, size_t cap, size_t *pos, const char *src)
{
    size_t n = strlen(src);
    if (*pos + n >= cap) return false;
    memcpy(dst + *pos, src, n);
    *pos += n;
    dst[*pos] = '\0';
    return true;
}

static bool collect_child_line(ike_sa_t *ike, child_sa_t *child,
                               const dns_attr_handler_t *dns, char *line, size_t cap)
{
    char vip_str[INET_ADDRSTRLEN] = {0};
    enumerator_t *vips = ike->create_virtual_ip_enumerator(ike, TRUE);
    host_t *vip;
    bool got_vip = false;
    while (vips->enumerate(vips, &vip))
    {
        if (vip->get_family(vip) != AF_INET || vip->is_anyaddr(vip)) continue;
        chunk_t raw = vip->get_address(vip);
        if (raw.len == 4 && inet_ntop(AF_INET, raw.ptr, vip_str, sizeof(vip_str)))
        {
            got_vip = true;
            break;
        }
    }
    vips->destroy(vips);
    if (!got_vip) return false;

    size_t pos = 0;
    line[0] = '\0';
    if (!append_str(line, cap, &pos, "C") || !append_str(line, cap, &pos, vip_str) ||
        !append_str(line, cap, &pos, ";")) return false;

    enumerator_t *rts = child->create_ts_enumerator(child, FALSE);
    traffic_selector_t *ts;
    int ts_count = 0;
    while (rts->enumerate(rts, &ts) && ts_count < 16)
    {
        char cidr[32];
        if (!format_ts_cidr(ts, cidr, sizeof(cidr))) continue;
        if (ts_count > 0 && !append_str(line, cap, &pos, ",")) break;
        if (!append_str(line, cap, &pos, cidr)) break;
        ts_count++;
    }
    rts->destroy(rts);
    if (ts_count == 0 || !append_str(line, cap, &pos, ";")) return false;

    int dns_count = 0;
    for (int i = 0; i < 2; i++)
    {
        uint32_t addr = atomic_load(&dns->dns[i]);
        if (addr == 0) continue;
        char ip[INET_ADDRSTRLEN] = {0};
        if (!inet_ntop(AF_INET, &addr, ip, sizeof(ip))) continue;
        if (dns_count > 0 && !append_str(line, cap, &pos, ",")) return false;
        if (!append_str(line, cap, &pos, ip)) return false;
        dns_count++;
    }
    return append_str(line, cap, &pos, "\n");
}

static bool query_installed(controller_t *ctl, uint32_t *id,
                            const dns_attr_handler_t *dns, char *line, size_t cap)
{
    enumerator_t *ikes = ctl->create_ike_sa_enumerator(ctl, true);
    ike_sa_t *ike;
    bool ok = false;
    while (ikes->enumerate(ikes, &ike))
    {
        if (ike->get_state(ike) != IKE_ESTABLISHED) continue;
        enumerator_t *children = ike->create_child_sa_enumerator(ike);
        child_sa_t *child;
        while (children->enumerate(children, &child))
        {
            if (child->get_state(child) != CHILD_INSTALLED) continue;
            *id = ike->get_unique_id(ike);
            ok = !line || collect_child_line(ike, child, dns, line, cap);
            break;
        }
        children->destroy(children);
        if (ok) break;
    }
    ikes->destroy(ikes);
    return ok;
}

static bool write_all(int fd, const char *buf, size_t len)
{
    size_t sent = 0;
    while (sent < len)
    {
        ssize_t n = write(fd, buf + sent, len - sent);
        if (n <= 0) return false;
        sent += (size_t)n;
    }
    return true;
}

static int run_session(peer_cfg_t *peer, child_cfg_t *child, const dns_attr_handler_t *dns)
{
    controller_t *ctl = charon->controller;
    uint32_t id = 0;
    char line[512];
    charon->start(charon);
    if (ctl->initiate(ctl, peer, child, controller_cb_empty, NULL,
                      LEVEL_SILENT, 150000, false) != SUCCESS ||
        !query_installed(ctl, &id, dns, line, sizeof(line)))
    {
        return 1;
    }
    if (!write_all(1, line, strlen(line))) return 1;
    struct pollfd fd = { .fd = 0, .events = POLLIN };
    int child_grace = 0;
    while (!atomic_load(&g_stop))
    {
        int ready = poll(&fd, 1, 1000);
        if (ready != 0) break;
        bool has_ike = false;
        if (query_worker_alive(ctl, &id, &has_ike))
        {
            child_grace = 0;
            continue;
        }
        if (!has_ike || ++child_grace > 5) return 1;
    }
    if (ctl->terminate_ike(ctl, id, false, controller_cb_empty, NULL,
                           LEVEL_SILENT, 3000) != SUCCESS) return 1;
    return write(1, "D", 1) == 1 ? 0 : 1;
}

int main(void)
{
    char *fields[6], buffer[4096] = {0};
    uint32_t if_id = 0;
    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_stop_signal);
    signal(SIGINT, on_stop_signal);
    if (prctl(PR_SET_DUMPABLE, 0) != 0 || write(1, "R", 1) != 1 ||
        !receive_worker_profile(fields, buffer, sizeof(buffer), &if_id)) return 1;
    // Namespace "sms-test" aktiviert den isolierten EAP-GTC-Patch gezielt nur für diesen Prozess.
    if (!library_init("", "sms-test") || !libcharon_init())
    {
        memwipe(buffer, sizeof(buffer));
        return 1;
    }
    // Keine Routen/VIPs oder feste Ports 500/4500 auf dem Host belegen; Helper verwaltet XFRM.
    lib->settings->set_default_str(lib->settings, "sms-test.port", "0");
    lib->settings->set_default_str(lib->settings, "sms-test.port_nat_t", "0");
    lib->settings->set_bool(lib->settings, "sms-test.install_routes", FALSE);
    lib->settings->set_bool(lib->settings, "sms-test.install_virtual_ip", FALSE);
    if (!charon->initialize(charon,
        "aes des sha2 sha1 md4 random nonce openssl hmac kdf kernel-netlink "
        "socket-default eap-identity eap-mschapv2 eap-gtc"))
    {
        memwipe(buffer, sizeof(buffer));
        return 1;
    }
    mem_cred_t *creds = mem_cred_create();
    lib->credmgr->add_set(lib->credmgr, &creds->set);
    dns_attr_handler_t dns_handler;
    dns_attr_handler_init(&dns_handler);
    charon->attributes->add_handler(charon->attributes, &dns_handler.handler);
    child_cfg_t *child;
    peer_cfg_t *peer = make_worker_peer(fields, if_id, creds, &child);
    memwipe(buffer, sizeof(buffer));
    if (!peer || write(1, "I", 1) != 1) return 1;
    listener_t events = { .message = progress, .alert = alert };
    charon->bus->add_listener(charon->bus, &events);
    int status = run_session(peer, child, &dns_handler);
    charon->bus->remove_listener(charon->bus, &events);
    charon->attributes->remove_handler(charon->attributes, &dns_handler.handler);
    libcharon_deinit();
    lib->credmgr->remove_set(lib->credmgr, &creds->set);
    creds->destroy(creds);
    library_deinit();
    return status;
}
