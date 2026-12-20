// SPDX-License-Identifier: GPL-2.0-or-later
// Eigener strongSwan-Prozess für genau einen Verbindungsversuch.
#include <daemon.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/prctl.h>
#include <unistd.h>
#include <credentials/sets/mem_cred.h>
#include <encoding/payloads/id_payload.h>
#include "tunnel_check.h"

// Ausschließlich feste Statuszeichen. Keine Paketdaten oder Debugtexte weiterreichen.
static bool progress(listener_t *listener, ike_sa_t *sa, message_t *msg,
                     bool incoming, bool plain)
{
    if (!plain) return true;
    if (msg->get_exchange_type(msg) == IKE_SA_INIT)
    {
        return write(1, incoming ? "r" : "s", 1) == 1;
    }
    if (msg->get_exchange_type(msg) != IKE_AUTH) return true;
    if (msg->get_message_id(msg) == 1)
    {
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
    return true;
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
        default: return true;
    }
}

static bool isolate(void)
{
    unsigned inside, outside, count;
    FILE *map = fopen("/proc/self/uid_map", "r");
    if (!map) return false;
    bool mapped = fscanf(map, "%u %u %u", &inside, &outside, &count) == 3 &&
                  inside == 0 && outside != 0 && count == 1;
    fclose(map);
    // Ohne eigenen Netzwerkraum darf der Kernel-Treiber nie starten.
    return mapped && unshare(CLONE_NEWNET) == 0 &&
           prctl(PR_SET_DUMPABLE, 0) == 0 && write(1, "R", 1) == 1;
}

static bool receive_profile(char *fields[6], char *buffer, size_t size,
                            struct in_addr *dns_override, bool *has_dns)
{
    struct pollfd fd = { .fd = 0, .events = POLLIN };
    if (poll(&fd, 1, 15000) != 1) return false;
    int sock_type = 0;
    socklen_t opt_len = sizeof(sock_type);
    if (getsockopt(0, SOL_SOCKET, SO_TYPE, &sock_type, &opt_len) != 0 ||
        sock_type != SOCK_SEQPACKET) return false;
    // Erst nach dem Aufbau der Netzwerkschnittstelle sendet die UI das Profil.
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
        if (!nul || (i < 5 && nul == cursor) || nul - cursor > 1024)
        {
            memwipe(buffer, size);
            return false;
        }
        cursor = nul + 1;
    }
    struct in_addr addr;
    *has_dns = fields[5][0] != '\0';
    bool ok = cursor == end && inet_pton(AF_INET, fields[0], &addr) == 1 &&
              addr.s_addr != INADDR_ANY && strlen(fields[1]) <= 253 &&
              strlen(fields[2]) <= 253 &&
              (!*has_dns || is_valid_ipv4_target(fields[5], dns_override));
    if (!ok) memwipe(buffer, size);
    return ok;
}

#include "peer.h"

static bool child_matches_local_vip(child_sa_t *child, host_t *vip,
                                    uint16_t *port_from, uint16_t *port_to)
{
    enumerator_t *local_ts = child->create_ts_enumerator(child, TRUE);
    traffic_selector_t *ts;
    bool covered = false;
    while (local_ts->enumerate(local_ts, &ts))
    {
        uint8_t proto = ts->get_protocol(ts);
        if (ts->includes(ts, vip) && (proto == 0 || proto == IPPROTO_UDP))
        {
            *port_from = ts->get_from_port(ts);
            *port_to = ts->get_to_port(ts);
            covered = true;
            break;
        }
    }
    local_ts->destroy(local_ts);
    return covered;
}

static bool read_ipv4_host(host_t *host, uint32_t *out_be)
{
    if (!host || host->get_family(host) != AF_INET || host->is_anyaddr(host)) return false;
    chunk_t raw = host->get_address(host);
    if (raw.len != 4) return false;
    memcpy(out_be, raw.ptr, 4);
    return true;
}

static void inspect_child_sa(ike_sa_t *ike, child_sa_t *child, tunnel_info_t *info,
                             struct in_addr target_dns, bool has_target)
{
    enumerator_t *vips = ike->create_virtual_ip_enumerator(ike, TRUE);
    host_t *vip;
    while (vips->enumerate(vips, &vip))
    {
        uint32_t vip_be = 0;
        if (!read_ipv4_host(vip, &vip_be)) continue;
        if (!child_matches_local_vip(child, vip, &info->xfrm.local_port_from,
                                     &info->xfrm.local_port_to)) continue;
        info->vip.s_addr = vip_be;
        info->has_vip = true;
        break;
    }
    vips->destroy(vips);

    info->xfrm.reqid = child->get_reqid(child);
    info->has_xfrm = child->get_mode(child) == MODE_TUNNEL && info->xfrm.reqid != 0 &&
                     read_ipv4_host(ike->get_my_host(ike), &info->xfrm.local_outer_be) &&
                     read_ipv4_host(ike->get_other_host(ike), &info->xfrm.remote_outer_be);

    host_t *target = has_target
        ? host_create_from_chunk(AF_INET, chunk_create((u_char*)&target_dns.s_addr, 4), 0)
        : NULL;
    enumerator_t *remote_ts = child->create_ts_enumerator(child, FALSE);
    traffic_selector_t *ts;
    while (remote_ts->enumerate(remote_ts, &ts))
    {
        if (ts_is_full_ipv4(ts)) info->full_tunnel = true;
        if (target && ts_allows_dns_udp(ts, target)) info->target_in_ts = true;
    }
    remote_ts->destroy(remote_ts);
    DESTROY_IF(target);
}

static bool installed_info(controller_t *controller, tunnel_info_t *info,
                           struct in_addr target_dns, bool has_target)
{
    memset(info, 0, sizeof(*info));
    enumerator_t *ikes = controller->create_ike_sa_enumerator(controller, true);
    ike_sa_t *ike;
    bool ok = false;
    if (ikes->enumerate(ikes, &ike) && ike->get_state(ike) == IKE_ESTABLISHED)
    {
        info->id = ike->get_unique_id(ike);
        enumerator_t *children = ike->create_child_sa_enumerator(ike);
        child_sa_t *child;
        if (children->enumerate(children, &child) &&
            child->get_state(child) == CHILD_INSTALLED)
        {
            ok = true;
            inspect_child_sa(ike, child, info, target_dns, has_target);
        }
        children->destroy(children);
    }
    ikes->destroy(ikes);
    return ok;
}

static bool installed(controller_t *controller, uint32_t *id)
{
    tunnel_info_t info;
    struct in_addr unused = {0};
    if (!installed_info(controller, &info, unused, false)) return false;
    *id = info.id;
    return true;
}

static int run_tunnel_checks(const tunnel_info_t *info, const dns_attr_handler_t *dns_handler,
                             bool has_override, struct in_addr override_dns,
                             bool has_target, struct in_addr target_dns)
{
    char scope = info->full_tunnel ? 'W' : 'S';
    uint32_t gw_dns = dns_attr_primary(dns_handler);
    char gw_flag = (has_override && dns_attr_matches(dns_handler, override_dns.s_addr)) ? 'E'
                 : (gw_dns != 0 ? 'N' : 'u');
    if (write(1, &scope, 1) != 1 || write(1, &gw_flag, 1) != 1) return -2;
    if (!has_target) return write(1, "q", 1) == 1 ? 0 : -2;
    if (!info->has_vip || !info->has_xfrm || !info->target_in_ts)
    {
        return write(1, "o", 1) == 1 ? 0 : -2;
    }
    int rc = probe_dns_over_tunnel(info->vip, target_dns, 53, STDIN_FILENO,
                                   3, 1500, &info->xfrm);
    if (rc < 0) return -1;
    char outcome = rc > 0 ? 'T' : 'f';
    return write(1, &outcome, 1) == 1 ? 0 : -2;
}

static int connect_once(peer_cfg_t *peer, child_cfg_t *child,
                        const dns_attr_handler_t *dns_handler,
                        bool has_override, struct in_addr override_dns)
{
    controller_t *ctl = charon->controller;
    tunnel_info_t info;
    charon->start(charon);
    if (ctl->initiate(ctl, peer, child, controller_cb_empty, NULL,
                      LEVEL_SILENT, 150000, false) != SUCCESS)
    {
        return 1;
    }
    uint32_t gw_dns = dns_attr_primary(dns_handler);
    struct in_addr target_dns = has_override ? override_dns : (struct in_addr){ .s_addr = gw_dns };
    bool has_target = has_override || gw_dns != 0;
    if (!installed_info(ctl, &info, target_dns, has_target)) return 1;
    if (write(1, "C", 1) != 1) return 1;
    int check_rc = run_tunnel_checks(&info, dns_handler, has_override, override_dns,
                                     has_target, target_dns);
    if (check_rc == -2) return 1;
    uint32_t id = info.id;
    struct pollfd fd = { .fd = 0, .events = POLLIN };
    for (int i = 0; check_rc >= 0 && i < 55 && poll(&fd, 1, 1000) == 0; i++)
    {
        if (!installed(ctl, &id)) return 1;
    }
    if (ctl->terminate_ike(ctl, id, false, controller_cb_empty, NULL,
                           LEVEL_SILENT, 3000) != SUCCESS) return 1;
    return write(1, "D", 1) == 1 ? 0 : 1;
}

int main(void)
{
    char *fields[6], buffer[4096] = {0};
    struct in_addr dns_override = {0};
    bool has_dns_override = false;
    signal(SIGPIPE, SIG_IGN);
    if (!isolate() || !receive_profile(fields, buffer, sizeof(buffer),
                                       &dns_override, &has_dns_override)) return 1;
    if (!library_init("", "sms-test") || !libcharon_init() || !charon->initialize(charon,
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
    peer_cfg_t *peer = make_peer(fields, creds, &child);
    memwipe(buffer, sizeof(buffer));
    if (!peer || write(1, "I", 1) != 1) return 1;
    listener_t events = { .message = progress, .alert = alert };
    charon->bus->add_listener(charon->bus, &events);
    int status = connect_once(peer, child, &dns_handler, has_dns_override, dns_override);
    charon->bus->remove_listener(charon->bus, &events);
    charon->attributes->remove_handler(charon->attributes, &dns_handler.handler);
    libcharon_deinit();
    lib->credmgr->remove_set(lib->credmgr, &creds->set);
    creds->destroy(creds);
    library_deinit();
    return status;
}
