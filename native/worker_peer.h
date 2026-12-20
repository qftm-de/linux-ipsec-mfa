// SPDX-License-Identifier: GPL-2.0-or-later
// Verbindungsprofil und Zusammenfassung für den produktiven XFRM-VPN-Worker.
#ifndef NATIVE_WORKER_PEER_H
#define NATIVE_WORKER_PEER_H

#include <arpa/inet.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <credentials/sets/mem_cred.h>
#include <daemon.h>
#include <selectors/traffic_selector.h>

static bool parse_if_id(const char *text, uint32_t *out)
{
    if (!text || !text[0] || strlen(text) > 8) return false;
    for (const char *p = text; *p; p++)
    {
        bool hex = (*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') ||
                   (*p >= 'A' && *p <= 'F');
        if (!hex) return false;
    }
    errno = 0;
    char *end = NULL;
    unsigned long val = strtoul(text, &end, 16);
    if (errno != 0 || !end || *end != '\0' || val == 0 || val > UINT32_MAX) return false;
    *out = (uint32_t)val;
    return true;
}

static void add_worker_auth(peer_cfg_t *peer, mem_cred_t *creds, bool local,
                            const char *name, const char *secret)
{
    identification_t *id = identification_create_from_string((char*)name);
    auth_cfg_t *auth = auth_cfg_create();
    auth->add(auth, AUTH_RULE_AUTH_CLASS, local ? AUTH_CLASS_EAP : AUTH_CLASS_PSK);
    auth->add(auth, AUTH_RULE_IDENTITY, id);
    if (local)
    {
        auth->add(auth, AUTH_RULE_EAP_IDENTITY, id->clone(id));
    }
    peer->add_auth_cfg(peer, auth, local);
    creds->add_shared(creds, shared_key_create(local ? SHARED_EAP : SHARED_IKE,
                      chunk_clone(chunk_from_str((char*)secret))), id->clone(id), NULL);
}

static inline bool worker_ike_state_alive(ike_sa_state_t state)
{
    return state == IKE_ESTABLISHED || state == IKE_REKEYING || state == IKE_REKEYED;
}

static inline bool worker_child_state_alive(child_sa_state_t state)
{
    return state == CHILD_INSTALLED || state == CHILD_REKEYING || state == CHILD_REKEYED ||
           state == CHILD_INSTALLING || state == CHILD_UPDATING;
}

static bool add_worker_esp_proposals(child_cfg_t *child)
{
    static const char *const specs[] = {
        "aes256-sha256-ecp384",
        "aes256-sha256-ecp256",
        "aes256-sha256-modp2048",
        "aes256-sha256",
    };
    for (size_t i = 0; i < sizeof(specs) / sizeof(specs[0]); i++)
    {
        proposal_t *prop = proposal_create_from_string(PROTO_ESP, specs[i]);
        if (!prop) return false;
        child->add_proposal(child, prop);
    }
    return true;
}

static peer_cfg_t *make_worker_peer(char *profile[6], uint32_t if_id,
                                    mem_cred_t *creds, child_cfg_t **child)
{
    if (if_id == 0) return NULL;
    ike_cfg_create_t ike = {
        .version = IKEV2, .local = "0.0.0.0", .remote = profile[0],
        .local_port = 0, .remote_port = IKEV2_UDP_PORT,
        .fragmentation = FRAGMENTATION_YES,
    };
    peer_cfg_create_t options = {
        .keyingtries = 1, .unique = UNIQUE_REPLACE, .no_mobike = TRUE,
        .dpd = 30, .rekey_time = 28800, .jitter_time = 600, .over_time = 600,
        .if_id_in = if_id, .if_id_out = if_id,
    };
    child_cfg_create_t tunnel = {
        .mode = MODE_TUNNEL, .if_id_in = if_id, .if_id_out = if_id,
        .lifetime = { .time = { .rekey = 3300, .life = 3600, .jitter = 180 } },
        .dpd_action = ACTION_NONE, .close_action = ACTION_NONE,
    };
    proposal_t *phase1 = proposal_create_from_string(PROTO_IKE, "aes256-sha256-ecp384");
    if (!phase1) return NULL;
    ike_cfg_t *cfg = ike_cfg_create(&ike);
    cfg->add_proposal(cfg, phase1);
    peer_cfg_t *peer = peer_cfg_create("sms-test", cfg, &options);
    // Zielprofil: Gateway-Identität ist die konkret ausgewählte IPv4-Adresse.
    add_worker_auth(peer, creds, false, profile[0], profile[3]);
    add_worker_auth(peer, creds, true, profile[2], profile[4]);
    peer->add_virtual_ip(peer, host_create_from_string("0.0.0.0", 0));
    *child = child_cfg_create("sms-test", &tunnel);
    if (!add_worker_esp_proposals(*child))
    {
        (*child)->destroy(*child);
        *child = NULL;
        peer->destroy(peer);
        return NULL;
    }
    (*child)->add_traffic_selector(*child, true, traffic_selector_create_dynamic(0, 0, 65535));
    (*child)->add_traffic_selector(*child, false,
                    traffic_selector_create_from_cidr("0.0.0.0/0", 0, 0, 65535));
    peer->add_child_cfg(peer, (*child)->get_ref(*child));
    return peer;
}

static bool format_ts_cidr(traffic_selector_t *ts, char *buf, size_t size)
{
    if (!ts || ts->get_type(ts) != TS_IPV4_ADDR_RANGE) return false;
    host_t *net = NULL;
    uint8_t mask = 0;
    if (!ts->to_subnet(ts, &net, &mask) || !net)
    {
        DESTROY_IF(net);
        return false;
    }
    chunk_t raw = net->get_address(net);
    char ip[INET_ADDRSTRLEN] = {0};
    bool ok = raw.len == 4 && inet_ntop(AF_INET, raw.ptr, ip, sizeof(ip)) != NULL &&
              snprintf(buf, size, "%s/%u", ip, (unsigned)mask) < (int)size;
    net->destroy(net);
    return ok;
}

static inline bool query_worker_alive(controller_t *ctl, uint32_t *id, bool *has_ike)
{
    enumerator_t *ikes = ctl->create_ike_sa_enumerator(ctl, true);
    ike_sa_t *ike;
    bool has_child = false;
    *has_ike = false;
    while (ikes->enumerate(ikes, &ike))
    {
        ike_sa_state_t istate = ike->get_state(ike);
        if (!worker_ike_state_alive(istate)) continue;
        *has_ike = true;
        if (istate == IKE_ESTABLISHED || *id == 0) *id = ike->get_unique_id(ike);
        enumerator_t *children = ike->create_child_sa_enumerator(ike);
        child_sa_t *child;
        while (children->enumerate(children, &child))
        {
            if (worker_child_state_alive(child->get_state(child)))
            {
                has_child = true;
                break;
            }
        }
        children->destroy(children);
    }
    ikes->destroy(ikes);
    return has_child;
}

#endif
