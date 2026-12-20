// SPDX-License-Identifier: GPL-2.0-or-later
// Lokale Unit-Tests für den produktiven XFRM-VPN-Worker (ohne Gateway, ohne Root).
#include <assert.h>
#include <string.h>
#include <sys/prctl.h>
#include <daemon.h>
#include "worker_peer.h"

static void test_if_id_parsing(void)
{
    uint32_t value = 0;
    assert(parse_if_id("4d464101", &value) && value == 0x4d464101u);
    assert(parse_if_id("1", &value) && value == 1u);
    assert(parse_if_id("FFFFFFFF", &value) && value == 0xFFFFFFFFu);
    assert(!parse_if_id("", &value));
    assert(!parse_if_id("0", &value));
    assert(!parse_if_id("00000000", &value));
    assert(!parse_if_id("100000000", &value));
    assert(!parse_if_id("4d46g101", &value));
    assert(!parse_if_id("-1", &value));
}

static void test_worker_peer_configuration(void)
{
    char *fields[6] = {"192.0.2.1", "vpn.example.org", "alice", "psk", "pw", "4d464101"};
    mem_cred_t *creds = mem_cred_create();
    child_cfg_t *child = NULL;
    assert(make_worker_peer(fields, 0, creds, &child) == NULL);

    peer_cfg_t *peer = make_worker_peer(fields, 0x4d464101u, creds, &child);
    assert(peer && child);
    assert(peer->get_if_id(peer, TRUE) == 0x4d464101u);
    assert(peer->get_if_id(peer, FALSE) == 0x4d464101u);
    assert(child->get_if_id(child, TRUE) == 0x4d464101u);
    assert(child->get_if_id(child, FALSE) == 0x4d464101u);
    assert(peer->get_dpd(peer) == 30);
    assert(!peer->use_mobike(peer));

    ike_cfg_t *ike = peer->get_ike_cfg(peer);
    assert(ike->get_my_port(ike) == 0);
    assert(ike->get_other_port(ike) == IKEV2_UDP_PORT);

    auth_cfg_t *auth = NULL;
    enumerator_t *rules = peer->create_auth_cfg_enumerator(peer, FALSE);
    assert(rules->enumerate(rules, &auth));
    assert((uintptr_t)auth->get(auth, AUTH_RULE_AUTH_CLASS) == AUTH_CLASS_PSK);
    identification_t *required = auth->get(auth, AUTH_RULE_IDENTITY);
    identification_t *endpoint = identification_create_from_string("192.0.2.1");
    assert(required->equals(required, endpoint));
    assert(!required->contains_wildcards(required));
    endpoint->destroy(endpoint);
    rules->destroy(rules);

    child->destroy(child);
    peer->destroy(peer);
    creds->destroy(creds);
}

static void test_ts_cidr_formatting(void)
{
    char buf[32];
    traffic_selector_t *full = traffic_selector_create_from_cidr("0.0.0.0/0", 0, 0, 65535);
    traffic_selector_t *net = traffic_selector_create_from_cidr("192.0.2.0/24", 0, 0, 65535);
    traffic_selector_t *host = traffic_selector_create_from_cidr("198.51.100.10/32", 0, 0, 65535);
    assert(format_ts_cidr(full, buf, sizeof(buf)) && strcmp(buf, "0.0.0.0/0") == 0);
    assert(format_ts_cidr(net, buf, sizeof(buf)) && strcmp(buf, "192.0.2.0/24") == 0);
    assert(format_ts_cidr(host, buf, sizeof(buf)) && strcmp(buf, "198.51.100.10/32") == 0);
    assert(!format_ts_cidr(net, buf, 4));
    full->destroy(full);
    net->destroy(net);
    host->destroy(host);
}

int main(void)
{
    assert(prctl(PR_SET_DUMPABLE, 0) == 0);
    assert(library_init("", "sms-test") && libcharon_init());
    assert(lib->plugins->load(lib->plugins,
        "aes des sha2 sha1 md4 random nonce openssl hmac kdf eap-identity eap-mschapv2 eap-gtc"));
    test_if_id_parsing();
    test_worker_peer_configuration();
    test_ts_cidr_formatting();
    libcharon_deinit();
    library_deinit();
    return 0;
}
