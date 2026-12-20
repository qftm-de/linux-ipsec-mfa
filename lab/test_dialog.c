// SPDX-License-Identifier: GPL-2.0-or-later
// Lokale EAP-Gegenstelle, ohne Socket, IPsec oder Zugangsdaten.
#include <assert.h>
#include <net/if.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <daemon.h>
#include <encoding/payloads/auth_payload.h>
#include <sa/ikev2/keymat_v2.h>
#include <sa/ikev2/authenticators/psk_authenticator.h>
#include <credentials/sets/mem_cred.h>
#include <encoding/payloads/eap_payload.h>
#include <sa/ikev2/authenticators/eap_authenticator.h>
#include "peer.h"
#include "tunnel_check.h"

static identification_t *id;
static auth_cfg_t *local, *remote;
static bool verified;
static authenticator_t *client;

static identification_t *get_id(ike_sa_t *sa)
{
    return id;
}

static auth_cfg_t *get_cfg(ike_sa_t *sa, bool mine)
{
    return mine ? local : remote;
}

static enumerator_t *completed(ike_sa_t *sa, bool mine)
{
    return !mine && verified ? enumerator_create_single(remote, NULL)
                             : enumerator_create_empty();
}

static keymat_v2_t *initiator, *responder;
static chunk_t ni, nr, init_i, init_r;
static char reserved[3];
static ike_sa_t gateway;

static keymat_t *get_keys(ike_sa_t *ike)
{
    return ike == &gateway ? &responder->keymat : &initiator->keymat;
}

static bool no_extensions(ike_sa_t *ike, ike_extension_t ext)
{
    return false;
}

static ike_sa_t sa = {
    .get_keymat = get_keys,
    .supports_extension = no_extensions,
    .get_my_id = get_id,
    .get_other_id = get_id,
    .get_auth_cfg = get_cfg,
    .create_auth_cfg_enumerator = completed,
};

static status_t parse(chunk_t raw)
{
    eap_payload_t *e = eap_payload_create_data(raw);
    payload_t *p = &e->payload_interface;
    status_t status = p->verify(p);
    e->destroy(e);
    return status;
}

static void test_gateway_identity(void)
{
    char *fields[] = {"192.0.2.1", "vpn.example.org", "test", "psk", "pw"};
    mem_cred_t *creds = mem_cred_create();
    child_cfg_t *child;
    peer_cfg_t *peer = make_peer(fields, creds, &child);
    assert(peer);
    auth_cfg_t *auth;
    enumerator_t *rules = peer->create_auth_cfg_enumerator(peer, false);
    assert(rules->enumerate(rules, &auth));
    assert((uintptr_t)auth->get(auth, AUTH_RULE_AUTH_CLASS) == AUTH_CLASS_PSK);
    identification_t *required = auth->get(auth, AUTH_RULE_IDENTITY);
    identification_t *endpoint = identification_create_from_string(fields[0]);
    assert(required->equals(required, endpoint));
    assert(!required->contains_wildcards(required));
    endpoint->destroy(endpoint);
    rules->destroy(rules);
    child->destroy(child);
    peer->destroy(peer);
    creds->destroy(creds);
}

static void parser_tests(void)
{
    assert(parse(chunk_from_chars(3, 4, 0, 4)) == SUCCESS);
    assert(parse(chunk_from_chars(4, 4, 0, 5, 6)) == FAILED);
    assert(parse(chunk_from_chars(3, 4, 0, 4, 6)) == FAILED);
    assert(parse(chunk_from_chars(3, 4, 0, 5, 7)) == FAILED);
    assert(parse(chunk_from_chars(3, 4, 0, 6, 6, 2)) == FAILED);
    assert(parse(chunk_from_chars(3, 4, 0, 5, 6)) == SUCCESS);
}

static eap_payload_t *send_eap(eap_payload_t *input, status_t expected)
{
    message_t *msg = message_create(IKEV2_MAJOR_VERSION, IKEV2_MINOR_VERSION);
    payload_t *p = &input->payload_interface;
    assert(p->verify(p) == SUCCESS);
    msg->add_payload(msg, p);
    status_t status = client->process(client, msg);
    if (status != expected) fprintf(stderr, "EAP-Typ %d, Status %d statt %d\n",
        input->get_data(input).len > 4 ? input->get_data(input).ptr[4] : 0, status, expected);
    assert(status == expected);
    msg->destroy(msg);
    if (expected != NEED_MORE)
    {
        return NULL;
    }
    msg = message_create(IKEV2_MAJOR_VERSION, IKEV2_MINOR_VERSION);
    assert(client->build(client, msg) == NEED_MORE);
    eap_payload_t *out = (eap_payload_t*)msg->get_payload(msg, PLV2_EAP);
    assert(out);
    eap_payload_t *copy = eap_payload_create_data(out->get_data(out));
    msg->destroy(msg);
    return copy;
}

static void exchange_keys(void)
{
    initiator = keymat_v2_create(true);
    responder = keymat_v2_create(false);
    key_exchange_t *a = initiator->keymat.create_ke(&initiator->keymat, ECP_384_BIT);
    key_exchange_t *b = responder->keymat.create_ke(&responder->keymat, ECP_384_BIT);
    assert(a && b && a->get_public_key(a, &init_i) && b->get_public_key(b, &init_r));
    assert(a->set_public_key(a, init_r) && b->set_public_key(b, init_i));
    proposal_t *suite = proposal_create_from_string(PROTO_IKE, "aes256-sha256-ecp384");
    ike_sa_id_t *sid = ike_sa_id_create(2, 1, 2, true);
    ni = chunk_from_str("lokale-initiator-nonce");
    nr = chunk_from_str("lokale-responder-nonce");
    assert(suite && initiator->derive_ike_keys(initiator, suite, a, ni, nr, sid,
                                               PRF_UNDEFINED, chunk_empty));
    assert(responder->derive_ike_keys(responder, suite, b, ni, nr, sid,
                                      PRF_UNDEFINED, chunk_empty));
    a->destroy(a);
    b->destroy(b);
    suite->destroy(suite);
    sid->destroy(sid);
}

static void test_psk(bool correct)
{
    gateway = sa;
    message_t *msg = message_create(2, 0);
    authenticator_t *builder = &psk_authenticator_create_builder(
        &gateway, ni, init_r, reserved)->authenticator;
    authenticator_t *verifier = &psk_authenticator_create_verifier(
        &sa, ni, init_r, reserved)->authenticator;
    mem_cred_t *server = mem_cred_create();
    server->add_shared(server, shared_key_create(SHARED_IKE,
        chunk_clone(chunk_from_str("test-psk"))), id->clone(id), NULL);
    lib->credmgr->add_set(lib->credmgr, &server->set);
    assert(builder->build(builder, msg) == SUCCESS);
    lib->credmgr->remove_set(lib->credmgr, &server->set);
    server->destroy(server);
    mem_cred_t *peer = mem_cred_create();
    char *value = correct ? "test-psk" : "anderer-test-psk";
    peer->add_shared(peer, shared_key_create(SHARED_IKE,
        chunk_clone(chunk_from_str(value))), id->clone(id), NULL);
    lib->credmgr->add_set(lib->credmgr, &peer->set);
    verified = verifier->process(verifier, msg) == SUCCESS;
    assert(verified == correct);
    lib->credmgr->remove_set(lib->credmgr, &peer->set);
    peer->destroy(peer);
    builder->destroy(builder);
    verifier->destroy(verifier);
    msg->destroy(msg);
}

static void begin(void)
{
    client = &eap_authenticator_create_builder(&sa, nr, ni,
                init_r, init_i, reserved)->authenticator;
}

static void identity(uint8_t tag)
{
    eap_payload_t *out = send_eap(
        eap_payload_create_data(chunk_from_chars(1, tag, 0, 5, 1)), NEED_MORE);
    chunk_t data = out->get_data(out);
    assert(data.ptr[4] == 1 && data.ptr[1] == tag);
    assert(chunk_equals(chunk_skip(data, 5), id->get_encoding(id)));
    out->destroy(out);
}

static uint8_t first_factor(void)
{
    eap_method_t *server = charon->eap->create_instance(charon->eap,
                                      EAP_MSCHAPV2, 0, EAP_SERVER, id, id);
    eap_payload_t *challenge, *success;
    assert(server && server->initiate(server, &challenge) == NEED_MORE);
    eap_payload_t *answer = send_eap(challenge, NEED_MORE);
    assert(server->process(server, answer, &success) == NEED_MORE);
    answer->destroy(answer);
    uint8_t tag = success->get_identifier(success);
    answer = send_eap(success, NEED_MORE);
    assert(chunk_equals(answer->get_data(answer), chunk_from_chars(2, tag, 0, 6, 26, 3)));
    answer->destroy(answer);
    server->destroy(server);
    return tag;
}

static eap_payload_t *marker(uint8_t tag)
{
    return eap_payload_create_data(chunk_from_chars(3, tag, 0, 5, 6));
}

static eap_payload_t *challenge(void)
{
    return eap_payload_create_data(chunk_from_chars(1, 21, 0, 8, 6, 'O', 'T', 'P'));
}

static void negative_tests(void)
{
    test_psk(false);
    begin();
    send_eap(eap_payload_create_data(chunk_from_chars(1, 1, 0, 5, 1)), FAILED);
    client->destroy(client);
    test_psk(true);
    begin();
    send_eap(marker(1), FAILED);
    client->destroy(client);
    begin();
    send_eap(challenge(), FAILED);
    client->destroy(client);
    begin();
    identity(1);
    uint8_t tag = first_factor();
    send_eap(eap_payload_create_code(EAP_SUCCESS, tag), FAILED);
    client->destroy(client);
    begin();
    identity(1);
    tag = first_factor();
    send_eap(marker(tag + 1), FAILED);
    client->destroy(client);
}

static void final_auth(bool valid)
{
    message_t *msg = message_create(2, 0);
    msg->add_payload(msg, (payload_t*)eap_payload_create_code(EAP_SUCCESS, 21));
    assert(client->process(client, msg) == NEED_MORE);
    msg->destroy(msg);
    msg = message_create(2, 0);
    assert(client->build(client, msg) == NEED_MORE);
    auth_payload_t *sent = (auth_payload_t*)msg->get_payload(msg, PLV2_AUTH);
    chunk_t expected;
    assert(sent && responder->get_psk_sig(responder, true, init_i, nr, chunk_empty,
                                           chunk_empty, id, reserved, &expected));
    assert(chunk_equals_const(sent->get_data(sent), expected));
    chunk_clear(&expected);
    msg->destroy(msg);
    msg = message_create(2, 0);
    auth_payload_t *auth = auth_payload_create();
    auth->set_auth_method(auth, AUTH_PSK);
    assert(responder->get_psk_sig(responder, false, init_r, ni, chunk_empty,
                                  chunk_empty, id, reserved, &expected));
    if (!valid) expected.ptr[0] ^= 1;
    auth->set_data(auth, expected);
    chunk_clear(&expected);
    msg->add_payload(msg, &auth->payload_interface);
    assert(client->process(client, msg) == (valid ? SUCCESS : FAILED));
    msg->destroy(msg);
}

static void dialog(int scenario)
{
    begin();
    identity(1);
    uint8_t tag = first_factor();
    eap_payload_t *ack = send_eap(marker(tag), NEED_MORE);
    assert(chunk_equals(ack->get_data(ack), chunk_from_chars(2, tag, 0, 6, 26, 3)));
    ack->destroy(ack);
    if (scenario != 1) identity(20);
    if (scenario == 4)
    {
        send_eap(challenge(), FAILED);
        client->destroy(client);
        return;
    }
    eap_payload_t *out = send_eap(challenge(), NEED_MORE);
    chunk_t data = out->get_data(out);
    assert(data.len == 11 && data.ptr[0] == 2 && data.ptr[1] == 21 && data.ptr[4] == 6);
    assert(data.ptr[5] == '0' && data.ptr[10] == '9');
    out->destroy(out);
    if (scenario == 0) send_eap(challenge(), FAILED);
    else if (scenario == 1) send_eap(eap_payload_create_code(EAP_SUCCESS, 22), FAILED);
    else final_auth(scenario == 3);
    client->destroy(client);
}

static void test_tunnel_validation_and_ts(void)
{
    struct in_addr ip = {0};
    assert(is_valid_ipv4_target("192.0.2.53", &ip));
    assert(!is_valid_ipv4_target("", NULL));
    assert(!is_valid_ipv4_target("0.0.0.0", NULL));
    assert(!is_valid_ipv4_target("127.0.0.1", NULL));
    assert(!is_valid_ipv4_target("224.0.0.1", NULL));
    assert(!is_valid_ipv4_target("255.255.255.255", NULL));
    assert(!is_valid_ipv4_target("dns.example.org", NULL));

    traffic_selector_t *full = traffic_selector_create_from_cidr("0.0.0.0/0", 0, 0, 65535);
    traffic_selector_t *net = traffic_selector_create_from_cidr("192.0.2.0/24", 0, 0, 65535);
    traffic_selector_t *tcp = traffic_selector_create_from_cidr("192.0.2.0/24", IPPROTO_TCP, 0, 65535);
    traffic_selector_t *http = traffic_selector_create_from_cidr("192.0.2.0/24", IPPROTO_UDP, 80, 80);
    traffic_selector_t *dns_only = traffic_selector_create_from_cidr("192.0.2.0/24", IPPROTO_UDP, 53, 53);
    host_t *inside = host_create_from_string("192.0.2.53", 0);
    host_t *outside = host_create_from_string("198.51.100.53", 0);
    assert(ts_is_full_ipv4(full) && !ts_is_full_ipv4(net));
    assert(ts_allows_dns_udp(net, inside) && !ts_allows_dns_udp(net, outside));
    assert(!ts_allows_dns_udp(tcp, inside) && !ts_allows_dns_udp(http, inside));
    assert(ts_allows_dns_udp(dns_only, inside));
    inside->destroy(inside);
    outside->destroy(outside);
    full->destroy(full);
    net->destroy(net);
    tcp->destroy(tcp);
    http->destroy(http);
    dns_only->destroy(dns_only);
}

static void test_dns_attr_handler(void)
{
    dns_attr_handler_t handler;
    dns_attr_handler_init(&handler);
    assert(dns_attr_primary(&handler) == 0);

    linked_list_t *vips = linked_list_create();
    enumerator_t *e = handler.handler.create_attribute_enumerator(&handler.handler, &sa, vips);
    configuration_attribute_type_t type;
    chunk_t data;
    assert(!e->enumerate(e, &type, &data));
    e->destroy(e);

    host_t *vip = host_create_from_string("0.0.0.0", 0);
    vips->insert_last(vips, vip);
    e = handler.handler.create_attribute_enumerator(&handler.handler, &sa, vips);
    assert(e->enumerate(e, &type, &data) && type == INTERNAL_IP4_DNS && data.len == 0);
    assert(!e->enumerate(e, &type, &data));
    e->destroy(e);
    vips->destroy_offset(vips, offsetof(host_t, destroy));

    struct in_addr first, second, other, bad;
    assert(inet_pton(AF_INET, "192.0.2.53", &first) == 1);
    assert(inet_pton(AF_INET, "198.51.100.53", &second) == 1);
    assert(inet_pton(AF_INET, "203.0.113.53", &other) == 1);
    assert(inet_pton(AF_INET, "127.0.0.1", &bad) == 1);
    assert(!handler.handler.handle(&handler.handler, &sa, INTERNAL_IP4_NETMASK,
                                   chunk_create((u_char*)&first.s_addr, 4)));
    assert(!handler.handler.handle(&handler.handler, &sa, INTERNAL_IP4_DNS,
                                   chunk_create((u_char*)&first.s_addr, 3)));
    assert(!handler.handler.handle(&handler.handler, &sa, INTERNAL_IP4_DNS,
                                   chunk_create((u_char*)&bad.s_addr, 4)));
    assert(handler.handler.handle(&handler.handler, &sa, INTERNAL_IP4_DNS,
                                  chunk_create((u_char*)&first.s_addr, 4)));
    assert(handler.handler.handle(&handler.handler, &sa, INTERNAL_IP4_DNS,
                                  chunk_create((u_char*)&second.s_addr, 4)));
    assert(dns_attr_primary(&handler) == first.s_addr);
    assert(dns_attr_matches(&handler, first.s_addr));
    assert(dns_attr_matches(&handler, second.s_addr));
    assert(!dns_attr_matches(&handler, other.s_addr));
}

typedef struct {
    int sock;
    int mode;
} udp_mock_t;

static void *udp_responder(void *arg)
{
    udp_mock_t *mock = arg;
    struct pollfd p = { .fd = mock->sock, .events = POLLIN };
    if (poll(&p, 1, 500) == 1)
    {
        uint8_t buf[64];
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(mock->sock, buf, sizeof(buf), 0, (struct sockaddr*)&peer, &plen);
        if (n >= 17)
        {
            if (mock->mode == 0) buf[2] = 0x81;
            else if (mock->mode == 1) { buf[0] ^= 0xFF; buf[2] = 0x81; }
            else if (mock->mode == 2) buf[2] = 0x01;
            else if (mock->mode == 3) { buf[2] = 0x81; n = 12; }
            else { buf[2] = 0x81; buf[14] = 0x01; }
            sendto(mock->sock, buf, (size_t)n, 0, (struct sockaddr*)&peer, plen);
        }
    }
    return NULL;
}

static int run_udp_case(int mode, int cancel_fd, const xfrm_tunnel_cfg_t *xfrm, bool *received)
{
    int srv = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(srv >= 0);
    struct sockaddr_in bind_addr = { .sin_family = AF_INET };
    assert(inet_pton(AF_INET, "127.0.0.1", &bind_addr.sin_addr) == 1);
    assert(bind(srv, (struct sockaddr*)&bind_addr, sizeof(bind_addr)) == 0);
    socklen_t blen = sizeof(bind_addr);
    assert(getsockname(srv, (struct sockaddr*)&bind_addr, &blen) == 0);
    int rc;
    if (received)
    {
        rc = probe_dns_over_tunnel(bind_addr.sin_addr, bind_addr.sin_addr,
                                   ntohs(bind_addr.sin_port), cancel_fd, 1, 100, xfrm);
        struct pollfd p = { .fd = srv, .events = POLLIN };
        *received = poll(&p, 1, 100) != 0;
    }
    else
    {
        udp_mock_t mock = { .sock = srv, .mode = mode };
        pthread_t th;
        assert(pthread_create(&th, NULL, udp_responder, &mock) == 0);
        rc = probe_dns_over_tunnel(bind_addr.sin_addr, bind_addr.sin_addr,
                                   ntohs(bind_addr.sin_port), cancel_fd, 1, 150, xfrm);
        pthread_join(th, NULL);
    }
    close(srv);
    return rc;
}

static xfrm_tunnel_cfg_t make_dummy_xfrm(void)
{
    struct in_addr local_out, remote_out;
    assert(inet_pton(AF_INET, "10.0.2.100", &local_out) == 1);
    assert(inet_pton(AF_INET, "192.0.2.1", &remote_out) == 1);
    xfrm_tunnel_cfg_t cfg = {
        .reqid = 7,
        .local_outer_be = local_out.s_addr,
        .remote_outer_be = remote_out.s_addr,
        .local_port_from = 0,
        .local_port_to = 65535,
    };
    return cfg;
}

static void test_dns_rr_completeness(void)
{
    uint8_t truncated[17] = {
        0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
    };
    assert(!is_valid_dns_response(truncated, sizeof(truncated), 0x1234));

    uint8_t valid_rr[30] = {
        0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01,
        0xC0, 0x0C, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x01, 0x00,
    };
    assert(is_valid_dns_response(valid_rr, sizeof(valid_rr), 0x1234));
    assert(!is_valid_dns_response(valid_rr, sizeof(valid_rr) - 1, 0x1234));

    uint8_t trailing[31];
    memcpy(trailing, valid_rr, sizeof(valid_rr));
    trailing[30] = 0x00;
    assert(!is_valid_dns_response(trailing, sizeof(trailing), 0x1234));

    valid_rr[18] = 0x00; // Zeiger in den 12-Byte-Header
    assert(!is_valid_dns_response(valid_rr, sizeof(valid_rr), 0x1234));
    for (uint8_t bad_off = 0x0D; bad_off <= 0x11; bad_off++)
    {
        valid_rr[18] = bad_off; // QTYPE (13..14), QCLASS (15..16) und Selbstzeiger (17)
        assert(!is_valid_dns_response(valid_rr, sizeof(valid_rr), 0x1234));
    }
    uint8_t bad_name[28] = {
        0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x01,
        0x3F, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j',
    };
    assert(!is_valid_dns_response(bad_name, sizeof(bad_name), 0x1234));

    uint8_t chained[44] = {
        0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x02, 0x00, 0x01,
        0x01, 'a', 0xC0, 0x0C, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x01, 0x00,
        0xC0, 0x11, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00,
    };
    assert(is_valid_dns_response(chained, sizeof(chained), 0x1234));

    uint8_t ns_ar[39] = {
        0x12, 0x34, 0x81, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01,
        0x00, 0x00, 0x02, 0x00, 0x01,
        0x00, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x00,
        0x00, 0x00, 0x29, 0x04, 0xD0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    };
    assert(is_valid_dns_response(ns_ar, sizeof(ns_ar), 0x1234));
    assert(!is_valid_dns_response(ns_ar, sizeof(ns_ar) - 1, 0x1234));
}

static void test_dns_probe(void)
{
    uint8_t req[17];
    assert(build_dns_root_query(req, 0x1234) == 17);
    assert(req[0] == 0x12 && req[1] == 0x34 && req[2] == 0x01 && req[5] == 0x01);
    assert(!is_valid_dns_response(req, sizeof(req), 0x1234));
    req[2] = 0x81;
    assert(is_valid_dns_response(req, sizeof(req), 0x1234));
    assert(!is_valid_dns_response(req, sizeof(req), 0x1235));
    assert(!is_valid_dns_response(req, 12, 0x1234));
    req[14] = 0x01;
    assert(!is_valid_dns_response(req, sizeof(req), 0x1234));
    req[14] = 0x02;
    req[2] = 0x88;
    assert(!is_valid_dns_response(req, sizeof(req), 0x1234));
    test_dns_rr_completeness();

    assert(run_udp_case(0, -1, NULL, NULL) == 1);
    assert(run_udp_case(1, -1, NULL, NULL) == 0);
    assert(run_udp_case(2, -1, NULL, NULL) == 0);
    assert(run_udp_case(3, -1, NULL, NULL) == 0);
    assert(run_udp_case(4, -1, NULL, NULL) == 0);

    // Ohne CAP_NET_ADMIN (oder ohne passende SA) darf nie ein Klartextpaket abgehen.
    xfrm_tunnel_cfg_t xfrm = make_dummy_xfrm();
    bool leaked = true;
    assert(run_udp_case(0, -1, &xfrm, &leaked) == 0 && !leaked);

    int fds[2];
    assert(pipe(fds) == 0);
    close(fds[1]);
    assert(run_udp_case(0, fds[0], NULL, NULL) == -1);
    close(fds[0]);
}

static void test_xfrm_kernel_blocks_plaintext(void)
{
    int ctl = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(ctl >= 0);
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strcpy(ifr.ifr_name, "lo");
    assert(ioctl(ctl, SIOCGIFFLAGS, &ifr) == 0);
    ifr.ifr_flags |= IFF_UP;
    assert(ioctl(ctl, SIOCSIFFLAGS, &ifr) == 0);
    close(ctl);

    xfrm_tunnel_cfg_t xfrm = make_dummy_xfrm();
    int check_sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    assert(check_sock >= 0);
    assert(apply_socket_ipsec_policy(check_sock, &xfrm));
    close(check_sock);

    bool leaked = true;
    assert(run_udp_case(0, -1, &xfrm, &leaked) == 0 && !leaked);
}

int main(int argc, char **argv)
{
    assert(prctl(PR_SET_DUMPABLE, 0) == 0);
    assert(argc == 2);
    int scenario = atoi(argv[1]);
    if (scenario == 5)
    {
        test_xfrm_kernel_blocks_plaintext();
        return 0;
    }
    assert(library_init("", "sms-test") && libcharon_init());
    parser_tests();
    assert(parse(chunk_from_chars(3, 4, 0, 6, 6, 0)) == SUCCESS);
    assert(parse(chunk_from_chars(3, 4, 0, 6, 6, 1)) == FAILED);
    assert(lib->plugins->load(lib->plugins,
        "aes des sha2 sha1 md4 random nonce openssl hmac kdf eap-identity eap-mschapv2 eap-gtc"));
    mem_cred_t *creds = mem_cred_create();
    creds->add_shared(creds, shared_key_create(SHARED_EAP,
                      chunk_clone(chunk_from_str("nur-lokaler-test"))), identification_create_from_string("test"), NULL);
    lib->credmgr->add_set(lib->credmgr, &creds->set);
    local = auth_cfg_create();
    remote = auth_cfg_create();
    test_gateway_identity();
    test_tunnel_validation_and_ts();
    test_dns_attr_handler();
    test_dns_probe();
    exchange_keys();
    id = identification_create_from_string("test");
    negative_tests();
    dialog(scenario);
    initiator->keymat.destroy(&initiator->keymat);
    responder->keymat.destroy(&responder->keymat);
    chunk_free(&init_i);
    chunk_free(&init_r);
    id->destroy(id);
    local->destroy(local);
    remote->destroy(remote);
    lib->credmgr->remove_set(lib->credmgr, &creds->set);
    creds->destroy(creds);
    libcharon_deinit();
    library_deinit();
    return 0;
}
