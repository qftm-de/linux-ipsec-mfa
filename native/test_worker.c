// SPDX-License-Identifier: GPL-2.0-or-later
// Lokale Unit-Tests für den produktiven XFRM-VPN-Worker (ohne Gateway, ohne Root).
#include <assert.h>
#include <string.h>
#include <sys/prctl.h>
#include <daemon.h>
#include <sa/ikev2/authenticators/psk_authenticator.h>
#include <sa/ikev2/keymat_v2.h>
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

    lifetime_cfg_t *life = child->get_lifetime(child, FALSE);
    assert(life && life->time.rekey == 3300 && life->time.life == 3600);
    free(life);

    linked_list_t *esp = child->get_proposals(child, FALSE);
    proposal_t *prop = NULL;
    enumerator_t *ep = esp->create_enumerator(esp);
    bool has_ecp384 = false, has_modp2048 = false, has_no_pfs = false;
    while (ep->enumerate(ep, &prop))
    {
        uint16_t dh = KE_NONE;
        if (!prop->get_algorithm(prop, KEY_EXCHANGE_METHOD, &dh, NULL))
        {
            has_no_pfs = true;
        }
        else if (dh == ECP_384_BIT)
        {
            has_ecp384 = true;
        }
        else if (dh == MODP_2048_BIT)
        {
            has_modp2048 = true;
        }
    }
    ep->destroy(ep);
    esp->destroy_offset(esp, offsetof(proposal_t, destroy));
    assert(has_ecp384 && has_modp2048 && has_no_pfs);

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

static identification_t *g_other_id;
static keymat_v2_t *g_keymat;
static auth_cfg_t *g_auth_cfg;

static identification_t *mock_other_id(ike_sa_t *sa) { return g_other_id; }
static keymat_t *mock_keymat(ike_sa_t *sa) { return &g_keymat->keymat; }
static auth_cfg_t *mock_auth_cfg(ike_sa_t *sa, bool local) { return g_auth_cfg; }
static bool mock_no_ext(ike_sa_t *sa, ike_extension_t ext) { return false; }

static void test_mismatched_idr_rejected_by_strongswan(void)
{
    char *fields[6] = {"192.0.2.1", "vpn.example.org", "alice", "test-psk", "pw", "4d464101"};
    mem_cred_t *creds = mem_cred_create();
    child_cfg_t *child = NULL;
    peer_cfg_t *peer = make_worker_peer(fields, 0x4d464101u, creds, &child);
    assert(peer && child);
    lib->credmgr->add_set(lib->credmgr, &creds->set);

    // PSK in creds ist fest an IDr=192.0.2.1 gebunden; eine andere IDr findet keinen PSK und scheitert.
    identification_t *wrong = identification_create_from_string("192.0.2.2");
    identification_t *right = identification_create_from_string("192.0.2.1");
    shared_key_t *found = lib->credmgr->get_shared(lib->credmgr, SHARED_IKE, right, right);
    assert(found != NULL);
    found->destroy(found);
    assert(lib->credmgr->get_shared(lib->credmgr, SHARED_IKE, wrong, wrong) == NULL);

    keymat_v2_t *init = keymat_v2_create(true);
    keymat_v2_t *resp = keymat_v2_create(false);
    key_exchange_t *ka = init->keymat.create_ke(&init->keymat, ECP_384_BIT);
    key_exchange_t *kb = resp->keymat.create_ke(&resp->keymat, ECP_384_BIT);
    chunk_t pub_a, pub_b;
    assert(ka->get_public_key(ka, &pub_a) && kb->get_public_key(kb, &pub_b));
    assert(ka->set_public_key(ka, pub_b) && kb->set_public_key(kb, pub_a));
    proposal_t *p = proposal_create_from_string(PROTO_IKE, "aes256-sha256-ecp384");
    ike_sa_id_t *sid = ike_sa_id_create(2, 1, 2, true);
    chunk_t ni = chunk_from_str("nonce-i"), nr = chunk_from_str("nonce-r");
    assert(init->derive_ike_keys(init, p, ka, ni, nr, sid, PRF_UNDEFINED, chunk_empty));
    assert(resp->derive_ike_keys(resp, p, kb, ni, nr, sid, PRF_UNDEFINED, chunk_empty));

    char res[3] = {0};
    g_auth_cfg = auth_cfg_create();
    ike_sa_t mock = {
        .get_keymat = mock_keymat, .supports_extension = mock_no_ext,
        .get_my_id = mock_other_id, .get_other_id = mock_other_id,
        .get_auth_cfg = mock_auth_cfg,
    };
    g_other_id = right;
    g_keymat = resp;
    message_t *msg = message_create(2, 0);
    authenticator_t *b = &psk_authenticator_create_builder(&mock, ni, pub_b, res)->authenticator;
    assert(b->build(b, msg) == SUCCESS);

    g_keymat = init;
    g_other_id = wrong;
    authenticator_t *v_bad = &psk_authenticator_create_verifier(&mock, ni, pub_b, res)->authenticator;
    assert(v_bad->process(v_bad, msg) != SUCCESS);

    g_other_id = right;
    authenticator_t *v_ok = &psk_authenticator_create_verifier(&mock, ni, pub_b, res)->authenticator;
    assert(v_ok->process(v_ok, msg) == SUCCESS);

    g_auth_cfg->destroy(g_auth_cfg);
    g_auth_cfg = NULL;
    v_ok->destroy(v_ok);
    v_bad->destroy(v_bad);
    b->destroy(b);
    msg->destroy(msg);
    ka->destroy(ka);
    kb->destroy(kb);
    p->destroy(p);
    sid->destroy(sid);
    chunk_free(&pub_a);
    chunk_free(&pub_b);
    init->keymat.destroy(&init->keymat);
    resp->keymat.destroy(&resp->keymat);
    wrong->destroy(wrong);
    right->destroy(right);
    lib->credmgr->remove_set(lib->credmgr, &creds->set);
    child->destroy(child);
    peer->destroy(peer);
    creds->destroy(creds);
}

static void test_rekey_alive_state_helpers(void)
{
    assert(worker_ike_state_alive(IKE_ESTABLISHED));
    assert(worker_ike_state_alive(IKE_REKEYING));
    assert(worker_ike_state_alive(IKE_REKEYED));
    assert(!worker_ike_state_alive(IKE_CREATED));
    assert(!worker_ike_state_alive(IKE_CONNECTING));
    assert(!worker_ike_state_alive(IKE_DELETING));
    assert(!worker_ike_state_alive(IKE_DESTROYING));

    assert(worker_child_state_alive(CHILD_INSTALLED));
    assert(worker_child_state_alive(CHILD_REKEYING));
    assert(worker_child_state_alive(CHILD_REKEYED));
    assert(worker_child_state_alive(CHILD_INSTALLING));
    assert(worker_child_state_alive(CHILD_UPDATING));
    assert(!worker_child_state_alive(CHILD_CREATED));
    assert(!worker_child_state_alive(CHILD_DELETING));
    assert(!worker_child_state_alive(CHILD_DELETED));
    assert(!worker_child_state_alive(CHILD_DESTROYING));
}

int main(void)
{
    assert(prctl(PR_SET_DUMPABLE, 0) == 0);
    assert(library_init("", "sms-test") && libcharon_init());
    assert(lib->plugins->load(lib->plugins,
        "aes des sha2 sha1 md4 random nonce openssl hmac kdf eap-identity eap-mschapv2 eap-gtc"));
    test_if_id_parsing();
    test_rekey_alive_state_helpers();
    test_worker_peer_configuration();
    test_ts_cidr_formatting();
    test_mismatched_idr_rejected_by_strongswan();
    libcharon_deinit();
    library_deinit();
    return 0;
}
