// SPDX-License-Identifier: GPL-2.0-or-later
static void add_auth(peer_cfg_t *peer, mem_cred_t *creds, bool local,
                     char *name, char *secret)
{
    identification_t *id = identification_create_from_string(name);
    auth_cfg_t *auth = auth_cfg_create();
    auth->add(auth, AUTH_RULE_AUTH_CLASS, local ? AUTH_CLASS_EAP : AUTH_CLASS_PSK);
    auth->add(auth, AUTH_RULE_IDENTITY, id);
    if (local)
    {
        auth->add(auth, AUTH_RULE_EAP_IDENTITY, id->clone(id));
    }
    peer->add_auth_cfg(peer, auth, local);
    creds->add_shared(creds, shared_key_create(local ? SHARED_EAP : SHARED_IKE,
                      chunk_clone(chunk_from_str(secret))), id->clone(id), NULL);
}

static peer_cfg_t *make_peer(char *profile[], mem_cred_t *creds, child_cfg_t **child)
{
    ike_cfg_create_t ike = {
        .version = IKEV2, .local = "0.0.0.0", .remote = profile[0],
        .local_port = IKEV2_UDP_PORT, .remote_port = IKEV2_UDP_PORT,
        .fragmentation = FRAGMENTATION_YES,
    };
    peer_cfg_create_t options = { .keyingtries = 1, .unique = UNIQUE_NEVER };
    child_cfg_create_t tunnel = { .mode = MODE_TUNNEL };
    proposal_t *phase1 = proposal_create_from_string(PROTO_IKE, "aes256-sha256-ecp384");
    proposal_t *phase2 = proposal_create_from_string(PROTO_ESP, "aes256-sha256");
    if (!phase1 || !phase2)
    {
        DESTROY_IF(phase1);
        DESTROY_IF(phase2);
        return NULL;
    }
    ike_cfg_t *cfg = ike_cfg_create(&ike);
    cfg->add_proposal(cfg, phase1);
    peer_cfg_t *peer = peer_cfg_create("sms-test", cfg, &options);
    // Die bestätigte IKE-Identität des Zielprofils ist die ausgewählte IPv4-Adresse.
    add_auth(peer, creds, false, profile[0], profile[3]);
    add_auth(peer, creds, true, profile[2], profile[4]);
    peer->add_virtual_ip(peer, host_create_from_string("0.0.0.0", 0));
    *child = child_cfg_create("sms-test", &tunnel);
    (*child)->add_proposal(*child, phase2);
    (*child)->add_traffic_selector(*child, true, traffic_selector_create_dynamic(0, 0, 65535));
    (*child)->add_traffic_selector(*child, false,
                    traffic_selector_create_from_cidr("0.0.0.0/0", 0, 0, 65535));
    peer->add_child_cfg(peer, (*child)->get_ref(*child));
    return peer;
}
