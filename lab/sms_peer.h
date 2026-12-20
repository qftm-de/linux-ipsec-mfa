// SPDX-License-Identifier: GPL-2.0-or-later
// Nur im isolierten Testclient, pro EAP-Authentifikator eine Anmeldung.
#include <unistd.h>

static bool sms_gateway_verified(ike_sa_t *sa)
{
    auth_cfg_t *auth;
    enumerator_t *done = sa->create_auth_cfg_enumerator(sa, FALSE);
    bool ok = done->enumerate(done, &auth) &&
              (uintptr_t)auth->get(auth, AUTH_RULE_AUTH_CLASS) == AUTH_CLASS_PSK;
    done->destroy(done);
    return ok;
}

static status_t sms_marker(private_eap_authenticator_t *this, chunk_t data)
{
    if (data.len < 5 || data.ptr[0] != EAP_SUCCESS || data.ptr[1] != this->sms_id ||
        data.ptr[4] != EAP_GTC || write(STDOUT_FILENO, "F", 1) != 1)
    {
        return FAILED;
    }
    // Erst die vom MSCHAPv2-Modul geprüfte Erfolgsbestätigung wiederholen.
    this->eap_payload = eap_payload_create_data(
        chunk_from_chars(EAP_RESPONSE, this->sms_id, 0, 6, EAP_MSCHAPV2, 3));
    this->method->destroy(this->method);
    this->method = NULL;
    this->sms = SMS_NEXT;
    return NEED_MORE;
}

static status_t sms_request(private_eap_authenticator_t *this, eap_payload_t *in)
{
    chunk_t data = in->get_data(in);
    if (data.len < 5 || data.ptr[0] != EAP_REQUEST)
    {
        return FAILED;
    }
    uint8_t type = data.ptr[4];
    switch (this->sms)
    {
        case SMS_START:
            if (type != EAP_IDENTITY || write(1, "P", 1) != 1) return FAILED;
            this->sms = SMS_PASSWORD;
            break;
        case SMS_PASSWORD:
            if (type != EAP_MSCHAPV2 || data.len < 6 || data.ptr[5] != 1) return FAILED;
            this->sms = SMS_PROOF;
            break;
        case SMS_PROOF:
            if (type != EAP_MSCHAPV2 || data.len < 6 || data.ptr[5] != 3) return FAILED;
            break;
        case SMS_NEXT:
            if (type == EAP_IDENTITY)
            {
                this->sms = SMS_TOKEN;
                break;
            }
            /* fall through */
        case SMS_TOKEN:
            if (type != EAP_GTC || data.len < 6) return FAILED;
            this->sms = SMS_SENT;
            break;
        default:
            return FAILED;
    }
    this->eap_payload = client_process_eap(this, in);
    if (!this->eap_payload) return FAILED;
    chunk_t out = this->eap_payload->get_data(this->eap_payload);
    if (out.len < 5 || out.ptr[0] != EAP_RESPONSE || out.ptr[1] != data.ptr[1] ||
        out.ptr[4] != type) return FAILED;
    this->sms_id = out.ptr[1];
    return NEED_MORE;
}

static status_t sms_process(private_eap_authenticator_t *this, eap_payload_t *in)
{
    chunk_t data = in->get_data(in);
    if (!sms_gateway_verified(this->ike_sa) || this->require_mutual)
    {
        return FAILED;
    }
    if (this->sms == SMS_MARKER)
    {
        return sms_marker(this, data);
    }
    if (this->sms == SMS_SENT)
    {
        // Nur das normale EAP-Success nach GTC darf die AUTH-Prüfung einleiten.
        return data.len == 4 && data.ptr[0] == EAP_SUCCESS &&
               data.ptr[1] == this->sms_id && write(1, "A", 1) == 1 ? SUCCESS : FAILED;
    }
    bool proof = this->sms == SMS_PROOF;
    if (sms_request(this, in) != NEED_MORE) return FAILED;
    if (proof)
    {
        chunk_t ack = this->eap_payload->get_data(this->eap_payload);
        if (ack.len != 6 || ack.ptr[5] != 3 || write(STDOUT_FILENO, "M", 1) != 1)
        {
            return FAILED;
        }
        this->sms = SMS_MARKER;
    }
    return NEED_MORE;
}
