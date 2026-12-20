// SPDX-License-Identifier: GPL-2.0-or-later
// IPv4-Zielvalidierung und IKEv2-Attribut-Handler für INTERNAL_IP4_DNS.
#ifndef LAB_DNS_ATTR_H
#define LAB_DNS_ATTR_H

#include <arpa/inet.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <attributes/attribute_handler.h>
#include <networking/host.h>

_Static_assert(ATOMIC_INT_LOCK_FREE == 2 && sizeof(_Atomic uint32_t) == 4,
               "lock-free 32-bit atomics required");

typedef struct {
    attribute_handler_t handler;
    _Atomic uint32_t dns[2];
} dns_attr_handler_t;

typedef struct {
    enumerator_t public;
    bool pending_v4;
} dns_req_enum_t;

static bool is_allowed_ipv4(uint32_t addr_be)
{
    uint8_t first = (uint8_t)(ntohl(addr_be) >> 24);
    return first != 0 && first != 127 && first < 224;
}

static inline bool is_valid_ipv4_target(const char *text, struct in_addr *out)
{
    struct in_addr parsed;
    if (!text || !text[0] || inet_pton(AF_INET, text, &parsed) != 1) return false;
    if (!is_allowed_ipv4(parsed.s_addr)) return false;
    if (out) *out = parsed;
    return true;
}

static bool dns_attr_handle(attribute_handler_t *base, ike_sa_t *ike_sa,
                            configuration_attribute_type_t type, chunk_t data)
{
    if (type != INTERNAL_IP4_DNS || data.len != 4) return FALSE;
    uint32_t addr = 0;
    memcpy(&addr, data.ptr, 4);
    if (!is_allowed_ipv4(addr)) return FALSE;
    dns_attr_handler_t *self = (dns_attr_handler_t*)base;
    uint32_t empty = 0;
    if (atomic_compare_exchange_strong(&self->dns[0], &empty, addr)) return TRUE;
    if (empty != addr)
    {
        empty = 0;
        atomic_compare_exchange_strong(&self->dns[1], &empty, addr);
    }
    return TRUE;
}

static void dns_attr_release(attribute_handler_t *base, ike_sa_t *ike_sa,
                             configuration_attribute_type_t type, chunk_t data)
{
}

static void dns_req_destroy(enumerator_t *base)
{
    free(base);
}

static bool dns_req_venumerate(enumerator_t *base, va_list args)
{
    dns_req_enum_t *self = (dns_req_enum_t*)base;
    configuration_attribute_type_t *type;
    chunk_t *data;
    VA_ARGS_VGET(args, type, data);
    if (!self->pending_v4) return FALSE;
    *type = INTERNAL_IP4_DNS;
    *data = chunk_empty;
    self->pending_v4 = false;
    return TRUE;
}

static bool has_ipv4_vip(linked_list_t *vips)
{
    if (!vips) return false;
    enumerator_t *it = vips->create_enumerator(vips);
    host_t *host;
    bool found = false;
    while (it->enumerate(it, &host))
    {
        if (host->get_family(host) == AF_INET)
        {
            found = true;
            break;
        }
    }
    it->destroy(it);
    return found;
}

static enumerator_t *dns_attr_enum(attribute_handler_t *base, ike_sa_t *ike_sa,
                                   linked_list_t *vips)
{
    dns_req_enum_t *req = calloc(1, sizeof(*req));
    if (!req) return enumerator_create_empty();
    req->public.enumerate = enumerator_enumerate_default;
    req->public.venumerate = dns_req_venumerate;
    req->public.destroy = dns_req_destroy;
    req->pending_v4 = has_ipv4_vip(vips);
    return &req->public;
}

static void dns_attr_handler_init(dns_attr_handler_t *self)
{
    self->handler.handle = dns_attr_handle;
    self->handler.release = dns_attr_release;
    self->handler.create_attribute_enumerator = dns_attr_enum;
    atomic_init(&self->dns[0], 0);
    atomic_init(&self->dns[1], 0);
}

static inline uint32_t dns_attr_primary(const dns_attr_handler_t *self)
{
    return atomic_load(&self->dns[0]);
}

static inline bool dns_attr_matches(const dns_attr_handler_t *self, uint32_t addr_be)
{
    return addr_be != 0 &&
           (atomic_load(&self->dns[0]) == addr_be || atomic_load(&self->dns[1]) == addr_be);
}

#endif
