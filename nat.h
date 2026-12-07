/* Read-only conntrack cache. Capture performs bounded memory lookups only;
 * the separate worker handles Netlink events and periodic resynchronization. */
#include <fcntl.h>
#include <libnetfilter_conntrack/libnetfilter_conntrack.h>
#define NAT_SIZE (1u << 18)
#define NAT_WAYS 4
struct nat_key { uint32_t src, dst; uint16_t sport, dport; uint8_t proto; };
struct nat_value { struct nat_key key; uint32_t remote, owner, generation; uint64_t expires, seen; int out, used; };
static struct nat_value nat_cache[NAT_SIZE];
static struct nfct_handle *nat_events, *nat_dump;
static pthread_t nat_thread;
static int nat_active, nat_started;
static unsigned nat_overflows;
static uint64_t nat_hits;
static uint32_t nat_generation;
static unsigned nat_hash(const struct nat_key *k) {
    uint32_t h = k->src * 2654435761u ^ k->dst * 2246822519u;
    h ^= ((uint32_t)k->sport << 16 | k->dport) * 3266489917u ^ k->proto;
    h ^= h >> 16; return h & (NAT_SIZE - NAT_WAYS);
}
static int nat_equal(const struct nat_key *a, const struct nat_key *b) {
    return a->src == b->src && a->dst == b->dst && a->sport == b->sport && a->dport == b->dport && a->proto == b->proto;
}
static void nat_put(struct nat_key key, uint32_t remote, int out, uint32_t owner, uint64_t expires, int remove) {
    unsigned base = nat_hash(&key), victim = base; uint64_t sec = clock_sec();
    for (unsigned i = base; i < base + NAT_WAYS; i++) {
        struct nat_value *v = &nat_cache[i];
        if (v->used && nat_equal(&v->key, &key)) {
            if (remove) { if (v->owner == owner) v->used = 0; return; }
            victim = i; goto write;
        }
        if (!v->used || v->expires <= sec) victim = i;
        else if (nat_cache[victim].used && nat_cache[victim].expires > sec && v->seen < nat_cache[victim].seen) victim = i;
    }
    if (remove) return;
    if (nat_cache[victim].used && nat_cache[victim].expires > sec) nat_overflows++;
write:
    nat_cache[victim] = (struct nat_value){.key=key, .remote=remote, .owner=owner, .generation=nat_generation, .expires=expires, .seen=sec, .out=out, .used=1};
}
static int nat_get(const struct nat_key *key, uint32_t *remote, int *out) {
    unsigned base = nat_hash(key); uint64_t sec = clock_sec();
    for (unsigned i = base; i < base + NAT_WAYS; i++) {
        struct nat_value *v = &nat_cache[i];
        if (v->used && v->expires > sec && nat_equal(&v->key, key)) {
            *remote = v->remote; *out = v->out; v->seen = sec; nat_hits++; return 1;
        }
    }
    return 0;
}
#include "connections.h"
static int nat_callback(enum nf_conntrack_msg_type type, struct nf_conntrack *ct, void *data) {
    (void)data;
    if (!nfct_attr_is_set(ct, ATTR_ORIG_L3PROTO) || nfct_get_attr_u8(ct, ATTR_ORIG_L3PROTO) != AF_INET) return NFCT_CB_CONTINUE;
    if (auto_candidate && type != NFCT_T_DESTROY && nfct_attr_is_set(ct, ATTR_ORIG_IPV4_SRC) && nfct_attr_is_set(ct, ATTR_ORIG_IPV4_DST)) {
        uint32_t src = ntohl(nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC)), dst = ntohl(nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_DST));
        uint32_t status = nfct_attr_is_set(ct, ATTR_STATUS) ? nfct_get_attr_u32(ct, ATTR_STATUS) : 0;
        int dnat_forward = (status & IPS_DST_NAT) && nfct_attr_is_set(ct, ATTR_REPL_IPV4_SRC) && auto_remote(ntohl(nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC)));
        if (auto_remote(src) && (auto_remote(dst) || dnat_forward)) atomic_store(&auto_request, 1);
    }
    const enum nf_conntrack_attr required[] = {ATTR_ORIG_IPV4_SRC, ATTR_ORIG_IPV4_DST, ATTR_REPL_IPV4_SRC, ATTR_REPL_IPV4_DST,
        ATTR_ORIG_L4PROTO, ATTR_ORIG_PORT_SRC, ATTR_ORIG_PORT_DST, ATTR_REPL_PORT_SRC, ATTR_REPL_PORT_DST, ATTR_STATUS};
    for (unsigned i = 0; i < sizeof required / sizeof required[0]; i++) if (!nfct_attr_is_set(ct, required[i])) return NFCT_CB_CONTINUE;
    uint8_t proto = nfct_get_attr_u8(ct, ATTR_ORIG_L4PROTO);
    if (proto != IPPROTO_TCP && proto != IPPROTO_UDP) return NFCT_CB_CONTINUE;
    if (nfct_attr_is_set(ct, ATTR_ZONE) && nfct_get_attr_u16(ct, ATTR_ZONE)) return NFCT_CB_CONTINUE;
    if (nfct_attr_is_set(ct, ATTR_ORIG_ZONE) && nfct_get_attr_u16(ct, ATTR_ORIG_ZONE)) return NFCT_CB_CONTINUE;
    if (nfct_attr_is_set(ct, ATTR_REPL_ZONE) && nfct_get_attr_u16(ct, ATTR_REPL_ZONE)) return NFCT_CB_CONTINUE;
    uint32_t status = nfct_get_attr_u32(ct, ATTR_STATUS);
    struct nat_key orig = {.src=ntohl(nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_SRC)), .dst=ntohl(nfct_get_attr_u32(ct, ATTR_ORIG_IPV4_DST)),
        .sport=ntohs(nfct_get_attr_u16(ct, ATTR_ORIG_PORT_SRC)), .dport=ntohs(nfct_get_attr_u16(ct, ATTR_ORIG_PORT_DST)), .proto=proto};
    struct nat_key reply = {.src=ntohl(nfct_get_attr_u32(ct, ATTR_REPL_IPV4_SRC)), .dst=ntohl(nfct_get_attr_u32(ct, ATTR_REPL_IPV4_DST)),
        .sport=ntohs(nfct_get_attr_u16(ct, ATTR_REPL_PORT_SRC)), .dport=ntohs(nfct_get_attr_u16(ct, ATTR_REPL_PORT_DST)), .proto=proto};
    uint32_t remote = orig.src; int out = 0, prefix = 0;
    /* DNAT original source is the client, even when its ASN is unknown. */
    if (!(status & IPS_DST_NAT)) {
        uint32_t a = bgplook(orig.src, &prefix), b = bgplook(orig.dst, &prefix);
        if (auto_is_local(orig.src) || (!auto_is_local(orig.dst) && ((!domestic(a) && domestic(b)) || (!a && b)))) { remote = orig.dst; out = 1; }
    }
    uint32_t owner = nfct_attr_is_set(ct, ATTR_ID) ? nfct_get_attr_u32(ct, ATTR_ID) : 0;
    unsigned timeout = nfct_attr_is_set(ct, ATTR_TIMEOUT) ? nfct_get_attr_u32(ct, ATTR_TIMEOUT) : 120;
    uint64_t expires = clock_sec() + (timeout ? timeout : 1);
    pthread_mutex_lock(&lock);
    connection_put(orig, remote, owner, expires, type == NFCT_T_DESTROY);
    if (status & (IPS_SRC_NAT | IPS_DST_NAT)) {
        nat_put(orig, remote, out, owner, expires, type == NFCT_T_DESTROY);
        nat_put(reply, remote, !out, owner, expires, type == NFCT_T_DESTROY);
    }
    pthread_mutex_unlock(&lock);
    return NFCT_CB_CONTINUE;
}
static int nat_resync(void) {
    uint32_t family = AF_INET;
    pthread_mutex_lock(&lock); nat_generation++; connections_ready = 0; pthread_mutex_unlock(&lock);
    int rc = nfct_query(nat_dump, NFCT_Q_DUMP, &family);
    if (rc == 0) {
        pthread_mutex_lock(&lock);
        for (unsigned i = 0; i < NAT_SIZE; i++) if (nat_cache[i].generation != nat_generation) nat_cache[i].used = 0;
        for (unsigned i = 0; i < CONN_SIZE; i++) if (connections[i].generation != nat_generation) connections[i].used = 0;
        connections_ready = 1;
        pthread_mutex_unlock(&lock);
    }
    return rc;
}
static void *nat_loop(void *unused) {
    (void)unused; double next = now() + 30;
    while (atomic_load(&running)) {
        struct pollfd p = {nfct_fd(nat_events), POLLIN, 0};
        int rc = poll(&p, 1, 25);
        if (rc > 0) {
            int n = nfct_catch(nat_events);
            if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                if (errno == ENOBUFS) next = 0;
                else { pthread_mutex_lock(&lock); nat_active = 0; pthread_mutex_unlock(&lock); break; }
            }
        }
        if (now() >= next) {
            if (nat_resync() < 0) { pthread_mutex_lock(&lock); nat_active = 0; pthread_mutex_unlock(&lock); break; }
            next = now() + 30;
        }
    }
    return NULL;
}
static void nat_close(void) {
    if (nat_started) { pthread_join(nat_thread, NULL); nat_started = 0; }
    if (nat_events) { nfct_close(nat_events); nat_events = NULL; }
    if (nat_dump) { nfct_close(nat_dump); nat_dump = NULL; }
}
static void nat_start(void) {
    nat_events = nfct_open(CONNTRACK, NF_NETLINK_CONNTRACK_NEW | NF_NETLINK_CONNTRACK_UPDATE | NF_NETLINK_CONNTRACK_DESTROY);
    nat_dump = nfct_open(CONNTRACK, 0);
    if (!nat_events || !nat_dump) goto fail;
    int size = 4 * 1024 * 1024;
    setsockopt(nfct_fd(nat_events), SOL_SOCKET, SO_RCVBUF, &size, sizeof size);
    struct timeval timeout = {2, 0};
    setsockopt(nfct_fd(nat_dump), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    if (nfct_callback_register(nat_events, NFCT_T_ALL, nat_callback, NULL) < 0 ||
        nfct_callback_register(nat_dump, NFCT_T_ALL, nat_callback, NULL) < 0 || nat_resync() < 0) goto fail;
    int flags = fcntl(nfct_fd(nat_events), F_GETFL);
    if (flags < 0 || fcntl(nfct_fd(nat_events), F_SETFL, flags | O_NONBLOCK) < 0) goto fail;
    nat_active = 1;
    int rc = pthread_create(&nat_thread, NULL, nat_loop, NULL);
    if (rc) { errno = rc; nat_active = 0; goto fail; }
    nat_started = 1; fprintf(stderr, "NAT conntrack: active (read-only)\n"); return;
fail:
    fprintf(stderr, "Conntrack unavailable: %s; CONNS unavailable; NAT replies may remain unresolved (CAP_NET_ADMIN required)\n", strerror(errno));
    nat_close();
}
