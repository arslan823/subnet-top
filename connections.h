/* One original tuple per conntrack entry, independent of NAT's two keys.
 * Capture never scans this table; UI copies metadata under the lock, then
 * groups connections outside it so terminal work cannot hold up capture. */
#define CONN_SIZE (1u << 18)
struct connection { struct nat_key key; uint32_t remote, route, owner, generation; uint64_t expires, seen; int used; };
struct connection_view { uint32_t remote, route; };
static struct connection connections[CONN_SIZE];
static unsigned connection_evictions;
static int connections_ready;
static void connection_put(struct nat_key key, uint32_t remote, uint32_t owner, uint64_t expires, int remove) {
    unsigned base = nat_hash(&key), victim = base; uint64_t sec = clock_sec();
    for (unsigned i = base; i < base + NAT_WAYS; i++) {
        struct connection *v = &connections[i];
        if (v->used && nat_equal(&v->key, &key)) {
            if (remove) { if (v->owner == owner) v->used = 0; return; }
            victim = i; goto write;
        }
        if (!v->used || v->expires <= sec) victim = i;
        else if (connections[victim].used && connections[victim].expires > sec && v->seen < connections[victim].seen) victim = i;
    }
    if (remove) return;
    if (connections[victim].used && connections[victim].expires > sec) connection_evictions++;
write:;
    int prefix = 0;
    connections[victim] = (struct connection){.key=key, .remote=remote, .route=bgplook(remote, &prefix), .owner=owner,
        .generation=nat_generation, .expires=expires, .seen=sec, .used=1};
}
static unsigned connection_snapshot(struct connection_view *view) {
    unsigned n = 0; uint64_t sec = clock_sec();
    for (unsigned i = 0; i < CONN_SIZE; i++) if (connections[i].used && connections[i].expires > sec)
        view[n++] = (struct connection_view){connections[i].remote, connections[i].route};
    return n;
}
