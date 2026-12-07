#define main monitor_main
#include "../subnet-top.c"
#undef main
#include <assert.h>
#include <math.h>
static int fixture_iface(const char *name) { return !strcmp(name, "eth0") || !strcmp(name, "eth1"); }
static void frame(unsigned char *p, const char *remote, int out) {
    memset(p, 0, 68); p[12] = 8; p[14] = 0x45; p[17] = 50;
    struct in_addr a; assert(inet_pton(AF_INET, remote, &a) == 1);
    memcpy(p + (out ? 30 : 26), &a.s_addr, 4);
}
int main(void) {
    FILE *routes = tmpfile(); assert(routes);
    fputs("Iface Destination Gateway Flags RefCnt Use Metric Mask\n"
          "eth0 00000000 0100000A 0003 0 0 100 00000000\n"
          "eth1 00000000 0100000A 0003 0 0 10 00000000\n"
          "lo 00000000 00000000 0001 0 0 0 00000000\n"
          "eth0 00000000 0100000A 0203 0 0 0 00000000\n", routes);
    rewind(routes); char selected[IFNAMSIZ];
    assert(auto_route(routes, selected, fixture_iface) && !strcmp(selected, "eth1")); fclose(routes);
    struct traffic s = {0}; traffic_add(&s, 100, 1, 1000000);
    assert(fabs(traffic_rate(&s, 101, 2, 1) - 4.0) < 1e-9);
    assert(fabs(traffic_rate(&s, 101, 10, 0) - 0.8) < 1e-9);
    assert(fabs(traffic_rate(&s, 101, 40, 0) - 0.2) < 1e-9);
    traffic_expire(&s, 100, 103);
    assert(traffic_rate(&s, 103, 2, 0) == 0);
    assert(fabs(traffic_rate(&s, 103, 40, 0) - 0.2) < 1e-9);
    traffic_add(&s, 103, 0, 500000);
    assert(traffic_rate(&s, 104, 2, 1) == 0);
    assert(fabs(traffic_rate(&s, 104, 2, 2) - 2.0) < 1e-9);
    traffic_expire(&s, 100, 141); assert(traffic_rate(&s, 141, 40, 0) == 0);
    assert(s.total_tx == 1000000);
    bgp_path = "turkmenistan.tsv"; bgpload(); epoch = 100;
    unsigned char p[68]; frame(p, "93.171.220.1", 1); consume(p, 64, 64, 1);
    frame(p, "185.69.185.1", 0); consume(p, 64, 64, 0);
    assert(nu == 1 && tab[used[0]].net == 51495);
    assert(traffic[used[0]].total_tx == 64 && traffic[used[0]].total_rx == 64);
    assert(providers[1].total_tx == 64 && providers[1].total_rx == 64);
    frame(p, "95.85.100.1", 1); consume(p, 64, 64, 1);
    int prefix = 0; assert(bgp[bgplook(0x5f556401, &prefix)].asn == 20661 && prefix == 24);
    assert(providers[0].total_tx == 64);
    advance(101); assert(hn == 1 && history[0][1][0] > 0);
    uint64_t before = totals.total_tx; consume(p, 12, 64, 1); assert(totals.total_tx == before);
    p[14] = 0x44; consume(p, 64, 64, 1); assert(totals.total_tx == before);
    frame(p, "95.85.100.1", 1); memmove(p + 18, p + 14, 46); p[12] = 0x81; p[13] = 0; p[16] = 8; p[17] = 0;
    consume(p, 68, 68, 1); assert(totals.total_tx == before + 68);
    consume(p, 16, 68, 1); assert(totals.total_tx == before + 68);
    unsigned char tagged[72]; memcpy(tagged, p, 16); tagged[16] = 0x81; tagged[17] = 0;
    tagged[18] = tagged[19] = 0; memcpy(tagged + 20, p + 16, 52);
    consume(tagged, 72, 72, 1); assert(totals.total_tx == before + 140);
    advance(1000); assert(traffic_rate(&totals, epoch, 40, 0) == 0);
    assert(key('B') == 0 && nu == 0 && as_mode == 0);
    key('A'); forwarding = 1;
    /* Two IP packets observed ingress AND egress on a one-arm router. */
    frame(p, "95.85.100.1", 0); consume(p, 64, 64, 0); consume(p, 64, 64, 1);
    frame(p, "95.85.100.1", 1); consume(p, 64, 64, 0); consume(p, 64, 64, 1);
    assert(nu == 1 && tab[used[0]].net == 20661);
    assert(totals.total_tx == 64 && totals.total_rx == 64 && totals.total_unresolved == 0);
    assert(providers[0].total_tx == 64 && providers[0].total_rx == 64);
    /* Unknown traffic is counted once, with its direction explicitly unresolved. */
    frame(p, "203.0.113.1", 0); consume(p, 64, 64, 0); consume(p, 64, 64, 1);
    assert(totals.total_unresolved == 64);
    assert(traffic_rate(&totals, epoch + 1, 2, 0) == 192 * 8.0 / 1e6 / 2);
    assert(hide_unknown == 1); key('U'); assert(hide_unknown == 0);
    key('U'); assert(hide_unknown == 1);
    /* A full BGP table must not turn TM <-> foreign traffic into ambiguous data. */
    char tmp[] = "/tmp/subnet-top-bgp-XXXXXX"; int fd = mkstemp(tmp); assert(fd >= 0);
    FILE *f = fdopen(fd, "w"); assert(f);
    fputs("203.0.113.0/24\t64500\t1\tForeign test AS\n", f); fclose(f);
    bgp_path = tmp; bgpload(); unlink(tmp);
    frame(p, "95.85.100.1", 0); struct in_addr foreign;
    assert(inet_pton(AF_INET, "203.0.113.1", &foreign) == 1);
    memcpy(p + 30, &foreign.s_addr, 4); consume(p, 64, 64, 0);
    assert(totals.total_rx == 128 && totals.total_unresolved == 64);
    frame(p, "95.85.100.1", 1); memcpy(p + 26, &foreign.s_addr, 4); consume(p, 64, 64, 0);
    assert(totals.total_tx == 128 && totals.total_unresolved == 64);
    /* A DNAT + MASQUERADE reply contains neither original client address. */
    reset_stats(); nat_active = 1;
    struct nf_conntrack *ct = nfct_new(); assert(ct);
    nfct_set_attr_u8(ct, ATTR_ORIG_L3PROTO, AF_INET);
    nfct_set_attr_u8(ct, ATTR_ORIG_L4PROTO, IPPROTO_UDP);
    nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_SRC, htonl(0x5f556401));
    nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_DST, htonl(0x0a000001));
    nfct_set_attr_u16(ct, ATTR_ORIG_PORT_SRC, htons(50000));
    nfct_set_attr_u16(ct, ATTR_ORIG_PORT_DST, htons(443));
    nfct_set_attr_u32(ct, ATTR_REPL_IPV4_SRC, htonl(0xc6336401));
    nfct_set_attr_u32(ct, ATTR_REPL_IPV4_DST, htonl(0x0a000001));
    nfct_set_attr_u16(ct, ATTR_REPL_PORT_SRC, htons(443));
    nfct_set_attr_u16(ct, ATTR_REPL_PORT_DST, htons(30000));
    nfct_set_attr_u32(ct, ATTR_STATUS, IPS_SRC_NAT | IPS_DST_NAT);
    nfct_set_attr_u32(ct, ATTR_TIMEOUT, 120); nfct_set_attr_u32(ct, ATTR_ID, 123);
    auto_candidate = 1; auto_nlocal = 1; auto_local[0] = 0x0a000001;
    atomic_store(&auto_request, 0); nat_callback(NFCT_T_NEW, ct, NULL);
    assert(atomic_load(&auto_request));
    /* Local application traffic must not be mistaken for forwarded traffic. */
    atomic_store(&auto_request, 0);
    nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_SRC, htonl(0x0a000001));
    nat_callback(NFCT_T_NEW, ct, NULL); assert(!atomic_load(&auto_request));
    nfct_set_attr_u32(ct, ATTR_ORIG_IPV4_SRC, htonl(0x5f556401));
    memset(nat_cache, 0, sizeof nat_cache); memset(connections, 0, sizeof connections); auto_candidate = 0;
    frame(p, "198.51.100.1", 0); p[23] = IPPROTO_UDP;
    uint32_t gateway = htonl(0x0a000001); memcpy(p+30, &gateway, 4);
    p[34] = 1; p[35] = 187; p[36] = 117; p[37] = 48; /* 443 -> 30000 */
    consume(p, 64, 64, 0); /* Reply raced NEW: defer without losing its second. */
    assert(!totals.total_tx && !totals.total_unresolved);
    nat_callback(NFCT_T_NEW, ct, NULL); pending_flush(0);
    struct connection_view cv[4]; assert(connection_snapshot(cv) == 1);
    nat_callback(NFCT_T_UPDATE, ct, NULL); assert(connection_snapshot(cv) == 1);
    assert(totals.total_tx == 64 && totals.total_unresolved == 0);
    assert(providers[0].total_tx == 64 && nu == 1 && tab[used[0]].net == 20661);
    consume(p, 64, 64, 0); assert(totals.total_tx == 128);
    struct nat_key reply = {.src=0xc6336401, .dst=0x0a000001, .sport=443, .dport=30000, .proto=IPPROTO_UDP};
    uint32_t remote; int dir;
    assert(nat_get(&reply, &remote, &dir) && remote == 0x5f556401 && dir == 1);
    nat_put(reply, remote, 1, 999, clock_sec()+100, 1); assert(nat_get(&reply, &remote, &dir));
    struct nf_conntrack *cdma = nfct_clone(ct), *agts = nfct_clone(ct); assert(cdma && agts);
    nfct_set_attr_u32(cdma, ATTR_ORIG_IPV4_SRC, htonl(0xb945b901));
    nfct_set_attr_u32(cdma, ATTR_ID, 124); nfct_set_attr_u16(cdma, ATTR_ORIG_PORT_SRC, htons(50001));
    nfct_set_attr_u16(cdma, ATTR_REPL_PORT_DST, htons(30001));
    nat_callback(NFCT_T_NEW, cdma, NULL);
    nfct_set_attr_u32(agts, ATTR_ORIG_IPV4_SRC, htonl(0x5dabdc01));
    nfct_set_attr_u32(agts, ATTR_ID, 125); nfct_set_attr_u16(agts, ATTR_ORIG_PORT_SRC, htons(50002));
    nfct_set_attr_u16(agts, ATTR_REPL_PORT_DST, htons(30002));
    nfct_set_attr_u32(agts, ATTR_STATUS, IPS_CONFIRMED); /* Count non-NAT flows too. */
    nat_callback(NFCT_T_NEW, agts, NULL); assert(connection_snapshot(cv) == 3);
    unsigned merged = 0;
    for (int i = 0; i < 3; i++) if (group_for(cv[i].remote).net == 51495) merged++;
    assert(merged == 2);
    nat_callback(NFCT_T_DESTROY, cdma, NULL); assert(connection_snapshot(cv) == 2);
    for (unsigned i = 0; i < CONN_SIZE; i++) if (connections[i].used && connections[i].owner == 125) connections[i].expires = clock_sec()-1;
    assert(connection_snapshot(cv) == 1); nfct_destroy(cdma); nfct_destroy(agts);
    nat_callback(NFCT_T_DESTROY, ct, NULL); assert(!nat_get(&reply, &remote, &dir));
    assert(connection_snapshot(cv) == 0);
    nfct_destroy(ct); nat_active = 0;
    reset_stats(); account(0x5f556401, 1, 64, epoch - SLOTS);
    assert(totals.total_tx == 64 && traffic_rate(&totals, epoch, 40, 0) == 0);
    struct nat_key visible = {.src=0x5f556401, .dst=0x0a000001, .sport=50000, .dport=443, .proto=IPPROTO_UDP};
    connection_put(visible, 0x5f556401, 999, clock_sec()+100, 0); nat_active = connections_ready = 1;
    /* Verify actual curses cells: footer stays visible and has all directions. */
    setenv("TERM", "xterm-256color", 1);
    FILE *screen_in = tmpfile(), *screen_out = tmpfile(); assert(screen_in && screen_out);
    SCREEN *screen = newterm(NULL, screen_out, screen_in); assert(screen);
    const int heights[] = {12, 30, 80};
    for (unsigned i = 0; i < sizeof heights / sizeof heights[0]; i++) {
        assert(resizeterm(heights[i], 120) == OK);
        for (int graph = 0; graph < 2; graph++) {
            graph_mode = graph; display("eth0", 100, 1);
            char text[121];
            mvinnstr(LINES-6, 0, text, 120); assert(strstr(text, "BANDWIDTH Mbps"));
            mvinnstr(LINES-5, 0, text, 120); assert(!strncmp(text, "RX", 2));
            mvinnstr(LINES-4, 0, text, 120); assert(!strncmp(text, "TX", 2));
            mvinnstr(LINES-3, 0, text, 120); assert(!strncmp(text, "TOTAL", 5));
            mvinnstr(1, 0, text, 120); assert(!strstr(text, "Cumulative"));
            if (!graph) {
                mvinnstr(2, 0, text, 120); assert(strstr(text, "CONNS"));
                mvinnstr(3, 22, text, 7); assert(atoi(text) == 1);
            } else if (heights[i] >= 16) {
                mvinnstr(2, 0, text, 120); assert(strstr(text, "CONNS 1"));
            }
        }
    }
    endwin(); delscreen(screen); fclose(screen_in); fclose(screen_out);
    puts("statistics, parser, VLAN, longest-prefix, merger, idle expiry, curses footer: PASS");
    return 0;
}
