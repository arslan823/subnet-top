#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <pcap/pcap.h>
#include <pthread.h>
#include <stdatomic.h>
#include <locale.h>
#include <ncursesw/curses.h>
#include "stats.h"
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#define N (1u<<17)
#define MAXRULE 4096
struct rule {uint32_t net,mask; int bits;};
struct entry {uint32_t net; int bits,used; uint32_t route; uint64_t tx,rx; unsigned index;};
static struct rule rules[MAXRULE]; static int nr,custom=1,bits=24,sortmode=0;
static struct entry tab[N], rows[N]; static unsigned used[N],nu; static uint64_t tx,rx,overflow;
static volatile sig_atomic_t stop;
static void finish(int x){(void)x;stop=1;}
static uint32_t mask(int b){return b?UINT32_MAX<<(32-b):0;}
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static int number(const char*s,int lo,int hi){char *e;long v=strtol(s,&e,10);if(!*s||*e||v<lo||v>hi){fprintf(stderr,"Invalid number: %s\n",s);exit(2);}return (int)v;}
static void load(const char *path,int required){FILE*f=fopen(path,"r");if(!f){if(required||errno!=ENOENT){perror(path);exit(2);}return;}char line[512];int ln=0;while(fgets(line,sizeof line,f)){ln++;char *s=line+strspn(line," \t");if(*s=='#'||*s=='\n'||!*s)continue;char a[64],tail;int b;struct in_addr ip; if(sscanf(s,"%63[^/]/%d %c",a,&b,&tail)<2||inet_pton(AF_INET,a,&ip)!=1||b<0||b>32||nr==MAXRULE){fprintf(stderr,"Invalid CIDR at %s:%d\n",path,ln);exit(2);}rules[nr++]=(struct rule){ntohl(ip.s_addr)&mask(b),mask(b),b};}fclose(f);}
static int rulecmp(const void*a,const void*b){return ((const struct rule*)b)->bits-((const struct rule*)a)->bits;}
/* Local BGP longest-prefix matching; no per-packet network calls. */
struct bgpnode {uint32_t child[2], asn, nameid, peers;};
static struct bgpnode *bgp; static uint32_t bn=1,bc;
static char **names; static uint32_t nn=1,nc;
static const char *bgp_path="/var/lib/subnet-top/bgp.tsv";
static int bgp_on=1, as_mode=1, hide_unknown=1;
static void *grow(void *p,size_t n){void *q=realloc(p,n);if(!q){perror("realloc");exit(1);}return q;}
static uint32_t node(void){if(bn>=bc){uint32_t old=bc;bc=bc?bc*2:65536;bgp=grow(bgp,(size_t)bc*sizeof *bgp);memset(bgp+old,0,(bc-old)*sizeof *bgp);}return bn++;}
static uint32_t nameid(const char *s){if(nn>=nc){nc=nc?nc*2:65536;names=grow(names,(size_t)nc*sizeof *names);}names[nn]=strdup(s);if(!names[nn])exit(1);return nn++;}
static void bgpload(void){FILE *f=fopen(bgp_path,"r");if(!f)f=fopen("/usr/share/subnet-top/turkmenistan.tsv","r");if(!f)f=fopen("turkmenistan.tsv","r");if(!f){fprintf(stderr,"BGP database missing: run sudo subnet-top-update-bgp; using fixed fallback.\n");return;}node();char *line=NULL;size_t cap=0;unsigned count=0;while(getline(&line,&cap,f)>0){char *save=NULL,*cidr=strtok_r(line,"\t",&save),*as=strtok_r(NULL,"\t",&save),*peers=strtok_r(NULL,"\t",&save),*name=strtok_r(NULL,"\r\n",&save);if(!cidr||!as||!peers)continue;char *slash=strchr(cidr,'/');if(!slash)continue;*slash++=0;char *end;long b=strtol(slash,&end,10);struct in_addr ip;if(*end||b<0||b>32||inet_pton(AF_INET,cidr,&ip)!=1)continue;unsigned long a=strtoul(as,&end,10);if(*end||!a||a>UINT32_MAX)continue;unsigned long p=strtoul(peers,&end,10);if(*end||p>UINT32_MAX)continue;uint32_t addr=ntohl(ip.s_addr),j=1;for(int i=0;i<b;i++){unsigned k=(addr>>(31-i))&1;uint32_t next=bgp[j].child[k];if(!next){next=node();bgp[j].child[k]=next;}j=next;}if(!bgp[j].asn||p>bgp[j].peers||(p==bgp[j].peers&&a<bgp[j].asn)){bgp[j].asn=(uint32_t)a;bgp[j].peers=(uint32_t)p;bgp[j].nameid=nameid(name?name:"Unknown");}count++;}free(line);fclose(f);fprintf(stderr,"Loaded %u BGP records\n",count);}
static uint32_t bgplook(uint32_t ip,int *prefix){if(!bgp)return 0;uint32_t j=1,best=0;for(int i=0;j&&i<=32;i++){if(bgp[j].asn){best=j;*prefix=i;}if(i==32)break;j=bgp[j].child[(ip>>(31-i))&1];}return best;}

static const char *provider(uint32_t route){if(!route)return "Other / unknown";switch(bgp[route].asn){case 20661:return "TurkmenTelecom";case 51495:case 205471:return "AGTS";case 219194:return "TurkmenDomain";case 201558:return "TFEB Bank";case 59974:return "TMCell";case 204579:return "Turkmen Hemrasi";default:return names[bgp[route].nameid];}}
struct group_key { uint32_t net, route; int bits; };
static struct group_key group_for(uint32_t ip) {
    int b = bits; uint32_t net = ip & mask(b), route = 0;
    if (bgp_on && (route = bgplook(ip, &b))) net = ip & mask(b);
    else if (custom) for (int i = 0; i < nr; i++) if ((ip & rules[i].mask) == rules[i].net) { net = rules[i].net; b = rules[i].bits; break; }
    if (bgp_on && as_mode) { net = route ? bgp[route].asn : 0; if (net == 205471) net = 51495; b = -1; }
    return (struct group_key){net, route, b};
}
static unsigned group_hash(uint32_t net, int b) {
    unsigned j = (unsigned)(((uint64_t)net * 2654435761u) ^ ((uint32_t)b * 2246822519u));
    return (j ^ (j >> 16)) & (N-1);
}
static unsigned add(uint32_t ip, int out, unsigned len) {
    struct group_key k = group_for(ip); unsigned j = group_hash(k.net, k.bits);
    while (tab[j].used && (tab[j].net != k.net || tab[j].bits != k.bits)) j = (j+1) & (N-1);
    if (!tab[j].used) {
        if (nu >= N-1) { overflow += len; return N; }
        tab[j] = (struct entry){.net=k.net, .bits=k.bits, .used=1, .route=k.route}; used[nu++] = j;
    }
    if (out > 0) tab[j].tx += len; else if (out == 0) tab[j].rx += len;
    return j;
}
/* Capture owns pcap; curses is used only by the main thread. The mutex protects
 * bounded batches and snapshots, never terminal output or sorting. */
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static struct traffic traffic[N], totals, providers[2];
static uint64_t epoch;
static atomic_int running = 1;
static char capture_error[PCAP_ERRBUF_SIZE];
static pcap_t *capture;
static unsigned char local_mac[6];
static int forwarding;
#include "autodetect.h"
static unsigned drops, received, ifdrops;
static double row_rates[N][3];
#define HIST 900
static double history[HIST][2][2];
static unsigned hp, hn;
static int graph_mode, window_sec = 60, scale_mode;
static uint64_t clock_sec(void) { return (uint64_t)now(); }
static int domestic(uint32_t route) {
    if (!route) return 0;
    switch (bgp[route].asn) {
        case 20661: case 51495: case 205471: case 219194:
        case 201558: case 59974: case 204579: return 1;
        default: return 0;
    }
}
#include "nat.h"
static void reset_stats(void);
static void auto_switch(void) {
    if (!auto_mode || forwarding || !atomic_load(&auto_request)) return;
    if (pcap_setdirection(capture, PCAP_D_IN) < 0) {
        snprintf(capture_error, sizeof capture_error, "Automatic ingress capture: %s", pcap_geterr(capture));
        atomic_store(&running, 0); return;
    }
    forwarding = 1; reset_stats();
}
static void advance(uint64_t sec) {
    if (sec <= epoch) return;
    /* Preserve idle periods as zero samples, even if the UI is slow. */
    uint64_t first = sec - epoch > HIST ? sec - HIST : epoch;
    for (uint64_t t = first; t < sec; t++) {
        for (int g = 0; g < 2; g++) for (int d = 0; d < 2; d++)
            history[hp][g][d] = t == epoch ? traffic_rate(&providers[g], epoch + 1, 1, d + 1) : 0;
        hp = (hp + 1) % HIST; if (hn < HIST) hn++;
    }
    for (unsigned i = 0; i < nu; i++) traffic_expire(&traffic[used[i]], epoch, sec);
    traffic_expire(&totals, epoch, sec);
    for (int g = 0; g < 2; g++) traffic_expire(&providers[g], epoch, sec);
    epoch = sec;
}
static void credit(struct traffic *s, uint64_t sec, int out, unsigned len) {
    if (sec <= epoch && epoch - sec >= SLOTS) {
        if (out < 0) s->total_unresolved += len;
        else if (out) s->total_tx += len;
        else s->total_rx += len;
    } else traffic_add(s, sec, out, len);
}
static void account(uint32_t ip, int out, unsigned len, uint64_t sec) {
    unsigned slot = add(ip, out, len);
    credit(&totals, sec, out, len);
    if (slot == N) return;
    credit(&traffic[slot], sec, out, len);
    uint32_t route = tab[slot].route, asn = route ? bgp[route].asn : 0;
    int g = asn == 20661 ? 0 : (asn == 51495 || asn == 205471) ? 1 : -1;
    if (g >= 0) {
        credit(&providers[g], sec, out, len);
        if (out >= 0 && sec < epoch && epoch - sec <= hn)
            history[(hp + HIST - (epoch - sec)) % HIST][g][out ? 0 : 1] += len * 8.0 / 1e6;
    }
}
#define PENDING 4096
struct pending_nat { struct nat_key key; uint64_t sec; double until; unsigned len; uint32_t fallback_ip; int fallback_out, used; };
static struct pending_nat pending[PENDING];
static unsigned pending_next;
static void pending_flush(int force) {
    double t = now();
    for (unsigned i = 0; i < PENDING; i++) if (pending[i].used) {
        struct pending_nat *p = &pending[i]; uint32_t remote; int out;
        if (nat_active && nat_get(&p->key, &remote, &out)) { account(remote, out, p->len, p->sec); p->used = 0; }
        else if (force || t >= p->until || !nat_active) { account(p->fallback_ip, p->fallback_out, p->len, p->sec); p->used = 0; }
    }
}
static void consume(const unsigned char *p, unsigned cap, unsigned len, int out) {
    if (forwarding && out) return; /* Never count the outgoing copy of transit. */
    if (cap < 14) return;
    unsigned off = 14, proto = p[12] * 256u + p[13];
    while (proto == 0x8100 || proto == 0x88a8 || proto == 0x9100) {
        if (cap < off + 4) return;
        proto = p[off+2] * 256u + p[off+3]; off += 4;
    }
    if (proto != 0x0800 || cap < off + 20 || p[off] >> 4 != 4) return;
    unsigned ihl = (p[off] & 15) * 4;
    if (ihl < 20 || cap < off + ihl) return;
    unsigned iplen = p[off+2] * 256u + p[off+3];
    if (iplen < ihl || len < off + iplen) return;
    uint32_t ip; memcpy(&ip, p + off + (out ? 16 : 12), 4); ip = ntohl(ip);
    if (auto_candidate && !forwarding && out) {
        uint32_t src, dst; memcpy(&src, p+off+12, 4); memcpy(&dst, p+off+16, 4);
        if (auto_remote(ntohl(src)) && auto_remote(ntohl(dst))) atomic_store(&auto_request, 1);
    }
    if (forwarding) {
        uint32_t src, dst; int prefix = 0;
        memcpy(&src, p + off + 12, 4); memcpy(&dst, p + off + 16, 4);
        src = ntohl(src); dst = ntohl(dst);
        struct nat_key key = {.src=src, .dst=dst, .proto=p[off+9]};
        unsigned frag = p[off+6] * 256u + p[off+7];
        int ports = !(frag & 0x1fff) && cap >= off + ihl + 4 && iplen >= ihl + 4 && (key.proto == IPPROTO_TCP || key.proto == IPPROTO_UDP);
        if (ports) { key.sport = p[off+ihl] * 256u + p[off+ihl+1]; key.dport = p[off+ihl+2] * 256u + p[off+ihl+3]; }
        if (ports && nat_active && nat_get(&key, &ip, &out)) { account(ip, out, len, epoch); return; }
        uint32_t a = bgplook(src, &prefix), b = bgplook(dst, &prefix);
        /* A full RIS table also identifies the foreign server: prefer our
         * bundled Turkmenistan ASN set when exactly one endpoint belongs to it. */
        if (domestic(a) && !domestic(b)) b = 0;
        else if (domestic(b) && !domestic(a)) a = 0;
        /* Identify the monitored ASN endpoint, independently of Ethernet direction.
         * Ambiguous endpoints remain in total without inventing TX/RX direction. */
        if (a && !b) { ip = src; out = 0; }
        else if (b && !a) { ip = dst; out = 1; }
        else {
            uint32_t aa = a ? bgp[a].asn : 0, bb = b ? bgp[b].asn : 0;
            if (aa == 205471) aa = 51495;
            if (bb == 205471) bb = 51495;
            ip = a && b && aa == bb && as_mode ? src : 0; out = -1;
        }
        /* Replies can race the NEW event. Buffer only metadata for at most
         * 250 ms, retaining the packet's original statistics second. */
        if (ports && nat_active) {
            struct pending_nat *v = &pending[pending_next];
            if (v->used) account(v->fallback_ip, v->fallback_out, v->len, v->sec);
            *v = (struct pending_nat){.key=key, .sec=epoch, .until=now()+0.25, .len=len, .fallback_ip=ip, .fallback_out=out, .used=1};
            pending_next = (pending_next + 1) % PENDING; return;
        }
    }
    account(ip, out, len, epoch);
}
static void callback(unsigned char *unused, const struct pcap_pkthdr *h, const unsigned char *p) {
    (void)unused;
    consume(p, h->caplen, h->len, h->caplen >= 12 && !memcmp(p + 6, local_mac, 6));
}
static void *capture_loop(void *unused) {
    (void)unused;
    int fd = pcap_get_selectable_fd(capture);
    while (atomic_load(&running)) {
        struct pollfd p = {fd, POLLIN, 0};
        poll(&p, fd >= 0 ? 1 : 0, 25);
        pthread_mutex_lock(&lock);
        auto_switch();
        advance(clock_sec());
        pending_flush(0);
        int n = pcap_dispatch(capture, 512, callback, NULL);
        if (n == PCAP_ERROR) {
            snprintf(capture_error, sizeof capture_error, "%s", pcap_geterr(capture));
            atomic_store(&running, 0);
        }
        struct pcap_stat st;
        if (pcap_stats(capture, &st) == 0) { drops = st.ps_drop; received = st.ps_recv; ifdrops = st.ps_ifdrop; }
        pthread_mutex_unlock(&lock);
        /* Drain ready batches without an artificial 25 ms delay under load. */
        while (n == 512 && atomic_load(&running)) {
            pthread_mutex_lock(&lock);
            auto_switch();
            advance(clock_sec());
            static double next_flush;
            if (now() >= next_flush) { pending_flush(0); next_flush = now() + 0.025; }
            n = pcap_dispatch(capture, 512, callback, NULL);
            if (n == PCAP_ERROR) { snprintf(capture_error, sizeof capture_error, "%s", pcap_geterr(capture)); atomic_store(&running, 0); }
            pthread_mutex_unlock(&lock);
        }
    }
    pthread_mutex_lock(&lock); pending_flush(1); pthread_mutex_unlock(&lock);
    return NULL;
}
static int cmp(const void *a, const void *b) {
    const struct entry *x = a, *y = b;
    if (sortmode == 3) { int c = strcmp(provider(x->route), provider(y->route)); if (c) return c; }
    double p = row_rates[x->index][0], q = row_rates[y->index][0];
    return p < q ? 1 : p > q ? -1 : 0;
}
static void reset_stats(void) {
    for (unsigned i = 0; i < nu; i++) { unsigned j = used[i]; memset(&traffic[j], 0, sizeof traffic[j]); tab[j].used = 0; }
    nu = 0; tx = rx = overflow = 0;
    memset(&totals, 0, sizeof totals); memset(providers, 0, sizeof providers);
    memset(history, 0, sizeof history); hp = hn = 0;
    memset(pending, 0, sizeof pending); pending_next = 0;
}
static char *choose(int list) {
    struct if_nameindex *all = if_nameindex();
    if (!all) { perror("if_nameindex"); exit(1); }
    unsigned n = 0;
    for (struct if_nameindex *p = all; p->if_index; p++) printf("%u) %s\n", ++n, p->if_name);
    if (list) { if_freenameindex(all); exit(0); }
    if (!isatty(0) || !n) { fprintf(stderr, "Use -i INTERFACE\n"); exit(2); }
    printf("Select interface [1-%u]: ", n); fflush(stdout);
    char s[64]; if (!fgets(s, sizeof s, stdin)) exit(2); s[strcspn(s, "\r\n")] = 0;
    char *name = strdup(all[number(s, 1, n)-1].if_name); if_freenameindex(all); return name;
}
static void help(void) {
    puts("Subnet-Top 2.0.6\nUsage: subnet-top [-i IFACE] [-p 0..32] [-c FILE] [-f] [-t 1..60] [-n ROWS] [-l]\n"
         "A ASN, B BGP, C CIDR, +/- prefix, 1 Total, 2 TX, 3 RX, P provider, U unknown, G history, T period, S scale, H help, Q quit.\n"
         "No -i: main default-route Ethernet interface (or sole IPv4 Ethernet). Auto-detect one-arm forwarding.\n"
         "--forwarding: force ingress once. --interface-mode: force interface TX+RX. -i IFACE: override interface.\n"
         "Default: Ethernet IPv4, TX/RX relative to interface MAC. Rates: completed 2/10/40 seconds, Mbps.\n"
         "-t UI refresh seconds (capture independent), -f fixed prefix, -l interfaces. --no-update handled by launcher.");
}
static char *connection_text(char *buf, size_t size, unsigned n, int available, int approximate) {
    if (!available) snprintf(buf, size, "-");
    else snprintf(buf, size, "%s%u", approximate ? "~" : "", n);
    return buf;
}
static void panel(int g, int y, int h, int w, double data[HIST][2][2], unsigned pos, unsigned count, double scale, const char *conns) {
    char title[192];
    snprintf(title, sizeof title, "%s | CONNS %s | %ds | %.1f Mbps", g ? "AGTS (51495 + 205471)" : "TurkmenTelecom (20661)", conns, window_sec, scale);
    mvaddnstr(y, 0, title, w);
    double avg[2] = {0}, peak[2] = {0}, latest[2] = {0};
    unsigned samples = count < (unsigned)window_sec ? count : (unsigned)window_sec;
    for (unsigned i = 0; i < samples; i++) for (int d = 0; d < 2; d++) {
        double v = data[(pos + HIST - 1 - i) % HIST][g][d];
        avg[d] += v; if (v > peak[d]) peak[d] = v;
        if (!i) latest[d] = v;
    }
    if (samples) { avg[0] /= samples; avg[1] /= samples; }
    mvprintw(y + 1, 0, "TX %.2f avg %.2f peak %.2f | RX %.2f avg %.2f peak %.2f", latest[0], avg[0], peak[0], latest[1], avg[1], peak[1]);
    for (int x = 0; x < w; x++) {
        unsigned left = (unsigned)((uint64_t)x * window_sec / w), right = (unsigned)((uint64_t)(x + 1) * window_sec / w);
        if (right == left) right++;
        double v[2] = {0}; unsigned n = 0;
        for (unsigned i = left; i < right; i++) {
            unsigned age = window_sec - 1 - i;
            if (age >= count) continue;
            for (int d = 0; d < 2; d++) v[d] += data[(pos + HIST - 1 - age) % HIST][g][d];
            n++;
        }
        for (int d = 0; d < 2; d++) {
            int height = n ? (int)(v[d] / n / scale * (h - 1) + 0.5) : 0;
            if (height > h - 1) height = h - 1;
            attron(COLOR_PAIR(d + 1));
            for (int z = 0; z < height; z++) mvaddch(y + h - z, x, d ? ACS_VLINE : ACS_CKBOARD);
            attroff(COLOR_PAIR(d + 1));
        }
    }
}
static void display(const char *iface, int limit, int ui) {
    static double data[HIST][2][2];
    static struct connection_view connection_view[CONN_SIZE];
    static unsigned row_connections[N], row_slots[N];
    unsigned connection_count, provider_connections[2] = {0}, connection_partial; int count_available;
    unsigned count, pos, num, lost, recv, device_lost, ct_overflows; uint64_t omitted, total_tx, total_rx, unresolved, ct_hits, provider_bytes[2][2]; int ct_active, view_forwarding;
    double total_rate[3], tx_rate[3], rx_rate[3], unresolved_rate; const int windows[] = {2, 10, 40};
    pthread_mutex_lock(&lock);
    advance(clock_sec()); pending_flush(0); num = nu;
    ct_active = nat_active; ct_hits = nat_hits; ct_overflows = nat_overflows;
    count_available = nat_active && connections_ready;
    connection_count = count_available ? connection_snapshot(connection_view) : 0;
    connection_partial = connection_evictions;
    view_forwarding = forwarding;
    for (int g = 0; g < 2; g++) { provider_bytes[g][0] = providers[g].total_tx; provider_bytes[g][1] = providers[g].total_rx; }
    for (unsigned i = 0; i < num; i++) {
        unsigned j = used[i]; rows[i] = tab[j]; rows[i].index = i;
        for (int k = 0; k < 3; k++) row_rates[i][k] = traffic_rate(&traffic[j], epoch, windows[k], sortmode == 1 ? 1 : sortmode == 2 ? 2 : 0);
        rows[i].tx = traffic[j].total_tx; rows[i].rx = traffic[j].total_rx;
    }
    for (int k = 0; k < 3; k++) total_rate[k] = traffic_rate(&totals, epoch, windows[k], 0);
    total_tx = totals.total_tx; total_rx = totals.total_rx;
    unresolved = totals.total_unresolved;
    for (int k = 0; k < 3; k++) {
        tx_rate[k] = traffic_rate(&totals, epoch, windows[k], 1);
        rx_rate[k] = traffic_rate(&totals, epoch, windows[k], 2);
    }
    unresolved_rate = total_rate[0] - tx_rate[0] - rx_rate[0];
    lost = drops; recv = received; device_lost = ifdrops; omitted = overflow;
    memcpy(data, history, sizeof data); count = hn; pos = hp;
    pthread_mutex_unlock(&lock);
    memset(row_connections, 0, sizeof row_connections); memset(row_slots, 0xff, sizeof row_slots);
    for (unsigned i = 0; i < num; i++) {
        unsigned j = group_hash(rows[i].net, rows[i].bits);
        while (row_slots[j] != UINT32_MAX) j = (j+1) & (N-1);
        row_slots[j] = i;
    }
    for (unsigned i = 0; i < connection_count; i++) {
        uint32_t route = connection_view[i].route, asn = route ? bgp[route].asn : 0;
        if (asn == 20661) provider_connections[0]++;
        else if (asn == 51495 || asn == 205471) provider_connections[1]++;
        struct group_key k = group_for(connection_view[i].remote);
        unsigned j = group_hash(k.net, k.bits);
        while (row_slots[j] != UINT32_MAX && (rows[row_slots[j]].net != k.net || rows[row_slots[j]].bits != k.bits)) j = (j+1) & (N-1);
        if (row_slots[j] == UINT32_MAX) {
            if (num >= N-1) { connection_partial = 1; continue; }
            row_slots[j] = num; rows[num] = (struct entry){.net=k.net, .bits=k.bits, .route=k.route, .used=1, .index=num};
            memset(row_rates[num], 0, sizeof row_rates[num]); num++;
        }
        row_connections[row_slots[j]]++;
    }
    qsort(rows, num, sizeof *rows, cmp);
    char tt_count[16], agts_count[16], total_count[16];
    connection_text(tt_count, sizeof tt_count, provider_connections[0], count_available, connection_partial);
    connection_text(agts_count, sizeof agts_count, provider_connections[1], count_available, connection_partial);
    connection_text(total_count, sizeof total_count, connection_count, count_available, connection_partial);
    if (!ui) { printf("%s %s 2s %.3f 10s %.3f 40s %.3f Mbps TX-bytes %llu RX-bytes %llu unresolved-bytes %llu drops %u ifdrops %u overflow-bytes %llu conntrack %s nat-hits %llu cache-evictions %u TT-TX %llu TT-RX %llu AGTS-TX %llu AGTS-RX %llu TT-CONNS %s AGTS-CONNS %s CONNS %s\n", iface, view_forwarding ? "FORWARD-ONCE" : "INTERFACE", total_rate[0], total_rate[1], total_rate[2], (unsigned long long)total_tx, (unsigned long long)total_rx, (unsigned long long)unresolved, lost, device_lost, (unsigned long long)omitted, ct_active ? "on" : "off", (unsigned long long)ct_hits, ct_overflows, (unsigned long long)provider_bytes[0][0], (unsigned long long)provider_bytes[0][1], (unsigned long long)provider_bytes[1][0], (unsigned long long)provider_bytes[1][1], tt_count, agts_count, total_count); fflush(stdout); return; }
    erase();
    if (LINES < 12 || COLS < 60) { mvaddnstr(0, 0, "Resize terminal to at least 60x12; Q quits", COLS - 1); refresh(); return; }
    mvprintw(0, 0, "SUBNET-TOP 2.0.6 | %s | %s | %s Mbps", iface, as_mode ? "ASN" : bgp_on ? "BGP" : custom ? "CIDR" : "fixed", sortmode == 1 ? "TX" : sortmode == 2 ? "RX" : "TOTAL");
    printw(" | %s%s", view_forwarding ? "FORWARD-ONCE" : "INTERFACE TX+RX", auto_mode ? " AUTO" : "");
    if (graph_mode) {
        double scale = 1; static const double fixed[] = {0, 100, 200, 500, 1000};
        for (unsigned i = 0; i < count && i < (unsigned)window_sec; i++) for (int g = 0; g < 2; g++) for (int d = 0; d < 2; d++)
            if (data[(pos + HIST - 1 - i) % HIST][g][d] > scale) scale = data[(pos + HIST - 1 - i) % HIST][g][d];
        if (scale_mode) scale = fixed[scale_mode];
        int h = (LINES - 12) / 2;
        char tt[16], agts[16];
        connection_text(tt, sizeof tt, provider_connections[0], count_available, connection_partial);
        connection_text(agts, sizeof agts, provider_connections[1], count_available, connection_partial);
        if (h >= 2) { panel(0, 2, h, COLS - 1, data, pos, count, scale, tt); panel(1, h + 4, h, COLS - 1, data, pos, count, scale, agts); }
        else mvprintw(2, 0, "History needs at least 16 rows");
    } else {
        mvprintw(2, 0, "%-21s %7s %9s %9s %9s", "NETWORK / PROVIDER", "CONNS", "2s", "10s", "40s");
        double maximum = 0;
        for (unsigned i = 0; i < num; i++) if ((!hide_unknown || rows[i].route) && row_rates[rows[i].index][0] > maximum) maximum = row_rates[rows[i].index][0];
        if (maximum < 0.001) maximum = 1;
        unsigned shown = 0;
        for (unsigned i = 0; i < num && shown < (unsigned)limit && shown < (unsigned)(LINES - 9); i++) {
            struct entry *e = &rows[i]; if (hide_unknown && !e->route) continue;
            char label[128];
            if (e->bits < 0) {
                if (!e->route) snprintf(label, sizeof label, "Other / unknown");
                else if (e->net == 51495) snprintf(label, sizeof label, "AS51495+205471 AGTS");
                else snprintf(label, sizeof label, "AS%u %s", e->net, provider(e->route));
            }
            else { char ip[INET_ADDRSTRLEN]; struct in_addr a = {htonl(e->net)}; inet_ntop(AF_INET, &a, ip, sizeof ip); snprintf(label, sizeof label, "%s/%d %s", ip, e->bits, provider(e->route)); }
            int y = 3 + shown++; double *r = row_rates[e->index];
            char conns[16]; connection_text(conns, sizeof conns, row_connections[e->index], count_available, connection_partial);
            mvprintw(y, 0, "%-21.21s %7s %9.3f %9.3f %9.3f", label, conns, r[0], r[1], r[2]);
            int width = COLS > 66 ? COLS - 66 : 0, bar = (int)(r[0] / maximum * width); if (bar > width) bar = width;
            attron(COLOR_PAIR(1)); for (int x = 0; x < bar; x++) mvaddch(y, 64 + x, ACS_CKBOARD); attroff(COLOR_PAIR(1));
        }
    }
    mvprintw(LINES-6, 0, "%-14s %10s %10s %10s", "BANDWIDTH Mbps", "2s", "10s", "40s");
    mvprintw(LINES-5, 0, "%-14s %10.3f %10.3f %10.3f", "RX", rx_rate[0], rx_rate[1], rx_rate[2]);
    mvprintw(LINES-4, 0, "%-14s %10.3f %10.3f %10.3f", "TX", tx_rate[0], tx_rate[1], tx_rate[2]);
    mvprintw(LINES-3, 0, "%-14s %10.3f %10.3f %10.3f", "TOTAL", total_rate[0], total_rate[1], total_rate[2]);
    char status[256];
    snprintf(status, sizeof status, "drops %u (%.2f%%) ifdrops %u | unresolved 2s %.3f Mbps | CT %s hits %llu evictions %u", lost, recv ? lost * 100.0 / recv : 0, device_lost, unresolved_rate, ct_active ? "on" : "off", (unsigned long long)ct_hits, ct_overflows);
    mvaddnstr(LINES-2, 0, status, COLS - 1);
    mvaddnstr(LINES-1, 0, "[A] ASN [B] BGP [G] History [1/2/3] Sort [H] Help [Q] Quit", COLS - 1);
    if (omitted) mvprintw(1, 0, "Capacity reached: %llu ungrouped bytes", (unsigned long long)omitted);
    refresh();
}
static int key(int ch) {
    if (ch >= 'a' && ch <= 'z') ch -= 'a' - 'A';
    if (ch == 'Q') return 1;
    pthread_mutex_lock(&lock);
    if (ch == 'G') graph_mode = !graph_mode;
    else if (ch == 'S') scale_mode = (scale_mode + 1) % 5;
    else if (ch == 'T') window_sec = window_sec == 60 ? 300 : window_sec == 300 ? 900 : 60;
    else if (ch >= '1' && ch <= '3') sortmode = ch - '1';
    else if (ch == 'P') sortmode = 3;
    else if (ch == 'U') hide_unknown = !hide_unknown;
    else if (ch == 'A' || ch == 'B' || ch == 'C' || ch == '+' || ch == '-') {
        if (ch == 'A' || ch == 'B') { bgp_on = 1; as_mode = ch == 'A'; graph_mode = 0; }
        else if (ch == 'C') { bgp_on = 0; as_mode = 0; custom = !custom; }
        else { bits += ch == '+' ? bits < 32 : -(bits > 0); }
        reset_stats();
    }
    pthread_mutex_unlock(&lock);
    return 0;
}
static int open_capture(const char *iface) {
    char err[PCAP_ERRBUF_SIZE]; capture = pcap_create(iface, err);
    if (!capture) { fprintf(stderr, "%s\n", err); return -1; }
    if (pcap_set_snaplen(capture, 128) || pcap_set_promisc(capture, 0) || pcap_set_timeout(capture, 32) || pcap_set_buffer_size(capture, 64 * 1024 * 1024)) return -1;
    int rc = pcap_activate(capture);
    if (rc < 0) { fprintf(stderr, "%s\n", pcap_geterr(capture)); return -1; }
    if (rc > 0) fprintf(stderr, "pcap: %s\n", pcap_statustostr(rc));
    if (pcap_datalink(capture) != DLT_EN10MB) { fprintf(stderr, "Ethernet link type required (no any/tunnel capture)\n"); return -1; }
    if (forwarding && pcap_setdirection(capture, PCAP_D_IN) < 0) { fprintf(stderr, "Ingress capture: %s\n", pcap_geterr(capture)); return -1; }
    if (pcap_setnonblock(capture, 1, err) < 0) { fprintf(stderr, "%s\n", err); return -1; }
    int fd = socket(AF_INET, SOCK_DGRAM, 0); struct ifreq req = {0};
    snprintf(req.ifr_name, sizeof req.ifr_name, "%s", iface);
    if (fd < 0) return -1;
    int ok = ioctl(fd, SIOCGIFHWADDR, &req); close(fd);
    if (ok < 0 || req.ifr_hwaddr.sa_family != 1) { fprintf(stderr, "Ethernet MAC required (loopback unsupported)\n"); return -1; }
    memcpy(local_mac, req.ifr_hwaddr.sa_data, 6); return 0;
}
int main(int argc, char **argv) {
    char *iface = NULL, *path = "/etc/subnet-top/networks.conf"; int req = 0, interval = 1, limit = 30, opt, override = -1;
    static const struct option opts[] = {{"help", 0, NULL, 'h'}, {"version", 0, NULL, 'v'}, {"forwarding", 0, NULL, 'F'}, {"interface-mode", 0, NULL, 'I'}, {NULL, 0, NULL, 0}};
    while ((opt = getopt_long(argc, argv, "i:p:c:ft:n:lhv", opts, NULL)) != -1) switch (opt) {
        case 'i': iface = optarg; break; case 'p': bits = number(optarg, 0, 32); break;
        case 'F': override = 1; break; case 'I': override = 0; break;
        case 'c': path = optarg; req = 1; break; case 'f': custom = bgp_on = as_mode = 0; break;
        case 't': interval = number(optarg, 1, 60); break; case 'n': limit = number(optarg, 1, 10000); break;
        case 'l': choose(1); return 0; case 'v': puts("2.0.6"); return 0; case 'h': help(); return 0; default: help(); return 2;
    }
    if (optind != argc) { help(); return 2; }
    if (!iface) iface = auto_interface();
    if (!iface) { fprintf(stderr, "Cannot determine the primary Ethernet interface; use -i IFACE (-l lists interfaces)\n"); return 2; }
    auto_mode = override < 0; forwarding = override > 0; auto_topology(iface);
    load(path, req); qsort(rules, nr, sizeof *rules, rulecmp); bgpload();
    nat_start();
    if (auto_candidate && atomic_load(&auto_request)) forwarding = 1;
    if (open_capture(iface) < 0) { atomic_store(&running, 0); nat_close(); if (capture) pcap_close(capture); return 1; }
    fprintf(stderr, "Subnet-Top: %s | %s%s\n", iface, forwarding ? "FORWARD-ONCE" : "INTERFACE TX+RX", auto_mode ? " (auto)" : " (manual)");
    signal(SIGINT, finish); signal(SIGTERM, finish); epoch = clock_sec();
    int ui = isatty(0) && isatty(1); setlocale(LC_ALL, "");
    if (ui) { initscr(); cbreak(); noecho(); curs_set(0); timeout(100); if (has_colors()) { start_color(); use_default_colors(); init_pair(1, COLOR_GREEN, -1); init_pair(2, COLOR_CYAN, -1); } }
    pthread_t thread; int rc = pthread_create(&thread, NULL, capture_loop, NULL);
    if (rc) { if (ui) endwin(); fprintf(stderr, "pthread_create: %s\n", strerror(rc)); atomic_store(&running, 0); nat_close(); pcap_close(capture); return 1; }
    double next = 0; int helping = 0;
    while (!stop && atomic_load(&running)) {
        if (now() >= next && !helping) { display(iface, limit, ui); next = now() + interval; }
        if (ui) {
            int ch = getch();
            if (ch == 'h' || ch == 'H') { helping = !helping; erase(); if (helping) { mvaddstr(0, 0, "2/10/40s completed-second means; startup zero-filled.\n1 total, 2 TX, 3 RX, P provider; U unknown\nA ASN, B BGP, C CIDR/fixed; +/- prefix (resets stats)\nG history, T 60/300/900 seconds, S scale\nH close help; Q quit"); refresh(); } else next = 0; }
            else if (ch != ERR && ch != KEY_RESIZE) { if (key(ch)) break; next = 0; }
        } else { struct timespec delay = {0, 100000000}; nanosleep(&delay, NULL); }
    }
    atomic_store(&running, 0); pthread_join(thread, NULL);
    nat_close();
    if (ui) endwin();
    pcap_close(capture);
    if (*capture_error) { fprintf(stderr, "Capture failed: %s\n", capture_error); return 1; }
    return 0;
}
