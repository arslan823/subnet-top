/* Startup topology and default-route selection. No shell commands or changes
 * to the host network configuration. */
static uint32_t auto_local[1024];
static unsigned auto_nlocal;
static int auto_mode, auto_candidate;
static atomic_int auto_request;
static int auto_is_local(uint32_t ip) {
    if ((ip & 0xff000000u) == 0x7f000000u) return 1;
    for (unsigned i = 0; i < auto_nlocal; i++) if (auto_local[i] == ip) return 1;
    return 0;
}
static int auto_remote(uint32_t ip) {
    return ip && ip < 0xe0000000u && !auto_is_local(ip);
}
static int auto_usable(const char *name) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0); if (fd < 0) return 0;
    struct ifreq req = {0}; snprintf(req.ifr_name, sizeof req.ifr_name, "%s", name);
    int ok = ioctl(fd, SIOCGIFFLAGS, &req) == 0 && (req.ifr_flags & IFF_UP) && !(req.ifr_flags & IFF_LOOPBACK);
    if (ok) ok = ioctl(fd, SIOCGIFHWADDR, &req) == 0 && req.ifr_hwaddr.sa_family == 1;
    close(fd); return ok;
}
static int auto_route(FILE *f, char *result, int (*usable)(const char *)) {
    char line[512], name[IFNAMSIZ]; unsigned long best = ~0ul; result[0] = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long dest, gateway, flags, metric, netmask;
        if (sscanf(line, "%15s %lx %lx %lx %*u %*u %lu %lx", name, &dest, &gateway, &flags, &metric, &netmask) != 6) continue;
        if (dest || netmask || !(flags & 1) || (flags & 0x200) || !usable(name)) continue;
        if (!*result || metric < best || (metric == best && strcmp(name, result) < 0)) {
            snprintf(result, IFNAMSIZ, "%s", name); best = metric;
        }
    }
    return *result != 0;
}
static char *auto_interface(void) {
    char result[IFNAMSIZ] = {0}; FILE *f = fopen("/proc/net/route", "r");
    if (f) { auto_route(f, result, auto_usable); fclose(f); }
    if (*result) return strdup(result);
    /* A namespace or isolated host need not have a default route. */
    struct ifaddrs *all;
    if (getifaddrs(&all) == 0) {
        for (struct ifaddrs *p = all; p; p = p->ifa_next) if (p->ifa_addr && p->ifa_addr->sa_family == AF_INET && auto_usable(p->ifa_name)) {
            if (*result && strcmp(result, p->ifa_name)) { result[0] = 0; break; }
            snprintf(result, sizeof result, "%s", p->ifa_name);
        }
        freeifaddrs(all);
    }
    return *result ? strdup(result) : NULL;
}
static void auto_topology(const char *iface) {
    struct ifaddrs *all; char sole[IFNAMSIZ] = {0}; int multiple = 0;
    if (getifaddrs(&all) != 0) return;
    for (struct ifaddrs *p = all; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (auto_nlocal < sizeof auto_local / sizeof auto_local[0])
            auto_local[auto_nlocal++] = ntohl(((struct sockaddr_in *)p->ifa_addr)->sin_addr.s_addr);
        if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
        if (!*sole) snprintf(sole, sizeof sole, "%s", p->ifa_name);
        else if (strcmp(sole, p->ifa_name)) multiple = 1;
    }
    freeifaddrs(all);
    int enabled = 0; FILE *f = fopen("/proc/sys/net/ipv4/ip_forward", "r");
    if (f) { if (fscanf(f, "%d", &enabled) != 1) enabled = 0; fclose(f); }
    auto_candidate = auto_mode && enabled && !multiple && !strcmp(sole, iface) && auto_usable(iface);
}
