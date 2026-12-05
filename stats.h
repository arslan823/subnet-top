#ifndef SUBNET_STATS_H
#define SUBNET_STATS_H
#include <stdint.h>
#include <string.h>
#define SLOTS 41
struct traffic { uint64_t tx[SLOTS], rx[SLOTS], unresolved[SLOTS], total_tx, total_rx, total_unresolved; };
static void traffic_add(struct traffic *s, uint64_t sec, int out, unsigned len) {
    if (out < 0) { s->unresolved[sec % SLOTS] += len; s->total_unresolved += len; }
    else if (out) { s->tx[sec % SLOTS] += len; s->total_tx += len; }
    else { s->rx[sec % SLOTS] += len; s->total_rx += len; }
}
/* Use completed one-second buckets: stable windows, independent of UI refresh. */
static double traffic_rate(const struct traffic *s, uint64_t sec, int seconds, int dir) {
    uint64_t sum = 0;
    for (int i = 1; i <= seconds && sec >= (uint64_t)i; i++) {
        unsigned j = (sec - i) % SLOTS;
        if (dir != 2) sum += s->tx[j];
        if (dir != 1) sum += s->rx[j];
        if (dir == 0) sum += s->unresolved[j];
    }
    return sum * 8.0 / 1e6 / seconds;
}
static void traffic_expire(struct traffic *s, uint64_t old, uint64_t sec) {
    if (sec - old >= SLOTS) { memset(s->tx, 0, sizeof s->tx); memset(s->rx, 0, sizeof s->rx); memset(s->unresolved, 0, sizeof s->unresolved); }
    else for (uint64_t t = old + 1; t <= sec; t++) s->tx[t % SLOTS] = s->rx[t % SLOTS] = s->unresolved[t % SLOTS] = 0;
}
#endif
