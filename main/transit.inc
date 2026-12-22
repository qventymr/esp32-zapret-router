#include "esp_netif_net_stack.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "router_hook.h"
#include "packet.h"

static atomic_uint rx_ap, rx_sta, splits, drops, missed;
static struct netif *lan, *wan;
static bool reinject; // only accessed in lwIP core


// Match replies before reverse NAPT by server IP and expected server sequence.
// The translated client port is unavailable here. No payloads or names retained.
static atomic_uint resets, server_hellos, alerts;
static atomic_uint attempts, retries, passthrough, video_attempts, video_retries, video_hellos;
typedef struct {
    uint8_t key[20]; // IPv4 addresses, TCP ports, client SEQ and ACK
    uint32_t started;
    uint8_t retry;
    bool valid, video, acked, streaming;
    uint8_t variant;
    uint16_t payload;
    uint32_t bytes, last_rx;
} attempt_t;
static attempt_t recent[32];
static unsigned cursor;
#include "cdn.inc"

static void observe_reply(const uint8_t *ip, size_t n)
{
    if (n<40 || ip[0]!=0x45 || ip[9]!=6 || ip[20]!=1 || ip[21]!=187 ||
        (ip[6]&0x3f) || ip[7]) return;
    size_t end=ip[2]*256u+ip[3], h=20+(ip[32]>>4)*4;
    if (end>n || h<40 || h>end) return;
    bool reset=(ip[33]&4)!=0;
    bool hello=end>=h+6 && ip[h]==22 && ip[h+1]==3 && ip[h+5]==2;
    bool alert=end>=h+5 && ip[h]==21 && ip[h+1]==3;
    if (!reset && !hello && !alert) return;
    for (unsigned i=0;i<32;i++) {
        if (!recent[i].valid || sys_now()-recent[i].started>15000 ||
            memcmp(recent[i].key+4,ip+12,4) || memcmp(recent[i].key+16,ip+24,4)) continue;
        if (reset) resets++;
        else if (hello) {
            server_hellos++;
            if (recent[i].video) {
                video_hellos++;
                if (cfg.mode==3) results[recent[i].variant].hellos++;
            }
        }
        else alerts++;
        recent[i].valid=false;
        return;
    }
}

int tv_input(struct pbuf *p, struct netif *in)
{
    if (reinject || !lan || !wan) return 0;
    if (in==wan) {
        rx_sta+=p->tot_len;
        if (cfg.mode) observe_reply(p->payload,p->len);
        return 0;
    }
    if (in!=lan) return 0;
    rx_ap+=p->tot_len;
    if ((!cfg.mode && !cfg.block_udp) || !online || p->len<28) return 0;
    const uint8_t *ip=p->payload;
    ip4_addr_t src,dst;
    memcpy(&src.addr,ip+12,4);
    memcpy(&dst.addr,ip+16,4);
    if (!ip4_addr_netcmp(&src,netif_ip4_addr(lan),netif_ip4_netmask(lan)) ||
        ip4_addr_netcmp(&dst,netif_ip4_addr(lan),netif_ip4_netmask(lan)) ||
        ip4_addr_cmp(&dst,netif_ip4_addr(wan)) || ip[16]>=224) return 0;
    size_t n=((unsigned)ip[2]<<8)|ip[3];
    if (n>p->len) return 0; // chained buffers pass untouched
    if (cfg.mode==3) check_client_ack(ip,n);
    if (cfg.block_udp && udp443(ip,n)) {
        drops++;
        pbuf_free(p);
        return 1;
    }
    split_t plan=inspect_packet(ip,n,cfg.mode);
    if (!plan.cut) return 0;
    uint32_t now=sys_now();
    attempt_t *flow=NULL;
    for (unsigned i=0;i<32;i++) {
        if (recent[i].valid && now-recent[i].started<=15000 &&
            !memcmp(recent[i].key,ip+12,20)) {
            flow=&recent[i];
            break;
        }
    }
    if (!flow) {
        flow=&recent[cursor++%32];
        *flow=(attempt_t){.valid=true,.video=plan.video};
        memcpy(flow->key,ip+12,20);
        attempts++;
        if (flow->video) {
            video_attempts++;
            flow->last_rx=now;
            flow->payload=n-plan.header;
            if (cfg.mode==3) {
                flow->variant=choose_variant(now);
                results[flow->variant].starts++;
            }
        }
    } else {
        retries++;
        if (flow->video) video_retries++;
        if (cfg.mode==3 && flow->video && !flow->retry && preferred==flow->variant)
            consecutive_failures++;
        if (flow->retry<2) flow->retry++;
    }
    flow->started=now;
    // Never manufacture retransmissions. Adapt only when the client retries.
    if (cfg.mode==3 && flow->retry>=2) {
        passthrough++;
        return 0;
    }
    return send_split(p,in,flow,plan,n);
}

static void append_stats(char *buf, size_t size)
{
    static int64_t last;
    static unsigned old_up,old_down;
    int64_t now=esp_timer_get_time();
    unsigned up=rx_ap,down=rx_sta;
    int64_t dt=now-last;

    snprintf(buf,size,
        ",\"down\":%llu,\"up\":%llu,\"split\":%u,\"dropped\":%u,\"missed\":%u,"
        "\"mode\":%u,\"blocked\":%u,\"replies\":%u,\"queries\":%u,"
        "\"hello\":%u,\"rst\":%u,\"alert\":%u,\"videoHello\":%u,"
        "\"videoAttempts\":%u,\"retries\":%u,\"videoKiB\":%u}",
        (down-old_down)*8000ULL/(dt+1), (up-old_up)*8000ULL/(dt+1),
        (unsigned)splits,(unsigned)drops,(unsigned)missed,
        (unsigned)cfg.mode,(unsigned)cfg.block_udp,(unsigned)replies,(unsigned)queries,
        (unsigned)server_hellos,(unsigned)resets,(unsigned)alerts,
        (unsigned)video_hellos,(unsigned)video_attempts,(unsigned)video_retries,(unsigned)cdn_bytes/1024);
    old_up=up;
    old_down=down;
    last=now;
}
