// Runs in the lwIP core. No packet data or hostnames are retained.
enum { EARLY, DOMAIN_REVERSE, TRIPLE_REVERSE, UNCHANGED, VARIANTS };
typedef struct {
    atomic_uint starts, acked, hellos, streaming;
} result_t;
static result_t results[VARIANTS];
static unsigned round_robin;
static int preferred=-1;
static uint32_t preferred_until;
static unsigned consecutive_failures;
static atomic_uint cdn_bytes, cdn_tx, bad_sum, tx_error, tx_missing;

static unsigned choose_variant(uint32_t now)
{
    if (preferred>=0 && (int32_t)(preferred_until-now)>0 && consecutive_failures<3)
        return (unsigned)preferred;
    preferred=-1;
    return round_robin++%VARIANTS;
}

static void record_progress(attempt_t *f, uint32_t now, size_t bytes, bool accepted)
{
    result_t *r=&results[f->variant];
    if (accepted && !f->acked) {
        f->acked=true;
        r->acked++;
    }
    f->last_rx=now;
    f->bytes+=bytes;
    cdn_bytes+=bytes;
}

static void confirm_download(attempt_t *f, uint32_t now, uint32_t received)
{
    if (!f->streaming && f->acked && f->bytes>=65536 && received>=65536 && received<=f->bytes) {
        result_t *r=&results[f->variant];
        f->streaming=true;
        r->streaming++;
        preferred=f->variant;
        consecutive_failures=0;
        preferred_until=now+120000;
    }
}

static uint32_t net32(const uint8_t *p)
{
    return ((uint32_t)p[0]<<24) | ((uint32_t)p[1]<<16) | (p[2]<<8) | p[3];
}

static void check_client_ack(const uint8_t *ip, size_t n)
{
    if (n<40 || ip[0]!=0x45 || ip[9]!=6 || ip[22]!=1 || ip[23]!=187 ||
        (ip[6]&0x3f) || ip[7] || (ip[33]&0x16)!=0x10) return;
    uint32_t now=sys_now();
    for (unsigned j=0;j<32;j++) {
        attempt_t *f=&recent[(cursor-1-j)%32];
        if (!f->video || now-f->last_rx>60000 || memcmp(f->key,ip+12,12)) continue;
        confirm_download(f,now,net32(ip+28)-net32(f->key+16));
        return;
    }
}

static void track_download(const uint8_t *ip, size_t n)
{
    if (n<40 || ip[0]!=0x45 || ip[9]!=6 || ip[20]!=1 || ip[21]!=187 ||
        (ip[6]&0x3f) || ip[7] || !(ip[33]&16) || (ip[33]&6)) return;
    size_t end=ip[2]*256u+ip[3], h=20+(ip[32]>>4)*4;
    if (end>n || h<40 || h>end) return;
    uint32_t now=sys_now();
    for (unsigned j=0;j<32;j++) {
        attempt_t *f=&recent[(cursor-1-j)%32];
        if (!f->video || now-f->last_rx>60000 ||
            memcmp(f->key+4,ip+12,4) || memcmp(f->key,ip+16,4) ||
            memcmp(f->key+8,ip+22,2)) continue;
        uint32_t ack=net32(ip+28)-net32(f->key+12);
        if (ack>0x7fffffffu) return;
        record_progress(f,now,end-h,ack>=f->payload);
        return;
    }
}

static int send_split(struct pbuf *p, struct netif *in, attempt_t *f, split_t plan, size_t n)
{
    const uint8_t *ip=p->payload;
    const size_t h=plan.header;
    size_t cuts[4]={0,plan.cut,n-h,0};
    unsigned count=2;
    bool reverse=cfg.mode==3 && !f->retry;
    if (f->video && cfg.mode==3) {
        if (f->variant==UNCHANGED) return 0;
        cuts[1]=plan.domain_cut;
        if (f->variant!=DOMAIN_REVERSE && !f->retry) {
            cuts[2]=plan.domain_cut;
            cuts[1]=1;
            cuts[3]=n-h;
            count=3;
            reverse=f->variant==TRIPLE_REVERSE;
        }
    }
    struct pbuf *parts[3]={0};
    for (unsigned i=0;i<count;i++) {
        if (cuts[i]>=cuts[i+1] || cuts[i+1]>n-h) goto fallback;
        parts[i]=pbuf_alloc(PBUF_LINK,h+cuts[i+1]-cuts[i],PBUF_RAM);
        if (!parts[i]) goto fallback;
        make_slice(ip,n,h,cuts[i],cuts[i+1],i,parts[i]->payload);
        parts[i]->if_idx=p->if_idx;
    }
    pbuf_free(p);
    reinject=true;
    for (unsigned i=0;i<count;i++) {
        unsigned before=cdn_tx;
        ip4_input(parts[reverse ? count-1-i : i],in);
        if (f->video && before==cdn_tx) tx_missing++;
    }
    reinject=false;
    splits++;
    return 1;
fallback:
    for (unsigned i=0;i<count;i++) if (parts[i]) pbuf_free(parts[i]);
    missed++;
    return 0;
}

