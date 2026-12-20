"""Run the actual input hook with a host-side pbuf and ip4_input stub."""
from packets import root, tmp, packet, hello, inspect
from pathlib import Path
import subprocess

tmpdir = Path(tmp.name)
source = (root / "main/transit.inc").read_text(encoding="utf-8")
hook = source[source.index("static atomic_uint rx_ap"):source.index("static void append_stats")]
wire = packet(hello("r1---sn-abcdefghijklmnop.googlevideo.com"))
cut = inspect(wire,3).cut
prefix = """
#include <stdint.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <string.h>
#include <stdlib.h>
#include <assert.h>
#include "packet.h"
struct pbuf { uint8_t bytes[1600]; void *payload; uint16_t len,tot_len; int if_idx; };
struct netif { int index; };
typedef struct { uint32_t addr; } ip4_addr_t;
#define ip4_addr_netcmp(a,b,c) ((a)->addr == 0x0204a8c0)
#define ip4_addr_cmp(a,b) 0
#define PBUF_LINK 0
#define PBUF_RAM 0
static bool online=true;
static struct { int mode,block_udp; } cfg;
static uint32_t now;
static uint32_t sys_now(void) {return now;}
static int live,fail_at,allocs;
static struct pbuf *pbuf_alloc(int layer, int n, int type) {
    if (++allocs==fail_at) return NULL;
    struct pbuf *p=calloc(1,sizeof(*p));
    live++;
    p->payload=p->bytes;
    p->len=p->tot_len=n;
    return p;
}
static void pbuf_free(struct pbuf *p) {live--;free(p);}
static void ip4_input(struct pbuf *,struct netif *);
"""
test = """
static int sent, ordered, triple, backwards;
static void ip4_input(struct pbuf *p,struct netif *in) {
    assert(!tv_input(p,in));
    assert(valid_tcp4(p->payload,p->len));
    cdn_tx++;
    if (triple) {
        size_t pos[4]={0,1,cut,sizeof(wire)-40};
        assert(sent<3);
        int i=backwards ? 2-sent : sent;
        assert(p->len==40+pos[i+1]-pos[i]);
        assert(!memcmp(p->bytes+40,wire+40+pos[i],p->len-40));
        assert(net32(p->bytes+24)==(uint32_t)(net32(wire+24)+pos[i]));
        sent++;
        pbuf_free(p);
        return;
    }
    assert(sent<2);
    int tail=cfg.mode==3 && !ordered ? !sent : sent;
    assert(p->len==(tail ? sizeof(wire)-cut : 40+cut));
    assert(!memcmp(p->bytes+40,wire+40+(tail?cut:0),p->len-40));
    sent++;
    pbuf_free(p);
}
int main(void) {
    struct netif a={1},b={2};
    lan=&a; wan=&b;
    round_robin=1;
    for(int i=1;i<=5;i++){
        cfg.mode=i<4?i:3;
        struct pbuf *p=pbuf_alloc(0,sizeof(wire),0);
        memcpy(p->payload,wire,sizeof(wire));
        cut=inspect_packet(wire,sizeof(wire),cfg.mode).cut;
        if (cfg.mode==3) cut=inspect_packet(wire,sizeof(wire),3).domain_cut;
        sent=allocs=0;
        fail_at=i>3?i-3:0;
        if (fail_at) {
            assert(!tv_input(p,lan) && sent==0 && live==1);
            pbuf_free(p);
            fail_at=0;
        } else {
            assert(tv_input(p,lan) && sent==2);
            uint8_t reply[46]={0x45,0,0,46};
            reply[9]=6;reply[20]=1;reply[21]=187;reply[32]=0x50;
            memcpy(reply+12,wire+16,4);
            memcpy(reply+24,wire+28,4);
            if(i==1) reply[33]=4;
            if(i==2){reply[40]=22;reply[41]=3;reply[45]=2;}
            if(i==3){reply[40]=21;reply[41]=3;}
            observe_reply(reply,39);
            observe_reply(reply,46);
            observe_reply(reply,46);
        }
        assert(!live);
    }
    assert(resets==1 && server_hellos==1 && alerts==1);
    assert(missed==2 && splits==3);
    assert(video_hellos==1);
    round_robin=1;
    now=16000;
    for (int j=0;j<4;j++) {
        struct pbuf *p=pbuf_alloc(0,sizeof(wire),0);
        memcpy(p->payload,wire,sizeof(wire));
        ordered=j>0;
        sent=0;
        if (j<2) assert(tv_input(p,lan)==1 && sent==2);
        else {
            assert(tv_input(p,lan)==0 && !sent && !memcmp(wire,p->payload,sizeof(wire)));
            pbuf_free(p);
        }
        assert(!live);
        now+=100;
    }
    assert(passthrough==2 && video_retries==4 && video_attempts==5);
    round_robin=1;
    now+=16000;
    struct pbuf *p=pbuf_alloc(0,sizeof(wire),0);
    memcpy(p->payload,wire,sizeof(wire));
    ordered=sent=0;
    assert(tv_input(p,lan)==1 && sent==2 && !live);
    assert(video_attempts==6);
    for (int i=0;i<4;i++) {
        now+=16000;
        sent=0; triple=(i==0 || i==2); backwards=i==2; round_robin=i;
        p=pbuf_alloc(0,sizeof(wire),0);
        memcpy(p->payload,wire,sizeof(wire));
        if (i==3) {
            assert(!tv_input(p,lan) && !sent);
            pbuf_free(p);
        } else assert(tv_input(p,lan)==1 && sent==(triple?3:2));
        assert(!live);
    }
    now+=16000;
    round_robin=0;
    p=pbuf_alloc(0,sizeof(wire),0);
    memcpy(p->payload,wire,sizeof(wire));
    fail_at=allocs+3;
    assert(!tv_input(p,lan) && live==1);
    pbuf_free(p);
    uint8_t down[1440]={0x45,0,5,160};
    down[9]=6;down[20]=1;down[21]=187;down[32]=0x50;down[33]=16;
    memcpy(down+12,wire+16,4);
    memcpy(down+16,wire+12,4);
    memcpy(down+22,wire+20,2);
    down[30]=8;
    for(int j=0;j<50;j++) {
        down[26]=(uint8_t)(j*1400>>8);
        down[27]=(uint8_t)(j*1400);
        track_download(down,sizeof(down));
    }
    assert(!results[0].streaming);
    uint8_t ack[40];
    memcpy(ack,wire,40);
    ack[29]++;
    check_client_ack(ack,40);
    assert(cdn_bytes==70000 && results[0].streaming==1 && results[0].acked==1);
    assert(choose_variant(now)==0);
    assert(choose_variant(now+120001)==1);
    assert(!live);
}
"""
src = tmpdir / "transit.c"
src.write_text(prefix + hook + "\nstatic unsigned cut; static const uint8_t wire[]={" +
               ",".join(map(str,wire)) + "};\n" + test, encoding="utf-8")
exe = tmpdir / "transit.exe"
subprocess.run(["gcc","-std=c11","-Imain",str(src),"main/packet.c","main/desync_tls.c",
                "-o",str(exe)],cwd=root,check=True)
subprocess.run([str(exe)],check=True)
print("PASS: input hook order, re-entry, buffer ownership, allocation failures, reply counters")



