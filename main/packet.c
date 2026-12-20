#include <string.h>
#include "packet.h"
#include "desync_tls.h"

static unsigned read16(const uint8_t *p) { return p[0]*256u + p[1]; }
static void write16(uint8_t *p, unsigned v) { p[0]=v>>8; p[1]=v; }

static unsigned checksum(const uint8_t *p, size_t n, unsigned sum)
{
    while (n>=2) {
        sum += read16(p);
        p+=2;
        n-=2;
    }
    if (n) sum += *p << 8;
    while (sum>>16) sum=(sum&65535)+(sum>>16);
    return (~sum)&65535;
}

static unsigned tcp_sum(const uint8_t *ip, size_t n)
{
    return checksum(ip+12,n-12,6+n-20);
}

static int target(const uint8_t *s, size_t len)
{
    static const char *const names[] = {
        "youtube.com","youtu.be","youtube-nocookie.com","googlevideo.com",
        "ytimg.com","youtubei.googleapis.com","youtube.googleapis.com",
        "yt3.ggpht.com","yt4.ggpht.com","youtubeeducation.com"
    };
    if (!len || len>253 || s[0]=='.') return 0;
    for (size_t j=0;j<len;j++) {
        unsigned c=s[j]|32;
        if ((c<'a'||c>'z') && (s[j]<'0'||s[j]>'9') && s[j]!='-' && s[j]!='.') return 0;
        if (j && s[j]=='.' && s[j-1]=='.') return 0;
    }
    for (size_t i=0;i<sizeof(names)/sizeof(*names);i++) {
        size_t k=strlen(names[i]);
        if (len<k || (len>k && s[len-k-1]!='.')) continue;
        size_t j=0;
        while (j<k && (s[len-k+j]|32)==(unsigned char)names[i][j]) j++;
        if (j==k) return strcmp(names[i],"googlevideo.com")==0 ? 2 : 1;
    }
    return 0;
}

static int basic(const uint8_t *ip, size_t n)
{
    return n>=28 && n<=1500 && ip[0]==0x45 && read16(ip+2)==n &&
        !(read16(ip+6)&0xbfff) && ip[8]>1 && read16(ip+22)==443;
}

int udp443(const uint8_t *ip, size_t n)
{
    return basic(ip,n) && ip[9]==17 && read16(ip+24)==n-20;
}

split_t inspect_packet(const uint8_t *ip, size_t n, unsigned mode)
{
    split_t pass={0};
    if (!mode || !basic(ip,n) || ip[9]!=6 || n<40 || (ip[33]&0xf7)!=0x10) return pass;
    size_t h=20+(ip[32]>>4)*4;
    if (h<40 || h+44>n || ip[h]!=22 || ip[h+5]!=1) return pass;
    size_t off,len;
    if (desync_tls_find_sni(ip+h,n-h,&off,&len)) return pass;
    int kind=target(ip+h+off,len);
    if (!kind) return pass;
    if (checksum(ip,20,0) || tcp_sum(ip,n)) return pass;
    return (split_t){h,off+(mode==1 ? 1 : len/2),kind==2,
        kind==2 ? off+len-(sizeof("video.com")-1) : 0};
}

static void finish(uint8_t *ip, size_t n)
{
    write16(ip+2,n);
    write16(ip+10,0);
    write16(ip+10,checksum(ip,20,0));
    write16(ip+36,0);
    write16(ip+36,tcp_sum(ip,n));
}


int valid_tcp4(const uint8_t *ip, size_t n)
{
    return n>=40 && ip[0]==0x45 && read16(ip+2)==n && ip[9]==6 &&
           !checksum(ip,20,0) && !tcp_sum(ip,n);
}

// Payload offsets are validated by the caller before any allocation.
void make_slice(const uint8_t *ip, size_t n, size_t h, size_t begin,
                size_t end, unsigned index, uint8_t *out)
{
    memcpy(out,ip,h);
    memcpy(out+h,ip+h+begin,end-begin);
    if (end<n-h) out[33]&=~8u;
    uint32_t seq=((uint32_t)read16(ip+24)<<16) | read16(ip+26);
    seq+=begin;
    write16(out+24,seq>>16);
    write16(out+26,seq);
    write16(out+4,read16(ip+4)+index);
    finish(out,h+end-begin);
}

void make_segments(const uint8_t *ip, size_t n, split_t plan, uint8_t *a, uint8_t *b)
{
    make_slice(ip,n,plan.header,0,plan.cut,0,a);
    make_slice(ip,n,plan.header,plan.cut,n-plan.header,1,b);
}
