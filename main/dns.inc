// All UDP PCB operations are confined to the lwIP core.
#include "lwip/udp.h"
#include "lwip/tcpip.h"
#include "lwip/sys.h"
#include "esp_netif_net_stack.h"

typedef struct {
    ip_addr_t client;
    uint32_t started;
    uint16_t port, original, token;
} query_t;

enum { DNS_SLOTS=128 };
static query_t pending[DNS_SLOTS];
static struct udp_pcb *listener, *resolver;
static atomic_uint queries, replies, dns_full, dns_nomem, dns_send_errors;

static query_t *find_token(uint16_t token)
{
    for (unsigned i=0;i<DNS_SLOTS;i++)
        if (pending[i].port && pending[i].token==token) return &pending[i];
    return NULL;
}

static void dns_receive(void *arg, struct udp_pcb *pcb, struct pbuf *p,
                        const ip_addr_t *addr, u16_t port)
{
    bool response = pcb==resolver;
    if (!p) return;
    if (!online || !resolver || !listener || !port || p->tot_len<12 || p->tot_len>1472 ||
        !!(pbuf_get_at(p,2)&0x80)!=response) goto done;
    uint16_t id = (pbuf_get_at(p,0)<<8) | pbuf_get_at(p,1);
    uint32_t now=sys_now();
    query_t *q=NULL;
    if (response) {
        if (port!=53 || !ip_addr_cmp(addr,&resolver->remote_ip)) goto done;
        q=find_token(id);
        if (!q || now-q->started>6000) goto done;
    } else {
        struct netif *ap_if=esp_netif_get_netif_impl(ap);
        if (!ip4_addr_netcmp(ip_2_ip4(addr),netif_ip4_addr(ap_if),netif_ip4_netmask(ap_if))) goto done;
        queries++;
        for (unsigned i=0;i<DNS_SLOTS;i++) {
            if (!pending[i].port || now-pending[i].started>6000) {
                q=&pending[i];
                break;
            }
        }
        if (!q) { dns_full++; goto done; }
        uint16_t token=esp_random();
        while (find_token(token)) token++;
        *q=(query_t){.client=*addr,.started=now,.port=port,.original=id,.token=token};
    }
    struct pbuf *out=pbuf_clone(PBUF_TRANSPORT,PBUF_RAM,p);
    if (!out) {
        q->port=0;
        dns_nomem++;
        goto done;
    }
    uint16_t new_id=response ? q->original : q->token;
    pbuf_put_at(out,0,new_id>>8);
    pbuf_put_at(out,1,new_id);
    err_t e=response ? udp_sendto(listener,out,&q->client,q->port) : udp_send(resolver,out);
    if (response || e!=ERR_OK) q->port=0;
    if (e!=ERR_OK) dns_send_errors++;
    else if (response) replies++;
    pbuf_free(out);
done:
    pbuf_free(p);
}

static void setup_dns(void *arg)
{
    const esp_netif_dns_info_t *dns=arg;
    struct netif *ap_if=esp_netif_get_netif_impl(ap);
    struct netif *sta_if=esp_netif_get_netif_impl(sta);
    if (!listener) {
        listener=udp_new();
        if (!listener || udp_bind(listener,netif_ip_addr4(ap_if),53)!=ERR_OK) {
            if (listener) udp_remove(listener);
            listener=NULL;
            ESP_LOGE(TAG,"DNS bind failed");
            return;
        }
        udp_bind_netif(listener,ap_if);
        udp_recv(listener,dns_receive,NULL);
    }
    memset(pending,0,sizeof(pending));
    if (resolver) udp_remove(resolver);
    resolver=udp_new();
    ip_addr_t upstream;
    ip_addr_set_ip4_u32(&upstream,dns->ip.u_addr.ip4.addr);
    if (!resolver || udp_connect(resolver,&upstream,53)!=ERR_OK) {
        if (resolver) udp_remove(resolver);
        resolver=NULL;
        ESP_LOGE(TAG,"DNS upstream failed");
        return;
    }
    udp_bind_netif(resolver,sta_if);
    udp_recv(resolver,dns_receive,NULL);
    ESP_LOGI(TAG,"DNS relay enabled");
}

