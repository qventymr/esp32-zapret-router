// Called after NAPT and before ARP. The saved output owns the usual send path.
static netif_output_fn saved_ap, saved_sta;
static err_t lan_output(struct netif *out,struct pbuf *p,const ip4_addr_t *dst)
{
    if (cfg.mode && p->len>=40) track_download(p->payload,p->len);
    return saved_ap(out,p,dst);
}

static err_t sta_output(struct netif *out,struct pbuf *p,const ip4_addr_t *dst)
{
    bool tracked=reinject && p->len>=40 && ((uint8_t *)p->payload)[9]==6;
    if (tracked) {
        cdn_tx++;
        if (p->len==p->tot_len && !valid_tcp4(p->payload,p->len)) bad_sum++;
    }
    err_t e=saved_sta(out,p,dst);
    if (tracked && e!=ERR_OK) tx_error++;
    return e;
}

static void install_outputs(void *unused)
{
    if (lan->output && lan->output!=lan_output) {
        saved_ap=lan->output;
        lan->output=lan_output;
    }
    if (wan->output && wan->output!=sta_output) {
        saved_sta=wan->output;
        wan->output=sta_output;
    }
}

static void report_cdn(void)
{
    ESP_LOGI(TAG,"PostNAT segments=%u bad=%u err=%u missingV=%u videoBytes=%u",
        (unsigned)cdn_tx,(unsigned)bad_sum,(unsigned)tx_error,(unsigned)tx_missing,(unsigned)cdn_bytes);
    for (unsigned i=0;i<VARIANTS;i++) {
        result_t *r=&results[i];
        if (r->starts) ESP_LOGI(TAG,"CDN %u new=%u ack=%u hello=%u data64K=%u",i,
            (unsigned)r->starts,(unsigned)r->acked,(unsigned)r->hellos,(unsigned)r->streaming);
    }
}
