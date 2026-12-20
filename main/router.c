#include <string.h>
#include "bootloader_random.h"
#include "esp_system.h"
#include <stdatomic.h>
#include "esp_event.h"
#include "esp_wifi.h"
#include "esp_netif.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "nvs_flash.h"

typedef struct {
    char ssid[33], key[64], ap_key[64], admin[64];
    uint8_t mode, block_udp;
} settings_t;
static settings_t cfg;
static esp_netif_t *ap, *sta;
static esp_timer_handle_t retry;
static atomic_bool online, nat_ready;
static atomic_uint probes;
static const char *TAG = "router";

static esp_err_t save(const settings_t *s)
{
    nvs_handle_t h;
    esp_err_t e = nvs_open("tvrouter", NVS_READWRITE, &h);
    if (e != ESP_OK) return e;
    e = nvs_set_blob(h, "v1", s, sizeof(*s));
    if (e == ESP_OK) e = nvs_commit(h);
    nvs_close(h);
    return e;
}

static void load_settings(void)
{
    nvs_handle_t h;
    ESP_ERROR_CHECK(nvs_open("tvrouter", NVS_READWRITE, &h));
    size_t size = sizeof(cfg);
    esp_err_t e = nvs_get_blob(h, "v1", &cfg, &size);
    nvs_close(h);
    if (e == ESP_ERR_NVS_NOT_FOUND) {
        bootloader_random_enable();
        snprintf(cfg.ap_key, sizeof(cfg.ap_key), "%08lx%08lx", (unsigned long)esp_random(), (unsigned long)esp_random());
        snprintf(cfg.admin, sizeof(cfg.admin), "%08lx%08lx", (unsigned long)esp_random(), (unsigned long)esp_random());
        bootloader_random_disable();
        ESP_ERROR_CHECK(save(&cfg));

        return;
    }
    ESP_ERROR_CHECK(e);
    if (size != sizeof(cfg) || cfg.ssid[32] || cfg.key[63] || cfg.ap_key[63] || cfg.admin[63]) abort();
}

static void connect_sta(void *arg)
{
    if (*cfg.ssid && !online && esp_wifi_connect() != ESP_OK)
        esp_timer_start_once(retry, 5000000);
}

#include "dns.inc"

static void event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_AP_PROBEREQRECVED) probes++;
        if (id == WIFI_EVENT_AP_START) {
            ESP_ERROR_CHECK(esp_netif_napt_enable(ap));
            nat_ready=true;
            ESP_LOGI(TAG,"AP started, NAPT enabled");
        }
        if (id == WIFI_EVENT_AP_STOP) nat_ready=false;
        if (id == WIFI_EVENT_AP_STACONNECTED) ESP_LOGI(TAG,"AP client joined");
        if (id == WIFI_EVENT_AP_STADISCONNECTED) ESP_LOGI(TAG,"AP client left");
        if (id == WIFI_EVENT_STA_START) connect_sta(NULL);
        if (id == WIFI_EVENT_STA_DISCONNECTED) {
            online = false;
            ESP_LOGW(TAG, "STA disconnected reason=%u", ((wifi_event_sta_disconnected_t *)data)->reason);
            esp_timer_start_once(retry, 5000000);
        }
        return;
    }
    esp_timer_stop(retry);
    esp_netif_dns_info_t dns = {0};
    if (esp_netif_get_dns_info(sta, ESP_NETIF_DNS_MAIN, &dns) == ESP_OK && dns.ip.u_addr.ip4.addr) {
        if (tcpip_callback_wait(setup_dns,&dns)!=ERR_OK) ESP_LOGE(TAG,"DNS setup failed");
        ESP_LOGI(TAG, "DNS " IPSTR, IP2STR(&dns.ip.u_addr.ip4));
    }
    online = true;
    ESP_LOGI(TAG, "STA ready, heap=%lu", (unsigned long)esp_get_free_heap_size());
}

#include "transit.inc"
#include "outputs.inc"
#include "panel.inc"

#include "lwip/stats.h"
#include "lwip/lwip_napt.h"

static void snapshot_napt(void *out)
{
    ip_napt_get_stats(out);
}

void app_main(void)
{
    ESP_ERROR_CHECK(nvs_flash_init());
    load_settings();
    if (!*cfg.ssid) {
        vTaskDelay(pdMS_TO_TICKS(2500));
        printf("First setup: YouTube_Free WPA2=%s admin=%s\n", cfg.ap_key, cfg.admin);
    }
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    sta = esp_netif_create_default_wifi_sta();
    ap = esp_netif_create_default_wifi_ap();
    if (!ap || !sta) abort();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));

    wifi_config_t local = {.ap = {.ssid="YouTube_Free", .authmode=WIFI_AUTH_WPA2_PSK,
                                  .ssid_len=sizeof("YouTube_Free")-1, .ssid_hidden=0,
                                  .channel=6, .beacon_interval=100, .max_connection=3}};
    memcpy(local.ap.password, cfg.ap_key, sizeof(cfg.ap_key));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &local));
    wifi_config_t upstream = {0};
    memcpy(upstream.sta.ssid, cfg.ssid, 32);
    memcpy(upstream.sta.password, cfg.key, sizeof(cfg.key));
    upstream.sta.threshold.authmode = WIFI_AUTH_WPA2_PSK;
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &upstream));
    esp_timer_create_args_t timer = {.callback=connect_sta, .name="reconnect"};
    ESP_ERROR_CHECK(esp_timer_create(&timer, &retry));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, event, NULL));
    lan=esp_netif_get_netif_impl(ap);
    wan=esp_netif_get_netif_impl(sta);
    if (!lan || !wan) abort();
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_AP, WIFI_BW_HT20));
    ESP_ERROR_CHECK(esp_wifi_set_bandwidth(WIFI_IF_STA, WIFI_BW_HT20));
    ESP_ERROR_CHECK(esp_wifi_start());
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    ESP_ERROR_CHECK(esp_wifi_set_max_tx_power(34));
    if (!cfg.ssid[0]) {
        wifi_scan_config_t scan = {.scan_type=WIFI_SCAN_TYPE_PASSIVE, .scan_time.passive=180};
        if (esp_wifi_scan_start(&scan,true)==ESP_OK) {
            uint16_t count=0, limit=1;
            wifi_ap_record_t strongest = {0};
            esp_wifi_scan_get_ap_num(&count);
            esp_wifi_scan_get_ap_records(&limit,&strongest);
            ESP_LOGI(TAG,"Passive RX: networks=%u strongest=%d dBm ch=%u", count,
                     strongest.rssi,strongest.primary);
        } else {
            ESP_LOGW(TAG,"Passive scan failed");
        }
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_set_event_mask(0));
    }
    if (tcpip_callback_wait(install_outputs,NULL)!=ERR_OK) ESP_LOGE(TAG,"output diagnostics unavailable");
    panel_start();
    ESP_LOGI(TAG,"Ready: YouTube_Free, 192.168.4.1, mode=%u, heap=%lu", cfg.mode, (unsigned long)esp_get_free_heap_size());

    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(10000));
        wifi_config_t active = {0};
        wifi_second_chan_t second;
        uint8_t channel=0;
        int8_t power=0;
        esp_netif_dhcp_status_t dhcp=ESP_NETIF_DHCP_INIT;
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_get_config(WIFI_IF_AP,&active));
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_get_channel(&channel,&second));
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_wifi_get_max_tx_power(&power));
        ESP_ERROR_CHECK_WITHOUT_ABORT(esp_netif_dhcps_get_status(ap,&dhcp));
        struct stats_ip_napt nat={0};
        if (tcpip_callback_wait(snapshot_napt,&nat)==ERR_OK)
            ESP_LOGI(TAG,"NAPT tcp=%u udp=%u icmp=%u evict=%u",
                     (unsigned)nat.nr_active_tcp,(unsigned)nat.nr_active_udp,
                     (unsigned)nat.nr_active_icmp,(unsigned)nat.nr_forced_evictions);
        if (cfg.mode==3) report_cdn();
        if (cfg.mode) ESP_LOGI(TAG,"TLS new=%u retry=%u pass=%u video=%u retryV=%u helloV=%u",
                 (unsigned)attempts,(unsigned)retries,(unsigned)passthrough,
                 (unsigned)video_attempts,(unsigned)video_retries,(unsigned)video_hellos);
        if (cfg.mode) ESP_LOGI(TAG,"mode=%u ServerHello=%u RST=%u Alert=%u",cfg.mode,
                                     (unsigned)server_hellos,(unsigned)resets,(unsigned)alerts);
        ESP_LOGI(TAG,"DNS queries=%u replies=%u full=%u nomem=%u senderr=%u AP_RX=%u STA_RX=%u split=%u udp_drop=%u",
                 (unsigned)queries,(unsigned)replies,(unsigned)dns_full,(unsigned)dns_nomem,
                 (unsigned)dns_send_errors,(unsigned)rx_ap,(unsigned)rx_sta,(unsigned)splits,(unsigned)drops);
        ESP_LOGI(TAG,"AP %.*s hidden=%u ch=%u tx_limit=%d/4dBm up=%d DHCP=%d NAT=%d STA=%d probes=%u heap=%lu",
                 32,(char *)active.ap.ssid,active.ap.ssid_hidden,channel,power,
                 esp_netif_is_netif_up(ap),dhcp==ESP_NETIF_DHCP_STARTED,
                 (int)nat_ready,(int)online,(unsigned)probes,(unsigned long)esp_get_free_heap_size());
    }
}






