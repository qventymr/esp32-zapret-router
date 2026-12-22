#include "esp_http_server.h"
#include "lwip/sockets.h"

static bool local_request(httpd_req_t *r)
{
    struct sockaddr_in addr = {0};
    socklen_t len = sizeof(addr);
    int fd = httpd_req_to_sockfd(r);
    char host[32];
    return getsockname(fd, (struct sockaddr *)&addr, &len) == 0 &&
        addr.sin_addr.s_addr == inet_addr("192.168.4.1") &&
        getpeername(fd, (struct sockaddr *)&addr, &len) == 0 &&
        (addr.sin_addr.s_addr & inet_addr("255.255.255.0")) == inet_addr("192.168.4.0") &&
        httpd_req_get_hdr_value_str(r, "Host", host, sizeof(host)) == ESP_OK &&
        (!strcmp(host,"192.168.4.1") || !strcmp(host,"192.168.4.1:80"));
}

static esp_err_t panel(httpd_req_t *r)
{
    if (!local_request(r)) return httpd_resp_send_err(r, HTTPD_404_NOT_FOUND, "Connect to YouTube_Free to access this page.");
    httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    httpd_resp_set_hdr(r, "X-Frame-Options", "DENY");
    if (!strcmp(r->uri, "/")) {
        extern const char page[] asm("_binary_index_html_start");
        return httpd_resp_sendstr(r, page);
    }
    char auth[64];
    if (httpd_req_get_hdr_value_str(r,"X-Admin",auth,sizeof(auth)) != ESP_OK || strcmp(auth,cfg.admin)) {
        vTaskDelay(pdMS_TO_TICKS(350));
        return httpd_resp_send_err(r, HTTPD_401_UNAUTHORIZED, "Incorrect admin password.");
    }
    httpd_resp_set_type(r, "text/plain; charset=utf-8");
    if (r->method == HTTP_GET) {
        httpd_resp_set_type(r, "application/json");
        char status[640];
        wifi_sta_list_t list = {0};
        esp_wifi_ap_get_sta_list(&list);
        esp_netif_ip_info_t ip = {0};
        esp_netif_get_ip_info(sta, &ip);
        snprintf(status,sizeof(status),"{\"online\":%s,\"ip\":\"" IPSTR "\",\"clients\":%d,\"free\":%lu,\"min\":%lu",
                 online ? "true" : "false", IP2STR(&ip.ip), list.num,
                 (unsigned long)esp_get_free_heap_size(), (unsigned long)esp_get_minimum_free_heap_size());
        append_stats(status+strlen(status),sizeof(status)-strlen(status));
        httpd_resp_set_hdr(r,"X-Mode",cfg.mode==1?"1":cfg.mode==2?"2":cfg.mode==3?"3":"0");
        httpd_resp_set_hdr(r,"X-UDP",cfg.block_udp?"1":"0");
        return httpd_resp_sendstr(r,status);
    }
    char body[256];
    if (!r->content_len || r->content_len >= sizeof(body)) goto bad;
    for (size_t i=0; i<r->content_len;) {
        int n = httpd_req_recv(r,body+i,r->content_len-i);
        if (n <= 0) return ESP_FAIL;
        i += n;
    }
    if (memchr(body,0,r->content_len) || memchr(body,'\r',r->content_len)) goto bad;
    body[r->content_len]=0;
    settings_t next = cfg;
    char *fields[] = {next.ssid,next.key,next.ap_key,next.admin};
    char *p = body;
    for (int i=0; i<4; i++) {
        char *end = strchr(p,'\n');
        if (!end) goto bad;
        *end=0;
        size_t n = end-p;
        if (n) {
            if (n > (i ? 63 : 32) || (i && n<8)) goto bad;
            if (i==3 && strspn(p,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")!=n) goto bad;
            if (!i && strcmp(p,cfg.ssid) && end[1]=='\n') goto bad;
            memset(fields[i],0,i ? 64 : 33);
            memcpy(fields[i],p,n);
        }
        p = end+1;
    }
    if (strlen(p)!=2 || p[0]<'0' || p[0]>'3' || (p[1]!='0' && p[1]!='1')) goto bad;
    next.mode=p[0]-'0';
    next.block_udp=p[1]-'0';
    if (save(&next)!=ESP_OK) return httpd_resp_send_err(r,HTTPD_500_INTERNAL_SERVER_ERROR,"Could not save settings.");
    httpd_resp_sendstr(r,"Settings saved. Reconnect to YouTube_Free after the restart.");
    vTaskDelay(pdMS_TO_TICKS(700));
    esp_restart();
bad:
    return httpd_resp_send_err(r, HTTPD_400_BAD_REQUEST,"Check the field lengths and enter a password for the new network.");
}

static void panel_start(void)
{
    httpd_config_t config = HTTPD_DEFAULT_CONFIG();
    config.lru_purge_enable=true;
    config.max_open_sockets=3;
    config.stack_size=6144;
    httpd_handle_t server;
    ESP_ERROR_CHECK(httpd_start(&server,&config));
    httpd_uri_t routes[] = {
        {.uri="/",.method=HTTP_GET,.handler=panel},
        {.uri="/status",.method=HTTP_GET,.handler=panel},
        {.uri="/save",.method=HTTP_POST,.handler=panel}
    };
    for (int i=0;i<3;i++) ESP_ERROR_CHECK(httpd_register_uri_handler(server,&routes[i]));
}
