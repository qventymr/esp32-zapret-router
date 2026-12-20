idf_component_register(SRCS "router.c" "packet.c" "desync_tls.c" INCLUDE_DIRS "." PRIV_REQUIRES esp_wifi esp_netif nvs_flash esp_http_server esp_timer lwip bootloader_support EMBED_TXTFILES "index.html")

