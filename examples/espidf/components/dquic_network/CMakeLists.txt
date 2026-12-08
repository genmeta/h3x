idf_component_register(SRCS "network.c" INCLUDE_DIRS "."
    REQUIRES nvs_flash esp_wifi esp_netif esp_event esp_timer esp_driver_gpio esp_system lwip)
