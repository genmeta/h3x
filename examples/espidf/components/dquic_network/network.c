#include "network.h"
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "driver/gpio.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "net/if.h"

ESP_EVENT_DEFINE_BASE(DQUIC_SETUP_EVENT);
enum { APPLY_CREDENTIALS, CLOSE_PORTAL, RESTART_SETUP };
enum { SETUP_IDLE, SETUP_CONNECTING, SETUP_FAILED, SETUP_CONNECTED };
static esp_netif_t *station, *access_point;
static esp_timer_handle_t close_timer, button_timer;
static void (*notify)(void);
static atomic_bool connected, ipv4_ready, provisioned, time_synced, ap_started;
static atomic_uint setup_state, disconnect_reason;
static bool sntp_started, setup_required;
static const char service_name[] = "smartdev", ap_password[] = "12345678";
#if CONFIG_IDF_TARGET_ESP32S3
#define BOOT_GPIO GPIO_NUM_0
#else
#define BOOT_GPIO GPIO_NUM_9
#endif

static esp_err_t save_setup_mode(bool required)
{
    nvs_handle_t storage;
    esp_err_t error = nvs_open("dquic", NVS_READWRITE, &storage);
    if (error != ESP_OK) return error;
    error = nvs_set_u8(storage, "setup_required", required);
    if (error == ESP_OK) error = nvs_commit(storage);
    nvs_close(storage);
    return error;
}

static void check_button(void *arg)
{
    static int64_t pressed_at;
    if (gpio_get_level(BOOT_GPIO) == 0) {
        if (!pressed_at) pressed_at = esp_timer_get_time();
    } else if (pressed_at) {
        bool held = esp_timer_get_time() - pressed_at >= 3000000;
        pressed_at = 0;
        // Restart only after release: BOOT low at reset selects the ROM downloader.
        if (held) esp_event_post(DQUIC_SETUP_EVENT, RESTART_SETUP, NULL, 0, 0);
    }
}

static void time_changed(struct timeval *now)
{
    atomic_store(&time_synced, true);
    printf("NETWORK: time synchronized\n");
    notify();
}

static void close_portal(void *arg)
{
    // Wi-Fi changes run on the event loop, outside the timer task.
    esp_event_post(DQUIC_SETUP_EVENT, CLOSE_PORTAL, NULL, 0, 0);
}

static void event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == DQUIC_SETUP_EVENT) {
        if (id == APPLY_CREDENTIALS) {
            esp_timer_stop(close_timer);
            // The user explicitly requested this connection. Retry transient failures,
            // including during first-time setup, before successful DHCP is persisted.
            setup_required = false;
            atomic_store(&setup_state, SETUP_CONNECTING);
            atomic_store(&disconnect_reason, 0);
            esp_wifi_disconnect();
            atomic_store(&connected, false);
            atomic_store(&ipv4_ready, false);
            ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, data));
            ESP_ERROR_CHECK(esp_wifi_connect());
            printf("PROVISIONING: credentials saved; connecting (password hidden)\n");
        } else if (id == CLOSE_PORTAL && atomic_load(&ap_started) && atomic_load(&ipv4_ready)) {
            ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
            // Keep the netif allocated: snapshots may run concurrently with this event.
            atomic_store(&ap_started, false);
            printf("PROVISIONING: complete; SoftAP stopped; HTTP/3 remains on station\n");
        } else if (id == RESTART_SETUP) {
            ESP_ERROR_CHECK(save_setup_mode(true));
            printf("PROVISIONING: BOOT held; restarting into browser setup\n");
            esp_restart();
        }
    } else if (base == WIFI_EVENT) {
        if (id == WIFI_EVENT_AP_START) {
            atomic_store(&ap_started, true);
            esp_netif_create_ip6_linklocal(access_point);
        } else if (id == WIFI_EVENT_AP_STOP) {
            atomic_store(&ap_started, false);
        } else if (id == WIFI_EVENT_STA_START) {
            wifi_config_t saved;
            ESP_ERROR_CHECK(esp_wifi_get_config(WIFI_IF_STA, &saved));
            if (saved.sta.ssid[0] && !setup_required) {
                atomic_store(&setup_state, SETUP_CONNECTING);
                ESP_ERROR_CHECK(esp_wifi_connect());
                printf("PROVISIONING: saved credentials; connecting\n");
            }
        } else if (id == WIFI_EVENT_STA_CONNECTED) {
            atomic_store(&connected, true);
            esp_netif_create_ip6_linklocal(station);
            printf("NETWORK: Wi-Fi connected\n");
        } else if (id == WIFI_EVENT_STA_DISCONNECTED) {
            wifi_event_sta_disconnected_t *failure = data;
            atomic_store(&connected, false);
            atomic_store(&ipv4_ready, false);
            esp_timer_stop(close_timer);
            if (failure->reason != WIFI_REASON_ASSOC_LEAVE) {
                atomic_store(&disconnect_reason, failure->reason);
                atomic_store(&setup_state, SETUP_FAILED);
                printf("NETWORK: Wi-Fi disconnected (reason=%u)\n", failure->reason);
                // Retry saved credentials before the startup portal has closed, too.
                if (atomic_load(&provisioned) || !setup_required) esp_wifi_connect();
            }
        }
    } else if (base == IP_EVENT) {
        if (id == IP_EVENT_STA_GOT_IP || id == IP_EVENT_GOT_IP6) {
            if (id == IP_EVENT_GOT_IP6 && ((ip_event_got_ip6_t *)data)->esp_netif != station) {
                notify();
                return;
            }
            if (id == IP_EVENT_STA_GOT_IP) {
                ip_event_got_ip_t *got = data;
                atomic_store(&ipv4_ready, true);
                atomic_store(&setup_state, SETUP_CONNECTED);
                printf("NETWORK: IPv4 " IPSTR "\n", IP2STR(&got->ip_info.ip));
                if (!atomic_load(&provisioned)) {
                    // A reset or a transient disconnect must not lose completed setup
                    // while the browser still has its 15-second AP grace period.
                    ESP_ERROR_CHECK(save_setup_mode(false));
                    atomic_store(&provisioned, true);
                }
                if (atomic_load(&ap_started)) {
                    esp_timer_stop(close_timer);
                    ESP_ERROR_CHECK(esp_timer_start_once(close_timer, 15000000));
                }
            }
            if (!sntp_started) {
                esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
                esp_sntp_setservername(0, "pool.ntp.org");
                esp_sntp_setservername(1, "time.cloudflare.com");
                esp_sntp_set_time_sync_notification_cb(time_changed);
                esp_sntp_init();
                sntp_started = true;
            }
        } else if (id == IP_EVENT_STA_LOST_IP) {
            atomic_store(&ipv4_ready, false);
            atomic_store(&setup_state, SETUP_CONNECTING);
            esp_timer_stop(close_timer);
        }
    }
    notify();
}

static esp_err_t load_setup_mode(void)
{
    nvs_handle_t storage;
    esp_err_t error = nvs_open("dquic", NVS_READWRITE, &storage);
    if (error != ESP_OK) return error;
    uint8_t required = 1;
    error = nvs_get_u8(storage, "setup_required", &required);
    if (error == ESP_ERR_NVS_NOT_FOUND) error = ESP_OK;
    setup_required = required != 0;
    nvs_close(storage);
    return error;
}

int dquic_network_configure(const uint8_t *ssid, unsigned ssid_len,
                            const uint8_t *password, unsigned password_len)
{
    if (!ssid || !password || ssid_len == 0 || ssid_len > 32 || password_len > 64 ||
        (password_len != 0 && password_len < 8) ||
        memchr(ssid, 0, ssid_len) || memchr(password, 0, password_len)) return ESP_ERR_INVALID_ARG;
    if (password_len == 64) {
        for (unsigned i = 0; i < password_len; ++i) {
            if (!strchr("0123456789abcdefABCDEF", password[i])) return ESP_ERR_INVALID_ARG;
        }
    }
    wifi_config_t wifi = {0};
    memcpy(wifi.sta.ssid, ssid, ssid_len);
    memcpy(wifi.sta.password, password, password_len);
    esp_err_t error = esp_event_post(DQUIC_SETUP_EVENT, APPLY_CREDENTIALS, &wifi, sizeof(wifi), 0);
    memset(&wifi, 0, sizeof(wifi));
    return error;
}

int dquic_network_bind_socket(int fd, const char *name)
{
    // lwIP expects struct ifreq, unlike Linux's SO_BINDTODEVICE string.
    struct ifreq interface = {0};
    strncpy(interface.ifr_name, name, sizeof(interface.ifr_name) - 1);
    return setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, &interface, sizeof(interface));
}

int dquic_network_scan(dquic_wifi_ap *records, unsigned capacity, unsigned *count)
{
    if (!records || !count || capacity == 0 || capacity > 20) return ESP_ERR_INVALID_ARG;
    *count = 0;
    esp_err_t error = esp_wifi_scan_start(NULL, true);
    if (error != ESP_OK) return error;
    wifi_ap_record_t *found = calloc(capacity, sizeof(*found));
    if (!found) {
        esp_wifi_clear_ap_list();
        return ESP_ERR_NO_MEM;
    }
    uint16_t length = capacity;
    error = esp_wifi_scan_get_ap_records(&length, found);
    if (error == ESP_OK) {
        for (unsigned i = 0; i < length; ++i) {
            memcpy(records[i].ssid, found[i].ssid, sizeof(records[i].ssid));
            records[i].ssid[32] = 0;
            records[i].rssi = found[i].rssi;
            records[i].secured = found[i].authmode != WIFI_AUTH_OPEN;
        }
        *count = length;
    } else {
        esp_wifi_clear_ap_list();
    }
    free(found);
    return error;
}

int dquic_network_start(void (*changed)(void))
{
    notify = changed;
    esp_err_t error = nvs_flash_init();
    if (error == ESP_ERR_NVS_NO_FREE_PAGES || error == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        error = nvs_flash_init();
    }
    ESP_ERROR_CHECK(error);
    ESP_ERROR_CHECK(load_setup_mode());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    station = esp_netif_create_default_wifi_sta();
    access_point = esp_netif_create_default_wifi_ap();
    if (!station || !access_point) return ESP_ERR_NO_MEM;
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(DQUIC_SETUP_EVENT, ESP_EVENT_ANY_ID, event, NULL));
    const esp_timer_create_args_t timer = { .callback = close_portal, .name = "setup_done" };
    ESP_ERROR_CHECK(esp_timer_create(&timer, &close_timer));
    const gpio_config_t button = {
        .pin_bit_mask = 1ULL << BOOT_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&button));
    const esp_timer_create_args_t button_poll = { .callback = check_button, .name = "setup_button" };
    ESP_ERROR_CHECK(esp_timer_create(&button_poll, &button_timer));
    ESP_ERROR_CHECK(esp_timer_start_periodic(button_timer, 100000));
    wifi_init_config_t wifi = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&wifi));
    // This USB-powered server must receive mDNS multicast promptly after AP shutdown.
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
    wifi_config_t ap = {0};
    memcpy(ap.ap.ssid, service_name, strlen(service_name));
    memcpy(ap.ap.password, ap_password, strlen(ap_password));
    ap.ap.ssid_len = strlen(service_name);
    ap.ap.channel = 1;
    ap.ap.authmode = WIFI_AUTH_WPA2_PSK;
    ap.ap.max_connection = 2;
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_APSTA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &ap));
    ESP_ERROR_CHECK(esp_wifi_start());
    printf("PROVISIONING: SoftAP SSID=%s password=%s URL=https://init.device~\n", service_name, ap_password);
    printf("READY: SoftAP HTTP/3 provisioning\n");
    notify();
    return ESP_OK;
}

static esp_err_t interface_snapshot(esp_netif_t *netif, bool ipv4, dquic_network_interface *state)
{
    state->ifindex = esp_netif_get_netif_impl_index(netif);
    esp_err_t error = esp_netif_get_netif_impl_name(netif, state->name);
    if (error != ESP_OK) return error;
    if (ipv4) {
        esp_netif_ip_info_t info;
        error = esp_netif_get_ip_info(netif, &info);
        if (error != ESP_OK) return error;
        memcpy(state->ipv4, &info.ip.addr, 4);
    }
    esp_ip6_addr_t addresses[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
    int count = esp_netif_get_all_ip6(netif, addresses);
    for (int i = 0; i < count && state->ipv6_count < 6; ++i) {
        memcpy(state->ipv6[state->ipv6_count++], addresses[i].addr, 16);
    }
    return ESP_OK;
}

int dquic_network_snapshot(dquic_network_state *state)
{
    memset(state, 0, sizeof(*state));
    state->connected = atomic_load(&connected);
    state->provisioned = atomic_load(&provisioned);
    state->time_synced = atomic_load(&time_synced);
    state->setup_state = atomic_load(&setup_state);
    state->disconnect_reason = atomic_load(&disconnect_reason);
    esp_err_t error = ESP_OK;
    if (state->connected) error = interface_snapshot(station, atomic_load(&ipv4_ready), &state->station);
    if (error == ESP_OK && atomic_load(&ap_started)) error = interface_snapshot(access_point, true, &state->access_point);
    return error;
}
