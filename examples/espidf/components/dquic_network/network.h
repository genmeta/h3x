#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef struct {
    char name[8];
    uint8_t ipv4[4];
    uint8_t ipv6[6][16];
    unsigned ipv6_count;
    unsigned ifindex;
} dquic_network_interface;

typedef struct {
    bool connected;
    bool provisioned;
    bool time_synced;
    unsigned setup_state;
    unsigned disconnect_reason;
    dquic_network_interface station;
    dquic_network_interface access_point;
} dquic_network_state;

typedef struct {
    uint8_t ssid[33];
    int8_t rssi;
    bool secured;
} dquic_wifi_ap;

int dquic_network_start(void (*changed)(void));
int dquic_network_snapshot(dquic_network_state *state);
int dquic_network_scan(dquic_wifi_ap *records, unsigned capacity, unsigned *count);
int dquic_network_configure(const uint8_t *ssid, unsigned ssid_len,
                            const uint8_t *password, unsigned password_len);
int dquic_network_bind_socket(int fd, const char *name);
