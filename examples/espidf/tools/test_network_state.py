#!/usr/bin/env python3
"""Exercise the actual ESP event callback with host stubs for Wi-Fi/NVS/timers."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]

STUBS = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdatomic.h>
#include <stdio.h>
typedef int esp_event_base_t;
enum { DQUIC_SETUP_EVENT=1, WIFI_EVENT, IP_EVENT };
enum { APPLY_CREDENTIALS, CLOSE_PORTAL, RESTART_SETUP };
enum { SETUP_IDLE, SETUP_CONNECTING, SETUP_FAILED, SETUP_CONNECTED };
enum { WIFI_EVENT_AP_START=10, WIFI_EVENT_AP_STOP, WIFI_EVENT_STA_START,
       WIFI_EVENT_STA_CONNECTED, WIFI_EVENT_STA_DISCONNECTED };
enum { IP_EVENT_STA_GOT_IP=20, IP_EVENT_GOT_IP6, IP_EVENT_STA_LOST_IP };
enum { WIFI_REASON_ASSOC_LEAVE=8, WIFI_IF_STA=0, WIFI_MODE_STA=1, SNTP_OPMODE_POLL=0 };
typedef struct { struct { unsigned char ssid[32]; } sta; } wifi_config_t;
typedef struct { unsigned reason; } wifi_event_sta_disconnected_t;
typedef struct { void *esp_netif; } ip_event_got_ip6_t;
typedef struct { struct { struct { unsigned addr; } ip; } ip_info; } ip_event_got_ip_t;
static void *station, *close_timer;
static atomic_bool connected, ipv4_ready, provisioned, ap_started=true;
static atomic_uint setup_state, disconnect_reason;
static bool setup_required=true, sntp_started, nvs_required=true;
static unsigned connects;
static uint64_t close_delay;
static void notify(void) {}
static int save_setup_mode(bool required) { nvs_required=required; return 0; }
static int esp_wifi_connect(void) { ++connects; return 0; }
static int esp_wifi_get_config(int mode, wifi_config_t *config) { (void)mode; config->sta.ssid[0]='x'; return 0; }
static int esp_timer_start_once(void *timer, uint64_t delay) { (void)timer; close_delay=delay; return 0; }
#define ESP_ERROR_CHECK(call) assert((call)==0)
#define esp_wifi_disconnect() ((void)0)
#define esp_wifi_set_config(...) 0
#define esp_wifi_set_mode(...) 0
#define esp_timer_stop(...) ((void)0)
#define esp_netif_create_ip6_linklocal(...) ((void)0)
#define esp_restart() ((void)0)
#define esp_sntp_setoperatingmode(...) ((void)0)
#define esp_sntp_setservername(...) ((void)0)
#define esp_sntp_set_time_sync_notification_cb(...) ((void)0)
#define esp_sntp_init() ((void)0)
#define IPSTR "%u"
#define IP2STR(ip) ((ip)->addr)
'''

CASES = r'''
int main(int argc, char **argv) {
    assert(argc==2);
    wifi_config_t credentials={0};
    event(NULL, WIFI_EVENT, WIFI_EVENT_STA_START, NULL);
    assert(connects==0); // Forced setup must not silently join old credentials.
    event(NULL, DQUIC_SETUP_EVENT, APPLY_CREDENTIALS, &credentials);
    assert(connects==1);
    if (argv[1][0]=='r') {
        wifi_event_sta_disconnected_t failure={.reason=2};
        event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, &failure);
        assert(connects==2); // Submitted credentials survive transient AUTH_EXPIRE.
        failure.reason=WIFI_REASON_ASSOC_LEAVE;
        event(NULL, WIFI_EVENT, WIFI_EVENT_STA_DISCONNECTED, &failure);
        assert(connects==2); // Explicit disconnect must not start a competing retry.
    } else {
        ip_event_got_ip_t got={.ip_info.ip.addr=123};
        event(NULL, IP_EVENT, IP_EVENT_STA_GOT_IP, &got);
        assert(!nvs_required); // Persist success before the delayed AP shutdown.
        assert(atomic_load(&provisioned));
        assert(atomic_load(&ap_started));
        assert(close_delay==15000000);
        setup_required=nvs_required; // Simulate reset before the 15 second timer.
        atomic_store(&provisioned, false);
        event(NULL, WIFI_EVENT, WIFI_EVENT_STA_START, NULL);
        assert(connects==2);
    }
    return 0;
}
'''


class NetworkState(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = (ROOT / "components/dquic_network/network.c").read_text()
        start = source.index("static void event(")
        end = source.index("static esp_err_t load_setup_mode(", start)
        cls.directory = tempfile.TemporaryDirectory()
        cls.binary = Path(cls.directory.name) / "network-state"
        compiled = subprocess.run(
            ["cc", "-std=c11", "-x", "c", "-o", str(cls.binary), "-"],
            input=STUBS + source[start:end] + CASES, text=True, capture_output=True,
        )
        if compiled.returncode:
            raise RuntimeError(compiled.stderr)

    @classmethod
    def tearDownClass(cls):
        cls.directory.cleanup()

    def check_case(self, case):
        result = subprocess.run([str(self.binary), case], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_persist_success_before_ap_closes(self):
        self.check_case("persist")

    def test_retry_submitted_credentials(self):
        self.check_case("retry")


if __name__ == "__main__":
    unittest.main()
