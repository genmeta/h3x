#[cfg(target_os = "espidf")]
use std::io;

pub type Error = Box<dyn std::error::Error + Send + Sync>;

#[cfg(target_os = "espidf")]
pub const BLOCKING_TASK_STACK_SIZE: usize = 8 * 1024;

/// Bare h3x HTTP/3 endpoints for the ESP lamp example.
#[cfg(feature = "wifi")]
pub mod serve;

/// HTTP/3 provisioning routes backed by the ESP-IDF Wi-Fi component.
#[cfg(feature = "wifi")]
pub mod provisioning;

/// Small ESP mDNS responder using genmeta/ddns's name mapping and E records.
/// Wire reference: dyns 0.8, src/core/parser/record/endpoint.rs and publishers/packet.rs.
#[cfg(feature = "wifi")]
pub mod mdns;

/// Signed HTTP/3 publication of the lamp's external E records.
#[cfg(feature = "wifi")]
pub mod publish;

/// Initialize networking, Tokio's eventfd integration and the pre-SNTP clock.
#[cfg(target_os = "espidf")]
pub fn initialize_network() -> Result<(), Error> {
    use std::time::{SystemTime, UNIX_EPOCH};

    esp_idf_sys::link_patches();
    // SoftAP clients may present a TLS certificate before the station has Internet.
    // Keep an already newer RTC across warm resets. SNTP takes over after DHCP.
    let built = env!("DQUIC_BUILD_UNIX_TIME").parse::<u64>()?;
    if SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() < built {
        let clock = esp_idf_sys::timeval { tv_sec: built.try_into()?, tv_usec: 0 };
        if unsafe { esp_idf_sys::settimeofday(&clock, std::ptr::null()) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    println!("CLOCK: unix={} before SNTP", SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs());
    let eventfd = esp_idf_sys::esp_vfs_eventfd_config_t { max_fds: 4 };
    unsafe {
        esp_idf_sys::esp!(esp_idf_sys::esp_netif_init())?;
        esp_idf_sys::esp!(esp_idf_sys::esp_vfs_eventfd_register(&eventfd))?;
    }
    Ok(())
}

/// Enable SAR entropy only for the loopback validation firmware.
#[cfg(target_os = "espidf")]
pub fn initialize() -> Result<(), Error> {
    initialize_network()?;
    unsafe {
        // Loopback has no Wi-Fi/BT entropy source. Keep SAR entropy enabled.
        esp_idf_sys::bootloader_random_enable();
    }
    report_heap("initialized");
    Ok(())
}

#[cfg(target_os = "espidf")]
pub fn report_heap(stage: &str) {
    // PSRAM can hide pressure on internal memory as HTTP/3 connections accumulate.
    let caps = esp_idf_sys::MALLOC_CAP_DEFAULT;
    let internal = esp_idf_sys::MALLOC_CAP_INTERNAL | esp_idf_sys::MALLOC_CAP_8BIT;
    unsafe {
        println!(
            "heap {stage}: total={} free={} minimum={} largest={} internal_free={} internal_minimum={}",
            esp_idf_sys::heap_caps_get_total_size(caps),
            esp_idf_sys::heap_caps_get_free_size(caps),
            esp_idf_sys::heap_caps_get_minimum_free_size(caps),
            esp_idf_sys::heap_caps_get_largest_free_block(caps),
            esp_idf_sys::heap_caps_get_free_size(internal),
            esp_idf_sys::heap_caps_get_minimum_free_size(internal),
        );
    }
}
