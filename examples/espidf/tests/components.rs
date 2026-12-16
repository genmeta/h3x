//! Compile the example modules here so the tests can exercise private helpers.

pub use dquic_esp_idf::Error;
#[cfg(target_os = "espidf")]
pub use dquic_esp_idf::report_heap;

pub mod bootstrap {
    include!("../src/bin/wifi/bootstrap.rs");

    mod tests;
}

pub mod serve {
    include!("../src/serve.rs");

    #[cfg(not(target_os = "espidf"))]
    mod tests;
}

pub mod mdns {
    include!("../src/mdns.rs");

    mod tests;
}

pub mod provisioning {
    include!("../src/provisioning.rs");

    mod tests;
}

#[cfg(all(feature = "lamp-client", target_os = "macos"))]
#[allow(dead_code)]
mod lamp_client {
    include!("../src/bin/lamp-client.rs");

    mod tests;
}
