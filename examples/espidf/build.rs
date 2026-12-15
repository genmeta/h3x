fn main() {
    println!("cargo:rustc-check-cfg=cfg(esp_idf_spiram_use_malloc)");
    embuild::espidf::sysenv::output();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    println!("cargo:rustc-env=DQUIC_BUILD_UNIX_TIME={now}");
}
