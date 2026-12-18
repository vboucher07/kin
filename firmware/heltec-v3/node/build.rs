fn main() {
    println!("cargo:rustc-link-arg=-nostartfiles");
    println!("cargo:rustc-link-arg=-Tlinkall.x");
    // Version of an image flashed over USB (no manifest): build time in Unix seconds. `rtr fw sign`
    // uses the same clock by default, so versions only go up.
    let v = std::env::var("KIN_BUILD_VERSION").ok().unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs().to_string()
    });
    println!("cargo:rustc-env=KIN_BUILD_VERSION={v}");
    println!("cargo:rerun-if-env-changed=KIN_BUILD_VERSION");
    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-env-changed=KIN_TEST_PANIC");
}
