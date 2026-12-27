fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    // Intel macOS binaries need an explicit linker signature for the same
    // running-code identity checks used by AskPass and the SSH watchdog.
    if std::env::var("TARGET").as_deref() == Ok("x86_64-apple-darwin") {
        println!("cargo::rustc-link-arg=-Wl,-adhoc_codesign");
    }
}
