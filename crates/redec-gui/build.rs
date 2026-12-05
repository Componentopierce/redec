//! Embeds the redec icon into the Windows executable.

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../assets/favicon.ico");
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("../../assets/favicon.ico");
        if let Err(e) = res.compile() {
            // A missing resource compiler should not break the build; the window icon still works.
            println!("cargo:warning=exe icon not embedded: {e}");
        }
    }
}
