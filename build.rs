fn main() {
    println!("cargo:rerun-if-changed=assets/Trace.ico");
    winresource::WindowsResource::new()
        .set_icon_with_id("assets/Trace.ico", "1")
        .set("ProductName", "Trace")
        .set("FileDescription", "Trace • Windows activity monitor")
        .compile()
        .expect("Failed to embed the Trace icon");
}
