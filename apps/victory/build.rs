fn main() {
    println!("cargo:rustc-link-arg-bins=/EXPORT:D3D12SDKVersion");
    println!("cargo:rustc-link-arg-bins=/EXPORT:D3D12SDKPath");
}
