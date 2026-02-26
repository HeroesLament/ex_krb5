fn main() {
    println!("cargo:rustc-link-lib=framework=GSS");
    println!("cargo:rustc-link-lib=framework=CoreFoundation");
}
