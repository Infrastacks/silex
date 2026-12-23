#![forbid(unsafe_code)]
fn main() {
    println!(
        "cargo:rustc-env=SILEX_HOST={}",
        std::env::var("TARGET").unwrap()
    );
}
