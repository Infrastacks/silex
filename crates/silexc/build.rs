#![forbid(unsafe_code)]
#[path = "src/sha256.rs"]
mod sha256;
use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn scan(dir: &Path, ext: &str, files: &mut Vec<PathBuf>) {
    println!("cargo:rerun-if-changed={}", dir.display());
    for item in fs::read_dir(dir).unwrap() {
        let path = item.unwrap().path();
        if path.is_dir() && ext == "rs" {
            scan(&path, ext, files);
        } else if path.extension().is_some_and(|e| e == ext) {
            files.push(path);
        }
    }
}
fn main() {
    let root = Path::new("../..");
    let mut files = vec![root.join("Cargo.toml"), root.join("Cargo.lock")];
    let toolchain = root.join("rust-toolchain.toml");
    if toolchain.try_exists().unwrap() {
        files.push(toolchain);
    } else {
        println!("cargo:rerun-if-changed={}", toolchain.display());
    }
    println!("cargo:rerun-if-changed=../../crates");
    for item in fs::read_dir(root.join("crates")).unwrap() {
        let dir = item.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        for name in ["Cargo.toml", "build.rs"] {
            let path = dir.join(name);
            if path.try_exists().unwrap() {
                files.push(path);
            }
        }
        if dir.join("src").is_dir() {
            scan(&dir.join("src"), "rs", &mut files);
            scan(&dir.join("src"), "ll", &mut files);
        }
    }
    scan(&root.join("crates/silexc/core"), "sx", &mut files);
    scan(&root.join("crates/silexc/std"), "sx", &mut files);
    files.sort();
    let mut bytes = Vec::new();
    for path in files {
        println!("cargo:rerun-if-changed={}", path.display());
        sha256::field(
            &mut bytes,
            "file",
            path.strip_prefix(root)
                .unwrap()
                .to_str()
                .unwrap()
                .as_bytes(),
        );
        sha256::field(&mut bytes, "contents", &fs::read(path).unwrap());
    }
    let rustc = std::process::Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .arg("-vV")
        .output()
        .expect("run rustc -vV");
    assert!(rustc.status.success(), "rustc -vV failed");
    sha256::field(&mut bytes, "rustc", &rustc.stdout);
    let mut vars = vec![
        "CARGO_ENCODED_RUSTFLAGS".to_owned(),
        "PROFILE".to_owned(),
        "OPT_LEVEL".to_owned(),
        "TARGET".to_owned(),
    ];
    vars.extend(env::vars_os().filter_map(|(k, _)| {
        k.into_string()
            .ok()
            .filter(|s| s.starts_with("CARGO_FEATURE_"))
    }));
    vars.sort();
    for name in vars {
        println!("cargo:rerun-if-env-changed={name}");
        sha256::field(&mut bytes, "variable", name.as_bytes());
        sha256::field(&mut bytes, "value", env::var(name).unwrap().as_bytes());
    }
    println!(
        "cargo:rustc-env=SILEXC_BUILD_FINGERPRINT={}",
        sha256::digest(bytes)
    );
}
