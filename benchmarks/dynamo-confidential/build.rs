use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

const MODULES: &[&str] = &[
    "padding",
    "enclave_guardrail",
    "receipts",
    "peer_attestation",
];

fn find_silexc(manifest_dir: &Path) -> PathBuf {
    let candidates = [
        manifest_dir.join("../../target/release/silexc"),
        manifest_dir.join("../../target/debug/silexc"),
    ];
    for candidate in &candidates {
        if candidate.is_file() {
            return candidate.clone();
        }
    }
    panic!(
        "could not locate `silexc` binary; checked {} and {}. \
         Build it first with `cargo build -p silexc --release`.",
        candidates[0].display(),
        candidates[1].display()
    );
}

fn main() {
    println!("cargo:rerun-if-env-changed=SILEX_PROFILE");
    let profile = env::var("SILEX_PROFILE").unwrap_or_else(|_| "dev".into());
    assert!(
        matches!(profile.as_str(), "dev" | "release"),
        "invalid SILEX_PROFILE"
    );
    println!("cargo:rustc-env=SILEX_PROFILE={profile}");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let silex_dir = manifest_dir.join("silex");
    let silexc = find_silexc(&manifest_dir);

    println!("cargo:rerun-if-changed={}", silexc.display());
    let policy_path = silex_dir.join("silex.toml");
    if policy_path.is_file() {
        println!("cargo:rerun-if-changed={}", policy_path.display());
    }

    for module in MODULES {
        let src = silex_dir.join(format!("{module}.sx"));
        println!("cargo:rerun-if-changed={}", src.display());

        let status = Command::new(&silexc)
            .arg("build")
            .arg("--no-cache")
            .arg(format!("--{profile}"))
            .arg(&src)
            .arg("--out")
            .arg(&out_dir)
            .arg("--emit=lib")
            .status()
            .unwrap_or_else(|err| {
                panic!("failed to execute {} for {}: {err}", silexc.display(), src.display())
            });

        assert!(
            status.success(),
            "`silexc build {}` failed with status {status}",
            src.display()
        );
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    for module in MODULES {
        println!("cargo:rustc-link-lib=static={module}");
    }
}
