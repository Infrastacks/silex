#![forbid(unsafe_code)]
use std::{fs, path::Path, process::Command};

fn run(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?}: {output:?}");
    String::from_utf8(output.stdout).unwrap()
}

const ROOT: &str = "benchmarks/systems/state_root.sx";
const CODEC: &str = "benchmarks/systems/framed_codec.sx";

#[test]
fn version_and_reports() {
    assert_eq!(run(&["--version"]).trim(), "silexc 2.10.0");
    for source in [CODEC, ROOT] {
        run(&["fmt", "--check", source]);
        let snapshot = run(&["inspect", "--json", source]);
        assert!(snapshot.contains(r#""schema_version":1"#));
        assert!(snapshot.contains(r#""compiler_version":"2.10.0""#));
        let sarif = run(&["check", "--diag=sarif", source]);
        assert!(sarif.contains(r#""driver":{"name":"silexc","version":"2.10.0""#));
    }
}

fn build(source: &str, flags: &[&str], extension: &str) {
    let stem = Path::new(source).file_stem().unwrap().to_str().unwrap();
    let out = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!("m25-{}-{stem}-{extension}", std::process::id()));
    fs::create_dir_all(&out).unwrap();
    let file = out.join(stem).with_extension(extension);
    assert!(!file.exists());
    let mut args = vec!["build", source, "--out", out.to_str().unwrap()];
    args.extend_from_slice(flags);
    run(&args);
    assert!(file.metadata().unwrap().len() > 0);
    if extension == "ll" {
        let ir = fs::read_to_string(file).unwrap();
        assert!(ir.contains("p:32:32") && ir.contains("@state_root_word("));
    }
    fs::remove_dir_all(out).unwrap();
}

#[test]
fn native_objects() {
    for source in [CODEC, ROOT] {
        for profile in ["--dev", "--release"] {
            build(source, &[profile, "--emit=obj"], "o");
        }
    }
}

#[test]
fn state_root_32_bit_layouts() {
    for triple in [
        "riscv32imac-unknown-none-elf",
        "wasm32-unknown-unknown",
        "wasm32-wasip1",
    ] {
        build(
            ROOT,
            &[
                "--release",
                "--freestanding",
                "--target",
                triple,
                "--emit=llvm-ir",
            ],
            "ll",
        );
    }
}
