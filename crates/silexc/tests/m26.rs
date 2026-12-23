#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> Temp {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "silex-m26-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&p).unwrap();
    Temp(p)
}

const SOURCE: &str = r#"module demo export "C" fn demo(let x:u32)->u32{x}"#;

fn build(dir: &Temp, args: &[&str]) {
    let output = Command::new(BIN)
        .current_dir(&dir.0)
        .args(["build", "demo.sx", "--emit=obj,lib", "--out", "out"])
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{args:?} {output:?}");
    for file in ["demo.o", "libdemo.a"] {
        assert!(dir.0.join("out").join(file).metadata().unwrap().len() > 0);
    }
}

#[test]
fn native_backends() {
    let dir = temp();
    fs::write(dir.0.join("demo.sx"), SOURCE).unwrap();
    build(&dir, &["--dev"]);
    build(&dir, &["--release"]);
    for target in silex_ast::TargetLayout::TARGETS {
        if target.starts_with("wasm") {
            continue;
        }
        if !silex_ast::TargetLayout::from_triple(Some(target))
            .unwrap()
            .is_bare_metal()
        {
            build(&dir, &["--dev", "--target", target]);
        }
        let mut probe = Command::new("clang");
        if target.starts_with("riscv") {
            probe.args(["-target", "riscv32-unknown-none-elf", "-march=rv32imac"]);
        } else {
            probe.args(["-target", target]);
        }
        if !probe
            .args([
                "-ffreestanding",
                "-c",
                "-x",
                "c",
                "/dev/null",
                "-o",
                "/dev/null",
            ])
            .output()
            .unwrap()
            .status
            .success()
        {
            eprintln!("clang lacks object support for {target}");
            continue;
        }
        build(&dir, &["--release", "--freestanding", "--target", target]);
    }
}

#[test]
fn trusted_helpers_are_reserved() {
    let dir = temp();
    for name in ["_init", "_fini", "bzero", "memset_pattern16"] {
        fs::write(
            dir.0.join("demo.sx"),
            SOURCE.replace("fn demo", &format!("fn {name}")),
        )
        .unwrap();
        let out = Command::new(BIN)
            .current_dir(&dir.0)
            .args(["build", "demo.sx", "--diag=json", "--out", "out"])
            .output()
            .unwrap();
        assert!(
            !out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("E0505_FFI_SYMBOL_COLLISION"),
            "{out:?}"
        );
        assert!(!dir.0.join("out").exists());
    }
}

#[cfg(unix)]
#[test]
fn verification_precedes_all_publication() {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp();
    let root = &dir.0;
    fs::write(root.join("demo.sx"), SOURCE).unwrap();
    build(&dir, &["--dev"]);
    // Replay a well-formed object with the wrong export for the second
    // module. The first package member still matches its IR.
    fs::write(root.join("second.sx"), SOURCE.replace("demo", "second")).unwrap();
    fs::write(
        root.join("silex.toml"),
        "[package]\nname=\"example\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    let clang = root.join("clang");
    fs::write(
        &clang,
        r#"#!/bin/sh
case "$*" in
  *--version*) echo 'clang version 20.0.0' ;;
  *) /bin/cat >/dev/null; /bin/cat out/demo.o ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(clang, fs::Permissions::from_mode(0o755)).unwrap();
    for (input, stem) in [("second.sx", "second"), (".", "example")] {
        let dest = root.join(stem);
        fs::create_dir(&dest).unwrap();
        let sentinel = dest.join(format!("{stem}.h"));
        fs::write(&sentinel, "original").unwrap();
        let out = Command::new(BIN)
            .current_dir(root)
            .env("PATH", root)
            .args([
                "build",
                input,
                "--name",
                stem,
                "--release",
                "--diag=json",
                "--emit=header,caps,ir,llvm-ir,obj,lib",
                "--out",
                stem,
            ])
            .output()
            .unwrap();
        let msg = String::from_utf8_lossy(&out.stdout);
        assert!(
            !out.status.success()
                && msg.contains("E0607_BINARY_VERIFY_FAILED")
                && msg.contains("missing export second"),
            "{out:?}"
        );
        assert_eq!(fs::read_to_string(sentinel).unwrap(), "original");
        assert_eq!(fs::read_dir(dest).unwrap().count(), 1);
    }
}

#[cfg(unix)]
#[test]
fn staged_outputs_preserve_existing_files() {
    let dir = temp();
    let root = &dir.0;
    fs::write(root.join("demo.sx"), SOURCE).unwrap();
    fs::write(
        root.join("silex.toml"),
        "[package]\nname=\"example\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    for (input, stem) in [("demo.sx", "demo"), (".", "example")] {
        let dest = root.join(stem);
        fs::create_dir(&dest).unwrap();
        let header = dest.join(format!("{stem}.h"));
        let original = dest.join("original");
        fs::write(&original, "original").unwrap();
        std::os::unix::fs::symlink(&original, &header).unwrap();
        let caps = dest.join(format!("{stem}.caps.json"));
        fs::create_dir(&caps).unwrap();
        let run = || {
            Command::new(BIN)
                .current_dir(root)
                .args([
                    "build",
                    input,
                    "--name",
                    stem,
                    "--dev",
                    "--diag=json",
                    "--emit=header,caps",
                    "--out",
                    stem,
                ])
                .output()
                .unwrap()
        };
        let out = run();
        assert!(
            !out.status.success()
                && String::from_utf8_lossy(&out.stdout).contains("E0603_CODEGEN_ERROR"),
            "{out:?}"
        );
        assert!(header.is_symlink());
        assert_eq!(fs::read_to_string(&original).unwrap(), "original");
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 3);
        fs::remove_dir(&caps).unwrap();
        let out = run();
        assert!(out.status.success(), "{out:?}");
        assert!(!header.is_symlink() && caps.is_file());
        assert_eq!(fs::read_to_string(&original).unwrap(), "original");
    }
}
