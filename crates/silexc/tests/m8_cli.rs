use std::{fs, process::Command};
#[test]
fn release_modes() {
    let dir = std::env::temp_dir().join(format!("sx-m8-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .arg("build")
            .args(args)
            .output()
            .unwrap()
    };
    fs::write(
        dir.join("math.sx"),
        r#"module math
pub fn twice(let x:u64)->u64{x+x}
export "C" fn double_it(let x:u64)->u64{twice(x)}"#,
    )
    .unwrap();
    let missing = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir)
        .env("PATH", &dir)
        .args(["build", "math.sx", "--release", "--diag=json"])
        .output()
        .unwrap();
    let diag = String::from_utf8_lossy(&missing.stdout);
    assert!(
        !missing.status.success() && diag.contains("E0603_CODEGEN_ERROR") && diag.contains("clang")
    );
    let out = run(&["math.sx", "--dev", "--release", "--diag=json"]);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("mutually exclusive")
    );
    let out = run(&[
        "math.sx",
        "--release",
        "--target=x86_64-linux;bad",
        "--diag=json",
    ]);
    assert!(
        !out.status.success()
            && String::from_utf8_lossy(&out.stdout).contains("E0604_UNSUPPORTED_TARGET")
    );
    let out = run(&[
        "math.sx",
        "--release",
        "--emit=ir,llvm-ir,mlir,obj,lib,header,caps",
    ]);
    assert!(out.status.success(), "{out:?}");
    for name in [
        "math.o",
        "libmath.a",
        "math.h",
        "math.caps.json",
        "math.sx.ir",
        "math.ll",
        "math.mlir",
    ] {
        assert!(dir.join(name).metadata().unwrap().len() > 0);
    }
    let ll = fs::read_to_string(dir.join("math.ll")).unwrap();
    assert!(ll.contains("internal fastcc") && ll.contains("llvm.uadd.with.overflow.i64"));
    let mlir = fs::read_to_string(dir.join("math.mlir")).unwrap();
    for op in [
        "func.func",
        "arith.addi",
        "cf.cond_br",
        "silex.space",
        "llvm.load",
    ] {
        assert!(mlir.contains(op), "{mlir}");
    }
    let out = run(&["math.sx", "--dev", "--out=dev"]);
    assert!(out.status.success());
    for file in ["math.h", "math.caps.json"] {
        assert_eq!(
            fs::read(dir.join(file)).unwrap(),
            fs::read(dir.join("dev").join(file)).unwrap()
        );
    }
    fs::write(
        dir.join("app.sx"),
        r#"module app
import math { twice }
export "C" fn compute(let x:u64)->u64{twice(x)}"#,
    )
    .unwrap();
    fs::write(
        dir.join("silex.toml"),
        "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
    )
    .unwrap();
    for input in [".", "silex.toml"] {
        let out = run(&[
            input,
            "--release",
            "--name=demo",
            "--emit=ir,llvm-ir,mlir,obj,lib,header,caps",
        ]);
        assert!(out.status.success(), "{out:?}");
    }
    assert!(dir.join("app.ll").is_file());
    fs::write(
        dir.join("main.c"),
        "#include \"demo.h\"\nint main(void){return compute(21)!=42;}",
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&dir)
            .args(["main.c", "libdemo.a", "-o", "main"])
            .status()
            .unwrap()
            .success()
    );
    assert!(Command::new(dir.join("main")).status().unwrap().success());
    fs::remove_dir_all(dir).unwrap();
}

#[cfg(unix)]
#[test]
fn hardened_clang_driver() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("sx-m8-driver-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("sample.sx"),
        "module sample\nexport \"C\" fn sample(){}",
    )
    .unwrap();
    let driver = dir.join("clang");
    fs::write(
        &driver,
        r#"#!/bin/sh
test -z "${CCC_OVERRIDE_OPTIONS+x}" || exit 70
test "$1" = --no-default-config || exit 71
if test "$2" = --version; then
    echo "Apple clang version $MAJOR.0.0"
    exit 0
fi
exec "$REAL_CLANG" "$@"
"#,
    )
    .unwrap();
    fs::set_permissions(&driver, fs::Permissions::from_mode(0o755)).unwrap();
    let path = std::env::var("PATH").unwrap();
    let real = std::env::split_paths(&path)
        .map(|d| d.join("clang"))
        .find(|p| p.is_file())
        .unwrap();
    let run = |major: &str| {
        Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&dir)
            .env("PATH", format!("{}:{path}", dir.display()))
            .env("REAL_CLANG", &real)
            .env("CCC_OVERRIDE_OPTIONS", "+-O0")
            .env("MAJOR", major)
            .args([
                "build",
                "sample.sx",
                "--release",
                "--diag=json",
                "--emit=obj",
            ])
            .output()
            .unwrap()
    };
    let old = run("15");
    let diag = String::from_utf8_lossy(&old.stdout);
    assert!(
        !old.status.success()
            && diag.contains("E0603_CODEGEN_ERROR")
            && diag.contains("stack probes"),
        "{old:?}"
    );
    let supported = run("21");
    assert!(supported.status.success(), "{supported:?}");
    fs::remove_dir_all(dir).unwrap();
}
