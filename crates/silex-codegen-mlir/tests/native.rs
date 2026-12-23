const PROFILE: &str = "--release";
#[path = "../../silex-codegen-cranelift/tests/common/native.rs"]
mod native;

#[test]
fn optimized_wipe() {
    use std::{fs, process::Command};
    let dir = std::env::temp_dir().join(format!("silex-wipe-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("wipe.sx"),
        r#"module wipe
export "C" fn erase(){var a:Arena[64]@enclave=Arena::new();}
export "C" fn erase_key(){let k:[u8;32]@enclave=[42u8;32];}"#,
    )
    .unwrap();
    native::run(Command::new(native::cli()).current_dir(&dir).args([
        "build",
        "wipe.sx",
        "--release",
        "--emit=llvm-ir,obj",
    ]));
    let ll = fs::read_to_string(dir.join("wipe.ll")).unwrap();
    let mut lines = ll
        .lines()
        .skip_while(|line| !line.contains("i64 80, i1 true"));
    assert!(
        lines
            .next()
            .unwrap()
            .contains("call void @llvm.memset.p0.i64(ptr align 1")
    );
    assert!(
        lines
            .next()
            .unwrap()
            .contains("asm sideeffect \"\", \"r,~{memory}\"")
    );
    let dump = Command::new("objdump")
        .current_dir(&dir)
        .args(["-d", "wipe.o"])
        .output()
        .unwrap();
    assert!(dump.status.success());
    let asm = String::from_utf8_lossy(&dump.stdout);
    if cfg!(target_arch = "aarch64") {
        // An aligned 80-byte slot permits five 128-bit zero stores.
        let erase = asm.split_once("ret").unwrap().0;
        let vector_zero = erase
            .lines()
            .find(|line| line.contains("movi") && line.contains("#0"))
            .and_then(|line| line.split_whitespace().nth(3))
            .and_then(|reg| reg.trim_end_matches(',').strip_prefix('v'))
            .is_some_and(|reg| erase.matches(&format!("str\tq{reg},")).count() >= 5);
        assert!(vector_zero || erase.matches("xzr").count() >= 10, "{erase}");
    } else {
        assert!(
            (asm.contains("xor") && asm.matches("mov").count() >= 4) || asm.contains("stos"),
            "{asm}"
        );
    }
    let key = asm
        .split("<_erase_key>:")
        .nth(1)
        .or_else(|| asm.split("<erase_key>:").nth(1))
        .expect("erase_key symbol")
        .split_once("ret")
        .expect("erase_key return")
        .0;
    assert!(ll.contains("i64 32, i1 true"));
    if cfg!(target_arch = "aarch64") {
        let vector_zero = key
            .lines()
            .find(|line| line.contains("movi") && line.contains("#0"))
            .and_then(|line| line.split_whitespace().nth(3))
            .and_then(|reg| reg.trim_end_matches(',').strip_prefix('v'))
            .is_some_and(|reg| key.matches(&format!("str\tq{reg},")).count() >= 2);
        assert!(vector_zero || key.matches("xzr").count() >= 4, "{key}");
    } else {
        assert!(
            key.contains("stos")
                || key
                    .split_once("xor")
                    .is_some_and(|(_, after)| after.matches("mov").count() >= 2)
                || key.matches("$0,").count() >= 4,
            "{key}"
        );
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("otool")
            .current_dir(&dir)
            .args(["-l", "wipe.o"])
            .output()
            .unwrap();
        assert!(
            out.status.success() && String::from_utf8_lossy(&out.stdout).contains("minos 13.0")
        );
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn large_frame_probes() {
    use std::{fs, process::Command};
    let dir = std::env::temp_dir().join(format!("silex-probe-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    fs::write(
        dir.join("probe.sx"),
        r#"module probe
export "C" fn probe(){var a:Arena[65536]@enclave=Arena::new();}"#,
    )
    .unwrap();
    native::run(Command::new(native::cli()).current_dir(&dir).args([
        "build",
        "probe.sx",
        "--release",
        "--emit=mlir,llvm-ir,obj",
    ]));
    let mlir = fs::read_to_string(dir.join("probe.mlir")).unwrap();
    assert!(mlir.contains(r#"["probe-stack", "inline-asm"]"#));
    let ll = fs::read_to_string(dir.join("probe.ll")).unwrap();
    assert!(ll.contains(r#""probe-stack"="inline-asm""#));
    let check = |name: &str| {
        let output = Command::new("objdump")
            .current_dir(&dir)
            .args(["-d", name])
            .output()
            .unwrap();
        assert!(output.status.success());
        let asm = String::from_utf8_lossy(&output.stdout);
        assert!(
            asm.contains("0x1000") || asm.contains("4096") || asm.contains("lsl #12"),
            "{asm}"
        );
        if cfg!(target_arch = "aarch64") {
            assert!(asm.contains("xzr, [sp]") && asm.contains("b.ne"), "{asm}");
        }
    };
    check("probe.o");
    if Command::new("mlir-opt").arg("--version").output().is_ok()
        && Command::new("mlir-translate")
            .arg("--version")
            .output()
            .is_ok()
    {
        native::run(Command::new("mlir-opt").current_dir(&dir).args([
            "probe.mlir",
            "--convert-arith-to-llvm",
            "--convert-cf-to-llvm",
            "--convert-func-to-llvm",
            "--reconcile-unrealized-casts",
            "-o",
            "lowered.mlir",
        ]));
        native::run(Command::new("mlir-translate").current_dir(&dir).args([
            "--mlir-to-llvmir",
            "lowered.mlir",
            "-o",
            "lowered.ll",
        ]));
        native::run(Command::new("clang").current_dir(&dir).args([
            "-O3",
            "-c",
            "lowered.ll",
            "-o",
            "lowered.o",
        ]));
        check("lowered.o");
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn narrow_abi_extensions() {
    let dir = native::build("extensions", &["--emit=llvm-ir"]);
    let ir = std::fs::read_to_string(dir.join("sample.ll")).unwrap();
    for (name, width, ext) in [
        ("id8", 8, "signext"),
        ("id16", 16, "signext"),
        ("enum8", 8, "signext"),
        ("enum16", 16, "signext"),
        ("valid", 8, "zeroext"),
        ("color", 8, "zeroext"),
        ("invert8", 8, "zeroext"),
        ("invert16", 16, "zeroext"),
    ] {
        let expected = if silex_ir::HOST == "aarch64-unknown-linux-gnu" {
            format!("define ccc i{width} @{name}(i{width} %")
        } else {
            format!("define ccc {ext} i{width} @{name}(i{width} {ext} ")
        };
        assert!(ir.contains(&expected), "{expected}");
    }
    std::fs::remove_dir_all(dir).unwrap();
}
