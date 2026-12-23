//! Exercise the parser, policy loader and backend through the workspace CLI.
use std::{fs, process::Command};

#[path = "common/native.rs"]
mod native;
use native::{cli, run};
const PROFILE: &str = "--dev";

#[test]
fn header_identifiers() {
    let dir = std::env::temp_dir().join(format!("silex-header-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let source = dir.join("a--b.sx");
    let mut cmd = Command::new(cli());
    cmd.current_dir(&dir)
        .args(["build", "a--b.sx", "--diag=json", "--emit=header"]);
    for case in [
        r#"repr(C) struct S {pub register:u32} export "C" fn read_s(let s:S){}"#,
        r#"repr(u8) enum Foo { A_B } repr(u8) enum Foo_A { B } export "C" fn both(let a:Foo,let b:Foo_A){}"#,
        r#"repr(C) struct S {pub _Upper:u32} export "C" fn read_s(let s:S){}"#,
        r#"repr(C) struct S {pub Foo_Bar:u32} repr(u8) enum Foo { Bar } export "C" fn both(let s:S,let a:Foo){}"#,
        r#"export "C" fn int8_t(){}"#,
        r#"export "C" fn int16_t(){}"#,
        r#"export "C" fn namespace(){}"#,
        r#"export "C" fn bad__name(){}"#,
        r#"repr(u8) enum Foo { Bar } export "C" fn Foo_Bar(let a:Foo){}"#,
    ] {
        fs::write(&source, format!("module sample\n{case}")).unwrap();
        let out = cmd.output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{case}");
        let diag = String::from_utf8_lossy(&out.stdout);
        assert!(
            diag.contains("E0603_CODEGEN_ERROR"),
            "{case}: {diag} {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    fs::write(&source, "module sample\nexport \"C\" fn good(){}").unwrap();
    run(&mut cmd);
    assert!(
        fs::read_to_string(dir.join("a--b.h"))
            .unwrap()
            .starts_with("#ifndef SILEX_A_B_H\n")
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn bundle_archive_links_multiple_modules() {
    let dir = std::env::temp_dir().join(format!("silex-bundle-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let cli = cli();

    fs::write(
        dir.join("alpha.sx"),
        "module alpha\nexport \"C\" fn alpha_add(let a:u64, let b:u64) -> u64 { a + b }\n",
    )
    .unwrap();
    fs::write(
        dir.join("beta.sx"),
        "module beta\nexport \"C\" fn beta_mul(let a:u64, let b:u64) -> u64 { a * b }\n",
    )
    .unwrap();

    run(Command::new(cli)
        .current_dir(&dir)
        .args(["build", "alpha.sx", "--emit=obj,header,caps"]));
    run(Command::new(cli)
        .current_dir(&dir)
        .args(["build", "beta.sx", "--emit=obj,header,caps"]));

    let alpha_obj = fs::read(dir.join("alpha.o")).unwrap();
    let beta_obj = fs::read(dir.join("beta.o")).unwrap();

    // Verify empty archive fails with E0603_CODEGEN_ERROR.
    let mut err_diags = silex_diag::DiagBag::new();
    assert!(silex_codegen_cranelift::bundle_archive(&[], None, &mut err_diags).is_none());
    assert!(err_diags.has_errors());
    assert_eq!(
        err_diags.items()[0].code,
        silex_diag::ErrorCode::E0603_CODEGEN_ERROR
    );

    // Bundle both modules (one without .o suffix to exercise suffix normalization).
    let mut diags = silex_diag::DiagBag::new();
    let archive = silex_codegen_cranelift::bundle_archive(
        &[("alpha".into(), alpha_obj), ("beta.o".into(), beta_obj)],
        None,
        &mut diags,
    )
    .expect("bundle_archive should succeed");
    assert!(!diags.has_errors());
    fs::write(dir.join("libpkg.a"), &archive).unwrap();

    let alpha_h = fs::read_to_string(dir.join("alpha.h")).unwrap();
    let beta_h = fs::read_to_string(dir.join("beta.h")).unwrap();
    let merged_h = silex_codegen_cranelift::merge_headers(
        "my-pkg",
        &[("beta".into(), beta_h), ("alpha".into(), alpha_h)],
    );
    fs::write(dir.join("pkg.h"), &merged_h).unwrap();

    fs::write(
        dir.join("driver.c"),
        "#include \"pkg.h\"\n#include <assert.h>\nint main(void){assert(alpha_add(20,22)==42);assert(beta_mul(6,7)==42);return 0;}\n",
    )
    .unwrap();
    let out = Command::new("clang")
        .current_dir(&dir)
        .args([
            "-Wall", "-Werror", "-std=c99", "driver.c", "libpkg.a", "-o", "driver",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "clang failed: {stderr}");
    assert!(
        !stderr.contains("no platform load command found"),
        "unexpected platform warning: {stderr}"
    );
    run(Command::new(dir.join("driver")).current_dir(&dir));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn merge_headers_and_caps_deterministic() {
    let h_a = "#ifndef SILEX_ALPHA_H\n#define SILEX_ALPHA_H\n#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t Color;\n#define Color_Red ((Color)0)\n#ifdef __cplusplus\nextern \"C\" {\n#endif\nuint64_t alpha_fn(void);\n#ifdef __cplusplus\n}\n#endif\n#endif\n";
    let h_b = "#ifndef SILEX_BETA_H\n#define SILEX_BETA_H\n#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\ntypedef uint8_t Color;\n#define Color_Red ((Color)0)\n#ifdef __cplusplus\nextern \"C\" {\n#endif\nuint64_t beta_fn(void);\n#ifdef __cplusplus\n}\n#endif\n#endif\n";

    let m1 = silex_codegen_cranelift::merge_headers(
        "demo-pkg",
        &[("beta".into(), h_b.into()), ("alpha".into(), h_a.into())],
    );
    let m2 = silex_codegen_cranelift::merge_headers(
        "demo-pkg",
        &[("alpha".into(), h_a.into()), ("beta".into(), h_b.into())],
    );
    assert_eq!(m1, m2);
    assert!(m1.starts_with("#ifndef SILEX_DEMO_PKG_H\n#define SILEX_DEMO_PKG_H\n"));
    assert!(m1.ends_with("#endif\n"));
    assert_eq!(m1.matches("typedef uint8_t Color;").count(), 1);
    assert_eq!(m1.matches("#define Color_Red ((Color)0)").count(), 1);
    assert_eq!(m1.matches("#include <stdint.h>").count(), 1);
    assert_eq!(m1.matches("extern \"C\" {").count(), 1);
    assert!(m1.contains("alpha_fn(void);"));
    assert!(m1.contains("beta_fn(void);"));

    let c_a = "{\n  \"schema_version\": 1,\n  \"module\": \"alpha\",\n  \"exports\": {}\n}\n";
    let c_b = "{\n  \"schema_version\": 1,\n  \"module\": \"beta\",\n  \"exports\": {}\n}\n";
    let j1 = silex_codegen_cranelift::merge_caps_json(
        "demo-pkg",
        &[("beta".into(), c_b.into()), ("alpha".into(), c_a.into())],
    );
    let j2 = silex_codegen_cranelift::merge_caps_json(
        "demo-pkg",
        &[("alpha".into(), c_a.into()), ("beta".into(), c_b.into())],
    );
    assert_eq!(j1, j2);
    assert!(j1.contains("\"package\": \"demo-pkg\""));
    assert!(j1.contains("\"modules\": ["));
    let pos_a = j1.find("\"name\": \"alpha\"").unwrap();
    let pos_b = j1.find("\"name\": \"beta\"").unwrap();
    assert!(pos_a < pos_b, "modules should be deterministically sorted");
}
