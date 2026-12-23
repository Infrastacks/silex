#![forbid(unsafe_code)]
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
fn cli(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(dir)
        .args(args)
        .output()
        .unwrap()
}
fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("silex-{name}-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    dir
}
#[test]
fn contracts() {
    let d = temp("v1");
    fs::write(d.join("m.sx"), "module m").unwrap();
    for (args, golden) in [
        (
            ["parse", "m.sx", "--ast=json"],
            r#"{"schema_version":1,"kind":"Module","id":0,"path":["m"],"imports":[],"items":[]}"#
                .to_owned(),
        ),
        (
            ["check", "m.sx", "--diag=json"],
            format!(
                r#"{{"schema_version":1,"compiler_version":"{}","error_count":0,"warning_count":0,"diagnostics":[]}}"#,
                silex_diag::COMPILER_VERSION
            ),
        ),
        (
            ["test", "m.sx", "--diag=json"],
            r#"{"schema_version":1,"passed":0,"failed":0,"tests":[]}"#.into(),
        ),
    ] {
        let out = cli(&d, &args);
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), golden);
    }
    let out = cli(&d, &["build", "m.sx", "--emit=caps"]);
    assert!(out.status.success(), "{out:?}");
    let caps = fs::read_to_string(d.join("m.caps.json")).unwrap();
    assert_eq!(
        caps.split_whitespace().collect::<String>(),
        r#"{"schema_version":1,"module":"m","policies":{},"exports":{}}"#
    );
    silex_codegen_cranelift::validate_caps_json(&caps).unwrap();
    fs::remove_dir_all(d).unwrap();
}
#[test]
fn explanations() {
    let d = Path::new(".");
    let short = cli(d, &["--explain", "E0412"]);
    assert!(short.status.success());
    assert_eq!(short.stdout, cli(d, &["--explain=E0412_SPACE_LEAK"]).stdout);
    assert!(
        String::from_utf8(short.stdout)
            .unwrap()
            .contains("protected memory space")
    );
    assert!(!cli(d, &["--explain=E0412_WRONG"]).status.success());
}
#[test]
fn formatting() {
    use std::os::unix::fs::{MetadataExt, symlink};
    let d = temp("fmt");
    let path = d.join("a.sx");
    let input = "module m fn f(){let x=1+2;}";
    fs::write(&path, input).unwrap();
    fs::write(d.join("z.sx"), "module").unwrap();
    assert!(!cli(&d, &["fmt", "."]).status.success());
    assert_eq!(fs::read_to_string(&path).unwrap(), input);
    fs::remove_file(d.join("z.sx")).unwrap();
    symlink("a.sx", d.join("link.sx")).unwrap();
    symlink(".", d.join("loop")).unwrap();
    for p in [".", "link.sx", "loop/a.sx"] {
        assert!(!cli(&d, &["fmt", p]).status.success());
    }
    assert_eq!(cli(&d, &["fmt", "--check", "a.sx"]).status.code(), Some(1));
    assert_eq!(fs::read_to_string(&path).unwrap(), input);
    assert!(cli(&d, &["fmt", "a.sx"]).status.success());
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        "module m\n\nfn f() {\n    let x = 1 + 2;\n}\n"
    );
    let ino = fs::metadata(&path).unwrap().ino();
    assert!(cli(&d, &["fmt", "--check", "a.sx"]).status.success());
    assert!(cli(&d, &["fmt", "a.sx"]).status.success());
    assert_eq!(ino, fs::metadata(&path).unwrap().ino());
    fs::remove_dir_all(d).unwrap();
}
