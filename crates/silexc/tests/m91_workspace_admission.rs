#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use std::{fs, os::unix::fs::symlink, path::Path, process::Command};
use wasi::{Temp, temp};

const STAGE: &str = "build/stage/silex.toml";
const DIRTY: &str = "module m fn f(){}";
const INVALID: &str = "E0513_INVALID_WORKSPACE";

fn package(dir: &Path, name: &str) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        format!("[package]\nname={name:?}\nversion=\"0.1.0\"\n"),
    )
    .unwrap();
    fs::write(dir.join("main.sx"), DIRTY).unwrap();
}

fn workspace(dir: &Path) {
    for name in ["one", "two"] {
        package(&dir.join(name), name);
    }
    fs::write(
        dir.join("silex.toml"),
        "[workspace]\nmembers=[\"one\",\"two\"]",
    )
    .unwrap();
}

fn fixture() -> Temp {
    let d = temp();
    package(&d.0.join("packages/app"), "app");
    fs::write(
        d.0.join("silex.toml"),
        "[workspace]\nmembers=[\"packages/app\"]",
    )
    .unwrap();
    workspace(&d.0.join("build/stage"));
    fs::create_dir(d.0.join("tests")).unwrap();
    fs::write(d.0.join("tests/probe.sx"), DIRTY).unwrap();
    d
}

fn run(d: &Temp, args: &[&str], status: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .arg("fmt")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(status), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap()
}

fn reject(d: &Temp, args: &[&str], code: &str) {
    let text = run(d, &[args, &["--diag=json"]].concat(), 1);
    assert!(text.contains(code), "{args:?}: {text}");
}

#[test]
fn explicit_staged_manifest_formats_only_requested_members() {
    let d = fixture();
    let dirty = |path: &str| fs::read_to_string(d.0.join(path)).unwrap() == DIRTY;
    let out = run(&d, &["--check", STAGE, "--diag=json"], 1);
    assert_eq!(out.matches("E0901_FMT_INVALID_INPUT").count(), 2, "{out}");
    assert!(dirty("build/stage/one/main.sx"));
    run(&d, &["-p", "one", STAGE], 0);
    assert!(!dirty("build/stage/one/main.sx"));
    assert!(dirty("build/stage/two/main.sx"));
    run(&d, &["--check", "-p", "one", STAGE], 0);
    run(&d, &[STAGE], 0);
    assert!(!dirty("build/stage/two/main.sx"));
    run(&d, &["--check", STAGE], 0);
    let json = run(&d, &[STAGE, "--diag=json"], 0);
    for name in ["one", "two"] {
        assert!(json.contains(&format!("\"member\":\"{name}\"")), "{json}");
    }
    assert!(dirty("packages/app/main.sx") && dirty("tests/probe.sx"));
}

#[test]
fn exception_requires_one_explicit_virtual_manifest() {
    let d = fixture();
    package(&d.0.join("build/pkg"), "pkg");
    for path in [
        "build/stage",
        "build",
        "packages/app/silex.toml",
        "build/pkg/silex.toml",
    ] {
        reject(&d, &[path], INVALID);
    }
    reject(&d, &[STAGE, "tests/probe.sx"], INVALID);
    assert_eq!(
        fs::read_to_string(d.0.join("build/stage/one/main.sx")).unwrap(),
        DIRTY
    );
}

#[test]
fn every_outer_member_must_resolve_and_be_disjoint() {
    let d = fixture();
    symlink("packages/app", d.0.join("alias")).unwrap();
    for member in [
        "missing",
        "alias",
        "./packages/app",
        "packages//app",
        "packages/../packages/app",
        "vendor",
        "tests/probe.sx",
        "build/stage",
        "build/stage/one",
    ] {
        fs::write(
            d.0.join("silex.toml"),
            format!("[workspace]\nmembers=[\"packages/app\",{member:?}]"),
        )
        .unwrap();
        reject(&d, &[STAGE], INVALID);
    }
}

#[test]
fn member_overlap_does_not_depend_on_a_package_manifest() {
    let d = fixture();
    let app = d.0.join("packages/app");
    workspace(&app.join("nested"));
    let nested = "packages/app/nested/silex.toml";
    reject(&d, &[nested], INVALID);
    fs::remove_file(app.join("silex.toml")).unwrap();
    for member in ["packages/app", "Packages/App", "./packages/app"] {
        fs::write(
            d.0.join("silex.toml"),
            format!("[workspace]\nmembers=[{member:?}]"),
        )
        .unwrap();
        reject(&d, &["-p", "one", nested], INVALID);
    }
}

#[test]
fn all_ancestors_enforce_member_and_vendor_boundaries() {
    for parent in [
        "packages/app",
        "tests/vendor/dep",
        "tests/VENDOR/dep",
        "tests/free",
    ] {
        let d = fixture();
        let middle = d.0.join(parent);
        workspace(&middle);
        workspace(&middle.join("stage"));
        let path = format!("{parent}/stage/silex.toml");
        if parent == "tests/free" {
            run(&d, &[&path], 0);
        } else {
            reject(&d, &[&path], INVALID);
            reject(&d, &[&format!("{parent}/silex.toml")], INVALID);
        }
    }
}

#[test]
fn symlinked_manifest_preserves_diagnostic_precedence() {
    let d = fixture();
    let path = d.0.join(STAGE);
    fs::rename(&path, path.with_extension("real")).unwrap();
    symlink("silex.real", path).unwrap();
    reject(&d, &[STAGE], "E0506_INVALID_MANIFEST");
    reject(&d, &["-p", "one", STAGE], INVALID);
}

#[test]
fn selection_cannot_skip_another_members_preflight() {
    let d = fixture();
    symlink(".", d.0.join("build/stage/two/link")).unwrap();
    for flags in [&["-p", "one"][..], &["--check", "-p", "one"], &[]] {
        reject(&d, &[flags, &[STAGE]].concat(), INVALID);
    }
    assert_eq!(
        fs::read_to_string(d.0.join("build/stage/one/main.sx")).unwrap(),
        DIRTY
    );
}

#[cfg(target_os = "macos")]
#[test]
fn bare_system_aliases_are_not_formatter_roots() {
    let d = fixture();
    for path in ["/tmp", "/tmp/", "/var", "/etc"] {
        let text = run(&d, &["--check", "--diag=json", path], 2);
        assert!(
            text.contains("E0903_FMT_IO_ERROR") && text.contains("expected a .sx file"),
            "{text}"
        );
    }
}
