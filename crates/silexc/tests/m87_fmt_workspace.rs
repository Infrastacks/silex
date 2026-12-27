#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, os::unix::fs::symlink, process::Command};
use wasi::{Temp, temp};

const APP: &str = "packages/app/main.sx";
const LIB: &str = "packages/lib/lib.sx";
const PROBE: &str = "tests/probe.sx";
const VENDOR: &str = "packages/app/vendor/dep/lib.sx";
const DIRTY: &str = "module m fn f(){}";
const FILES: [&str; 4] = [APP, LIB, PROBE, VENDOR];

fn fixture() -> Temp {
    let d = temp();
    for file in FILES {
        let path = d.0.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, DIRTY).unwrap();
    }
    for (dir, name, extra) in [
        ("packages/app", "app", "[dependencies.lib]\nworkspace=true"),
        ("packages/lib", "lib", ""),
        ("packages/app/vendor/dep", "dep", ""),
    ] {
        fs::write(
            d.0.join(dir).join("silex.toml"),
            format!("[package]\nname={name:?}\nversion=\"0.1.0\"\n{extra}\n"),
        )
        .unwrap();
    }
    fs::write(
        d.0.join("silex.toml"),
        "[workspace]\nmembers=[\"packages/app\",\"packages/lib\"]",
    )
    .unwrap();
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
fn unchanged(d: &Temp) {
    for f in FILES {
        assert_eq!(fs::read_to_string(d.0.join(f)).unwrap(), DIRTY, "{f}");
    }
}
fn reject(d: &Temp, args: &[&str], status: i32, code: &str) {
    let text = run(d, &[args, &["--diag=json"]].concat(), status);
    assert!(text.contains(code), "{args:?}: {text}");
    unchanged(d);
}
#[test]
fn check_then_format_only_selected_sources() {
    for (args, expected) in [
        (&[PROBE][..], &[PROBE][..]),
        (&[APP], &[APP]),
        (&[APP, LIB, PROBE], &[APP, LIB, PROBE]),
        (&["tests/"], &[PROBE]),
        (&["."], &[APP, LIB]),
        (&["silex.toml"], &[APP, LIB]),
        (&["-p", "app", "silex.toml"], &[APP]),
    ] {
        let d = fixture();
        for flags in [&["--check"][..], &["--check", "--diag=json"]] {
            let out = run(&d, &[args, flags].concat(), 1);
            for file in FILES {
                assert_eq!(
                    out.contains(file),
                    expected.contains(&file),
                    "{args:?}: {out}"
                );
            }
            if flags.len() == 2 {
                assert_eq!(
                    out.matches("E0901_FMT_INVALID_INPUT").count(),
                    expected.len()
                );
                assert!(out.contains("file needs formatting"));
            }
            unchanged(&d);
        }
        run(&d, args, 0);
        for file in FILES {
            assert_eq!(
                fs::read_to_string(d.0.join(file)).unwrap() != DIRTY,
                expected.contains(&file),
                "{args:?}: {file}"
            );
        }
        run(&d, &[args, &["--check"]].concat(), 0);
    }
}
#[test]
fn workspace_boundaries() {
    let d = fixture();
    fs::create_dir_all(d.0.join("packages/lib/src")).unwrap();
    for args in [
        &["packages/"][..],
        &["packages/app"],
        &["packages/app/silex.toml"],
        &["packages/lib"],
        &["packages/lib/src"],
        &[VENDOR],
        &["packages/app/vendor/dep"],
        &["silex.toml", PROBE],
        &[PROBE, "."],
        &["-p", "app", APP],
        &["--package", "app", PROBE, APP],
        &[PROBE, "packages"],
    ] {
        reject(&d, args, 1, "E0513");
    }
    fs::create_dir_all(d.0.join("tests/sub/VeNdOr")).unwrap();
    fs::write(d.0.join("tests/sub/VeNdOr/x.SX"), DIRTY).unwrap();
    reject(&d, &["tests"], 1, "E0513");
    reject(
        &d,
        &["tests/sub/VeNdOr/x.SX"],
        1,
        "cannot format vendored source",
    );
}
#[test]
fn bad_manifests_stop_batches() {
    let d = fixture();
    let manifest = d.0.join("packages/app/silex.toml");
    fs::write(&manifest, "bad syntax").unwrap();
    for args in [&[PROBE, APP], &[APP, PROBE]] {
        reject(&d, args, 1, "E0506");
    }
    fs::File::create(&manifest)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    reject(&d, &[APP], 1, "E0506");
    fs::remove_file(&manifest).unwrap();
    fs::create_dir(manifest).unwrap();
    reject(&d, &[APP], 1, "E0506");
}
#[test]
fn refuse_links_and_source_named_directories() {
    let d = fixture();
    fs::create_dir(d.0.join("tests/fake.sx")).unwrap();
    fs::write(d.0.join("tests/fake.sx/inner.sx"), DIRTY).unwrap();
    symlink("../packages/app/main.sx", d.0.join("tests/link.sx")).unwrap();
    symlink(".", d.0.join("tests/dirlink")).unwrap();
    for path in ["tests/fake.sx/", "tests/link.sx", "tests/dirlink/probe.sx"] {
        reject(&d, &[path], 2, "E0903");
    }
    assert_eq!(
        fs::read_to_string(d.0.join("tests/fake.sx/inner.sx")).unwrap(),
        DIRTY
    );
    let external = fixture();
    symlink(external.0.join("silex.toml"), d.0.join("tests/silex.toml")).unwrap();
    reject(&d, &[PROBE], 1, "E0506");
    reject(&d, &["tests"], 1, "E0506");
    reject(&d, &["-p", "app", "tests"], 1, "E0513");
    unchanged(&external);
}
#[test]
fn bounded_directories() {
    for workspace in [true, false] {
        let d = fixture();
        if !workspace {
            fs::remove_file(d.0.join("silex.toml")).unwrap();
        }
        let deep = d.0.join("tests").join("d/".repeat(65));
        fs::create_dir_all(&deep).unwrap();
        let code = if workspace { 1 } else { 2 };
        reject(&d, &["tests"], code, "limit");
        fs::remove_dir_all(d.0.join("tests/d")).unwrap();
        fs::File::create(d.0.join("tests/large.sx"))
            .unwrap()
            .set_len(64 * 1024 * 1024)
            .unwrap();
        reject(&d, &["tests"], code, "limit");
    }
}

#[test]
fn nested_workspace_cannot_hide_vendor_component() {
    let d = fixture();
    let nested = d.0.join("tests/vendor/dep");
    fs::create_dir_all(nested.join("inner")).unwrap();
    fs::write(
        nested.join("silex.toml"),
        "[workspace]\nmembers=[\"inner\"]",
    )
    .unwrap();
    fs::copy(
        d.0.join("packages/lib/silex.toml"),
        nested.join("inner/silex.toml"),
    )
    .unwrap();
    let source = nested.join("inner/main.sx");
    fs::write(&source, DIRTY).unwrap();
    for path in [
        "tests/vendor/dep",
        "tests/vendor/dep/silex.toml",
        "tests/vendor/dep/inner/main.sx",
    ] {
        reject(&d, &[path], 1, "E0513");
        assert_eq!(fs::read_to_string(&source).unwrap(), DIRTY);
    }
}

#[test]
fn file_and_entry_limits_apply_across_inputs() {
    let d = fixture();
    let dir = d.0.join("tests");
    for i in 0..64 {
        fs::write(dir.join(format!("{i}.SX")), "").unwrap();
    }
    // Each of the 64 operands charges 65 sources, including probe.sx.
    reject(&d, &["tests"; 64], 1, "fmt traversal limit exceeded");
    for i in 0..64 {
        fs::remove_file(dir.join(format!("{i}.SX"))).unwrap();
    }
    for i in 0..128 {
        fs::write(dir.join(format!("{i}.txt")), "").unwrap();
    }
    reject(&d, &["tests"; 128], 1, "fmt traversal limit exceeded");
    fs::remove_file(d.0.join("silex.toml")).unwrap();
    reject(&d, &["tests"; 128], 2, "limit");
}

#[test]
fn standalone_and_uppercase_sources() {
    let d = fixture();
    let upper = d.0.join("tests/upper.SX");
    fs::write(&upper, DIRTY).unwrap();
    run(&d, &["tests/upper.SX"], 0);
    assert_ne!(fs::read_to_string(upper).unwrap(), DIRTY);
    unchanged(&d);
    fs::remove_file(d.0.join("silex.toml")).unwrap();
    run(&d, &["packages/lib", VENDOR], 0);
    for path in [LIB, VENDOR] {
        assert_ne!(fs::read_to_string(d.0.join(path)).unwrap(), DIRTY);
    }
}

#[test]
fn refuse_directory_aliases_with_trailing_separators() {
    let d = fixture();
    let external = fixture();
    for target in [
        d.0.join("tests"),
        external.0.join("tests"),
        external.0.clone(),
    ] {
        let alias = d.0.join("alias");
        symlink(target, &alias).unwrap();
        for args in [
            &["alias/"][..],
            &["alias/./"],
            &["alias//"],
            &["-p", "app", "alias/"],
            &[PROBE, "alias/"],
        ] {
            reject(&d, args, 2, "symlinked input");
            unchanged(&external);
        }
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .args(["check", "alias/", "--diag=json"])
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("symlinked input"),
            "{out:?}"
        );
        fs::remove_file(alias).unwrap();
    }
}

#[test]
fn mixed_batch_retains_diagnostics() {
    let d = fixture();
    fs::write(d.0.join("tests/silex.toml"), "bad syntax").unwrap();
    for args in [
        &["--check", "silex.toml", "tests/silex.toml"][..],
        &["tests/silex.toml", "silex.toml"],
    ] {
        let out = run(&d, &[args, &["--diag=json"]].concat(), 1);
        assert!(out.contains("E0506") && out.contains("E0513"), "{out}");
        unchanged(&d);
    }
    reject(&d, &[VENDOR, APP], 1, "cannot format vendored source");
    let out = run(&d, &[VENDOR, "missing.sx", "--diag=json"], 2);
    assert!(out.contains("E0903") && out.contains("E0513"), "{out}");
    unchanged(&d);
}

#[test]
fn direct_scan_refuses_nested_workspace() {
    let parent = temp();
    let mut d = fixture();
    let ws = parent.0.join("ws");
    fs::rename(&d.0, &ws).unwrap();
    d.0 = ws;
    fs::write(parent.0.join("other.sx"), DIRTY).unwrap();
    let out = run(&parent, &[".", "--diag=json"], 2);
    assert!(out.contains("nested virtual workspace"), "{out}");
    assert_eq!(
        fs::read_to_string(parent.0.join("other.sx")).unwrap(),
        DIRTY
    );
    unchanged(&d);
}

#[test]
fn relative_workspace_manifest_from_member() {
    let d = fixture();
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(d.0.join("packages/app"))
        .args(["fmt", "../../silex.toml"])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    for file in FILES {
        assert_eq!(
            fs::read_to_string(d.0.join(file)).unwrap() != DIRTY,
            [APP, LIB].contains(&file)
        );
    }
}
