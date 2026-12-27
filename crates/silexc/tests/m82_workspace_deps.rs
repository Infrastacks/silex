#![forbid(unsafe_code)]
use std::{fmt::Write as _, fs, process::Command};
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use wasi::{Temp, temp};

fn invoke(d: &Temp, args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("TMPDIR", &d.0)
        .env("SILEX_CACHE_DIR", "")
        .args(args)
        .args(["--diag=json", "--no-cache"])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.code().unwrap_or(255), text)
}
fn ok(d: &Temp, args: &[&str]) -> String {
    let (code, text) = invoke(d, args);
    assert_eq!(code, 0, "{args:?}: {text}");
    text
}
fn err(d: &Temp, args: &[&str], diagnostic: &str) {
    let (code, text) = invoke(d, args);
    assert_eq!(code, 1, "{args:?}: {text}");
    assert!(
        text.contains(&format!("\"code\":\"{diagnostic}\"")),
        "{args:?}: {text}"
    );
}
fn member(d: &Temp, path: &str, name: &str, deps: &str, source: &str) {
    let dir = d.0.join(path);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        format!("[package]\nname={name:?}\nversion=\"0.1.0\"\n{deps}\n"),
    )
    .unwrap();
    fs::write(dir.join("m.sx"), source).unwrap();
}
fn root(d: &Temp, members: &str, deps: &str) {
    fs::write(
        d.0.join("silex.toml"),
        format!("[workspace]\nmembers=[{members}]\n{deps}\n"),
    )
    .unwrap();
}
const MAIN: &str = "module m\nfn main(sink root:RootCap)->i32{0i32}\ntest \"ok\" {}\n";
const CODEC: &str = "[dependencies.codec]\nworkspace=true\n";
const PROTOCOL: &str = "[dependencies.protocol]\nworkspace=true\n";
fn basic() -> Temp {
    let d = temp();
    member(&d, "app", "app", CODEC, MAIN);
    member(
        &d,
        "lib",
        "codec",
        "",
        "module codec.lib pub fn value()->i32{7i32}",
    );
    member(
        &d,
        "lib/sub",
        "protocol",
        "",
        "module protocol.lib pub fn number()->i32{7i32}",
    );
    root(&d, r#""app","lib","lib/sub""#, "");
    d
}
const LOCK: &[&str] = &["lock", ".", "-p", "app"];
const CHECK: &[&str] = &["check", ".", "-p", "app", "--locked"];
#[test]
fn workspace_dependency_cli_matrix() {
    let d = basic();
    root(&d, r#""app","lib","lib/sub","left","right","shared""#, "");
    member(
        &d,
        "lib",
        "codec",
        PROTOCOL,
        "module codec.lib import protocol.lib {number}; pub fn value()->i32{number()}",
    );
    member(
        &d,
        "shared",
        "shared",
        "",
        "module shared.lib pub fn zero()->i32{0i32}",
    );
    for key in ["left", "right"] {
        member(
            &d,
            key,
            key,
            "[dependencies.shared]\nworkspace=true",
            &format!(
                "module {key}.lib import shared.lib {{zero}}; pub fn {key}_value()->i32{{zero()}}"
            ),
        );
    }
    member(
        &d,
        "app",
        "app",
        &format!(
            "{CODEC}{PROTOCOL}[dependencies.left]\nworkspace=true\n[dependencies.right]\nworkspace=true\n[dependencies.shared]\nworkspace=true"
        ),
        "module app import codec.lib {value}; import left.lib {left_value}; import right.lib {right_value}; fn main(sink root:RootCap)->i32{value()+left_value()+right_value()} test \"ok\" {}",
    );
    ok(&d, &["fmt", ".", "-p", "app"]);
    ok(&d, LOCK);
    ok(&d, CHECK);
    ok(&d, &["fmt", "--check", ".", "-p", "app"]);
    ok(&d, &["test", ".", "-p", "app", "--locked"]);
    let text = ok(
        &d,
        &[
            "inspect",
            "--json",
            "silex.toml",
            "--package",
            "app",
            "--locked",
        ],
    );
    for key in ["codec", "protocol", "left", "right", "shared"] {
        assert!(text.contains(&format!("\"package\":\"{key}\"")), "{text}");
    }
    assert!(text.contains("workspace/lib/sub/m.sx"));
    for mode in ["--dev", "--release"] {
        ok(
            &d,
            &[
                "build",
                ".",
                "-p",
                "app",
                "--locked",
                mode,
                "-g",
                "--emit=obj",
                "--out",
                "debug",
            ],
        );

        ok(
            &d,
            &[
                "build",
                "silex.toml",
                "--emit=exe",
                "-p",
                "app",
                "--locked",
                mode,
                "--out",
                "out",
            ],
        );
        assert!(d.0.join("out/app").is_file());
        ok(
            &d,
            &["verify", "out/app", "--manifest", "silex.toml", "-p", "app"],
        );
    }
}

#[test]
fn workspace_dependency_manifest_rejections() {
    let d = basic();
    for decl in [
        "workspace=true\npath=\"vendor/codec\"",
        "workspace=false",
        "workspace=true\npackage=\"foo\"",
        "path=\"workspace:codec\"",
        "capabilities=[]",
    ] {
        member(
            &d,
            "app",
            "app",
            &format!("[dependencies.codec]\n{decl}"),
            MAIN,
        );
        err(&d, LOCK, "E0506_INVALID_MANIFEST");
    }
    member(
        &d,
        "app",
        "app",
        "[dependencies.foo-bar]\nworkspace=true",
        MAIN,
    );
    err(&d, LOCK, "E0506_INVALID_MANIFEST");
}

#[test]
fn workspace_selection_and_invocation_diagnostics() {
    let d = basic();
    for args in [
        vec!["check", "silex.toml", "-p", "missing"],
        vec!["check", "silex.toml", "-p", "app", "-p", "codec"],
        vec!["build", "silex.toml", "--emit=exe"],
        vec!["verify", "absent", "--manifest", "silex.toml"],
        vec!["verify", "absent", "--manifest", "app/silex.toml"],
        vec!["inspect", ".", "--json"],
    ] {
        err(&d, &args, WS);
    }
    for cmd in ["check", "build", "lock", "test", "fmt", "inspect"] {
        err(&d, &[cmd, "app"], "E0513_INVALID_WORKSPACE");
    }
    err(&d, &["check", "app/m.sx"], WS);
}

#[test]
fn version_option_shape_and_unknown_flags() {
    let d = temp();
    for args in [
        vec!["--version"],
        vec!["--version", "--no-cache"],
        vec!["--no-cache", "--version"],
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&d.0)
            .args(&args)
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(o.status.code(), Some(0), "{args:?}: {text}");
        assert_eq!(text, format!("silexc {}\n", silex_diag::COMPILER_VERSION));
    }
    for args in [
        vec!["--version", "--no-cache", "--no-cache"],
        vec!["--version", "--bogus"],
        vec!["--version", "--version"],
        vec!["--no-cache", "--no-cache", "--version"],
        vec!["--help", "--version"],
    ] {
        assert_eq!(
            Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&d.0)
                .args(args)
                .output()
                .unwrap()
                .status
                .code(),
            Some(2)
        );
    }
}

const WS: &str = "E0513_INVALID_WORKSPACE";
const INVALID: &str = "E0506_INVALID_MANIFEST";
#[test]
fn graph_rejections_precede_publication() {
    for (app, codec) in [
        ("[dependencies.unknown]\nworkspace=true", ""),
        ("[dependencies.app]\nworkspace=true", ""),
        (CODEC, "[dependencies.app]\nworkspace=true"),
        (CODEC, PROTOCOL),
        (CODEC, "[dependencies]\nx=\"vendor/x\""),
        (CODEC, "[config]"),
        (CODEC, "[config\n]"),
        (CODEC, "[[ffi_imports]]\nsymbol=\"f\"\ncaps=[]"),
        (CODEC, "[policy_aliases]"),
        (CODEC, "[gpu]"),
        (
            CODEC,
            "[dependencies.protocol]\nworkspace=true\n[dependencies.protocol]\nworkspace=true",
        ),
        (
            "[dependencies]\ncodec={workspace=true}\ncodec={workspace=true}",
            "",
        ),
    ] {
        let d = basic();
        member(&d, "app", "app", app, MAIN);
        member(&d, "lib", "codec", codec, "module codec.lib");
        err(&d, LOCK, WS);
        assert!(!d.0.join("app/silex.lock").exists());
    }
}

#[test]
fn diamond_checks_each_incoming_grant_and_alias() {
    let d = temp();
    let grant = "[policy]\ncapabilities=[\"Clock\",\"Fs[ReadOnly, @base]\"]\n";
    let edge =
        "workspace=true\ncapabilities=[\"Clock\",\"Fs[ReadOnly, @base]\"]\naliases=[\"base\"]\n";
    member(
        &d,
        "shared",
        "shared",
        grant,
        "module shared.lib pub fn read(let c:cap Clock)->Result[u64,i32]{clock_utc_secs(c)}",
    );
    let mut app = format!("[policy_aliases]\nbase=\"/data\"\n{grant}");
    for name in ["left", "right", "shared"] {
        write!(app, "[dependencies.{name}]\n{edge}").unwrap();
    }
    member(&d, "app", "app", &app, MAIN);
    for order in [
        r#""app","left","right","shared""#,
        r#""shared","right","left","app""#,
    ] {
        root(&d, order, "");
        for bad in ["left", "right"] {
            for (replacement, expected) in [
                (edge.to_owned(), None),
                (
                    edge.replace("\"Clock\",", ""),
                    Some("E0503_MANIFEST_CAP_DENIED"),
                ),
                (edge.replace("\"base\"", ""), Some(INVALID)),
            ] {
                for name in ["left", "right"] {
                    let e = if bad == name { &replacement } else { edge };
                    member(
                        &d,
                        name,
                        name,
                        &format!("{grant}[dependencies.shared]\n{e}"),
                        &format!("module {name}.lib"),
                    );
                }
                if let Some(code) = expected {
                    err(&d, LOCK, code);
                } else {
                    ok(&d, &["fmt", "."]);
                    ok(&d, &["fmt", "--check", "."]);
                    ok(&d, &["lock", "."]);
                    for cmd in ["check", "test"] {
                        ok(&d, &[cmd, ".", "--locked"]);
                    }
                    err(&d, &["check", ".", "-p", "left"], INVALID);
                    ok(&d, LOCK);
                    ok(&d, CHECK);
                }
            }
        }
    }
}

#[test]
fn locked_set_and_exact_bytes() {
    let d = basic();
    err(&d, CHECK, INVALID);
    ok(&d, LOCK);
    let file = d.0.join("app/silex.lock");
    let text = fs::read_to_string(&file).unwrap();
    let record = text.strip_prefix("schema_version = 1\n").unwrap();
    for bad in [
        "schema_version = 1\n".into(),
        format!("{text}{record}"),
        format!("{text}{}", record.replace("codec", "extra")),
        text.replace("workspace:lib", "workspace:lib/sub"),
        text.replace("sha256 = \"", "sha256 = \"0"),
    ] {
        fs::write(&file, bad).unwrap();
        err(
            &d,
            &["verify", "absent", "--manifest", "silex.toml", "-p", "app"],
            INVALID,
        );
        err(&d, CHECK, INVALID);
    }
    fs::write(&file, &text).unwrap();
    for name in ["lib/m.sx", "lib/silex.toml"] {
        let path = d.0.join(name);
        let old = fs::read_to_string(&path).unwrap();
        fs::write(&path, format!("{old}\n")).unwrap();
        err(&d, CHECK, INVALID);
        fs::write(path, old).unwrap();
    }
    fs::rename(d.0.join("lib/m.sx"), d.0.join("lib/new.sx")).unwrap();
    err(&d, CHECK, INVALID);
    member(&d, "app", "app", "", MAIN);
    err(&d, &["check", "app", "--locked"], INVALID);
}

#[test]
fn unchanged_vendor_and_mixed_lock() {
    let d = basic();
    member(&d, "app", "app", "", MAIN);
    let lock = d.0.join("app/silex.lock");
    let vendor = "[dependencies]\nc=\"vendor/c\"\n";
    let dir = d.0.join("app/vendor/c");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("silex.toml"), "").unwrap();
    fs::write(dir.join("lib.sx"), "module c.lib pub fn value()->u32{42}").unwrap();
    let empty = "schema_version = 1\n";
    let legacy = format!(
        "{empty}\n[[package]]\nname = \"c\"\npath = \"vendor/c\"\nsha256 = \"1315d1ea51fdb7b668e6cf1c63c60a45bc28015eeeed89f55e4d4af6e8143c9b\"\n"
    );
    for (deps, expected) in [("", empty), (vendor, legacy.as_str())] {
        member(&d, "app", "app", deps, MAIN);
        for args in [&["lock", "app"][..], LOCK] {
            ok(&d, args);
            assert_eq!(fs::read(&lock).unwrap(), expected.as_bytes());
        }
    }
    member(&d, "app", "app", &format!("{vendor}{CODEC}"), MAIN);
    ok(&d, LOCK);
    ok(&d, CHECK);
    assert!(fs::read_to_string(&lock).unwrap().starts_with(&legacy));
    fs::write(dir.join("silex.toml"), CODEC).unwrap();
    err(&d, LOCK, INVALID);
    member(&d, "app", "app", vendor, MAIN);
    err(&d, &["lock", "app"], INVALID);
}

#[test]
fn no_symlink_or_special_source() {
    use std::os::unix::fs::symlink;
    for path in [
        "lib",
        "lib/m.sx",
        "app/m.sx",
        "lib/silex.toml",
        "app/silex.lock",
        "silex.toml",
    ] {
        let d = basic();
        let file = d.0.join(path);
        let saved = d.0.join("saved");
        if file.exists() {
            fs::rename(&file, &saved).unwrap();
        } else {
            fs::write(&saved, "old").unwrap();
        }
        symlink(saved, file).unwrap();
        err(&d, LOCK, WS);
        err(
            &d,
            &["lock", "."],
            if path == "silex.toml" { INVALID } else { WS },
        );
    }
    let d = basic();
    symlink(&d.0, d.0.join("alias")).unwrap();
    err(&d, &["lock", "alias", "-p", "app"], WS);
    err(&d, &["lock", "alias"], INVALID);
    symlink(d.0.join("lib"), d.0.join("ordinary")).unwrap();
    err(&d, &["check", "ordinary"], INVALID);
    fs::create_dir(d.0.join("lib/bad.sx")).unwrap();
    err(&d, LOCK, WS);
}

#[test]
fn source_and_closure_limits() {
    let d = basic();
    for i in 0..255 {
        fs::write(
            d.0.join(format!("lib/{i}.sx")),
            format!("module codec.m{i}"),
        )
        .unwrap();
    }
    ok(&d, LOCK);
    let lock = d.0.join("app/silex.lock");
    let old = fs::read(&lock).unwrap();
    fs::write(d.0.join("lib/extra.sx"), "").unwrap();
    err(&d, LOCK, WS);
    assert_eq!(fs::read(&lock).unwrap(), old);
    let d = basic();
    for key in ["app", "lib"] {
        fs::write(
            d.0.join(format!("{key}/padding.sx")),
            vec![b' '; 8 * 1024 * 1024],
        )
        .unwrap();
    }
    err(&d, LOCK, WS);
    assert!(!d.0.join("app/silex.lock").exists());
}

#[test]
fn edge_limit_includes_unselected_members() {
    let d = temp();
    let names = (0..33).map(|i| format!("p{i}")).collect::<Vec<_>>();
    root(
        &d,
        &names
            .iter()
            .map(|n| format!("{n:?}"))
            .collect::<Vec<_>>()
            .join(","),
        "",
    );
    let mut deps = String::new();
    for name in &names[16..32] {
        writeln!(deps, "[dependencies.{name}]\nworkspace=true").unwrap();
    }
    for (i, name) in names.iter().enumerate() {
        member(&d, name, name, if i < 16 { &deps } else { "" }, MAIN);
    }
    let args = &["lock", ".", "-p", "p32"];
    ok(&d, args);
    member(
        &d,
        "p0",
        "p0",
        &format!("{deps}[dependencies.p32]\nworkspace=true"),
        MAIN,
    );
    err(&d, args, WS);
}

#[test]
fn standalone_vendor_keeps_legacy_file_limit() {
    let d = temp();
    d.source("");
    fs::write(d.0.join("silex.toml"), "[dependencies]\nlib=\"vendor/lib\"").unwrap();
    let dir = d.0.join("vendor/lib");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("silex.toml"), "").unwrap();
    for i in 0..257 {
        fs::write(dir.join(format!("{i}.sx")), format!("module lib.m{i}")).unwrap();
    }
    ok(&d, &["lock", "."]);
    ok(&d, &["check", ".", "--locked"]);
}

#[test]
fn byte_budget_only_counts_the_selected_closure() {
    let d = basic();
    for i in 0..2 {
        fs::File::create(d.0.join(format!("lib/sub/padding{i}.sx")))
            .unwrap()
            .set_len(8 * 1024 * 1024)
            .unwrap();
    }
    ok(&d, &["fmt", ".", "-p", "app"]);
    ok(&d, LOCK);
    ok(&d, CHECK);
    err(&d, &["fmt", ".", "-p", "protocol"], WS);
}

#[test]
fn cycle_and_sibling_prefixes() {
    let d = temp();
    root(&d, r#""app","foo","foobar""#, "");
    let foo = "[dependencies.foo]\nworkspace=true\n";
    let foobar = "[dependencies.foobar]\nworkspace=true\n";
    member(&d, "app", "app", foo, MAIN);
    member(&d, "foo", "foo", foobar, "module foo.lib");
    member(
        &d,
        "foobar",
        "foobar",
        "[dependencies.app]\nworkspace=true",
        "module foobar.lib",
    );
    err(&d, LOCK, WS);
    member(&d, "foobar", "foobar", "", "module foobar.lib");
    member(&d, "app", "app", &format!("{foo}{foobar}"), MAIN);
    ok(&d, LOCK);
    ok(&d, CHECK);
}

#[test]
fn direct_fmt_checks_ancestor_manifest() {
    let d = basic();
    fs::create_dir(d.0.join("app/src")).unwrap();
    fs::write(d.0.join("app/src/m.sx"), MAIN).unwrap();
    ok(&d, &["fmt", "app/src/m.sx"]);
    for input in ["app", "app/silex.toml", "app/src"] {
        err(&d, &["fmt", input], WS);
    }
    fs::write(d.0.join("app/silex.toml"), "bad syntax").unwrap();
    err(&d, &["fmt", "app/src/m.sx"], INVALID);
    err(&d, &["check", "."], INVALID);
    assert!(
        invoke(&d, &["check", "."])
            .1
            .contains(r#"workspace member \"app\":"#)
    );
}

#[test]
fn trailing_version_preserves_usage_output() {
    for (args, marker) in [
        (vec!["check", "x", "--diag=sarif", "--version"], "2.1.0"),
        (
            vec!["verify", "x", "--json", "--version"],
            r#""verified":false"#,
        ),
    ] {
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .args(args)
            .output()
            .unwrap();
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stdout).contains(marker), "{o:?}");
    }
}

#[test]
fn middle_library_requires_flat_closure_only_when_selected() {
    let d = basic();
    root(&d, r#""app","middle","lib","lib/sub""#, "");
    member(&d, "lib", "codec", PROTOCOL, "module codec.lib");
    member(&d, "middle", "middle", CODEC, "module middle.lib");
    member(
        &d,
        "app",
        "app",
        &format!("{CODEC}{PROTOCOL}[dependencies.middle]\nworkspace=true"),
        MAIN,
    );
    ok(&d, &["fmt", "."]);
    ok(&d, &["lock", "."]);
    ok(&d, &["check", ".", "--locked"]);
    err(&d, &["lock", ".", "-p", "middle"], WS);
    member(&d, "middle", "middle", "bad syntax", "module middle.lib");
    err(&d, &["lock", "."], INVALID);
}

#[test]
fn bounded_index_and_unselected_vendor() {
    let d = basic();
    member(
        &d,
        "lib/sub",
        "protocol",
        "[dependencies]\nv=\"vendor/v\"",
        MAIN,
    );
    let vendor = d.0.join("lib/sub/vendor/v");
    fs::create_dir_all(&vendor).unwrap();
    fs::write(vendor.join("silex.toml"), "# vendor").unwrap();
    fs::File::create(vendor.join("m.sx"))
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();
    err(&d, LOCK, WS);

    let d = basic();
    let padding = " ".repeat(8 * 1024 * 1024);
    for (path, name) in [("app", "app"), ("lib/sub", "protocol")] {
        member(&d, path, name, &format!("#{padding}"), MAIN);
    }
    err(&d, LOCK, WS);
}

#[test]
fn member_error_keeps_capability() {
    let d = basic();
    member(&d, "app", "app", "[[ffi_imports]]\nsymbol=\"f\"", MAIN);
    let (status, text) = invoke(&d, LOCK);
    assert_eq!(status, 1);
    assert!(text.contains(r#"workspace member \"app\":"#), "{text}");
    assert!(text.contains(r#""required_capability":"Unsafe""#), "{text}");
}
