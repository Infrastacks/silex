#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{ffi::OsStr, fs, os::unix::ffi::OsStrExt, path::Path, process::Command};
use wasi::{Temp, temp};
const MODES: [&str; 2] = ["--dev", "--release"];
fn cli(d: &Temp, args: &[&str], err: Option<&str>) -> String {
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
    assert_eq!(o.status.success(), err.is_none(), "{args:?} {text}");
    if let Some(e) = err {
        assert!(text.contains(e), "{args:?} {text}");
    }
    text
}
fn ws(d: &Temp, members: &str) {
    fs::write(
        d.0.join("silex.toml"),
        format!("[workspace]\nmembers = [{members}]\n"),
    )
    .unwrap();
}
fn member(d: &Temp, path: &str, name: &str) {
    let dir = d.0.join(path);
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join("silex.toml"),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n"),
    )
    .unwrap();
    fs::write(
        dir.join("m.sx"),
        "module m\nfn main(sink root: RootCap) -> i32 { 0i32 }\ntest \"ok\" {}\n",
    )
    .unwrap();
}
fn setup() -> Temp {
    let d = temp();
    member(&d, "a", "alpha");
    member(&d, "b", "beta");
    ws(&d, "\"b\",\"a\"");
    d
}
#[test]
fn workspace() {
    let d = setup();
    cli(&d, &["fmt", "."], None);
    for args in [
        &["check", "."][..],
        &["lock", "silex.toml"],
        &["fmt", "--check", "."],
        &["test", ".", "--dev"],
        &["test", "silex.toml", "--release"],
    ] {
        let s = cli(&d, args, None);
        assert_eq!(s.lines().count(), 2, "{s}");
        assert!(s.find("\"member\":\"alpha\"").unwrap() < s.find("\"member\":\"beta\"").unwrap());
    }
    for m in MODES {
        cli(
            &d,
            &["build", ".", "-p", "beta", m, "--emit=exe", "--out", "out"],
            None,
        );
        assert!(d.0.join("out/beta").is_file());
    }
    assert_eq!(
        cli(&d, &["check", "--package", "alpha", "."], None)
            .lines()
            .count(),
        1
    );
    for args in [
        &["build", "."][..],
        &["check", ".", "-p", "other"],
        &["verify", "out/beta", "--manifest", "silex.toml"],
    ] {
        cli(&d, args, Some("E0513"));
    }
    d.source("");
    cli(&d, &["check", "m.sx"], Some("E0513"));
}
const PROGRAM: &str = r"
fn read(let a:cap Args)->i32{
 let n=args_count(a);
 if n==256usize{return 56i32;}
 var dst=[170u8;4];
 match args_copy(a,0usize,inout dst[..]){
 Err(e)=>{for i in 0..4 {if dst[i]!=170u8{return 99i32;}} return e;},
 Ok(k)=>{
 if n==1usize && k==3usize && dst[0]==97u8 && dst[1]==195u8 && dst[2]==169u8 && dst[3]==170u8{return 0i32;}
 if n==2usize && k==1usize && dst[0]==120u8{return 1i32;}
 return 98i32;
 }
 }
}
fn main(sink root:RootCap)->i32{let a=cap_args(root);read(a)}
";
fn build(d: &Temp, mode: &str) {
    cli(
        d,
        &["build", "m.sx", mode, "--emit=exe", "--out", "out"],
        None,
    );
}
fn run(path: &Path, args: &[&[u8]], code: i32) {
    let status = Command::new(path)
        .args(args.iter().map(|a| OsStr::from_bytes(a)))
        .status()
        .unwrap();
    assert_eq!(status.code(), Some(code), "{status}");
}
#[test]
fn arguments() {
    let d = temp();
    d.source(PROGRAM);
    d.grant("\"Args\"");
    cli(&d, &["check", "."], None);
    for m in MODES {
        build(&d, m);
        let exe = d.0.join("out/m");
        run(&exe, &[], 22);
        run(&exe, &["aé".as_bytes()], 0);
        run(&exe, &[b"x", b"y"], 1);
        for bytes in [
            &[192, 128][..],
            &[237, 160, 128],
            &[226, 130],
            &[194, 65],
            &[244, 144, 128, 128],
            &[224, 128, 128],
        ] {
            run(&exe, &[bytes], 84);
        }
        run(&exe, &[&[255; 5]], 34);
        run(&exe, &[&[97; 4096]], 34);
        run(&exe, &[&[97; 4097]], 126);
        run(&exe, &[&b"x"[..]; 256], 56);
        run(&exe, &[&b"x"[..]; 257], 126);
    }
}
#[test]
fn workspace_invalid() {
    let d = setup();
    for table in [
        "package",
        "policy",
        "dependencies",
        "config",
        "policy_aliases",
        "other",
        "workspace",
    ] {
        fs::write(
            d.0.join("silex.toml"),
            format!("[workspace]\nmembers=[\"a\"]\n[{table}]\n"),
        )
        .unwrap();
        cli(&d, &["check", "."], Some("E0513"));
    }
    for paths in [
        "",
        "\"../escape\"",
        "\"/tmp\"",
        "\"pkgs/*\"",
        "\"a?\"",
        "\"C:/a\"",
        "\"vendor/foo\"",
        "\"a\",\"./a\"",
        "\"a\",\"a\"",
        "\"missing\"",
        &"\"a\",".repeat(65),
    ] {
        ws(&d, paths);
        cli(&d, &["check", "."], Some("E0513"));
    }
    ws(&d, "\"a\",\"b\"");
    fs::write(d.0.join("a/silex.lock"), "old").unwrap();
    member(&d, "b", "ALPHA");
    for bad in [
        None,
        Some("[workspace]\nmembers=[\"c\"]"),
        Some("[package]\nname=\"b\"\n[dependencies]\nx={path=\"vendor/missing\",capabilities=[]}"),
    ] {
        if let Some(text) = bad {
            fs::write(d.0.join("b/silex.toml"), text).unwrap();
        }
        cli(&d, &["lock", "."], Some("E0513"));
        assert_eq!(fs::read(d.0.join("a/silex.lock")).unwrap(), b"old");
        assert!(!d.0.join("b/silex.lock").exists());
    }
}
#[test]
fn workspace_links() {
    use std::os::unix::fs::symlink;
    let external = temp();
    external.grant("");
    for link in [
        "escape",
        "alias",
        "vendored",
        "b/silex.toml",
        "b/silex.lock",
        "b/file.sx",
        "b/vendor",
    ] {
        let d = setup();
        member(&d, "vendor/lib", "private");
        let target = match link {
            "escape" | "b/vendor" => external.0.clone(),
            "alias" => d.0.join("a"),
            "vendored" => d.0.join("vendor/lib"),
            "b/silex.toml" => {
                fs::remove_file(d.0.join(link)).unwrap();
                external.0.join("silex.toml")
            }

            _ => external.0.join("silex.toml"),
        };
        if !link.starts_with("b/") {
            ws(&d, &format!("\"a\",\"{link}\""));
        }
        symlink(target, d.0.join(link)).unwrap();
        let before = fs::read(external.0.join("silex.toml")).unwrap();
        cli(&d, &["lock", "."], Some("E0513"));
        assert!(!d.0.join("a/silex.lock").exists());
        assert_eq!(fs::read(external.0.join("silex.toml")).unwrap(), before);
    }
}
#[test]
fn authorization() {
    let d = temp();
    for mode in MODES {
        let args = ["build", "m.sx", mode, "--emit=exe"];
        d.source(PROGRAM);
        d.grant("");
        cli(&d, &args, Some("E0503"));
        d.grant("\"Args\"");
        d.source(&PROGRAM.replace("args_count(a)", "args_count()"));
        cli(&d, &args, Some("E0502"));
        d.source(PROGRAM);
        for flag in [
            "--emit=obj",
            "--emit=lib",
            "--freestanding",
            "--target=wasm32-wasip1",
        ] {
            cli(&d, &["build", ".", mode, flag], Some("E0604"));
        }
        cli(&d, &["test", ".", mode, "--allow-caps=Args"], Some("E0506"));
    }
}
#[test]
fn verify_and_sandbox() {
    let d = temp();
    d.source(PROGRAM);
    for mode in MODES {
        for caps in ["\"Args\"", "\"Args\",\"Sandbox\""] {
            d.grant(caps);
            build(&d, mode);
            let exe = d.0.join("out/m");
            run(&exe, &["aé".as_bytes()], 0);
            let mut unknown = fs::read(&exe).unwrap();
            let helper = b"__silex_args_count";
            let at = unknown
                .windows(helper.len())
                .position(|w| w == helper)
                .unwrap();
            unknown[at + helper.len() - 1] = b'x';
            fs::write(d.0.join("out/unknown"), unknown).unwrap();
            cli(
                &d,
                &["verify", "out/unknown", "--manifest", "silex.toml"],
                Some("E0607"),
            );
            for strip in [false, true] {
                if strip {
                    assert!(Command::new("strip").arg(&exe).status().unwrap().success());
                    run(&exe, &["aé".as_bytes()], 0);
                    run(&exe, &[b"x", b"y"], 1);
                }
                let args = ["verify", "out/m", "--manifest", "silex.toml", "--json"];
                let report = cli(&d, &args, None);
                let hash = report
                    .split_once("\"sha256\":\"")
                    .unwrap()
                    .1
                    .split('"')
                    .next()
                    .unwrap();
                cli(
                    &d,
                    &[
                        "verify",
                        "out/m",
                        "--manifest",
                        "silex.toml",
                        "--expected-sha256",
                        hash,
                    ],
                    None,
                );
                d.grant(if caps.contains("Sandbox") {
                    "\"Sandbox\""
                } else {
                    ""
                });
                cli(&d, &args, Some("E0607"));
                d.grant(caps);
            }
            let bytes = fs::read(&exe).unwrap();
            let at = bytes
                .windows(12)
                .position(|w| w == b"SILEX-POLICY")
                .unwrap();
            for i in [0, 12, 13, 17] {
                let mut bad = bytes.clone();
                bad[at + i] ^= 1;
                fs::write(&exe, bad).unwrap();
                cli(
                    &d,
                    &["verify", "out/m", "--manifest", "silex.toml"],
                    Some("E0607"),
                );
            }
            let mut duplicate = bytes.clone();
            duplicate.extend_from_slice(&bytes[at..at + 38]);
            fs::write(&exe, duplicate).unwrap();
            cli(
                &d,
                &["verify", "out/m", "--manifest", "silex.toml"],
                Some("E0607"),
            );
        }
    }
}

#[test]
fn preflight_before_selection() {
    use std::os::unix::fs::symlink;
    let d = setup();
    member(&d, "vendor/ws/app", "inner");
    fs::write(
        d.0.join("vendor/ws/silex.toml"),
        "[workspace]\nmembers=[\"app\"]",
    )
    .unwrap();
    for input in ["vendor/ws", "vendor/ws/silex.toml"] {
        cli(&d, &["check", input], Some("E0513"));
    }
    let external = temp();
    external.source("");
    external.grant("");
    fs::write(
        d.0.join("b/silex.toml"),
        "[package]\nname=\"beta\"\n[dependencies]\nx=\"vendor/x\"",
    )
    .unwrap();
    let x = d.0.join("b/vendor/x");
    fs::create_dir_all(x.parent().unwrap()).unwrap();
    symlink(&external.0, &x).unwrap();
    cli(&d, &["check", ".", "-p", "alpha"], Some("E0513"));
    fs::remove_file(&x).unwrap();
    fs::create_dir(&x).unwrap();
    fs::write(x.join("silex.toml"), "").unwrap();
    symlink(external.0.join("m.sx"), x.join("lib.sx")).unwrap();
    cli(
        &d,
        &[
            "build",
            "silex.toml",
            "--package",
            "alpha",
            "--emit=exe",
            "--dev",
        ],
        Some("E0513"),
    );
    assert!(!d.0.join("a/alpha").exists());
}

#[test]
fn transitive_args() {
    let d = temp();
    d.source("import b.lib {read}; fn main(sink root:RootCap)->i32{let a=cap_args(root);if read(a)==1usize{0i32}else{1i32}}");
    for key in ["b", "c"] {
        let dir = d.0.join("vendor").join(key);
        fs::create_dir_all(&dir).unwrap();
        let src = if key == "b" {
            "module b.lib import c.lib {count}; pub fn read(let a:cap Args)->usize{count(a)}"
        } else {
            "module c.lib pub fn count(let a:cap Args)->usize{args_count(a)}"
        };
        fs::write(dir.join("lib.sx"), src).unwrap();
    }
    let grants = "\"Args\"";
    let edge =
        |caps: &str| format!("[dependencies]\nc={{path=\"vendor/c\",capabilities=[{caps}]}}");
    for mode in MODES {
        for (b, c, bc, root, err) in [
            (grants, grants, grants, grants, None),
            ("", grants, grants, grants, Some("E0503")),
            (grants, "", grants, grants, Some("E0503")),
            (grants, grants, "", grants, Some("E0503")),
            (grants, grants, grants, "", Some("E0503")),
        ] {
            fs::write(d.0.join("silex.toml"),format!("[package]\nname=\"m\"\n[policy]\ncapabilities=[{root}]\n{}\nb={{path=\"vendor/b\",capabilities=[{grants}]}}",edge(grants))).unwrap();
            fs::write(
                d.0.join("vendor/b/silex.toml"),
                format!("[policy]\ncapabilities=[{b}]\n{}", edge(bc)),
            )
            .unwrap();
            fs::write(
                d.0.join("vendor/c/silex.toml"),
                format!("[policy]\ncapabilities=[{c}]"),
            )
            .unwrap();
            cli(&d, &["lock", "."], None);
            cli(
                &d,
                &["build", ".", "--locked", mode, "--emit=exe", "--out", "out"],
                err,
            );
            if err.is_none() {
                run(&d.0.join("out/m"), &[b"ok"], 0);
                cli(&d, &["verify", "out/m", "--manifest", "silex.toml"], None);
            }
        }
    }
}

#[test]
fn exact_limits_and_empty_argument() {
    let d = temp();
    d.grant("\"Args\"");
    d.source(
        r"
fn main(sink root:RootCap)->i32{
 let a=cap_args(root);
 let n=args_count(a);
 if n==0usize{return 0i32;}
 var b=[170u8;4096];
 let k=match args_copy(a,n-1usize,inout b[..]){Ok(x)=>x,Err(_)=>return 1i32};
 if n==1usize && k==0usize && b[0]==170u8{return 2i32;}
 if n==256usize && k==4096usize && b[0]==122u8 && b[4095]==122u8{return 3i32;}
 4i32
}",
    );
    for mode in MODES {
        build(&d, mode);
        let exe = d.0.join("out/m");
        run(&exe, &[], 0);
        run(&exe, &[b""], 2);
        let mut args = [&b"x"[..]; 256];
        args[255] = &[122; 4096];
        run(&exe, &args, 3);
    }
}

#[test]
fn runtime_owns_the_copy() {
    let d = temp();
    let driver = r"
int main(int argc, char **argv) {
    if (argc==1) __silex_args_init(0,argv);
    if (argc==3) __silex_args_init(1,NULL);
    if (argc==4) __silex_args_init(2,argv+3);
    __silex_args_init(argc,argv);
    argv[1][0]='z';
    uint8_t out=0;
    size_t n=0;
    return __silex_args_count()!=1 || __silex_args_copy(0,&out,1,&n) || n!=1 || out!='x';
}
";
    fs::write(
        d.0.join("probe.c"),
        format!("{}\n{driver}", silex_codegen_mlir::ARGS_RUNTIME),
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args([
                "-O2", "-Wall", "-Wextra", "-Werror", "probe.c", "-o", "probe"
            ])
            .status()
            .unwrap()
            .success()
    );
    run(&d.0.join("probe"), &[], 126);
    run(&d.0.join("probe"), &[&b"x"[..]; 2], 126);
    run(&d.0.join("probe"), &[&b"x"[..]; 3], 126);
    run(&d.0.join("probe"), &[b"x"], 0);
}

#[test]
fn selected_policy_is_local() {
    let d = setup();
    fs::write(
        d.0.join("a/silex.toml"),
        "[package]\nname=\"alpha\"\n[policy]\ncapabilities=[\"Args\"]",
    )
    .unwrap();
    for name in ["a", "b"] {
        fs::write(d.0.join(name).join("m.sx"), format!("module m {PROGRAM}")).unwrap();
    }
    cli(&d, &["lock", "."], None);
    for mode in MODES {
        for (name, err) in [("alpha", None), ("beta", Some("E0503"))] {
            cli(
                &d,
                &[
                    "build",
                    "silex.toml",
                    mode,
                    "--emit=exe",
                    "--locked",
                    "--package",
                    name,
                    "--out",
                    "out",
                ],
                err,
            );
        }
        cli(
            &d,
            &["verify", "out/alpha", "--manifest", "a/silex.toml"],
            None,
        );
        cli(
            &d,
            &["verify", "out/alpha", "--manifest", "b/silex.toml"],
            Some("E0607"),
        );
    }
}

#[test]
fn fmt_selection_stops_at_other_members() {
    let d = temp();
    member(&d, "tools", "tools");
    member(&d, "tools/lib", "lib");
    ws(&d, "\"tools\",\"tools/lib\"");
    let path = d.0.join("tools/lib/m.sx");
    let original = fs::read(&path).unwrap();
    cli(&d, &["fmt", ".", "-p", "tools"], None);
    assert_eq!(fs::read(path).unwrap(), original);
}

#[test]
fn workspace_member_limit_and_schema() {
    let d = temp();
    let names = (0..65).map(|i| format!("pkg{i}")).collect::<Vec<_>>();
    for name in &names {
        member(&d, name, name);
    }
    let list = |count| {
        names[..count]
            .iter()
            .map(|s| format!("{s:?}"))
            .collect::<Vec<_>>()
            .join(",\n")
    };
    ws(&d, &list(64));
    cli(&d, &["check", ".", "--package", "pkg63"], None);
    ws(&d, &list(65));
    cli(&d, &["lock", ".", "-p", "pkg63"], Some("E0513"));
    assert!(!d.0.join("pkg63/silex.lock").exists());
    fs::write(
        d.0.join("silex.toml"),
        "[workspace]\nmembers=[\"pkg0\"]\nextra=true",
    )
    .unwrap();
    cli(&d, &["check", "."], Some("E0513"));
}

#[test]
fn workspace_sarif() {
    let d = setup();
    for selected in [false, true] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        cmd.current_dir(&d.0)
            .args(["check", ".", "--diag=sarif", "--no-cache"]);
        if selected {
            cmd.args(["-p", "alpha"]);
        }
        let out = cmd.output().unwrap();
        assert_eq!(out.status.success(), selected, "{out:?}");
        let report = String::from_utf8(out.stdout).unwrap();
        assert!(
            Command::new("python3")
                .args([
                    "-c",
                    r"
import json, sys
doc = json.loads(sys.argv[1])
assert doc['version'] == '2.1.0'
run, = doc['runs']
ids = [r['ruleId'] for r in run['results']]
assert ids == ([] if sys.argv[2] == 'true' else ['E0513_INVALID_WORKSPACE']), ids
",
                    &report,
                    &selected.to_string()
                ])
                .status()
                .unwrap()
                .success(),
            "{report}"
        );
    }
}

#[test]
fn workspace_test_args() {
    let d = setup();
    fs::write(
        d.0.join("a/silex.toml"),
        "[package]\nname=\"alpha\"\n[policy]\ncapabilities=[\"Args\"]",
    )
    .unwrap();
    for mode in MODES {
        fs::write(
            d.0.join("a/m.sx"),
            format!("module m {PROGRAM} test \"ok\" {{}}"),
        )
        .unwrap();
        assert_eq!(cli(&d, &["test", ".", mode], None).lines().count(), 2);
        fs::write(
            d.0.join("a/m.sx"),
            r#"module m test "denied"(let root:RootCap){let a=cap_args(root);}"#,
        )
        .unwrap();
        cli(
            &d,
            &["test", "a", mode, "--allow-caps=Clock"],
            Some("E0503"),
        );
    }
}

#[test]
fn workspace_paths() {
    let d = temp();
    member(&d, "vendor/app/a", "alpha");
    fs::write(
        d.0.join("vendor/app/silex.toml"),
        "[workspace]\nmembers=[\"a\"]",
    )
    .unwrap();
    cli(&d, &["check", "vendor/app"], None);
    member(&d, "vendor/app/a/vendor/lib", "lib");
    let source = d.0.join("vendor/app/a/vendor/lib/m.sx");
    let before = fs::read(&source).unwrap();
    cli(&d, &["fmt", "vendor/app"], None);
    assert_eq!(fs::read(source).unwrap(), before);
    for input in ["vendor/app", "vendor/app/silex.toml"] {
        cli(&d, &["fmt", "vendor/app/a", input], Some("E0513"));
    }
    ws(&d, "\"missing-child\"");
    let msg = cli(&d, &["check", "."], Some("E0513"));
    assert!(
        msg.contains("missing-child") && msg.contains("os error"),
        "{msg}"
    );
}
