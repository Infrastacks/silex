#![forbid(unsafe_code)]
use std::{fs, path::PathBuf, process::Command};
struct P(PathBuf);
impl Drop for P {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
impl P {
    fn new() -> Self {
        let p = Self(PathBuf::from(format!(
            "/tmp/silex19-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap()
        )));
        fs::create_dir(&p.0).unwrap();
        for k in ["b", "c"] {
            fs::create_dir_all(p.0.join(format!("vendor/{k}"))).unwrap();
        }
        p.write(
            "silex.toml",
            "[dependencies]\nb=\"vendor/b\"\n[dependencies.c]\npath=\"vendor/c\"",
        );
        p.write("vendor/b/silex.toml", "[dependencies]\nc=\"vendor/c\"");
        p.write("vendor/c/silex.toml", "");
        p.write("vendor/c/lib.sx", "module c.lib pub fn value()->u32{42}");
        p.write("vendor/b/lib.sx",r#"module b.lib import c.lib {value}; pub fn answer()->u32{value()} test "ignore"{unknown();}"#);
        p.write(
            "a.sx",
            r#"module a import b.lib {answer}; test "root"{if answer()!=42{trap();}}"#,
        );
        p
    }
    fn write(&self, f: &str, s: &str) {
        fs::write(self.0.join(f), s).unwrap();
    }
    fn run(&self, args: &str, code: &str) -> String {
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .args(args.split_whitespace())
            .arg("--diag=json")
            .output()
            .unwrap();
        let s = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success() == code.is_empty() && s.contains(code),
            "{args} expected {code}: {s} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        s
    }
}
#[test]
fn graph() {
    let p = P::new();
    p.run("check --locked .", "E0506");
    p.run("lock .", "");
    p.run("check .", "E0506");
    p.run("test --locked .", "");
    p.run("build --locked --emit=obj,lib,header,caps .", "");
}

const ROOT: &str = r#"[policy]
capabilities=["Net","Unsafe"]
[dependencies]
b={path="vendor/b",capabilities=["Net","Unsafe"]}
c="vendor/c"
"#;
fn check(p: &P, code: &str) {
    p.run("lock .", "");
    p.run("check --locked .", code);
}
#[test]
fn generic_owner() {
    let p = P::new();
    p.write("silex.toml", ROOT);
    p.write(
        "a.sx",
        "module a import b.lib {touch}; fn use_it(let n:cap Net)->u32{touch[u32](n,1u32)}",
    );
    p.write(
        "vendor/b/lib.sx",
        "module b.lib pub fn touch[T](let n:cap Net,let x:T)->T{x}",
    );
    check(&p, "E0503");
    p.write("vendor/b/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    check(&p, "");
    p.write(
        "silex.toml",
        "[policy]\ncapabilities=[\"Net\"]\n[dependencies]\nb=\"vendor/b\"",
    );
    check(&p, "E0503");
}
#[test]
fn trait_owner() {
    let p = P::new();
    p.write(
        "silex.toml",
        ROOT.replace(",capabilities=[\"Net\",\"Unsafe\"]", "")
            .as_str(),
    );
    p.write("a.sx","module a import b.lib {Boxed,Read}; fn run(let x:Boxed[u32],let n:cap Net)->u32{Boxed[u32]::read(x,n)}");
    p.write("vendor/b/lib.sx","module b.lib pub trait Read{fn read(let x:Self,let n:cap Net)->u32;} pub struct Boxed[T]{v:T} impl[T] Read for Boxed[T]{fn read(let x:Boxed[T],let n:cap Net)->u32{42}}");
    check(&p, "E0503");
    p.write("silex.toml", ROOT);
    p.write("vendor/b/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    check(&p, "");
}
#[test]
fn transitive() {
    let p = P::new();
    p.write("silex.toml", ROOT);
    for cap in ["Net", "Unsafe"] {
        p.write(
            "vendor/c/lib.sx",
            &format!("module c.lib pub fn value()->u32{{42}} pub fn touch(let n:cap {cap}){{}}"),
        );
        check(&p, "E0503");
    }
    p.write("a.sx",r#"module a import b.lib {answer,forward}; export "C" fn entry(let n:cap Net)->u32{forward(n)} test "exec"{if answer()!=42{trap();}}"#);
    p.write("vendor/b/lib.sx","module b.lib import c.lib {value,touch}; pub fn answer()->u32{value()} pub fn forward(let n:cap Net)->u32{touch(n)}");
    p.write(
        "vendor/c/lib.sx",
        "module c.lib pub fn value()->u32{42} pub fn touch(let n:cap Net)->u32{value()}",
    );
    p.write(
        "vendor/b/silex.toml",
        "[policy]\ncapabilities=[\"Net\"]\n[dependencies]\nc={path=\"vendor/c\"}",
    );
    check(&p, "E0503");
    p.write("vendor/c/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    check(&p, "E0503");
    p.write(
        "silex.toml",
        &ROOT.replace(
            "c=\"vendor/c\"",
            "c={path=\"vendor/c\",capabilities=[\"Net\"]}",
        ),
    );
    check(&p, "E0503");
    p.write("vendor/b/silex.toml",r#"[policy]
capabilities=["Net"]
[dependencies]
c={path="vendor/c",capabilities=["Net"]}"#);
    check(&p, "");
    p.run("test --locked .", "");
    p.run("build --locked --emit=obj,lib,header,caps --name app .", "");
    let json = fs::read_to_string(p.0.join("app.caps.json")).unwrap();
    silex_codegen_cranelift::validate_caps_json(&json).unwrap();
    for name in ["a", "b.lib", "c.lib"] {
        assert!(json.contains(&format!("\"module\": \"{name}\"")), "{json}");
    }
    assert_eq!(json.matches("\"kind\": \"Net\"").count(), 3);
}
#[test]
fn integrity() {
    let p = P::new();
    p.run("lock .", "");
    let lock = fs::read_to_string(p.0.join("silex.lock")).unwrap();
    assert!(lock.starts_with(
        "schema_version = 1\n\n[[package]]\nname = \"b\"\npath = \"vendor/b\"\nsha256 = \""
    ));
    // Independent SHA-256 over the length-prefixed lib.sx and empty silex.toml.
    assert!(lock.ends_with(
        "sha256 = \"1315d1ea51fdb7b668e6cf1c63c60a45bc28015eeeed89f55e4d4af6e8143c9b\"\n"
    ));
    for bad in [
        lock.split_once("\n\n[[package]]\nname = \"c\"")
            .unwrap()
            .0
            .to_owned(),
        format!(
            "{lock}\n[[package]]\nname = \"stale\"\npath = \"vendor/stale\"\nsha256 = \"{}\"\n",
            "0".repeat(64)
        ),
        lock.replace("version = 1", "version = 2"),
        lock.replace("vendor/c", "vendor/x"),
        format!("{lock}{}", &lock[19..]),
        format!("{lock}unknown = 1\n"),
        lock.replace("sha256 = \"", "sha256 = \"A"),
    ] {
        p.write("silex.lock", &bad);
        p.run("check --locked .", "E0506");
        assert_eq!(fs::read_to_string(p.0.join("silex.lock")).unwrap(), bad);
    }
    p.write("silex.lock", &lock);
    p.write("vendor/c/silex.toml", "# changed");
    p.run("test --locked .", "E0506");
    p.write("vendor/c/silex.toml", "");
    p.write("vendor/c/lib.sx", "invalid");
    p.run("build --locked .", "E0506");
}
#[test]
fn edges() {
    let p = P::new();
    for invalid in [
        "",
        "[dependencies]\nc=\"vendor/d\"",
        "[dependencies]\nc={path=\"vendor/c\",capabilities=[1]}",
        "[policy]\ntrusted_ffi_files=[]",
        "[[ffi_imports]]\nsymbol=\"x\"",
    ] {
        p.write("vendor/b/silex.toml", invalid);
        check(&p, "E0506");
    }
    p.write("vendor/b/silex.toml", "[dependencies]\nc=\"vendor/c\"");
    p.write("vendor/c/silex.toml", "[dependencies]\nb=\"vendor/b\"");
    check(&p, "E0506");
    p.write("vendor/c/silex.toml", "");
    for item in [
        r#"extern "C" [caps(Net)] {fn send();}"#,
        r#"export "C" fn send(){}"#,
    ] {
        p.write("vendor/c/lib.sx", &format!("module c.lib {item}"));
        check(&p, "E0504");
    }
    for name in ["c", "C.lib", "a.lib"] {
        p.write("vendor/c/lib.sx", &format!("module {name}"));
        check(&p, "E0506");
    }
    p.write("a.sx", "module B.root");
    check(&p, "E0506");
}
#[test]
fn confinement() {
    use std::os::unix::fs::symlink;
    let p = P::new();
    p.run("lock .", "");
    for path in ["vendor", "vendor/b", "vendor/b/lib.sx", "silex.lock"] {
        let src = p.0.join(path);
        let saved = p.0.join("saved");
        fs::rename(&src, &saved).unwrap();
        symlink(&saved, &src).unwrap();
        p.run("check --locked .", "E0506");
        fs::remove_file(&src).unwrap();
        fs::rename(saved, src).unwrap();
    }
    let dir = p.0.join("vendor/b");
    p.write("vendor/b/LIB.sx", "module b.other");
    if fs::read_dir(&dir).unwrap().count() == 3 {
        p.run("lock .", "E0506");
    }
    fs::create_dir(dir.join("nested")).unwrap();
    p.run("lock .", "E0506");
}
#[test]
fn formatting() {
    let p = P::new();
    for c in ["E0901", "E0902", "E0903"] {
        assert!(
            Command::new(env!("CARGO_BIN_EXE_silexc"))
                .args(["--explain", c])
                .output()
                .unwrap()
                .status
                .success()
        );
    }
    p.run(&format!("fmt {}/a.sx", p.0.display()), "");
    p.write("bad.sx", "invalid");
    assert!(
        p.run("fmt bad.sx", "E0901_FMT_INVALID_INPUT")
            .contains("\"schema_version\":1")
    );
    p.write(
        "bad.sx",
        &format!(
            "module a fn f(){{{}1{};}}",
            "(".repeat(500),
            ")".repeat(500)
        ),
    );
    p.run("fmt bad.sx", "E0113_NESTING_LIMIT_EXCEEDED");
    std::os::unix::fs::symlink("vendor/b", p.0.join("link")).unwrap();
    for arg in ["link/lib.sx", "link", ".", "../a.sx", "--bad"] {
        p.run(&format!("fmt {arg}"), "E0903_FMT_IO_ERROR");
    }
    p.run(&format!("fmt {}/link/lib.sx", p.0.display()), "E0903");
}

#[test]
fn direct_vendor_entry() {
    let p = P::new();
    p.write("vendor/c/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    p.write("vendor/c/lib.sx", "module c.lib fn touch(let n:cap Net){}");
    for arg in [
        "check vendor/c/lib.sx",
        "build vendor/c",
        "test vendor/c/silex.toml",
        "lock vendor/c",
    ] {
        p.run(arg, "E0506");
    }
}
#[path = "../src/sha256.rs"]
pub mod sha256;
#[test]
fn differential_sha() {
    use std::fmt::Write;
    let p = P::new();
    p.write("silex.toml", "");
    let mut source = String::from(r#"module a import core.hash {sha256}; test "differential" {"#);
    for (i, (input, expected)) in [
        (
            "",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            "abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            &"a".repeat(55),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318",
        ),
        (
            &"a".repeat(63),
            "7d3e74a05d7db15bce4ad9ec0658ea98e3f06eeecf16b4c6fff2da457ddc2f34",
        ),
        (
            &"a".repeat(64),
            "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb",
        ),
        (
            &"a".repeat(100),
            "2816597888e4a0d3a36b82b83316ab32680eb8f00f8cd3b904d681246d285a0e",
        ),
        (
            &"a".repeat(128),
            "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e",
        ),
    ]
    .iter()
    .enumerate()
    {
        let rust = sha256::digest(input.as_bytes().to_vec());
        assert_eq!(rust, *expected);
        let bytes = rust
            .as_bytes()
            .chunks_exact(2)
            .map(|b| format!("0x{}u8", std::str::from_utf8(b).unwrap()))
            .collect::<Vec<_>>()
            .join(",");
        writeln!(source,r#"let data{i}=b"{input}";let got{i}=sha256(data{i}[..]);let want{i}=[{bytes}];for j in 0..32 {{if got{i}[j]!=want{i}[j]{{trap();}}}}"#).unwrap();
    }
    source.push('}');
    p.write("a.sx", &source);
    p.run("test .", "");
}

#[test]
fn extraction_and_empty_grant() {
    let p = P::new();
    p.write(
        "silex.toml",
        "[policy]\ncapabilities=[\"Net\"]\n[dependencies]\nb=\"vendor/b\"",
    );
    p.write("vendor/b/silex.toml", "");
    p.write(
        "vendor/b/lib.sx",
        "module b.lib pub fn touch[T](let r:RootCap,let x:T)->T{let n=cap_net(r);x}",
    );
    p.write(
        "a.sx",
        "module a import b.lib {touch}; fn run(let r:RootCap)->u32{touch(r,1u32)}",
    );
    check(&p, "E0503");
    p.write("vendor/b/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    p.write("silex.toml", ROOT);
    check(&p, "");
}
#[test]
fn source_boundaries() {
    let p = P::new();
    p.run("lock .", "");
    p.run("check --locked a.sx", "");
    p.run("check a.sx", "E0506");
    p.run("check --locked missing.sx", "E0506");
    std::os::unix::fs::symlink("vendor/c", p.0.join("alias")).unwrap();
    p.run("check alias/lib.sx", "E0506");
    std::os::unix::fs::symlink("vendor/c/lib.sx", p.0.join("borrowed.sx")).unwrap();
    p.run("check --locked .", "E0506");
    fs::remove_file(p.0.join("vendor/c/silex.toml")).unwrap();
    p.run("lock .", "E0506");
    p.write("vendor/c/silex.toml", "");
    fs::write(p.0.join("vendor/c/lib.sx"), [0xff]).unwrap();
    p.run("lock .", "E0506");
}

#[test]
fn embedded_firewall() {
    use silex_diag::{DiagBag, FileId};
    use silex_typeck::{BuildPolicy, check_package_with_policy};
    let parse = |s| BuildPolicy::parse(s, FileId(0), &mut DiagBag::new()).unwrap();
    let mut root = parse("[policy]\ncapabilities=[\"Net\"]\n[dependencies]\nb={path=\"vendor/b\",capabilities=[\"Net\"]}");
    let dep = parse("[policy]\ncapabilities=[\"Net\"]");
    root.loaded_dependencies
        .insert("b".into(), ("digest".into(), dep));
    let run = |policy: BuildPolicy, file: &str, src: &str, code: &str| {
        let mut d = DiagBag::new();
        let m = silex_parser::parse_module(FileId(0), src, &mut d).unwrap();
        let result = check_package_with_policy(&[(file.into(), m)], policy, true, &mut d);
        if code.is_empty() {
            assert!(result.unwrap()[0].test_exports.is_empty());
        } else {
            assert!(
                result.is_none()
                    && d.items()
                        .iter()
                        .any(|x| format!("{:?}", x.code).starts_with(code)),
                "{:?}",
                d.items()
            );
        }
    };
    let file = "vendor/b/lib.sx";
    let src = "module b.lib pub fn f(let n:cap Net){}";
    run(root.clone(), file, src, "");
    run(
        root.clone(),
        file,
        "module b.lib test \"skip\"{unknown();}",
        "",
    );
    for s in ["module b", "module a", "module b.lib import a.lib {f};"] {
        run(root.clone(), file, s, "E0506");
    }
    run(root.clone(), "a.sx", src, "E0506");
    run(root.clone(), "a.sx", "module B.x", "E0506");
    run(
        root.clone(),
        file,
        "module b.lib export \"C\" fn f(){}",
        "E0504",
    );
    let mut bad = root.clone();
    bad.loaded_dependencies
        .get_mut("b")
        .unwrap()
        .1
        .trusted_ffi_files
        .insert(file.into());
    run(bad, file, src, "E0504");
    let mut cycle = root.clone();
    cycle
        .loaded_dependencies
        .get_mut("b")
        .unwrap()
        .1
        .dependencies = root.dependencies.clone();
    run(cycle, file, src, "E0506");
    root.dependencies.get_mut("b").unwrap().capabilities.clear();
    run(root.clone(), file, src, "E0503");
    root.dependencies.clear();
    run(root, file, src, "E0506");
}
#[test]
fn locked_inputs() {
    let p = P::new();
    p.run("lock .", "");
    p.run("check --locked missing/broken.sx", "E0506");
    std::os::unix::fs::symlink("a.sx", p.0.join("alias.sx")).unwrap();
    p.run("check --locked alias.sx", "E0506");
    fs::remove_file(p.0.join("alias.sx")).unwrap();
    fs::create_dir(p.0.join("sub")).unwrap();
    p.write("sub/broken.sx", "broken");
    for input in ["sub/broken.sx", "sub"] {
        p.run(&format!("check --locked {input}"), "E0506");
    }
    fs::rename(p.0.join("silex.toml"), p.0.join("real")).unwrap();
    std::os::unix::fs::symlink("real", p.0.join("silex.toml")).unwrap();
    p.run("lock .", "E0506");
    p.run("check --locked .", "E0506");
}
#[test]
fn fmt_temp_link() {
    let p = P::new();
    let link = p.0.canonicalize().unwrap().join("link");
    std::os::unix::fs::symlink(&p.0, &link).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .env("TMPDIR", &link)
        .args(["fmt", "--diag=json"])
        .arg(link.join("a.sx"))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stdout).contains("E0903"));
}
#[test]
fn fmt_drift() {
    let p = P::new();
    fs::create_dir(p.0.join("src")).unwrap();
    for name in ["a.SX", "b.sx"] {
        p.write(&format!("src/{name}"), "module a fn f(){}");
    }
    let s = p.run("fmt --check --diag=human src", "E0901");
    assert!(
        s.contains("\"error_count\":2") && s.contains("a.SX") && s.contains("b.sx"),
        "{s}"
    );
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&p.0)
        .args(["fmt", "--check", "--diag=json", "--diag=human", "src"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(!out.stdout.starts_with(b"{"));
}
#[test]
fn bounded_tree() {
    let p = P::new();
    fs::write(p.0.join("vendor/b/.DS_Store"), [255]).unwrap();
    p.run("lock .", "");
    p.run("check --locked .", "");
    fs::File::create(p.0.join("vendor/b/big.sx"))
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    p.run("lock .", "E0506");
}
#[test]
fn module_collisions() {
    let p = P::new();
    p.write("vendor/b/a.sx", "module b.util fn one(){}");
    p.write("vendor/b/z.sx", "module b.UTIL fn two(){}");
    p.run("lock .", "");
    p.run("check --locked .", "E0506");
    p.write("vendor/b/z.sx", "module b.util.o fn two(){}");
    p.run("lock .", "");
    p.run("build --locked --emit=lib --name app .", "");
    let out = Command::new("ar")
        .current_dir(&p.0)
        .args(["t", "libapp.a"])
        .output()
        .unwrap();
    let names = String::from_utf8(out.stdout).unwrap();
    for member in ["b.util.o", "b.util.o.o"] {
        assert!(names.lines().any(|n| n == member), "{names}");
    }
}
#[test]
fn wildcard_policy() {
    let p = P::new();
    p.write(
        "silex.toml",
        "[policy]\ncapabilities=[\"Net\"]\n[dependencies]\nb={path=\"vendor/b\",capabilities=[\"Net\"]}",
    );
    p.write("a.sx", "module a fn f(){}");
    p.write("vendor/b/silex.toml", "[policy]\ncapabilities=[\"Net\"]");
    p.write("vendor/b/lib.sx",r#"module b.lib pub fn derive(let r:RootCap){let n=cap_net(r);let _:cap Net[AllowHost("a:443")]=attenuate(n);}"#);
    p.run("lock .", "");
    p.run("build --locked --emit=caps --name app .", "");
    let json = fs::read_to_string(p.0.join("app.caps.json")).unwrap();
    assert!(json.contains("a:443"), "{json}");
}
