#![forbid(unsafe_code)]
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    process::{Command, Output},
};
struct Case(PathBuf);
impl Case {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../target/m45-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let c = Self(dir.canonicalize().unwrap());
        c.write("m.sx", "module m export \"C\" fn f()->u32{1u32}");
        c.wrapper(1);
        c
    }
    fn write(&self, path: &str, data: &str) {
        fs::write(self.0.join(path), data).unwrap();
    }
    fn wrapper(&self, n: u8) {
        let script = format!(
            r#"#!/bin/sh
# {n}
case " $* " in *' -c '*) echo compile >> calls;; esac
PATH="$ORIGINAL_PATH" exec clang "$@"
"#
        );
        self.write("clang", &script);
        self.mode("clang", 0o700);
    }
    fn mode(&self, path: &str, mode: u32) {
        fs::set_permissions(self.0.join(path), fs::Permissions::from_mode(mode)).unwrap();
    }
    fn run(&self, args: &[&str]) -> Output {
        self.command("m.sx").args(args).output().unwrap()
    }
    fn command(&self, input: &str) -> Command {
        let path = std::env::var_os("PATH").unwrap();
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_silexc"));
        // Cargo adds loader search paths to test processes.
        for (key, _) in std::env::vars_os() {
            if key.as_encoded_bytes().starts_with(b"LD_")
                || key.as_encoded_bytes().starts_with(b"DYLD_")
            {
                cmd.env_remove(key);
            }
        }
        cmd.current_dir(&self.0)
            .env("ORIGINAL_PATH", &path)
            .env(
                "PATH",
                std::env::join_paths(
                    std::iter::once(self.0.clone()).chain(std::env::split_paths(&path)),
                )
                .unwrap(),
            )
            .env("SILEX_CACHE_DIR", "ambient")
            .args(["build", input, "--out", "out", "--stats"]);
        cmd
    }
    fn ok(&self, state: &str, args: &[&str]) {
        let o = self.run(args);
        assert!(o.status.success(), "{args:?} {o:?}");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr).trim(),
            format!("cache: {state}")
        );
    }
    fn build(&self, state: &str, args: &[&str]) {
        self.ok(
            state,
            &[&["--release", "--cache-dir=cache"][..], args].concat(),
        );
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn parity() {
    let c = Case::new("parity");
    c.build("miss", &["--emit=obj"]);
    c.build("hit", &["--emit=obj"]);
    assert_eq!(fs::read_to_string(c.0.join("calls")).unwrap(), "compile\n");
}
#[test]
fn variants() {
    for (id, emit, file) in [
        ("obj", "--emit=obj", "out/m.o"),
        ("lib", "--emit=lib", "out/libm.a"),
    ] {
        let c = Case::new(id);
        for debug in [false, true] {
            let mut args = vec![emit];
            if debug {
                args.push("-g");
            }
            c.build("miss", &args);
            let path = c.0.join(file);
            let cold = fs::read(&path).unwrap();
            fs::remove_file(&path).unwrap();
            c.build("hit", &args);
            assert_eq!(cold, fs::read(&path).unwrap());
            args.push("--no-cache");
            c.build("bypassed", &args);
            assert_eq!(cold, fs::read(&path).unwrap());
        }
    }
}
#[test]
fn inputs_and_admission() {
    let c = Case::new("inputs");
    c.build("miss", &[]);
    c.build("miss", &["--freestanding"]);
    let other = if cfg!(target_arch = "x86_64") {
        "--target=aarch64-unknown-linux-gnu"
    } else {
        "--target=x86_64-unknown-linux-gnu"
    };
    c.build("miss", &[other]);
    c.wrapper(2);
    c.build("miss", &[]);
    c.build("hit", &[]);
    c.write("m.sx", "module m export \"C\" fn f()->u32{2u32}");
    c.build("miss", &[]);
    c.write("m.sx", "module m export \"C\" fn f()->u32{true}");
    let o = c.run(&["--release", "--cache-dir", "cache"]);
    assert!(
        !o.status.success() && String::from_utf8_lossy(&o.stderr).contains("E02"),
        "{o:?}"
    );
}
#[test]
fn bypass() {
    let c = Case::new("bypass");
    c.ok("bypassed", &["--release"]);
    c.ok("bypassed", &["--cache-dir", "cache"]);
    c.build("bypassed", &["--no-cache"]);
    c.write("silex.toml", "");
    c.write("silex.lock", "schema_version = 1\n");
    c.build("bypassed", &["--locked"]);
    assert!(!c.0.join("ambient").exists() && !c.0.join("cache").exists());
}
#[test]
fn wasm() {
    if !Command::new("wasm-ld")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
    {
        assert_ne!(
            std::env::var("SILEX_REQUIRE_WASM_TOOLS").as_deref(),
            Ok("1")
        );
        return;
    }
    let c = Case::new("wasm");
    c.build(
        "bypassed",
        &["--target=wasm32-unknown-unknown", "--emit=wasm"],
    );
    assert!(!c.0.join("cache").exists());
    assert!(
        fs::read(c.0.join("out/m.wasm"))
            .unwrap()
            .starts_with(b"\0asm")
    );
}
#[test]
fn paths() {
    use std::os::unix::fs::symlink;
    let c = Case::new("paths");
    fs::create_dir(c.0.join("real")).unwrap();
    c.mode("real", 0o700);
    symlink("real", c.0.join("cache")).unwrap();
    c.build("bypassed", &[]);
    for dir in ["cache/sub", "out", "out/sub", "real", "real/sub"] {
        if dir == "real" {
            c.mode("real", 0o770);
        }
        c.ok("bypassed", &["--release", "--cache-dir", dir]);
    }
    c.ok("bypassed", &["--release", "--cache-dir", "absent/../out"]);
    c.ok(
        "bypassed",
        &["--release", "--cache-dir", "outer", "--out", "outer/child"],
    );
    assert_eq!(fs::read_dir(c.0.join("outer")).unwrap().count(), 1);
    c.mode("real", 0o777);
    c.ok("bypassed", &["--release", "--cache-dir", "real"]);
    assert_eq!(fs::read_dir(c.0.join("real")).unwrap().count(), 0);
    assert!(!c.0.join("out/sub").exists());
    let obj = c.0.join("out/m.o");
    let good = fs::read(&obj).unwrap();
    c.write("victim", "safe");
    fs::remove_file(&obj).unwrap();
    symlink("../victim", &obj).unwrap();
    c.ok("miss", &["--release", "--cache-dir", "private"]);
    assert_eq!(fs::read(&obj).unwrap(), good);
    fs::remove_file(&obj).unwrap();
    fs::hard_link(c.0.join("victim"), &obj).unwrap();
    c.ok("hit", &["--release", "--cache-dir", "private"]);
    assert_eq!(fs::read(&obj).unwrap(), good);
    assert_eq!(fs::read(c.0.join("victim")).unwrap(), b"safe");
}
#[test]
fn repair() {
    let c = Case::new("repair");
    c.build("miss", &[]);
    let entry = |ext: &str| {
        fs::read_dir(c.0.join("cache"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().unwrap() == ext)
            .unwrap()
    };
    let obj = entry("o");
    let json = entry("json");
    let good = fs::read(&obj).unwrap();
    let record = fs::read(&json).unwrap();
    let repair = || {
        c.build("miss", &[]);
        assert_eq!(fs::read(&obj).unwrap(), good);
        assert_eq!(fs::read(&json).unwrap(), record);
        assert_eq!(fs::read(c.0.join("out/m.o")).unwrap(), good);
        c.build("hit", &[]);
    };
    let mut corrupt = good.clone();
    corrupt[0] ^= 1;
    fs::write(&obj, corrupt).unwrap();
    repair();
    let mut bad_hash = record.clone();
    let last_digit = bad_hash.len() - 4;
    bad_hash[last_digit] = if bad_hash[last_digit] == b'0' {
        b'1'
    } else {
        b'0'
    };
    fs::write(&json, bad_hash).unwrap();
    repair();
    fs::write(&json, b"{}").unwrap();
    repair();
    for (path, n) in [(&json, 65537), (&obj, 67_108_865), (&obj, 1)] {
        fs::File::create(path).unwrap().set_len(n).unwrap();
        repair();
    }
    for path in [&json, &obj] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        repair();
        fs::remove_file(path).unwrap();
        std::os::unix::fs::symlink("../m.sx", path).unwrap();
        repair();
    }
}

#[test]
fn forged_pair_cannot_skip_native_verification() {
    let c = Case::new("forged");
    c.build("miss", &["--emit=obj,lib"]);
    let manifest = |dir: &str| {
        fs::read_dir(c.0.join(dir))
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p.extension().unwrap() == "json")
            .unwrap()
    };
    let original = manifest("cache");
    let source = fs::read_to_string(c.0.join("m.sx")).unwrap();
    c.write("m.sx", &source.replace("fn f", "fn g"));
    c.ok(
        "miss",
        &["--release", "--cache-dir=other", "--emit=obj,lib"],
    );
    let other = manifest("other");
    let key = |p: &std::path::Path| p.file_name().unwrap().to_str().unwrap()[..64].to_owned();
    let forged = fs::read_to_string(&other)
        .unwrap()
        .replace(&key(&other), &key(&original));
    fs::write(&original, forged).unwrap();
    fs::copy(other.with_extension("o"), original.with_extension("o")).unwrap();
    c.write("m.sx", &source);
    for path in ["out/m.o", "out/libm.a"] {
        c.write(path, "unchanged");
    }
    let o = c.run(&["--release", "--cache-dir=cache", "--emit=obj,lib"]);
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && stderr.contains("cache: hit") && stderr.contains("E0607"),
        "{o:?}"
    );
    for path in ["out/m.o", "out/libm.a"] {
        assert_eq!(fs::read(c.0.join(path)).unwrap(), b"unchanged");
    }
}

#[test]
fn safe_parent() {
    let c = Case::new("parent");
    fs::create_dir(c.0.join("parent")).unwrap();
    for (mode, state) in [
        (0o755, "miss"),
        (0o750, "hit"),
        (0o777, "bypassed"),
        (0o1777, "hit"),
    ] {
        c.mode("parent", mode);
        c.ok(state, &["--release", "--cache-dir=parent/cache"]);
    }
    c.mode("parent/cache", 0o755);
    c.ok("bypassed", &["--release", "--cache-dir=parent/cache"]);
}

#[test]
fn loader_override() {
    let c = Case::new("loader");
    for var in ["LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH"] {
        let o = c
            .command("m.sx")
            .env(var, "")
            .args(["--release", "--cache-dir=cache"])
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        assert_eq!(o.stderr, b"cache: bypassed\n");
        assert!(!c.0.join("cache").exists());
    }
}

#[test]
fn package_cache() {
    let c = Case::new("package");
    c.write("n.sx", "module n export \"C\" fn g()->u32{2u32}");
    let build = || {
        c.command(".")
            .args(["--release", "--cache-dir=cache", "--emit=obj"])
            .output()
            .unwrap()
    };
    for state in ["miss", "hit"] {
        let o = build();
        assert!(o.status.success(), "{o:?}");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr).trim(),
            format!("cache: {state}")
        );
        assert_eq!(
            fs::read_to_string(c.0.join("calls")).unwrap(),
            "compile\ncompile\n"
        );
    }
    c.write(
        "clang",
        r#"#!/bin/sh
case " $* " in *' -c '*) cat >/dev/null; printf invalid; exit 0;; esac
PATH="$ORIGINAL_PATH" exec clang "$@"
"#,
    );
    let o = build();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && stderr.contains("cache: miss") && stderr.contains("E0607"),
        "{o:?}"
    );
    assert_eq!(fs::read_dir(c.0.join("cache")).unwrap().count(), 4);
}

#[test]
fn first_run_output_alias() {
    let c = Case::new("case");
    if !c.0.join("M.SX").exists() {
        return;
    }
    for out in ["newdir", "another/child"] {
        let cache = out.split('/').next().unwrap().to_uppercase();
        c.ok(
            "bypassed",
            &[
                "--release",
                "--out",
                out,
                "--cache-dir",
                &cache,
                "--emit=obj",
            ],
        );
        assert_eq!(fs::read_dir(c.0.join(cache)).unwrap().count(), 1);
    }
}
