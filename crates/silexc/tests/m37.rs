#![forbid(unsafe_code)]
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    path::PathBuf,
    process::{Command, Output},
};
const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct Case(PathBuf);
impl Case {
    fn new(name: &str) -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../target/m37-{name}-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("m.sx"), "module m fn f()->u32{1u32}").unwrap();
        Self(dir)
    }
    fn run(&self, args: &[&str]) -> Output {
        Command::new(BIN)
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "cache")
            .args(args)
            .output()
            .unwrap()
    }
    fn ok(&self, args: &[&str]) -> Output {
        let o = self.run(args);
        assert!(o.status.success(), "{args:?}: {o:?}");
        o
    }
    fn status(&self, state: &str, flags: &[&str]) -> Vec<u8> {
        let o = self.ok(&[&["check", "m.sx", "--stats"][..], flags].concat());
        assert_eq!(
            String::from_utf8(o.stderr).unwrap(),
            format!("cache: {state}\n")
        );
        o.stdout
    }
    fn entries(&self) -> Vec<PathBuf> {
        fs::read_dir(self.0.join("cache"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect()
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
#[test]
fn parity() {
    for (i, fmt) in ["--diag=human", "--diag=json", "--diag=sarif"]
        .iter()
        .enumerate()
    {
        let c = Case::new(&format!("parity{i}"));
        let cold = c.status("miss", &[fmt, "--cache-dir", "cache"]);
        assert_eq!(cold, c.status("hit", &[fmt, "--cache-dir=cache"]));
        assert_eq!(
            cold,
            c.status("disabled", &[fmt, "--no-cache", "--cache-dir=cache"])
        );
        let warm = c.ok(&["check", "m.sx", fmt]);
        assert!(warm.stderr.is_empty());
        assert_eq!(cold, warm.stdout);
        if i == 2 {
            assert!(
                String::from_utf8(cold)
                    .unwrap()
                    .contains(r#""driver":{"name":"silexc","version":"2.16.0""#)
            );
        }
        c.status("hit", &["--diag=json"]);
    }
}
#[test]
fn permissions() {
    let c = Case::new("permissions");
    let dir = c.0.join("cache");
    fs::create_dir(&dir).unwrap();
    for mode in [0o755, 0o777, 0o720] {
        fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
        c.status("disabled", &[]);
        assert!(c.entries().is_empty());
    }
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    symlink("cache", c.0.join("link")).unwrap();
    c.status("disabled", &["--cache-dir=link"]);
    c.status("disabled", &["--cache-dir=link/sub"]);
    c.status("miss", &[]);
    let p = c.entries().pop().unwrap();
    assert_eq!(
        fs::metadata(&p).unwrap().permissions().mode() & 0o777,
        0o600
    );
    for mode in [0o644, 0o666, 0o620] {
        fs::set_permissions(&p, fs::Permissions::from_mode(mode)).unwrap();
        c.status("miss", &[]);
    }
    fs::rename(&p, c.0.join("real")).unwrap();
    symlink("../real", &p).unwrap();
    c.status("miss", &[]);
    assert!(p.is_symlink());
}

#[test]
fn invalidation() {
    let c = Case::new("keys");
    c.status("disabled", &["--no-cache"]);
    assert!(!c.0.join("cache").exists());
    c.status("miss", &[]);
    c.status("miss", &["--freestanding"]);
    c.status("miss", &["--max-stack-bytes=4096"]);
    c.status("miss", &["--target=riscv32imac-unknown-none-elf"]);
    fs::write(c.0.join("m.sx"), "module m fn f()->u32{1u32}\n").unwrap();
    c.status("miss", &[]);
    fs::write(c.0.join("silex.toml"), "").unwrap();
    c.status("miss", &[]);
    fs::write(c.0.join("silex.toml"), "\n").unwrap();
    c.status("miss", &[]);
    fs::write(c.0.join("silex.lock"), "schema_version = 1\n").unwrap();
    c.status("miss", &[]);
    c.status("disabled", &["--locked"]);
    c.status("miss", &["--locked", "--cache-dir=cache"]);
    c.status("hit", &["--locked", "--cache-dir=cache"]);
    fs::write(c.0.join("silex.lock"), "schema_version = 1").unwrap();
    c.status("miss", &["--locked", "--cache-dir=cache"]);
    c.status("miss", &[]);
    for arg in [".", "renamed.sx"] {
        if arg != "." {
            fs::rename(c.0.join("m.sx"), c.0.join(arg)).unwrap();
        }
        assert_eq!(c.ok(&["check", arg, "--stats"]).stderr, b"cache: miss\n");
    }
}
#[test]
fn corruption() {
    let c = Case::new("bad");
    c.status("miss", &[]);
    let p = c.entries().pop().unwrap();
    let good = fs::read_to_string(&p).unwrap();
    let mut changed = good.clone();
    let start = changed.find("\"fingerprint\":\"").unwrap() + "\"fingerprint\":\"".len();
    let digit = if changed.as_bytes()[start] == b'0' {
        "1"
    } else {
        "0"
    };
    changed.replace_range(start..=start, digit);
    for bad in [
        "{".into(),
        "[".repeat(4000),
        "x".repeat(4097),
        good.replace("v1", "v2"),
        good.replace("\"key\":\"", "\"key\":\"0"),
        changed,
        good.replace("ok", "failed"),
        good.replace('{', "{\"status\":\"ok\","),
    ] {
        fs::write(&p, &bad).unwrap();
        c.status("miss", &[]);
        assert_eq!(fs::read_to_string(&p).unwrap(), bad);
    }
}
#[test]
fn failures_and_cold_commands() {
    let c = Case::new("cold");
    let o = Command::new(BIN)
        .current_dir(&c.0)
        .env_remove("SILEX_CACHE_DIR")
        .args(["check", "m.sx", "--stats"])
        .output()
        .unwrap();
    assert!(o.status.success());
    assert_eq!(o.stderr, b"cache: disabled\n");
    c.ok(&["build", "m.sx", "--emit=obj"]);
    c.ok(&["inspect", "m.sx", "--json"]);
    fs::write(c.0.join("m.sx"), "module m test \"works\" {}").unwrap();
    c.ok(&["test", "m.sx"]);
    assert!(!c.0.join("cache").exists());
    for (src, state) in [
        ("module m fn f(", "disabled"),
        ("module m fn f()->u32{true}", "miss"),
        ("module m fn f(){while false invariant (false) {}}", "miss"),
    ] {
        fs::write(c.0.join("m.sx"), src).unwrap();
        for _ in 0..2 {
            let o = c.run(&["check", "m.sx", "--stats"]);
            assert!(!o.status.success());
            assert!(
                String::from_utf8(o.stderr)
                    .unwrap()
                    .contains(&format!("cache: {state}"))
            );
        }
    }
    assert!(c.entries().is_empty());
}
#[test]
fn vendor_lock_precedes_lookup() {
    let c = Case::new("vendor");
    fs::create_dir_all(c.0.join("vendor/b")).unwrap();
    for (path, text) in [
        ("silex.toml", "[dependencies]\nb=\"vendor/b\""),
        ("vendor/b/silex.toml", ""),
        ("vendor/b/lib.sx", "module b.lib pub fn x()->u32{1u32}"),
        ("m.sx", "module m import b.lib {x}; fn f()->u32{x()}"),
    ] {
        fs::write(c.0.join(path), text).unwrap();
    }
    let flags = ["--locked", "--cache-dir=cache"];
    c.ok(&["lock", "."]);
    c.status("miss", &flags);
    c.status("hit", &flags);
    for path in ["vendor/b/silex.toml", "vendor/b/lib.sx"] {
        let p = c.0.join(path);
        fs::write(&p, fs::read_to_string(&p).unwrap() + "\n").unwrap();
        let o = c.run(&["check", "m.sx", "--stats", flags[0], flags[1]]);
        assert!(!o.status.success());
        assert!(
            String::from_utf8(o.stderr)
                .unwrap()
                .contains("cache: disabled")
        );
        c.ok(&["lock", "."]);
        c.status("miss", &flags);
    }
}
#[test]
fn systems() {
    let c = Case::new("systems");
    let bench = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../benchmarks/systems");
    let codec = bench.join("verified_ring_codec.sx");
    let dma = bench.join("dma_descriptor_ring.sx");
    let codec = codec.to_str().unwrap();
    let dma = dma.to_str().unwrap();
    assert!(
        Command::new(BIN)
            .current_dir(&bench)
            .args([
                "fmt",
                "--check",
                "verified_ring_codec.sx",
                "dma_descriptor_ring.sx"
            ])
            .status()
            .unwrap()
            .success()
    );
    c.ok(&["build", codec, "--release", "--emit=llvm-ir", "--out", "."]);
    let ir = fs::read_to_string(c.0.join("verified_ring_codec.ll")).unwrap();
    let body = ir
        .split_once("@frame_checksum(")
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    assert!(
        body.contains("xor i8")
            && body.contains("load i8")
            && body.contains("icmp ult")
            && !body.contains("icmp uge")
    );
    for (triple, fence) in [
        ("x86_64-unknown-linux-gnu", "mfence"),
        ("aarch64-unknown-linux-gnu", "dsb sy"),
        ("riscv32imac-unknown-none-elf", "fence iorw"),
    ] {
        c.ok(&[
            "check",
            dma,
            "--freestanding",
            "--target",
            triple,
            "--no-cache",
        ]);
        let emit = if cfg!(target_os = "macos") && triple.starts_with("riscv32") {
            "--emit=llvm-ir"
        } else {
            "--emit=obj,llvm-ir"
        };
        c.ok(&[
            "build",
            dma,
            "--freestanding",
            "--release",
            "--target",
            triple,
            emit,
            "--out",
            ".",
        ]);
        let ir = fs::read_to_string(c.0.join("dma_descriptor_ring.ll")).unwrap();
        for op in [
            fence,
            "load atomic volatile i32",
            "store atomic volatile i32",
            "load volatile i32",
            "store volatile i32",
        ] {
            assert!(ir.contains(op), "{triple}: {op}");
        }
    }
}

#[test]
fn concurrent_publication() {
    let c = Case::new("concurrent");
    let children: Vec<_> = (0..8)
        .map(|_| {
            Command::new(BIN)
                .current_dir(&c.0)
                .args(["check", "m.sx", "--cache-dir=cache"])
                .spawn()
                .unwrap()
        })
        .collect();
    for mut child in children {
        assert!(child.wait().unwrap().success());
    }
    assert_eq!(c.entries().len(), 1);
    c.status("hit", &[]);
}

#[test]
fn copied_cache_and_directory_entry_miss() {
    let c = Case::new("copied");
    c.status("miss", &[]);
    c.status("hit", &[]);
    let entry = c.entries().pop().unwrap();
    let copy = c.0.join("copy");
    fs::create_dir(&copy).unwrap();
    fs::set_permissions(&copy, fs::Permissions::from_mode(0o700)).unwrap();
    let copied = copy.join(entry.file_name().unwrap());
    fs::copy(&entry, &copied).unwrap();
    assert_eq!(
        fs::metadata(&copied).unwrap().permissions().mode() & 0o777,
        0o600
    );
    c.status("miss", &["--cache-dir=copy"]);
    assert_eq!(fs::read(copied).unwrap(), fs::read(&entry).unwrap());
    fs::remove_file(&entry).unwrap();
    fs::create_dir(&entry).unwrap();
    c.status("miss", &[]);
    assert!(entry.is_dir());
}

#[test]
fn core_parity_and_invalid_edit() {
    let c = Case::new("core");
    let source = c.0.join("m.sx");
    fs::write(
        &source,
        "module m import core.bytes {read_le_u16}; fn f()->u32{1u32}",
    )
    .unwrap();
    for fmt in ["--diag=json", "--diag=sarif"] {
        let cold = c.status("disabled", &[fmt, "--no-cache"]);
        if fmt == "--diag=json" {
            assert_eq!(cold, c.status("miss", &[fmt]));
        }
        assert_eq!(cold, c.status("hit", &[fmt]));
    }
    let entries = c.entries();
    fs::write(
        source,
        "module m import core.bytes {read_le_u16}; fn f()->u32{true}",
    )
    .unwrap();
    let out = c.run(&["check", "m.sx", "--stats"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8(out.stderr)
            .unwrap()
            .contains("cache: miss")
    );
    assert_eq!(c.entries(), entries);
}

#[test]
fn unused_lock_errors_disable_only_caching() {
    let c = Case::new("optional-lock");
    fs::write(c.0.join("silex.toml"), "").unwrap();
    let lock = c.0.join("silex.lock");
    c.status("miss", &[]);
    fs::create_dir(&lock).unwrap();
    c.status("disabled", &[]);
    c.ok(&["build", "m.sx", "--emit=obj"]);
    c.ok(&["inspect", "m.sx", "--json"]);
    fs::write(c.0.join("m.sx"), "module m test \"works\" {}").unwrap();
    c.ok(&["test", "m.sx"]);
    fs::remove_dir(&lock).unwrap();
    symlink("m.sx", &lock).unwrap();
    c.status("disabled", &[]);
    assert!(!c.run(&["check", "m.sx", "--locked"]).status.success());
    fs::remove_file(&lock).unwrap();
    fs::write(&lock, [0xff]).unwrap();
    c.status("disabled", &[]);
    fs::File::create(&lock)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    c.status("disabled", &[]);
}

#[test]
fn cache_flag_rejected_by_test_and_inspect() {
    let c = Case::new("flag");
    for cmd in ["test", "inspect"] {
        let out = c.run(&[cmd, "m.sx", "--cache-dir", "cache"]);
        assert!(!out.status.success());
        assert!(
            String::from_utf8(out.stderr)
                .unwrap()
                .contains("unknown flag: --cache-dir")
        );
    }
    assert!(!c.0.join("cache").exists());
}

#[cfg(target_os = "macos")]
#[test]
fn macos_tmp_alias() {
    let c = Case::new("tmp-alias");
    let dir = format!("/tmp/silex-m37-{}", std::process::id());
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    c.status("miss", &["--cache-dir", &dir]);
    c.status("hit", &["--cache-dir", &format!("/private{dir}")]);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn stale_probe_and_staging_files() {
    let c = Case::new("collisions");
    // exec keeps the shell PID. Nonce 0 collides during lookup and 2 during publication.
    let out = Command::new("sh")
        .current_dir(&c.0)
        .args([
            "-c",
            r#"
            set -eu
            mkdir -m 700 cache
            for nonce in 0 2; do
                echo stale > "cache/.silex-$$-$nonce.tmp"
            done
            exec "$1" check m.sx --cache-dir cache --stats
        "#,
            "sh",
            BIN,
        ])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert_eq!(out.stderr, b"cache: miss\n");
    c.status("hit", &[]);
    let stale: Vec<_> = c
        .entries()
        .into_iter()
        .filter(|p| p.extension().unwrap() == "tmp")
        .collect();
    assert_eq!(stale.len(), 2);
    for path in stale {
        assert_eq!(fs::read(path).unwrap(), b"stale\n");
    }
}
