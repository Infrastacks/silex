#![forbid(unsafe_code)]
use std::{
    fs,
    path::PathBuf,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

const BIN: &str = env!("CARGO_BIN_EXE_silexc");
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp() -> Temp {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../target")
        .join(format!(
            "silex-m29-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
    fs::create_dir_all(&p).unwrap();
    Temp(p)
}

const PARSER: &str = include_str!("../../../benchmarks/systems/verified_slice_parser.sx");
const WASI: &str = include_str!("../../../benchmarks/wasi/wasi_entropy.sx");
const POLICY: &str = include_str!("../../../benchmarks/wasi/silex.toml");

impl Temp {
    fn run(&self, args: &[&str], rejection: Option<&str>) -> String {
        let path = std::env::join_paths(
            std::iter::once(self.0.clone())
                .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
        )
        .unwrap();
        let out = Command::new(BIN)
            .current_dir(&self.0)
            .env("PATH", path)
            .args(args)
            .output()
            .unwrap();
        let msg = String::from_utf8(out.stdout).unwrap();
        assert_eq!(
            out.status.success(),
            rejection.is_none(),
            "{args:?} {msg} {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if let Some(code) = rejection {
            let expected = format!(r#""code":"{code}""#);
            let matched = msg.matches(&expected).count();
            assert!(matched >= 1, "{msg}");
            assert_eq!(msg.matches(r#""code":""#).count(), matched, "{msg}");
        }
        msg
    }

    fn build(&self, flags: &[&str], rejection: Option<&str>) -> String {
        let dest = self.0.join("out");
        fs::create_dir(&dest).unwrap();
        let mut args = vec![
            "build",
            "demo.sx",
            "--release",
            "--diag=json",
            "--out",
            "out",
        ];
        args.extend_from_slice(flags);
        let msg = self.run(&args, rejection);
        assert_eq!(
            dest.read_dir().unwrap().count() == 0,
            rejection.is_some(),
            "{msg}"
        );
        if rejection.is_some() {
            fs::remove_dir(dest).unwrap();
        }
        msg
    }

    #[cfg(unix)]
    fn shim(&self, name: &str, body: &str) {
        use std::os::unix::fs::PermissionsExt;
        let file = self.0.join(name);
        fs::write(&file, format!("#!/bin/sh\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(file, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[test]
fn reports_and_format() {
    let d = temp();
    fs::write(d.0.join("demo.sx"), PARSER).unwrap();
    fs::write(d.0.join("wasi_entropy.sx"), WASI).unwrap();
    d.run(&["fmt", "--check", "demo.sx", "wasi_entropy.sx"], None);
    assert_eq!(d.run(&["--version"], None).trim(), "silexc 1.1.0");
    assert!(
        d.run(&["--help"], None)
            .contains("silexc 1.1.0 — Silex v1.1 bootstrap compiler")
    );
    assert!(
        d.run(&["inspect", "--json", "demo.sx"], None)
            .contains(r#""compiler_version":"1.1.0""#)
    );
    let sarif = d.run(&["check", "--diag=sarif", "demo.sx"], None);
    assert!(sarif.contains(r#""version":"2.1.0""#));
    assert!(sarif.contains(r#""driver":{"name":"silexc","version":"1.1.0""#));
}

#[test]
fn header_bounds_and_contract_controls() {
    let d = temp();
    let src = d.0.join("demo.sx");
    let flags = ["--emit=llvm-ir,obj,lib"];
    let contract = " requires off <= buf.len && HEADER <= buf.len - off ensures result <= buf.len";
    for (source, checks) in [(PARSER.replace(contract, ""), 3), (PARSER.to_owned(), 0)] {
        fs::write(&src, source).unwrap();
        d.build(&flags, None);
        let ir = fs::read_to_string(d.0.join("out/demo.ll")).unwrap();
        assert_eq!(ir.matches("icmp uge i64").count(), checks);
        for name in ["demo.o", "libdemo.a"] {
            assert!(d.0.join("out").join(name).metadata().unwrap().len() > 0);
        }
        fs::remove_dir_all(d.0.join("out")).unwrap();
    }
    for (old, new, code) in [
        (
            "if off <= buf.len && HEADER <= buf.len - off",
            "if off <= buf.len",
            "E0702_REFINEMENT_UNPROVEN",
        ),
        (
            "-> usize {\n    if off",
            "-> usize requires true {\n    if off",
            "E0704_CONTRACT_BOUNDARY_FORBIDDEN",
        ),
    ] {
        assert_eq!(PARSER.matches(old).count(), 1);
        fs::write(&src, PARSER.replace(old, new)).unwrap();
        d.build(&flags, Some(code));
    }
}

#[cfg(unix)]
#[test]
fn reject_native_mutations() {
    // Replay one Clang object, changing only an import, section type, or section name.
    let d = temp();
    fs::write(
        d.0.join("demo.sx"),
        r#"module demo export "C" fn demo() {}"#,
    )
    .unwrap();
    fs::write(
        d.0.join("demo.s"),
        r#".text
.globl demo
.type demo,@function
demo:
ret
.section .slots.100,"aw",@progbits
.quad memcpy
"#,
    )
    .unwrap();
    let clang = Command::new("clang")
        .current_dir(&d.0)
        .args([
            "--target=x86_64-unknown-linux-gnu",
            "-c",
            "demo.s",
            "-o",
            "replay.o",
        ])
        .output()
        .unwrap();
    assert!(clang.status.success(), "{clang:?}");
    d.shim(
        "clang",
        r#"case "$*" in
*--version*) echo 'clang version 18.0.0' ;;
*) cat >/dev/null; cat replay.o ;;
esac"#,
    );
    let flags = [
        "--target",
        "x86_64-unknown-linux-gnu",
        "--emit=header,llvm-ir,obj,lib",
    ];
    d.build(&flags, None);
    fs::remove_dir_all(d.0.join("out")).unwrap();
    let file = d.0.join("replay.o");
    let good = fs::read(&file).unwrap();
    let offset = |needle: &[u8]| {
        good.windows(needle.len())
            .position(|w| w == needle)
            .unwrap()
    };
    // ELF64 little endian e_shoff, e_shentsize=64. Locate the writable data section.
    let table = usize::try_from(u64::from_le_bytes(good[40..48].try_into().unwrap())).unwrap();
    let section = good[table..]
        .chunks_exact(64)
        .position(|h| h[8..16] == 3u64.to_le_bytes())
        .unwrap();
    for (pos, bytes, reason) in [
        (
            offset(b"memcpy\0"),
            &b"malloc"[..],
            "undeclared import malloc",
        ),
        (
            table + section * 64 + 4,
            &[14],
            "forbidden ELF section type",
        ),
        (
            offset(b".slots.100\0"),
            b".ctors.100",
            "forbidden ELF section name",
        ),
    ] {
        let mut bad = good.clone();
        bad[pos..pos + bytes.len()].copy_from_slice(bytes);
        fs::write(&file, bad).unwrap();
        let msg = d.build(&flags, Some("E0607_BINARY_VERIFY_FAILED"));
        assert!(msg.contains(reason), "{msg}");
    }
}

fn wasi_package() -> Temp {
    let d = temp();
    fs::write(d.0.join("demo.sx"), WASI).unwrap();
    fs::write(d.0.join("silex.toml"), POLICY).unwrap();
    d
}

#[test]
fn missing_grant() {
    let d = wasi_package();
    let flags = ["--target", "wasm32-wasip1", "--emit=llvm-ir,caps"];
    d.build(&flags, None);
    fs::remove_dir_all(d.0.join("out")).unwrap();
    fs::remove_file(d.0.join("silex.toml")).unwrap();
    d.build(&flags, Some("E0503_MANIFEST_CAP_DENIED"));
}
fn wasm_tools() -> bool {
    for (tool, args) in [
        ("node", &["--version"][..]),
        ("wasm-ld", &["--version"]),
        (
            "clang",
            &[
                "--target=wasm32-wasip1",
                "-x",
                "c",
                "-c",
                "/dev/null",
                "-o",
                "/dev/null",
            ],
        ),
    ] {
        if !Command::new(tool)
            .args(args)
            .output()
            .is_ok_and(|o| o.status.success())
        {
            assert_ne!(
                std::env::var("SILEX_REQUIRE_WASM_TOOLS").as_deref(),
                Ok("1"),
                "{tool} unavailable"
            );
            eprintln!("skipping WASM execution because {tool} is unavailable");
            return false;
        }
    }
    true
}

#[test]
fn entropy_host() {
    if !wasm_tools() {
        return;
    }
    let d = wasi_package();
    let flags = [
        "--target",
        "wasm32-wasip1",
        "--emit=wasm",
        "--require-wasm-tools",
    ];
    d.build(&flags, None);
    let node = Command::new("node")
        .current_dir(&d.0)
        .args([
            "-e",
            r"
const assert = require('node:assert/strict');
const mod = new WebAssembly.Module(require('node:fs').readFileSync('out/demo.wasm'));
assert.deepEqual(WebAssembly.Module.imports(mod).map(i => [i.module,i.kind,i.name]).sort(),
  ['clock_time_get','random_get'].map(name => ['wasi_snapshot_preview1','function',name]));
const input = Buffer.alloc(40);
input.writeBigUInt64LE(0xfedcba9876543210n);
for (let i=8; i<40; i++) input[i]=i;
let clockError=0, randomError=0, calls=[];
const x = new WebAssembly.Instance(mod,{wasi_snapshot_preview1:{
  clock_time_get(id,precision,p) {
    calls.push('clock');
    assert.equal(id,3);
    assert.equal(precision,0n);
    new Uint8Array(x.memory.buffer,p,8).set(input.subarray(0,8));
    return clockError;
  },
  random_get(p,n) {
    calls.push('random');
    assert.equal(n,32);
    new Uint8Array(x.memory.buffer,p,n).set(input.subarray(8));
    return randomError;
  }
}}).exports;
const p=x.memory.grow(1)*65536;
const out=Buffer.from(x.memory.buffer,p,32);
assert.equal(x.wasi_entropy(3,p,32),0);
assert.deepEqual(out,require('node:crypto').createHash('sha256').update(input).digest());
assert.deepEqual(calls,['clock','random']);
out.fill(55);
calls=[];
assert.equal(x.wasi_entropy(4,p,32),28);
assert.equal(x.wasi_entropy(3,p,31),28);
assert.deepEqual(calls,[]);
clockError=37;
assert.equal(x.wasi_entropy(3,p,32),37);
assert.deepEqual(calls,['clock']);
clockError=0;
randomError=9;
assert.equal(x.wasi_entropy(3,p,32),9);
assert.deepEqual(calls,['clock','clock','random']);
assert.deepEqual(out,Buffer.alloc(32,55));
",
        ])
        .output()
        .unwrap();
    assert!(
        node.status.success(),
        "{}",
        String::from_utf8_lossy(&node.stderr)
    );
    #[cfg(unix)]
    {
        let mut module = fs::read(d.0.join("out/demo.wasm")).unwrap();
        fs::remove_dir_all(d.0.join("out")).unwrap();
        d.shim(
            "wasm-ld",
            r#"if [ "$1" = --version ]; then echo 'LLD 18.0.0'; exit 0; fi
while [ "$1" != -o ]; do shift; done
cp replay.wasm "$2""#,
        );
        fs::write(d.0.join("replay.wasm"), &module).unwrap();
        d.build(&flags, None);
        fs::remove_dir_all(d.0.join("out")).unwrap();
        let i = module.windows(10).position(|w| w == b"random_get").unwrap();
        module[i] = b'x';
        fs::write(d.0.join("replay.wasm"), module).unwrap();
        let msg = d.build(&flags, Some("E0604_UNSUPPORTED_TARGET"));
        assert!(msg.contains("unauthorized WASM import"), "{msg}");
    }
}
