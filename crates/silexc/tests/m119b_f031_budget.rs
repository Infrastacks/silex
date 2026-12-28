#![forbid(unsafe_code)]
use std::{fmt::Write as _, fs, process::Command};
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use wasi::{Temp, temp};

fn run(d: &Temp, args: &[&str], error: Option<&str>) {
    let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .args(args)
        .args(["--no-cache", "--diag=json"])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        out.status.code(),
        Some(i32::from(error.is_some())),
        "{args:?}: {text}"
    );
    if let Some(message) = error {
        assert!(
            text.contains(r#""code":"E0805_GENERIC_INSTANTIATION_LIMIT""#)
                && text.contains(message),
            "{text}"
        );
    } else {
        assert!(!text.contains("E0805"), "{text}");
    }
}

#[test]
fn inferd_workspace() {
    let d = temp();
    let protocol = &["protocol"][..];
    let packages = [
        (
            "silex-inferd",
            &[
                "policy_store",
                "enclave_vault",
                "protocol",
                "openai_codec",
                "pii_redactor",
            ][..],
            "import std.crypto.hash {sha256}; import inferd.accept {keep_accepting};",
        ),
        (
            "silex-receipt-verify",
            protocol,
            "import std.cbor {CborReader}; import std.io {valid_utf8}; import std.crypto.ed25519 {ed25519_sign}; import std.crypto.hash {sha256};",
        ),
        (
            "silex-policy-check",
            protocol,
            "import std.cbor {CborReader}; import std.io {valid_utf8};",
        ),
        (
            "protocol",
            &[],
            "import std.cbor {CborReader}; import std.io {utf8_scalar};",
        ),
        ("pii_redactor", &[], "import std.io {valid_utf8};"),
        (
            "openai_codec",
            protocol,
            "import std.json {JsonWriter}; import std.http {HttpHeadResult}; import std.io {valid_utf8};",
        ),
        (
            "policy_store",
            protocol,
            "import std.crypto.hash {sha256}; import std.tee {verify_blackwell_gpu_evidence_v1};",
        ),
        (
            "enclave_vault",
            protocol,
            "import std.crypto.ed25519 {ed25519_sign}; import std.crypto.ecdsa {ecdsa_p256_public_key}; import std.crypto.x509 {X509RevocationStatus}; import std.crypto.hash {sha256}; import std.tls {TlsSecrets};",
        ),
    ];
    let mut members = vec![];
    for (name, deps, imports) in packages {
        let path = name.strip_prefix("silex-").unwrap_or(name);
        members.push(path);
        let dir = d.0.join(path);
        fs::create_dir(&dir).unwrap();
        let mut manifest = format!("[package]\nname={name:?}\nversion=\"0.11.0\"\n");
        let binary = path != name;
        let module = if binary {
            path.replace('-', "_")
        } else {
            format!("{name}.lib")
        };
        let mut source = format!("module {module}\n{imports}\n");
        for dep in deps {
            writeln!(manifest, "[dependencies.{dep}]\nworkspace=true").unwrap();
            writeln!(source, "import {dep}.lib {{from_{dep}}};").unwrap();
        }
        if binary {
            source += "fn main(sink root:RootCap)->i32{0i32}";
        } else {
            write!(source, "pub fn from_{name}(){{}}").unwrap();
        }
        fs::write(dir.join("silex.toml"), manifest).unwrap();
        fs::write(dir.join(if binary { "main.sx" } else { "lib.sx" }), source).unwrap();
    }
    fs::write(
        d.0.join("inferd/accept.sx"),
        "module inferd.accept pub fn keep_accepting(){}",
    )
    .unwrap();
    fs::write(
        d.0.join("silex.toml"),
        format!("[workspace]\nmembers={members:?}\n"),
    )
    .unwrap();
    run(&d, &["lock", "silex.toml"], None);
    run(
        &d,
        &["check", "silex.toml", "-p", "silex-inferd", "--locked"],
        None,
    );
    for mode in ["--dev", "--release"] {
        run(
            &d,
            &[
                "build",
                "silex.toml",
                "-p",
                "silex-inferd",
                "--locked",
                mode,
                "--out",
                "out",
            ],
            None,
        );
    }
}

fn aliases(depth: usize) -> String {
    let mut source = String::from("type A0=u8;");
    for i in 0..depth {
        write!(source, "type A{}=Result[A{i},A{i}];", i + 1).unwrap();
    }
    source
}

const LIMIT: &str = "type construction budget exceeded";

#[test]
fn exponential_alias() {
    let d = temp();
    d.source(&aliases(18));
    run(&d, &["check", "m.sx"], Some(LIMIT));
}

#[test]
fn alias_expansion_is_build_wide() {
    let d = temp();
    d.grant("");
    // Checking every alias target expands the smaller trees again. Each
    // independent module fits locally, but four exceed the shared budget.
    let body = aliases(11);
    for i in 0..4 {
        let file = format!("m{i}.sx");
        fs::write(d.0.join(&file), format!("module m{i} {body}")).unwrap();
        run(&d, &["check", &file], None);
    }
    run(&d, &["check", "silex.toml"], Some(LIMIT));
}

#[test]
fn nested_generic_layout() {
    let d = temp();
    let ty = format!("{}u8{}", "Pair[".repeat(18), "]".repeat(18));
    d.source(&format!(
        "struct Pair[T]{{a:T,b:T}} struct Outer{{field:{ty}}}"
    ));
    run(
        &d,
        &["check", "m.sx"],
        Some("generic field expansion limit exceeded"),
    );
}

#[test]
fn exponential_layout() {
    let d = temp();
    let mut source = String::from("struct P0{v:u8}");
    for i in 0..18 {
        write!(source, "struct P{}{{a:P{i},b:P{i}}}", i + 1).unwrap();
    }
    d.source(&source);
    run(
        &d,
        &["check", "m.sx"],
        Some("recursive or excessively complex value layout"),
    );
}

#[test]
fn recursive_instantiation() {
    let d = temp();
    d.source("struct C{} impl C{fn grow[T](let self){self.grow[Option[T]]();}} fn start(let c:C){c.grow[u8]();}");
    run(
        &d,
        &["check", "m.sx"],
        Some("monomorphization depth exceeded limit (32)"),
    );
}

#[test]
fn const_staging_chain_respects_local_budget() {
    let d = temp();
    let mut source = String::from("const C0:usize=1usize;");
    for i in 1..400 {
        write!(source, "const C{i}:usize=[1usize;C{}][0];", i - 1).unwrap();
    }
    d.source(&source);
    run(&d, &["check", "m.sx"], Some(LIMIT));
}
