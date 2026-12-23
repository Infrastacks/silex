//! Milestone 6C — Multi-file package CLI, static library bundling, and built-in `silexc test`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn silexc_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_silexc"))
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn make_temp_dir(label: &str) -> PathBuf {
    let id = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "silex_m6c_cli_{label}_{}_{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_silexc(args: &[&str]) -> Output {
    Command::new(silexc_bin())
        .args(args)
        .output()
        .expect("failed to execute silexc")
}

#[test]
fn build_multifile_package_links_and_runs() {
    let dir = make_temp_dir("pkg_build");
    let _guard = TempDirGuard(dir.clone());
    let pkg_dir = dir.join("pkg");
    let out_dir = dir.join("out");
    fs::create_dir_all(&pkg_dir).unwrap();

    fs::write(
        pkg_dir.join("math.sx"),
        r"
module math

pub fn add_twice(let a: i32, let b: i32) -> i32 {
    return a + b + b;
}
",
    )
    .unwrap();

    fs::write(
        pkg_dir.join("app.sx"),
        r#"
module app
import math { add_twice }

export "C" fn compute(let x: i32) -> i32 {
    return add_twice(x, 7);
}
"#,
    )
    .unwrap();

    let out = run_silexc(&[
        "build",
        pkg_dir.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
        "--name",
        "mypkg",
        "--emit=lib,header,caps",
    ]);
    assert!(
        out.status.success(),
        "silexc build failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let lib_path = out_dir.join("libmypkg.a");
    let header_path = out_dir.join("mypkg.h");
    let caps_path = out_dir.join("mypkg.caps.json");
    assert!(lib_path.is_file(), "missing libmypkg.a");
    assert!(header_path.is_file(), "missing mypkg.h");
    assert!(caps_path.is_file(), "missing mypkg.caps.json");

    let header = fs::read_to_string(&header_path).unwrap();
    assert!(header.contains("compute"), "header missing compute:\n{header}");
    let caps = fs::read_to_string(&caps_path).unwrap();
    assert!(
        caps.contains("\"package\": \"mypkg\""),
        "caps missing package name:\n{caps}"
    );
    assert!(caps.contains("\"name\": \"app\""), "caps missing app:\n{caps}");
    assert!(
        caps.contains("\"name\": \"math\""),
        "caps missing math:\n{caps}"
    );

    let main_c = dir.join("main.c");
    let bin = dir.join("main_bin");
    fs::write(
        &main_c,
        r#"
#include "mypkg.h"
int main(void) {
    return compute(28) == 42 ? 0 : 1;
}
"#,
    )
    .unwrap();

    let cc = Command::new("clang")
        .args(["-std=c99", "-Wall", "-Werror", "-I"])
        .arg(&out_dir)
        .arg("-o")
        .arg(&bin)
        .arg(&main_c)
        .arg(&lib_path)
        .output()
        .expect("clang failed to spawn");
    assert!(
        cc.status.success(),
        "clang failed:\nstderr: {}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let run = Command::new(&bin).output().expect("failed to run linked binary");
    assert!(run.status.success(), "linked binary returned {:?}", run.status);
}

#[test]
fn build_dynamo_confidential_benchmark_package() {
    let bench_dir = workspace_root()
        .join("benchmarks")
        .join("dynamo-confidential")
        .join("silex");
    let out_dir = make_temp_dir("dynamo_bench");
    let _guard = TempDirGuard(out_dir.clone());

    let out = run_silexc(&[
        "build",
        bench_dir.to_str().unwrap(),
        "--out",
        out_dir.to_str().unwrap(),
        "--name",
        "dynamo_confidential",
        "--emit=lib,header,caps",
    ]);
    assert!(
        out.status.success(),
        "silexc build dynamo_confidential failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out_dir.join("libdynamo_confidential.a").is_file());
    assert!(out_dir.join("dynamo_confidential.h").is_file());
    assert!(out_dir.join("dynamo_confidential.caps.json").is_file());
}

#[test]
fn test_subcommand_passing_mixed_and_json() {
    let dir = make_temp_dir("test_cmd");
    let _guard = TempDirGuard(dir.clone());

    let passing_sx = dir.join("pass.sx");
    fs::write(
        &passing_sx,
        r#"
module pass_suite

fn add(let a: i32, let b: i32) -> i32 {
    return a + b;
}

test "adds numbers" {
    if add(2, 3) != 5 {
        trap();
    }
}
"#,
    )
    .unwrap();

    let out = run_silexc(&["test", passing_sx.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "expected passing tests to exit 0:\nstdout: {stdout}\nstderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("adds numbers"), "missing test name:\n{stdout}");

    let mixed_sx = dir.join("mixed.sx");
    fs::write(
        &mixed_sx,
        r#"
module mixed_suite

test "passes cleanly" {
    if 1 + 1 != 2 {
        trap();
    }
}

test "traps on purpose" {
    trap();
}

test "still runs after trap" {
    if 3 * 3 != 9 {
        trap();
    }
}
"#,
    )
    .unwrap();

    let out = run_silexc(&["test", mixed_sx.to_str().unwrap()]);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "expected exit 1:\n{stdout}");
    assert!(stdout.contains("passes cleanly ... ok"), "{stdout}");
    assert!(stdout.contains("traps on purpose ... FAILED"), "{stdout}");
    assert!(stdout.contains("still runs after trap ... ok"), "{stdout}");

    let out_json = run_silexc(&["test", mixed_sx.to_str().unwrap(), "--diag=json"]);
    let json = String::from_utf8_lossy(&out_json.stdout);
    assert_eq!(out_json.status.code(), Some(1), "expected exit 1:\n{json}");
    let trimmed = json.trim();
    assert!(trimmed.starts_with('{') && trimmed.ends_with('}'), "{json}");
    assert!(trimmed.contains(r#""schema_version":1"#), "{json}");
    assert!(trimmed.contains(r#""passed":2"#), "{json}");
    assert!(trimmed.contains(r#""failed":1"#), "{json}");
    assert!(trimmed.contains(r#""name":"passes cleanly","status":"pass""#), "{json}");
    assert!(trimmed.contains(r#""name":"traps on purpose","status":"fail""#), "{json}");
    assert!(
        trimmed.contains(r#""name":"still runs after trap","status":"pass""#),
        "{json}"
    );
}

#[test]
fn arena_test_command() {
    let dir = make_temp_dir("arena_test");
    let _guard = TempDirGuard(dir.clone());
    let path = dir.join("arena.sx");
    fs::write(
        &path,
        r#"module arena
test "arena reuse" {
 var a:Arena[256]@enclave=Arena::new();
 match arena_alloc(inout a,256){Ok(b)=>{b[255]=23;},Err(_)=>{trap();}}
 arena_reset(inout a);
 match arena_alloc(inout a,256){Ok(b)=>{if b[255]!=0{trap();}},Err(_)=>{trap();}}
}
"#,
    )
    .unwrap();
    let out = run_silexc(&["test", path.to_str().unwrap()]);
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("arena reuse"),
        "{out:?}"
    );
}
