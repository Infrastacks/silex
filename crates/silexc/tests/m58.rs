#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, process::Command};

struct Case(PathBuf);
impl Case {
    fn new() -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/m58-{}-{}",
            std::process::id(),
            std::thread::current().name().unwrap()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn run(&self, src: &str, args: &str, code: &str) -> String {
        fs::write(self.0.join("m.sx"), format!("module m\n{src}")).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .args(args.split_whitespace())
            .output()
            .unwrap();
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(
            o.status.success() == code.is_empty() && text.contains(code),
            "{args}: {text}"
        );
        text
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn word(bytes: &[u8], at: usize, n: usize) -> usize {
    bytes[at..at + n]
        .iter()
        .rev()
        .fold(0, |v, b| (v << 8) | usize::from(*b))
}
fn sections(obj: &[u8]) {
    let mut names = Vec::new();
    if obj.starts_with(b"\x7fELF") {
        let wide = obj[4] == 2;
        let w = if wide { 8 } else { 4 };
        let header = word(obj, if wide { 40 } else { 32 }, w);
        let i = if wide { 58 } else { 46 };
        let stride = word(obj, i, 2);
        let count = word(obj, i + 2, 2);
        let table = header + word(obj, i + 4, 2) * stride;
        let strings = word(obj, table + 8 + 2 * w, w);
        for j in 0..count {
            let at = header + j * stride;
            if word(obj, at + 8 + 3 * w, w) > 0 {
                let start = strings + word(obj, at, 4);
                names.push(obj[start..].split(|b| *b == 0).next().unwrap());
            }
        }
        for n in [".debug_info", ".debug_line", ".debug_str", ".debug_abbrev"] {
            assert!(names.contains(&n.as_bytes()), "{n}");
        }
    } else {
        assert_eq!(&obj[..4], b"\xcf\xfa\xed\xfe");
        let mut at = 32;
        for _ in 0..word(obj, 16, 4) {
            if word(obj, at, 4) == 0x19 {
                for j in 0..word(obj, at + 64, 4) {
                    let s = at + 72 + j * 80;
                    if obj[s + 16..].starts_with(b"__DWARF\0") && word(obj, s + 40, 8) > 0 {
                        names.push(obj[s..s + 16].split(|b| *b == 0).next().unwrap());
                    }
                }
            }
            at += word(obj, at + 4, 4);
        }
        for n in [
            "__debug_info",
            "__debug_line",
            "__debug_str",
            "__debug_abbrev",
        ] {
            assert!(names.contains(&n.as_bytes()), "{n}");
        }
    }
}
const SRC: &str = r#"struct Pair { left:u32, right:u32 }
export "C" fn write(inout dest:u32,let value:u32){dest=value;}
export "C" fn sum(let x:u32)->u32 {
 let pair=Pair{left:x,right:1u32};
 let total=pair.left+pair.right;
 total
}"#;
#[test]
fn manifest() {
    let c = Case::new();
    for name in [
        "a-b_1",
        "../escape",
        "bad name",
        "",
        "a/b",
        "a;echo",
        "a..b",
        r"a\\b",
        r"a\tb",
        "café",
    ] {
        fs::write(
            c.0.join("silex.toml"),
            format!("[package]\nname = \"{name}\"\n"),
        )
        .unwrap();
        c.run(
            SRC,
            "build --no-cache . --emit=lib --diag=json",
            if name == "a-b_1" {
                ""
            } else {
                "E0509_INVALID_CAP_POLICY"
            },
        );
    }
}
#[test]
fn invalid_name_override() {
    let c = Case::new();
    fs::write(c.0.join("m.sx"), format!("module m\n{SRC}")).unwrap();
    for name in ["../escape", r"a\b", "a\x01b", "a\nb", "café"] {
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&c.0)
            .args(["build", "--no-cache", "m.sx", "--emit=lib", "--name", name])
            .output()
            .unwrap();
        assert!(
            !o.status.success()
                && String::from_utf8_lossy(&o.stderr).contains("invalid package name"),
            "{o:?}"
        );
    }
}
#[test]
fn debug() {
    let c = Case::new();
    for mode in ["--dev --emit=obj,lib", "--release --emit=obj,lib,llvm-ir"] {
        let msg = c.run(SRC, &format!("build --no-cache m.sx -g {mode}"), "");
        assert!(msg.is_empty(), "{msg}");
        let obj = fs::read(c.0.join("m.o")).unwrap();
        sections(&obj);
        assert!(
            fs::read(c.0.join("libm.a"))
                .unwrap()
                .windows(obj.len())
                .any(|w| w == obj)
        );
        let host_home = ["/", "Users", "/"].concat();
        assert!(
            !obj.windows(host_home.len())
                .any(|b| b == host_home.as_bytes())
        );
        if mode.contains("release") {
            let ir = fs::read_to_string(c.0.join("m.ll")).unwrap();
            for tag in [
                "FullDebug",
                "!DIBasicType",
                "!DICompositeType",
                "!DILocalVariable",
                "llvm.dbg.declare",
                "llvm.dbg.value",
                "retainedNodes:",
                "/silex",
                "name: \"pair\"",
                "name: \"right\"",
            ] {
                assert!(ir.contains(tag), "{tag}");
            }
            assert!(!ir.contains(&host_home));
            let clang = Command::new("clang")
                .current_dir(&c.0)
                .args(["-Wno-override-module", "-c", "m.ll", "-o", "recompiled.o"])
                .output()
                .unwrap();
            assert!(
                clang.status.success() && clang.stderr.is_empty(),
                "{clang:?}"
            );
        }
        for tool in ["llvm-dwarfdump", "dwarfdump"] {
            let libdwarf = Command::new(tool)
                .arg("-h")
                .output()
                .is_ok_and(|o| String::from_utf8_lossy(&o.stdout).contains("--print-info"));
            if let Ok(o) = Command::new(tool)
                .args(if libdwarf {
                    ["-i", "-l", "m.o"]
                } else {
                    ["--debug-info", "--debug-line", "m.o"]
                })
                .current_dir(&c.0)
                .output()
            {
                let text = String::from_utf8_lossy(&o.stdout);
                assert!(o.status.success() && o.stderr.is_empty(), "{o:?}");
                for tag in [
                    "DW_TAG_subprogram",
                    "DW_TAG_formal_parameter",
                    "DW_TAG_variable",
                    "DW_TAG_base_type",
                    "DW_TAG_structure_type",
                    "/silex",
                    "m.sx",
                    "total",
                ] {
                    assert!(text.contains(tag), "{tag}: {text}");
                }
                if mode.contains("--dev") {
                    assert!(text.contains("DW_OP_deref"), "{text}");
                    let starts: std::collections::BTreeSet<_> = text
                        .lines()
                        .filter_map(|s| s.split_once("DW_AT_low_pc").map(|(_, n)| n.trim()))
                        .collect();
                    assert_eq!(starts.len(), 2, "{text}");
                }
                break;
            }
        }
    }
}
#[test]
fn frames() {
    let c = Case::new();
    c.run(
        SRC,
        "build m.sx --no-cache --release --freestanding --target=thumbv7em-none-eabihf --emit=obj",
        "",
    );
    assert!(
        fs::read(c.0.join("m.o"))
            .unwrap()
            .windows(13)
            .any(|s| s == b".stack_sizes\0")
    );
}
#[test]
fn packaging() {
    assert!(
        Command::new("bash")
            .args(["-n", "../../scripts/package-release.sh"])
            .status()
            .unwrap()
            .success()
    );
}

// Model a backend that needs a much larger frame than the source suggests.
// Keep the real driver, target, stack-size flag and ELF relocations.
#[test]
fn measured_frame_rejected() {
    check_measured(
        r#"module m export "C" fn sum()->u32{1u32}"#,
        "define ptr @sum() nounwind { %p = alloca [8192 x i8]\n ret ptr %p }",
        "sum: measured post-codegen frame",
    );
}

#[test]
fn measured_chain_rejected() {
    check_measured(
        r#"module m export "C" fn leaf()->u32{1u32} export "C" fn sum()->u32{leaf()}"#,
        "define ptr @leaf() nounwind { %p = alloca [2304 x i8]\n ret ptr %p }\ndefine ptr @sum() nounwind { %p = alloca [2304 x i8]\n ret ptr %p }",
        "sum -> leaf",
    );
}

fn check_measured(src: &str, llvm: &str, expected: &str) {
    use std::os::unix::fs::PermissionsExt;
    let c = Case::new();
    fs::write(c.0.join("m.sx"), src).unwrap();
    fs::write(c.0.join("fixture.ll"), llvm).unwrap();
    let driver = c.0.join("clang");
    fs::write(
        &driver,
        r#"#!/bin/sh
PATH=${PATH#*:}
case " $* " in
 *" -fstack-size-section "*)
 cat >/dev/null
 clang "$@" -O0 < fixture.ll
 ;;
 *) exec clang "$@" ;;
esac
"#,
    )
    .unwrap();
    fs::set_permissions(driver, fs::Permissions::from_mode(0o700)).unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&c.0)
        .env(
            "PATH",
            format!("{}:{}", c.0.display(), std::env::var("PATH").unwrap()),
        )
        .env("SILEX_CACHE_DIR", "")
        .args([
            "build",
            "--no-cache",
            "--release",
            "--freestanding",
            "--target=thumbv7em-none-eabihf",
            "--emit=obj",
            "--diag=json",
            "m.sx",
        ])
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!o.status.success() && !c.0.join("m.o").exists());
    assert!(
        msg.contains("E0606_STACK_BUDGET_EXCEEDED")
            && msg.contains(expected)
            && msg.contains("bytes"),
        "{msg}"
    );
}

#[test]
fn views_and_payloads() {
    let c = Case::new();
    let src = r#"enum Choice { Item(u32), Empty }
export "C" fn sample(let bytes:Slice[u8],let x:u32)->u32{
 let data=[x;3];
 let choice=Choice::Item(data[0]);
 match choice {Choice::Item(v)=>v,Choice::Empty=>0u32}
}"#;
    for target in [
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "aarch64-apple-darwin",
    ] {
        for mode in ["--dev --emit=obj", "--release --emit=obj,llvm-ir"] {
            c.run(
                src,
                &format!("build --no-cache --debug-info --target={target} m.sx {mode}"),
                "",
            );
            sections(&fs::read(c.0.join("m.o")).unwrap());
            if mode.contains("release") {
                let ll = fs::read_to_string(c.0.join("m.ll")).unwrap();
                for term in [
                    "DW_TAG_pointer_type",
                    "!DISubrange(count: 3)",
                    "DW_TAG_enumeration_type",
                    "!DIEnumerator",
                    "name: \"Item.0\"",
                    "arg: 2",
                ] {
                    assert!(ll.contains(term), "{term}");
                }
            }
        }
    }
}
