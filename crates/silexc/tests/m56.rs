#![forbid(unsafe_code)]

use std::{fs, path::PathBuf, process::Command};

struct Case(PathBuf);
impl Case {
    fn new() -> Self {
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../target/m56-{}-{}",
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
    fn execute(&self, src: &str) {
        self.run(src, "check --no-cache m.sx", "");
        for args in ["test m.sx --no-cache", "test --release m.sx --no-cache"] {
            self.run(src, args, "");
        }
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn package_names() {
    let c = Case::new();
    let src = r#"export "C" fn f()->u8{1u8}"#;
    let build = "build --no-cache . --emit=lib,header,caps";
    c.run(src, build, "");
    let fallback = c.0.file_name().unwrap().to_str().unwrap().replace('-', "_");
    assert!(c.0.join(format!("{fallback}.h")).exists());
    fs::write(c.0.join("silex.toml"), "[package]\nname = \"\"\n").unwrap();
    c.run(
        src,
        "build --no-cache silex.toml --emit=header --out blank",
        "E0509_INVALID_CAP_POLICY",
    );
    assert!(!c.0.join(format!("blank/{fallback}.h")).exists());
    fs::write(c.0.join("silex.toml"), "[package]\nname = \"der-kit\"\n").unwrap();
    for (extra, name) in [
        ("", "der_kit"),
        ("--pkg-name alt", "alt"),
        ("--name old", "old"),
    ] {
        c.run(src, &format!("{build} {extra}"), "");
        for path in [
            format!("{name}.h"),
            format!("lib{name}.a"),
            format!("{name}.caps.json"),
        ] {
            assert!(c.0.join(&path).exists(), "{path}");
        }
    }
}

#[test]
fn stack_liveness() {
    let c = Case::new();
    let args = "check --no-cache m.sx --target wasm32-unknown-unknown";
    let stage = "t.tag=der[t.end];t.end=t.end+1usize+(der[t.end+1usize] as usize);";
    let src = format!(
        "struct Tlv{{tag:u8,end:usize}} fn parse(let der:Slice[u8])->usize{{var t=Tlv{{tag:0u8,end:0usize}};{}t.end}}",
        stage.repeat(72)
    );
    c.run(&src, args, "");
    c.run(
        &src,
        "build --no-cache --release --target wasm32-unknown-unknown --emit=llvm-ir m.sx",
        "",
    );
    c.run(
        &src,
        "check --no-cache --target riscv32imac-unknown-none-elf m.sx",
        "",
    );
    // Keep the first 31 operands of each call alive during the nested call.
    let params = (0..32)
        .map(|n| format!("let x{n}:u64"))
        .collect::<Vec<_>>()
        .join(",");
    let mut expr = String::from("1u64");
    for _ in 0..17 {
        expr = format!("g({}{expr})", "1u64,".repeat(31));
    }
    c.run(
        &format!("fn g({params})->u64{{x0}} fn deep()->u64{{{expr}}}"),
        args,
        "E0606_STACK_BUDGET_EXCEEDED",
    );
    c.run(
        "fn deep(){var a:Arena[4096]=Arena::new();}",
        args,
        "E0606_STACK_BUDGET_EXCEEDED",
    );
}

#[test]
fn inline_slices() {
    Case::new().execute(
        r#"fn fill(inout b:MutSlice[u8]){b[0]=7u8;}
    fn generic[T](inout b:MutSlice[T])->usize{b.len}
    fn part(inout b:MutSlice[u8]){fill(inout b[1..3]);}
    test "ranges"{var b=[0u8;16];fill(inout b[..]);part(inout b[2..6]);
    if generic(inout b[1..5])!=4usize{trap();}
    if b[0]!=7u8 || b[2]!=0u8 || b[3]!=7u8{trap();}}"#,
    );
}

#[test]
fn inline_bounds_trap() {
    let c = Case::new();
    for args in ["test --no-cache m.sx", "test --no-cache --release m.sx"] {
        c.run(
            r#"fn fill(inout b:MutSlice[u8]){} test "bad"{var b=[0u8;2];fill(inout b[0..3]);}"#,
            args,
            "test bad ... FAILED",
        );
    }
}

#[test]
fn scalar_snapshot() {
    Case::new().execute(
        r#"struct C{end:u32}
    fn read_tlv(copy old_end:u32,inout c:C)->u32{c.end=99u32;old_end}
    fn reverse(inout c:C,copy n:u32)->u32{c.end=1u32;n}
    test "snapshot"{var c=C{end:7u32};let n=read_tlv(c.end,inout c);
    if n!=7u32 || c.end!=99u32{trap();}
    let m=reverse(inout c,c.end);if m!=99u32 || c.end!=1u32{trap();}}"#,
    );
}

#[test]
fn reject_aliases() {
    let c = Case::new();
    for (src, code) in [
        (
            "fn read(let x:u32)->u32{x} fn g(copy a:u32,inout b:u32){} fn f(inout x:u32){g(read(x),inout x);}",
            "E0203_ALIAS_CONFLICT",
        ),
        (
            "fn f(inout b:MutSlice[u8]@dma_shared){fill(inout b[..]);}",
            "E0414",
        ),
        (
            "fn g(let a:u32,inout b:u32){} fn f(inout x:u32){g(x,inout x);}",
            "E0203_ALIAS_CONFLICT",
        ),
        ("fn f(){let b=[0u8;16];fill(inout b[..]);}", "E0205"),
        ("fn f(let b:Slice[u8]){fill(inout b[..]);}", "E0205"),
        (
            "fn f(){var b=[0u8;16];let v:Slice[u8]=b[..];fill(inout b[..]);v.len;}",
            "E0204",
        ),
        (
            "fn f(){var b=[0u8;16];pair(inout b[0..8],inout b[4..12]);}",
            "E0203_ALIAS_CONFLICT",
        ),
        (
            "fn f(){var b=[0u8;16];pair(inout b[..],inout b[..]);}",
            "E0203_ALIAS_CONFLICT",
        ),
        (
            "fn g(let s:Slice[u8],inout t:MutSlice[u8]){} fn f(){var b=[0u8;16];g(b[..],inout b[..]);}",
            "E0203_ALIAS_CONFLICT",
        ),
        (
            "fn g(inout x:u32,inout y:u32){} fn f(inout x:u32){g(inout x,inout x);}",
            "E0203_ALIAS_CONFLICT",
        ),
        (
            "struct C{end:u32} fn g(let x:C,inout y:C){} fn f(inout x:C){g(x,inout x);}",
            "E0203_ALIAS_CONFLICT",
        ),
    ] {
        let helpers =
            "fn fill(inout a:MutSlice[u8]){} fn pair(inout a:MutSlice[u8],inout b:MutSlice[u8]){}";
        c.run(
            &format!("{helpers} {src}"),
            "check --no-cache --diag=json m.sx",
            code,
        );
    }
}

#[test]
fn launch_aliases_remain_exclusive() {
    let c = Case::new();
    fs::write(
        c.0.join("silex.toml"),
        "[policy]\ncapabilities = [\"Gpu\"]\n",
    )
    .unwrap();
    c.run(
        "kernel fn k(inout a:MutSlice[u8]@gpu,inout b:MutSlice[u8]@gpu){}
        fn f(inout x:MutSlice[u8]@gpu,let g:cap Gpu){gpu_launch(k,1,1,g,inout x,inout x);}",
        "check --no-cache --diag=json m.sx",
        "E0218_ALIAS_CONFLICT",
    );
}

#[test]
fn export_copy() {
    let c = Case::new();
    for backend in ["--dev", "--release"] {
        let args = format!("build --no-cache {backend} --emit=obj,lib,header m.sx");
        let mut headers = vec![];
        for mode in ["let", "copy"] {
            c.run(
                &format!("export \"C\" fn f({mode} x:u8)->u8{{x}}"),
                &args,
                "",
            );
            headers.push(fs::read_to_string(c.0.join("m.h")).unwrap());
        }
        assert_eq!(headers[0], headers[1]);
        assert!(headers[1].contains("uint8_t f(uint8_t);"));
        fs::write(
            c.0.join("caller.c"),
            r#"#include "m.h"
int main(void) { return f(255) != 255; }
"#,
        )
        .unwrap();
        let cc = Command::new("clang")
            .current_dir(&c.0)
            .args(["caller.c", "libm.a", "-o", "caller"])
            .output()
            .unwrap();
        assert!(
            cc.status.success(),
            "{}",
            String::from_utf8_lossy(&cc.stderr)
        );
        assert!(Command::new(c.0.join("caller")).status().unwrap().success());
    }
    for ty in ["MyStruct", "Slice[u8]", "MutSlice[u8]", "cap Net", "WasiFd"] {
        let json = c.run(
            &format!("@repr(C) struct MyStruct{{x:u8}} export \"C\" fn bad(copy s:{ty}){{}}"),
            if ty == "WasiFd" {
                "check --no-cache --diag=json --target wasm32-wasip1 m.sx"
            } else {
                "check --no-cache --diag=json m.sx"
            },
            "E0601_ABI_FORBIDDEN_TYPE",
        );
        if ty == "Slice[u8]" {
            assert!(json.contains("E0213_NOT_COPY"), "{json}");
        }
    }
}

#[test]
fn fixes() {
    let c = Case::new();
    for (src, code, hint) in [
        (
            "fn f(){var a=[0u8;2];var v:MutSlice[u8]=a[..];}",
            "E0201",
            "Use `let`",
        ),
        ("fn f(){var a=[0u8;2];var v=a[..];}", "E0201", "Use `let`"),
        (
            "linear struct L{x:u8} fn f(){let l=L{x:1u8};}",
            "E0301",
            "Destructure",
        ),
        (
            "linear struct L{x:u8} fn f(sink l:L){let L{x}=l;}",
            "E0112",
            "Prefix",
        ),
    ] {
        let human = c.run(src, "check --no-cache m.sx", code);
        assert!(human.contains(&format!("help: {hint}")), "{human}");
        let json = c.run(src, "check --no-cache --diag=json m.sx", code);
        assert!(
            json.contains(&format!("\"suggested_fix\":\"{hint}")),
            "{json}"
        );
    }
}
