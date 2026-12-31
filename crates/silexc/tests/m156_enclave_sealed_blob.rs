#![forbid(unsafe_code)]
mod common {
    #[allow(dead_code)]
    pub mod wasi;
}
use common::wasi;
use std::collections::BTreeMap;
use std::{fmt::Write, process::Command};

fn execute(dir: &wasi::Temp, args: &[&str]) -> (bool, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&dir.0)
        .env("TMPDIR", &dir.0)
        .env("SILEX_CACHE_DIR", "")
        .args(args)
        .args(["--no-cache", "--diag=json"])
        .output()
        .unwrap();
    let msg = format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    (o.status.success(), msg)
}
fn stack(json: &str) -> usize {
    let n = json
        .split_once("\"max_call_chain_bytes\":")
        .unwrap()
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=65536).contains(&n));
    n
}
fn function_stack(json: &str, name: &str) -> usize {
    let f = json
        .split_once(&format!(r#""name":"{name}","module":"#))
        .unwrap()
        .1
        .split_once("\"frame_bytes\":")
        .unwrap()
        .1;
    assert!(!f.starts_with("null"));
    stack(f)
}
fn symbol<'a>(text: &'a str, marker: &str, end: &str) -> &'a str {
    text.split_once(marker)
        .unwrap_or_else(|| panic!("missing {marker}"))
        .1
        .split(end)
        .next()
        .unwrap()
}
fn stack_sizes(elf: &[u8]) -> BTreeMap<String, u64> {
    let get = |at: usize, len: usize| {
        let bytes = elf[at..at + len].iter().rev();
        let n = bytes.fold(0u64, |n, b| n << 8 | u64::from(*b));
        usize::try_from(n).unwrap()
    };
    assert_eq!(elf[..6], *b"\x7fELF\x02\x01");
    assert_eq!((get(18, 2), get(58, 2)), (62, 64));
    let headers = (0..get(60, 2)).map(|i| get(40, 8) + 64 * i);
    let headers: Vec<_> = headers.collect();
    let string = |table: usize, at: usize| {
        let text = &elf[get(headers[table] + 24, 8) + at..];
        let end = text.iter().position(|b| *b == 0).unwrap();
        String::from_utf8(text[..end].to_vec()).unwrap()
    };
    // The type, section and value of a symbol, and its name.
    let symbol = |table: usize, i: usize| {
        let at = get(headers[table] + 24, 8) + 24 * i;
        let place = (get(at + 4, 1) & 15, get(at + 6, 2), get(at + 8, 8));
        (place, string(get(headers[table] + 40, 4), get(at, 4)))
    };
    let mut out = BTreeMap::new();
    for &rela in headers.iter().filter(|h| get(**h + 4, 4) == 4) {
        let target = headers[get(rela + 44, 4)];
        if string(get(62, 2), get(target, 4)) != ".stack_sizes" {
            continue;
        }
        let table = get(rela + 40, 4);
        let symbols = get(headers[table] + 32, 8) / 24;
        let relocations = get(rela + 24, 8);
        for i in 0..get(rela + 32, 8) / 24 {
            let at = relocations + 24 * i;
            // `R_X86_64_64` against a function or its section.
            assert_eq!(get(at + 8, 4), 1);
            let ((_, section, value), _) = symbol(table, get(at + 12, 4));
            let place = (2, section, value + get(at + 16, 8));
            let mut names = (0..symbols).map(|i| symbol(table, i));
            let (_, name) = names.find(|s| s.0 == place).unwrap();
            let record = get(target + 24, 8) + get(at, 8) + 8;
            let mut size = 0;
            for (i, byte) in elf[record..].iter().enumerate() {
                size |= u64::from(byte & 127) << (7 * i);
                if byte & 128 == 0 {
                    break;
                }
            }
            assert!(out.insert(name, size).is_none());
        }
    }
    out
}

fn llvm_body<'a>(ll: &'a str, name: &str) -> &'a str {
    let id = symbol(
        ll,
        &format!("!DISubprogram(name: \"{name}\", linkageName: \""),
        "\"",
    );
    let def = ll
        .lines()
        .find(|l| l.starts_with("define ") && l.contains(&format!("@{id}(")))
        .unwrap();
    symbol(ll, def, "\n}")
}

#[test]
fn stack_limits() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let label = "let k:Slice[u8]@enclave,let a:Slice[u8]@enclave,let d:cap Declassify";
    for (module, name, params, args, limit) in [
        (
            "std.crypto.hkdf",
            "hkdf_expand_label_sha256_enclave",
            label,
            "k,a,a,inout o,d",
            10240,
        ),
        (
            "std.crypto.hkdf",
            "hkdf_expand_label_sha384_enclave",
            label,
            "k,a,a,inout o,d",
            10240,
        ),
        (
            "core.tee",
            "encode_sealed_blob_header_v1",
            "let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],inout o:MutSlice[u8]",
            "1u16,a,b,c,inout o",
            2048,
        ),
        (
            "core.tee",
            "parse_sealed_blob_header_v1",
            "let a:Slice[u8]",
            "a",
            2048,
        ),
        (
            "std.tee",
            "tee_seal_enclave_blob_v1",
            "let k:Slice[u8]@enclave,let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],let p:Slice[u8]@enclave,inout o:MutSlice[u8],let d:cap Declassify",
            "k,a,b,c,p,inout o,inout n,d",
            12288,
        ),
        (
            "std.tee",
            "tee_open_enclave_blob_v1",
            "let k:Slice[u8]@enclave,let a:Slice[u8],let b:Slice[u8],let d:cap Declassify",
            "k,a,b,inout o,inout n,d",
            12288,
        ),
    ] {
        let mut body = format!("{name}({args})");
        if name.starts_with("parse") {
            body = format!(
                "match {body}{{Option::Some(h)=>h.ciphertext_len>0usize,Option::None=>false}}"
            );
        }
        if name.starts_with("tee_") {
            body = format!("var n=0usize;{body}");
        }
        if name.starts_with("hkdf") || name.starts_with("tee_open") {
            body = format!(
                "var o:[u8;32]@enclave=[0u8;32];{}",
                body.replace("inout o,", "inout o[..],")
            );
        }
        // A second call site keeps LLVM from folding the smaller functions
        // into the exported probe. Require the actual function symbol below.
        let other = if name.starts_with("tee_") {
            String::new()
        } else {
            format!(
                "export \"C\" fn secondary({params})->bool{{{body}}}",
                body = body
                    .replace(">0usize", ">1usize")
                    .replace("1u16,a", "2u16,a")
                    .replace("k,a,a", "a,k,a")
            )
        };
        dir.source(&format!(
            "import {module} {{{name}}};export \"C\" fn probe({params})->bool{{{body}}}{other}"
        ));
        let (ok, inspect) = execute(&dir, &["inspect", "m.sx", "--json"]);
        assert!(ok, "{inspect}");
        let root = function_stack(&inspect, name);
        let chain = function_stack(&inspect, "probe");
        assert!(root <= limit, "{name} {root}");
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            let build = |budget: usize| {
                let flag = format!("--max-stack-bytes={budget}");
                let mut args = vec!["build", "m.sx", mode, &flag, "--out", "bare"];
                if bare {
                    args.extend([
                        "--freestanding",
                        "--target",
                        "x86_64-unknown-none-elf",
                        "-g",
                        "--emit=obj,llvm-ir",
                    ]);
                } else {
                    args.push("--emit=obj");
                }
                execute(&dir, &args)
            };
            let mut total = chain;
            loop {
                let (ok, msg) = build(total);
                if ok {
                    break;
                }
                assert!(bare && msg.contains("E0606_STACK_BUDGET_EXCEEDED"), "{msg}");
                let next = symbol(&msg, " requires ", " bytes").parse().unwrap();
                assert!(next > total && next <= limit + 1024, "{msg}");
                total = next;
            }
            let (ok, msg) = build(total - 1);
            assert!(
                !ok && msg.contains(&format!(" -> {name}"))
                    && msg.contains(&format!("requires {total} bytes")),
                "{msg}"
            );
            eprintln!("{name} {mode} bare={bare} IR={root}");
            if bare {
                let ll = std::fs::read_to_string(dir.0.join("bare/m.ll")).unwrap();
                let frames = stack_sizes(&std::fs::read(dir.0.join("bare/m.o")).unwrap());
                let id = symbol(
                    &ll,
                    &format!("!DISubprogram(name: \"{name}\", linkageName: \""),
                    "\"",
                );
                let frame = frames[id];
                let probe = symbol(&ll, "@probe(", "\n}");
                let reserve = if probe.contains("@llvm.memset.") && probe.contains("i1 true)") {
                    256
                } else {
                    0
                };
                // Remove only the export wrapper, including its wipe reserve.
                let native =
                    total - (chain - root).max(usize::try_from(frames["probe"]).unwrap() + reserve);
                eprintln!("{name} ELF frame={frame} verified chain={native}");
                assert!(native >= root && native <= limit && frame <= limit as u64);
                if name.starts_with("hkdf") {
                    let body = llvm_body(&ll, name);
                    assert!(
                        body.lines().any(|l| l.contains("@llvm.memset.")
                            && l.contains("i8 0, i64 514, i1 true)")),
                        "{name} lacks a volatile full-array wipe"
                    );
                    assert!(
                        body.contains("[514 x i8]")
                            && body
                                .lines()
                                .filter(|l| l.contains("@llvm.memset.")
                                    && l.contains("i8 0, i64 %")
                                    && l.contains("i1 true)"))
                                .count()
                                >= 2,
                        "{name}: expected volatile zeros for explicit okm failure wipe and explicit secure_zero(inout info[..]): {body}"
                    );
                }
            }
        }
    }
}
fn array(hex: &str) -> String {
    let bytes = (0..hex.len())
        .step_by(2)
        .map(|i| format!("{}u8", u8::from_str_radix(&hex[i..i + 2], 16).unwrap()))
        .collect::<Vec<_>>();
    if bytes.is_empty() {
        "[0u8;1]".into()
    } else {
        format!("[{}]", bytes.join(","))
    }
}
fn openssl_bin() -> &'static str {
    static BIN: std::sync::LazyLock<&str> = std::sync::LazyLock::new(|| {
        let bin = [
            "/opt/homebrew/opt/openssl@3/bin/openssl",
            "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        ]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or("openssl");
        let version = Command::new(bin).arg("version").output().unwrap();
        assert!(
            version.status.success() && version.stdout.starts_with(b"OpenSSL 3."),
            "{bin}: {version:?}"
        );
        bin
    });
    *BIN
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for b in bytes {
        write!(hex, "{b:02x}").unwrap();
    }
    hex
}

fn hosted(dir: &wasi::Temp, src: &str, mut check: impl FnMut(&[u8])) {
    dir.source(src);
    for mode in ["--dev", "--release"] {
        let (ok, msg) = execute(dir, &["build", "m.sx", mode, "--emit=exe", "--out", "out"]);
        assert!(ok, "{mode} {msg}");
        let result = Command::new(dir.0.join("out/m"))
            .stdin(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert!(result.status.success(), "{mode} {result:?}");
        check(&result.stdout);
    }
}

fn label_oracle(n: usize, h: usize, label: &[u8], ctx: &[u8], size: usize) -> Vec<u8> {
    let mut info = u16::try_from(size).unwrap().to_be_bytes().to_vec();
    info.push(6 + u8::try_from(label.len()).unwrap());
    info.extend(b"tls13 ");
    info.extend(label);
    info.push(u8::try_from(ctx.len()).unwrap());
    info.extend(ctx);
    let result = Command::new(openssl_bin())
        .args([
            "kdf",
            "-binary",
            "-keylen",
            &size.to_string(),
            "-kdfopt",
            &format!("digest:SHA{n}"),
            "-kdfopt",
            "mode:EXPAND_ONLY",
            "-kdfopt",
            &format!("hexkey:{}", "0b".repeat(h)),
            "-kdfopt",
            &format!("hexinfo:{}", hex_bytes(&info)),
            "HKDF",
        ])
        .output()
        .unwrap();
    assert!(result.status.success() && result.stdout.len() == size);
    result.stdout
}

#[test]
fn max_label_outputs() {
    let dir = wasi::temp();
    dir.grant(r#""Declassify""#);
    let mut src = String::from(
        "import std.crypto.hkdf {hkdf_expand_label_sha256_enclave,hkdf_expand_label_sha384_enclave};",
    );
    let mut expected = Vec::new();
    for (n, h) in [(256, 32), (384, 48)] {
        let size = 255 * h;
        expected.extend(label_oracle(n, h, b"a", b"", size));
        writeln!(
            src,
            r#"
export "C" fn expand{n}(let d:cap Declassify,inout out:MutSlice[u8])->bool{{
    var o:[u8;{size}]@enclave=[170u8;{size}];
    let key:[u8;{h}]@enclave=[11u8;{h}];
    let label:[u8;1]@enclave=[97u8;1];
    if !hkdf_expand_label_sha{n}_enclave(key[..],label[..],label[..0],inout o[..],d){{return false;}}
    for i in 0..{size}{{out[i]=declassify(o[i],d);}}
    true
}}"#
        )
        .unwrap();
    }
    let driver = r#"
#include "m.h"
#include <assert.h>
#include <stdio.h>
int main(void){
    uint8_t out[12240];
    assert(expand256(out,8160));
    assert(fwrite(out,1,8160,stdout)==8160);
    assert(expand384(out,12240));
    assert(fwrite(out,1,12240,stdout)==12240);
}
"#;
    run_driver(&dir, &src, driver, &expected);
}

#[test]
fn labels() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let mut src = String::from(
        r"
import std.crypto.hkdf {hkdf_expand_label_sha256,hkdf_expand_label_sha384,hkdf_expand_label_sha256_enclave,hkdf_expand_label_sha384_enclave,hkdf_expand_work_ok};
import std.crypto.hash {ct_eq_enclave,ct_is_zero_enclave};
fn main(sink root:RootCap)->i32{
    let d=cap_declassify(root);
    if !check256(d){return 1i32;}
    if !check384(d){return 2i32;}
    0i32
}",
    );
    for (n, h) in [(256, 32), (384, 48)] {
        let cap = h * 255;
        let over = cap + 1;
        let short = h - 1;
        let f = format!("hkdf_expand_label_sha{n}");
        writeln!(
            src,
            r"
fn check{n}(let d:cap Declassify)->bool{{
    let key:[u8;{h}]@enclave=[11u8;{h}];
    let l:[u8;250]@enclave=[97u8;250];
    let c:[u8;256]@enclave=[99u8;256];
    var o:[u8;{over}]@enclave=[170u8;{over}];
    if !{f}_enclave(key[..],l[..1],c[..0],inout o[..0],d){{return false;}}
    if {f}_enclave(key[..],l[..0],c[..0],inout o[..0],d){{return false;}}
    if {f}_enclave(key[..{short}],l[..1],c[..0],inout o[..0],d){{return false;}}"
        )
        .unwrap();
        for (k, l, c, size) in [
            (h, 0, 1, 67),
            (h, 250, 1, 67),
            (h, 1, 256, 67),
            (short, 1, 0, 67),
            (h, 1, 0, over),
        ] {
            writeln!(src,r"
    for i in 0..{size}{{o[i]=170u8;}}
    if {f}_enclave(key[..{k}],l[..{l}],c[..{c}],inout o[..{size}],d) || !ct_is_zero_enclave(o[..{size}],d){{return false;}}").unwrap();
        }
        // Find the first long PRK that exceeds the compression budget at 255 blocks.
        let (block, pad) = if n == 256 { (64, 72) } else { (128, 144) };
        let base = block + 514 + 1 + pad;
        let blocks =
            (67_108_864 / block - 255 * 2 - base / block - 254 * ((base + h) / block)) / 255 + 1;
        let long = blocks * block - pad;
        let last = long - 1;
        writeln!(src,r"
    let huge:[u8;{long}]@enclave=[9u8;{long}];
    if !declassify(hkdf_expand_work_ok({h}usize,{last}usize,514usize,{cap}usize),d){{return false;}}
    for i in 0..{cap}{{o[i]=170u8;}}
    if {f}_enclave(huge[..],l[..249],c[..255],inout o[..{cap}],d) || !ct_is_zero_enclave(o[..{cap}],d){{return false;}}").unwrap();
        for (i, (label, ctx)) in [
            (b"derived".to_vec(), vec![]),
            (b"c hs traffic".to_vec(), vec![42; h]),
            (vec![97; 249], vec![99; 255]),
        ]
        .into_iter()
        .enumerate()
        {
            let expected = label_oracle(n, h, &label, &ctx, 73);
            writeln!(src,r"
    let hl{i}={};
    let hc{i}={};
    let el{i}:[u8;{}]@enclave={};
    let ec{i}:[u8;{}]@enclave={};
    let expected{i}:[u8;73]@enclave={};
    if !{f}_enclave(key[..],el{i}[..],ec{i}[..{}],inout o[..73],d) || !ct_eq_enclave(o[..73],expected{i}[..],d){{return false;}}
    if !{f}(key[..],hl{i}[..],hc{i}[..{}],inout o[..73],d) || !ct_eq_enclave(o[..73],expected{i}[..],d){{return false;}}",
            array(&hex_bytes(&label)),array(&hex_bytes(&ctx)),label.len(),array(&hex_bytes(&label)),ctx.len().max(1),array(&hex_bytes(&ctx)),array(&hex_bytes(&expected)),ctx.len(),ctx.len()).unwrap();
        }
        src.push_str("true}\n");
    }
    hosted(&dir, &src, |_| {});
}

const BAD_OPEN: &str = r"fn bad_open(let k:Slice[u8]@enclave,let a:Slice[u8],let b:Slice[u8],copy size:usize,let d:cap Declassify)->bool{
    var o:[u8;25]@enclave=[170u8;25];
    var len=99usize;
    !tee_open_enclave_blob_v1(k,a,b,inout o[..size],inout len,d) && len==0usize && ct_is_zero_enclave(o[..size],d)
}
";
const BLOB_TESTS: &str = r"
import core.tee {encode_sealed_blob_header_v1,parse_sealed_blob_header_v1};
import std.tee {tee_seal_enclave_blob_v1,tee_open_enclave_blob_v1};
import std.crypto.hash {ct_eq,ct_eq_enclave,ct_is_zero_enclave};

fn bad_header(copy alg:u16,let s:Slice[u8],let n:Slice[u8],let t:Slice[u8],copy size:usize)->bool{
    var o=[170u8;57];
    let zeros=[0u8;57];
    !encode_sealed_blob_header_v1(alg,s,n,t,inout o[..size]) && ct_eq(o[..size],zeros[..size])
}
fn headers()->bool{
    let a=[7u8;17];
    let z=[0u8;16];
    if !bad_header(1u16,a[..16],a[..12],a[..16],55usize){return false;}
    for i in 56..58{
        if !bad_header(2u16,a[..16],a[..12],a[..16],i){return false;}
        if !bad_header(1u16,z[..],a[..12],a[..16],i){return false;}
        if !bad_header(1u16,a[..15],a[..12],a[..16],i){return false;}
        if !bad_header(1u16,a[..17],a[..12],a[..16],i){return false;}
        if !bad_header(1u16,a[..16],a[..11],a[..16],i){return false;}
        if !bad_header(1u16,a[..16],a[..13],a[..16],i){return false;}
        if !bad_header(1u16,a[..16],a[..12],a[..15],i){return false;}
        if !bad_header(1u16,a[..16],a[..12],a[..17],i){return false;}
    }
    var out=[170u8;57];
    if !encode_sealed_blob_header_v1(1u16,a[..16],a[..12],z[..],inout out[..]) || out[56]!=170u8{return false;}
    match parse_sealed_blob_header_v1(out[..]){
        Option::None=>false,
        Option::Some(h)=>h.version==1u16 && h.alg==1u16 && h.flags==0u32 && h.ciphertext_offset==56usize && h.ciphertext_len==1usize && ct_eq(h.salt[..],a[..16]) && ct_eq(h.nonce[..],a[..12]) && ct_eq(h.tag[..],z[..])
    }
}
fn bad_seal(let k:Slice[u8]@enclave,let s:Slice[u8],let n:Slice[u8],let a:Slice[u8],copy size:usize,let d:cap Declassify)->bool{
    let p:[u8;17]@enclave=[5u8;17];
    var o=[170u8;80];
    let z=[0u8;80];
    var len=99usize;
    !tee_seal_enclave_blob_v1(k,s,n,a,p[..],inout o[..size],inout len,d) && len==0usize && ct_eq(o[..size],z[..size])
}
fn invalid_inputs(let k:Slice[u8]@enclave,let a:Slice[u8],let b:Slice[u8],let d:cap Declassify)->bool{
    let x=[1u8;16];
    bad_seal(k,x[..],x[..12],a,80usize,d) && bad_open(k,a,b,25usize,d)
}
fn exercise(copy size:usize,let d:cap Declassify)->i32{
    let key:[u8;33]@enclave=[3u8;33];
    let zero:[u8;32]@enclave=[0u8;32];
    let s=[1u8;17];
    var n=[2u8;13];
    n[0]=size as u8;
    var a=[4u8;4097];
    let z=[0u8;80];
    let p:[u8;17]@enclave=[5u8;17];
    var b=[170u8;80];
    var len=99usize;
    if !tee_seal_enclave_blob_v1(key[..32],s[..16],n[..12],a[..4096],p[..size],inout b[..],inout len,d) || len!=56usize+size || !ct_eq(b[len..],z[..80-len]){return 2i32;}
    var o:[u8;25]@enclave=[170u8;25];
    var used=99usize;
    if !tee_open_enclave_blob_v1(key[..32],a[..4096],b[..len],inout o[..],inout used,d) || used!=size || !ct_eq_enclave(o[..size],p[..size],d) || !ct_is_zero_enclave(o[size..],d){return 3i32;}
    for i in 0..len{
        b[i]=b[i]^1u8;
        if !bad_open(key[..32],a[..4096],b[..len],25usize,d){return 4i32;}
        if i<12usize{
            match parse_sealed_blob_header_v1(b[..len]){Option::Some(h)=>return 5i32,Option::None=>{}}
        }
        b[i]=b[i]^1u8;
    }
    a[4095]=a[4095]^1u8;
    if !bad_open(key[..32],a[..4096],b[..len],25usize,d){return 6i32;}
    a[4095]=a[4095]^1u8;
    let wrong:[u8;32]@enclave=[8u8;32];
    if !bad_open(wrong[..],a[..4096],b[..len],25usize,d){return 19i32;}
    if size==0usize{
        if !tee_open_enclave_blob_v1(key[..32],a[..4096],b[..len],inout o[..0],inout used,d) || used!=0usize{return 20i32;}
        b[40]=b[40]^1u8;
        if !bad_open(key[..32],a[..4096],b[..len],0usize,d){return 21i32;}
        return 0i32;
    }
    if !invalid_inputs(zero[..],a[..4096],b[..len],d) || !invalid_inputs(key[..31],a[..4096],b[..len],d) || !invalid_inputs(key[..],a[..4096],b[..len],d){return 7i32;}
    if !invalid_inputs(key[..32],a[..0],b[..len],d) || !invalid_inputs(key[..32],a[..],b[..len],d){return 8i32;}
    if !bad_open(key[..32],a[..4096],b[..55],25usize,d) || !bad_open(key[..32],a[..4096],b[..len],16usize,d){return 9i32;}
    if !bad_seal(key[..32],z[..16],n[..12],a[..1],80usize,d){return 10i32;}
    for i in 0..18{
        if i!=16usize && !bad_seal(key[..32],s[..i],n[..12],a[..1],80usize,d){return 11i32;}
    }
    for i in 0..14{
        if i!=12usize && !bad_seal(key[..32],s[..16],n[..i],a[..1],80usize,d){return 12i32;}
    }
    if !bad_seal(key[..32],s[..16],n[..12],a[..1],55usize,d) || !bad_seal(key[..32],s[..16],n[..12],a[..1],72usize,d){return 13i32;}
    secure_zero(inout b[12..28]);
    if !bad_open(key[..32],a[..4096],b[..len],25usize,d){return 14i32;}
    match parse_sealed_blob_header_v1(b[..len]){Option::Some(h)=>15i32,Option::None=>0i32}
}
fn main(sink root:RootCap)->i32{
    let d=cap_declassify(root);
    let r=cap_rng(root);
    if !headers(){return 1i32;}
    let empty=exercise(0usize,d);
    if empty!=0i32{return empty;}
    let full=exercise(17usize,d);
    if full!=0i32{return full;}
    let k:[u8;32]@enclave=[7u8;32];
    let a=[6u8;5];
    let data:[u8;32]@enclave=[11u8;32];
    var b=[170u8;88];
    var len=99usize;
    var attempted=false;
    if random_seal(r,k[..],a[..],inout b[..],inout len,inout attempted,d)!=0i32 || !attempted || len!=88usize{return 17i32;}
    var o:[u8;32]@enclave=[170u8;32];
    if !tee_open_enclave_blob_v1(k[..],a[..],b[..],inout o[..],inout len,d) || len!=32usize || !ct_eq_enclave(o[..],data[..],d){return 18i32;}
    0i32
}";

#[test]
fn framing_failures_and_rng() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\",\"Rng\"");
    hosted(
        &dir,
        &format!("{BLOB_TESTS}{BAD_OPEN}{RANDOM_SEAL}"),
        |_| {},
    );
}

const RANDOM_SEAL: &str = r"
fn random_seal(let r:cap Rng,let k:Slice[u8]@enclave,let a:Slice[u8],inout b:MutSlice[u8],inout len:usize,inout attempted:bool,let d:cap Declassify)->i32{
    var random=[0u8;28];
    match rng_fill(r,inout random[..]){
        Err(e)=>{
            len=0usize;
            secure_zero(inout b);
            return e;
        },
        Ok(_)=>{}
    }
    let data:[u8;32]@enclave=[11u8;32];
    attempted=true;
    if tee_seal_enclave_blob_v1(k,random[..16],random[16..],a,data[..],inout b,inout len,d){0i32}else{-1i32}
}
";

fn run_driver(dir: &wasi::Temp, src: &str, driver: &str, expected: &[u8]) {
    dir.source(src);
    std::fs::write(dir.0.join("driver.c"), driver).unwrap();
    for mode in ["--dev", "--release"] {
        let (ok, msg) = execute(
            dir,
            &["build", "m.sx", mode, "--emit=obj,header", "--out", "out"],
        );
        assert!(ok, "{mode} {msg}");
        let status = Command::new("cc")
            .current_dir(&dir.0)
            .args(["-Iout", "driver.c", "out/m.o", "-o", "driver"])
            .status()
            .unwrap();
        assert!(status.success(), "{mode}");
        let output = Command::new(dir.0.join("driver")).output().unwrap();
        assert!(output.status.success(), "{mode} {output:?}");
        assert_eq!(output.stdout, expected, "{mode}");
    }
}

#[test]
fn rng_failure() {
    let dir = wasi::temp();
    dir.grant(r#""Declassify","Rng""#);
    let src = r#"import std.tee {tee_seal_enclave_blob_v1};
import std.crypto.hash {ct_eq};
export "C" fn probe(let r:cap Rng,let d:cap Declassify)->i32{
    let k:[u8;32]@enclave=[7u8;32];
    let a=[6u8;5];
    var b=[170u8;88];
    let z=[0u8;88];
    var len=99usize;
    var attempted=false;
    let err=random_seal(r,k[..],a[..],inout b[..],inout len,inout attempted,d);
    if attempted || len!=0usize || !ct_eq(b[..],z[..]){return -2i32;}
    err
}"#;
    let hooks = r#"
#include "m.h"
#include <assert.h>
#include <errno.h>
#include <sys/random.h>
static int calls;
#ifdef __APPLE__
#define getentropy(buf,len) fail_entropy(len)
#else
#define getrandom(buf,len,flags) fail_entropy(len)
#endif
static int fail_entropy(size_t len){
    assert(len==28);
    calls++;
    errno=EACCES;
    return -1;
}
"#;
    let driver = [
        hooks,
        silex_codegen_mlir::RNG_RUNTIME,
        "int main(void){assert(probe()==EACCES && calls==1);}",
    ]
    .join("\n");
    run_driver(&dir, &format!("{src}{RANDOM_SEAL}"), &driver, &[]);
}

#[test]
fn blob_size_limit() {
    let dir = wasi::temp();
    dir.grant(r#""Declassify""#);
    let src = r#"import core.tee {parse_sealed_blob_header_v1};
import std.tee {tee_seal_enclave_blob_v1};
export "C" fn parse_boundary(let blob:Slice[u8],copy expected:usize)->bool{
    match parse_sealed_blob_header_v1(blob){
        Option::Some(h)=>expected==67108864usize && h.ciphertext_len==expected,
        Option::None=>expected==0usize
    }
}
export "C" fn reject_large(let d:cap Declassify,let p:Slice[u8]@enclave,inout b:MutSlice[u8])->bool{
    let k:[u8;32]@enclave=[3u8;32];
    let s=[1u8;16];
    let n=[2u8;12];
    let a=[4u8;1];
    var len=99usize;
    !tee_seal_enclave_blob_v1(k[..],s[..],n[..],a[..],p,inout b,inout len,d) && len==0usize
}
export "C" fn seal_max(let d:cap Declassify,let p:Slice[u8]@enclave,inout b:MutSlice[u8])->bool{
    let k:[u8;32]@enclave=[3u8;32];
    let s=[1u8;16];
    let n=[2u8;12];
    let a=[4u8;1];
    var blen=0usize;
    if !tee_seal_enclave_blob_v1(k[..],s[..],n[..],a[..],p,inout b,inout blen,d) || blen!=67108920usize{
        return false;
    }
    match parse_sealed_blob_header_v1(b[..blen]){
        Option::Some(h)=>h.ciphertext_len==67108864usize,
        Option::None=>false
    }
}"#;
    let driver = r#"
#include "m.h"
#include <assert.h>
#include <stdlib.h>
#include <string.h>
int main(void){
    const size_t max=67108864, room=56+max+1;
    uint8_t *b=calloc(room,1), *p=calloc(max+1,1);
    assert(b && p);
    memcpy(b,"SXSB",4);
    b[4]=b[6]=b[12]=b[28]=1;
    assert(parse_boundary(b,room-1,max));
    assert(parse_boundary(b,room,0));
    memset(b,0xaa,room);
    assert(reject_large(p,max+1,b,room));
    for(size_t i=0;i<room;i++) assert(b[i]==0);
#ifdef CHECK_MAX_SEAL
    p[0]=0x5a;
    p[max-1]=0xa5;
    assert(seal_max(p,max,b,room-1));
#endif
    free(p);
    free(b);
}
"#;
    run_driver(&dir, src, driver, &[]);
    // Also verify exact 64 MiB seal acceptance on --release (proves <= 64 MiB succeeds).
    let (ok, msg) = execute(
        &dir,
        &[
            "build",
            "m.sx",
            "--release",
            "--emit=obj,header",
            "--out",
            "out_rel",
        ],
    );
    assert!(ok, "--release {msg}");
    let status = Command::new("cc")
        .current_dir(&dir.0)
        .args([
            "-DCHECK_MAX_SEAL",
            "-Iout_rel",
            "driver.c",
            "out_rel/m.o",
            "-o",
            "driver_max",
        ])
        .status()
        .unwrap();
    assert!(status.success());
    let output = Command::new(dir.0.join("driver_max")).output().unwrap();
    assert!(output.status.success(), "{output:?}");
}

// OpenSSL is linked only into this test fixture. With no argument it produces
// an M149 response and six authenticated SXSB blobs. With an argument it opens
// the bytes written by the Silex executable.
const ORACLE: &str = r#"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#if OPENSSL_VERSION_MAJOR != 3
#error OpenSSL 3 required
#endif
static void gcm(int seal, unsigned char *key, unsigned char *iv, unsigned char *aad,
                int count, unsigned char *data, int len, unsigned char *tag) {
    int n;
    EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
    assert(c && EVP_CipherInit_ex(c,EVP_aes_256_gcm(),NULL,key,iv,seal));
    assert(EVP_CipherUpdate(c,NULL,&n,aad,count));
    assert(EVP_CipherUpdate(c,data,&n,data,len) && n==len);
    if(!seal) assert(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_SET_TAG,16,tag));
    assert(EVP_CipherFinal_ex(c,data+len,&n) && n==0);
    if(seal) assert(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,tag));
    EVP_CIPHER_CTX_free(c);
}
static void blob(int seal, unsigned char *key, int key_len, size_t binding_len){
    unsigned char b[79]={'S','X','S','B',1,0,1}, pt[23], binding[4097];
    unsigned char dek[32], info[100]="silex.tee.sealed.v1", *aad=info+20;
    memset(binding,9,sizeof binding);
    memset(pt,37,sizeof pt);
    if(seal) {
        for(int i=12;i<40;i++) b[i]=i;
        memcpy(b+56,pt,23);
    } else assert(fread(b,1,79,stdin)==79);
    memcpy(aad,b,40);
    for(int i=0;i<8;i++) aad[40+i]=(uint64_t)binding_len>>(8*i);
    assert(SHA256(binding,binding_len,aad+48));
    EVP_PKEY_CTX *k=EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,NULL);
    size_t len=32;
    assert(k && EVP_PKEY_derive_init(k)>0);
    assert(EVP_PKEY_CTX_set_hkdf_md(k,EVP_sha256())>0);
    assert(EVP_PKEY_CTX_set1_hkdf_salt(k,b+12,16)>0);
    assert(EVP_PKEY_CTX_set1_hkdf_key(k,key,key_len)>0);
    assert(EVP_PKEY_CTX_add1_hkdf_info(k,info,100)>0);
    assert(EVP_PKEY_derive(k,dek,&len)>0 && len==32);
    EVP_PKEY_CTX_free(k);
    gcm(seal,dek,b+28,aad,80,b+56,23,b+40);
    if(seal) assert(fwrite(b,1,79,stdout)==79);
    else assert(memcmp(pt,b+56,23)==0);
}

int main(int argc,char **argv) {
    unsigned char page[160]={0}, vmpck[32], key[32], iv[12]={2};
    unsigned char hdr[13]={1,1,96,0,4,1,64,0,0,0,0,0,2};
    memset(key,60,32);
    if(argc==1) {
        memset(vmpck,7,32);
        page[32]=2;
        memcpy(page+48,hdr,sizeof hdr);
        memcpy(page+128,key,32);
        gcm(1,vmpck,iv,page+48,48,page+96,64,page);
        assert(fwrite(page,1,160,stdout)==160);
        blob(1,key,32,257);
        unsigned char zero[32]={0}, longer[33];
        memset(longer,60,33);
        blob(1,zero,32,257);
        blob(1,key,31,257);
        blob(1,longer,33,257);
        blob(1,key,32,0);
        blob(1,key,32,4097);
    } else blob(0,key,32,257);
}
"#;

#[test]
fn openssl_and_snp_channel() {
    use std::{io::Write as _, process::Stdio};
    let dir = wasi::temp();
    let oracle = dir.0.join("oracle");
    std::fs::write(dir.0.join("oracle.c"), ORACLE).unwrap();
    let mut cc = Command::new("cc");
    if let Some(prefix) = std::path::Path::new(openssl_bin())
        .parent()
        .and_then(std::path::Path::parent)
    {
        cc.arg("-I")
            .arg(prefix.join("include"))
            .arg("-L")
            .arg(prefix.join("lib"));
    }
    assert!(
        cc.current_dir(&dir.0)
            .env("TMPDIR", &dir.0)
            .args(["oracle.c", "-lcrypto", "-o", "oracle"])
            .status()
            .unwrap()
            .success()
    );
    let data = Command::new(&oracle).output().unwrap();
    assert!(data.status.success() && data.stdout.len() == 160 + 6 * 79);
    let (page, blobs) = data.stdout.split_at(160);
    let (expected, forbidden) = blobs.split_at(79);
    let mut guards = String::from(
        "let zero:[u8;32]@enclave=[0u8;32];let keys:[u8;33]@enclave=[60u8;33];let bindings=[9u8;4097];",
    );
    for (i, (key, size)) in [
        ("zero[..]", 257),
        ("keys[..31]", 257),
        ("keys[..]", 257),
        ("keys[..32]", 0),
        ("keys[..32]", 4097),
    ]
    .into_iter()
    .enumerate()
    {
        let blob = array(&hex_bytes(&forbidden[i * 79..(i + 1) * 79]));
        writeln!(guards,"let bad{i}={blob};if !bad_open({key},bindings[..{size}],bad{i}[..],25usize,d){{return {}i32;}}",10+i).unwrap();
    }
    dir.grant("\"Declassify\",\"Stdio\",\"Sandbox\"");
    let src=r"
import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_drop,
snp_channel_seal_key_request,snp_channel_open_key_response,SNP_KEY_ROOT_VMRK,
tee_seal_enclave_blob_v1,tee_open_enclave_blob_v1};
import std.crypto.hash {ct_eq_enclave,ct_is_zero_enclave};
BAD_OPEN
fn pipeline(inout ch:SnpGuestChannel@enclave,inout output:Stdout,let d:cap Declassify)->i32{
    GUARDS
    var vmpck:[u8;32]@enclave=[7u8;32];
    var page=[0u8;4096];
    var key:[u8;32]@enclave=[0u8;32];
    if !snp_channel_init(inout ch,inout vmpck[..],2u8,1u32,d){return 1i32;}
    if !snp_channel_seal_key_request(inout ch,SNP_KEY_ROOT_VMRK,9u64,0u32,0u32,0u64,inout page[..],d){return 2i32;}
    let reply=RESPONSE;
    secure_zero(inout page[..]);
    for i in 0..160{page[i]=reply[i];}
    if !snp_channel_open_key_response(inout ch,page[..],inout key[..],d){return 3i32;}
    let expected=EXPECTED;
    let a=[9u8;257];
    let p:[u8;23]@enclave=[37u8;23];
    var b=[170u8;79];
    var n=0usize;
    if !tee_seal_enclave_blob_v1(key[..],expected[12..28],expected[28..40],a[..],p[..],inout b[..],inout n,d) || n!=79usize{return 4i32;}
    var o:[u8;23]@enclave=[170u8;23];
    if !tee_open_enclave_blob_v1(key[..],a[..],b[..],inout o[..],inout n,d) || n!=23usize || !ct_eq_enclave(o[..],p[..],d){return 5i32;}
    secure_zero(inout o[..]);
    if !tee_open_enclave_blob_v1(key[..],a[..],expected[..],inout o[..],inout n,d) || n!=23usize || !ct_eq_enclave(o[..],p[..],d){return 6i32;}
    secure_zero(inout key[..]);
    match stdout_write(inout output,b[..]){Ok(count)=>{if count!=79usize{return 7i32;}},Err(e)=>return e}
    0i32
}
fn main(sink root:RootCap)->i32{
    let d=cap_declassify(root);
    let c=cap_stdio(root);
    let pair=stdio_take(sink c);
    let handles=match sink pair{Ok(x)=>sink x,Err(e)=>return e};
    let StdioPair{stdin,stdout}=sink handles;
    var output:Stdout=sink stdout;
    var ch:SnpGuestChannel@enclave=snp_channel();
    let status=pipeline(inout ch,inout output,d);
    snp_channel_drop(sink ch);
    let _=stdin_close(sink stdin);
    let _=stdout_close(sink output);
    status
}".replace("BAD_OPEN",BAD_OPEN).replace("GUARDS",&guards).replace("RESPONSE",&array(&hex_bytes(page))).replace("EXPECTED",&array(&hex_bytes(expected)));
    hosted(&dir, &src, |blob| {
        assert_eq!(blob, expected);
        let mut child = Command::new(&oracle)
            .arg("open")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(blob).unwrap();
        assert!(child.wait().unwrap().success());
    });
}
