#![forbid(unsafe_code)]
mod common {
    #[allow(dead_code)]
    pub mod wasi;
}
use common::wasi;
use std::collections::{BTreeMap, BTreeSet};
use std::{fmt::Write, process::Command};

const MODES: [&str; 2] = ["--dev", "--release"];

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
fn invoke(dir: &wasi::Temp, args: &[&str], success: bool) -> String {
    let (status, msg) = execute(dir, args);
    assert_eq!(status, success, "{args:?} {msg}");
    msg
}

fn compile(dir: &wasi::Temp, args: &[&str], error: Option<&str>) -> String {
    let msg = invoke(dir, args, error.is_none());
    if let Some(code) = error {
        assert!(msg.contains(&format!(r#""code":"{code}""#)), "{msg}");
    }
    msg
}
fn run(src: &str) {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    run_in(&dir, "m.sx", src);
}
fn run_in(dir: &wasi::Temp, entry: &str, src: &str) {
    dir.source(src);
    for mode in MODES {
        compile(
            dir,
            &["build", entry, mode, "--emit=exe", "--out", "out"],
            None,
        );
        let status = Command::new(dir.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

#[test]
fn capability_free_hashes() {
    let dir = wasi::temp();
    for n in [256, 384, 512] {
        dir.source(&format!("import std.crypto.hash {{sha{n}_enclave}}; fn f(let a:Slice[u8]@enclave)->[u8;{}]@enclave{{sha{n}_enclave(a)}}",n/8));
        compile(&dir, &["check", "m.sx"], None);
    }
}

#[test]
fn fips_examples() {
    let mut s = String::from(
        "import std.crypto.hash {ct_eq_enclave,sha256_enclave,sha384_enclave,sha512_enclave};fn main(sink root:RootCap)->i32{let d=cap_declassify(root);let a:[u8;3]@enclave=[97u8,98u8,99u8];",
    );
    for (n, hex) in [
        (
            256,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            384,
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
        ),
        (
            512,
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
    ] {
        writeln!(s,"let h{n}=sha{n}_enclave(a[..]);let e{n}={};if !ct_eq_enclave(h{n}[..],e{n}[..],d){{return 1i32;}}",array(hex)).unwrap();
    }
    let short = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    let long=b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    for (n, msg, hex) in [
        (
            256,
            short.as_slice(),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
        (
            384,
            long.as_slice(),
            "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
        ),
        (
            512,
            long.as_slice(),
            "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
        ),
    ] {
        writeln!(s,"let msg{n}:[u8;{}]@enclave={};let got{n}=sha{n}_enclave(msg{n}[..]);let expected{n}={};if !ct_eq_enclave(got{n}[..],expected{n}[..],d){{return 2i32;}}",msg.len(),array(&hex_bytes(msg)),array(hex)).unwrap();
    }
    run(&(s + "0i32}"));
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

// Adapt the M148 architecture and control-flow checks to AES-128.
const ALGS: [&str; 1] = ["aes128_gcm"];
#[test]
fn audit() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let mut s = String::new();
    for a in ALGS {
        writeln!(
            s,
            "import std.crypto.aead {{{a}_seal_enclave,{a}_open_enclave}};"
        )
        .unwrap();
    }
    s.push_str("fn main(sink root:RootCap)->i32{let d=cap_declassify(root);var k:[u8;16]@enclave=[0u8;16];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];");
    for a in ALGS {
        writeln!(s,"if !{a}_seal_enclave(k[..],n[..],n[..],p[..],inout c[..],inout t[..],d)||!{a}_open_enclave(k[..],n[..],n[..],c[..],t[..],inout p[..],d){{return 1i32;}}").unwrap();
    }
    s.push_str("secure_zero(inout p[..]);secure_zero(inout k[..]);0i32}");
    dir.source(&s);
    let inspect = compile(
        &dir,
        &["inspect", "m.sx", "--json", "--max-stack-bytes=8192"],
        None,
    );
    assert!(
        !inspect.contains(":null,\"max_call_chain_bytes\":")
            && !inspect.contains("\"max_call_chain_bytes\":null")
    );
    eprintln!("host IR estimate main {}", function_stack(&inspect, "main"));
    for a in ALGS {
        for op in ["open", "seal"] {
            let name = format!("{a}_{op}_enclave");
            eprintln!(
                "host IR estimate {name} {}",
                function_stack(&inspect, &name)
            );
        }
    }
    for mode in MODES {
        let report = compile(
            &dir,
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--max-stack-bytes=8192",
                "--out",
                "out",
            ],
            None,
        );
        assert!(report.contains(r#""host_stack":[{"entry":"main""#));
        assert_eq!(stack(&report), function_stack(&inspect, "main"));
        assert!(
            Command::new(dir.0.join("out/m"))
                .status()
                .unwrap()
                .success()
        );
    }
    compile(
        &dir,
        &["build", "m.sx", "--dev", "--emit=obj,ir", "--out", "dev"],
        None,
    );
    compile(
        &dir,
        &[
            "build",
            "m.sx",
            "--release",
            "-g",
            "--emit=obj,llvm-ir",
            "--out",
            "release",
        ],
        None,
    );
    let ir = std::fs::read_to_string(dir.0.join("dev/m.sx.ir")).unwrap();
    let llvm = std::fs::read_to_string(dir.0.join("release/m.ll")).unwrap();

    let (host, dev) = disassemble(&dir, "dev/m.o");
    audit_tag_edge(&llvm);
    audit_code(&ir, &llvm, &dev, &inspect, host);
    if host == Arch::Arm64 {
        // Bare metal is release-only. Exercise x86 Cranelift on hosted ELF too.
        compile(
            &dir,
            &[
                "build",
                "m.sx",
                "--dev",
                "--target",
                "x86_64-unknown-linux-gnu",
                "--emit=obj",
                "--out",
                "linux",
            ],
            None,
        );
        let (arch, dump) = disassemble(&dir, "linux/m.o");
        assert_eq!(arch, Arch::X86_64);
        audit_code(&ir, &llvm, &dump, &inspect, arch);
    }

    // Link the original entry point as well. Bare objects can reference
    // compiler-generated memory helpers supplied by the PVH runtime.
    let boot = compile(
        &dir,
        &[
            "build",
            "m.sx",
            "--release",
            "--freestanding",
            "--target",
            "x86_64-unknown-none-elf",
            "--emit=exe",
            "--boot-format=pvh",
            "--max-stack-bytes=8192",
            "--out",
            "boot",
        ],
        None,
    );
    assert!(boot.contains(r#""error_count":0"#));
    assert!(dir.0.join("boot/m").metadata().unwrap().len() > 0);

    // Object emission drops an internal main. Export the same workload so
    // the stack verifier sees real frames and the optimizer retains the calls.
    dir.source(&s.replace(
        "fn main(sink root:RootCap)->i32{let d=cap_declassify(root);",
        r#"export "C" fn probe(let d:cap Declassify)->i32{"#,
    ));
    for out in ["host", "bare"] {
        let mut args = vec![
            "build",
            "m.sx",
            "--release",
            "-g",
            "--emit=obj,llvm-ir",
            "--max-stack-bytes=8192",
            "--out",
            out,
        ];
        if out == "bare" {
            args.extend(["--freestanding", "--target", "x86_64-unknown-none-elf"]);
            let report = compile(
                &dir,
                &[
                    "inspect",
                    "m.sx",
                    "--json",
                    "--target",
                    "x86_64-unknown-none-elf",
                ],
                None,
            );
            assert!(
                !report.contains("\"frame_bytes\":null")
                    && !report.contains("\"max_call_chain_bytes\":null")
            );
            eprintln!("bare IR estimate {}", function_stack(&report, "probe"));
        }
        let report = compile(&dir, &args, None);
        assert!(report.contains(r#""error_count":0"#));
        audit_release(&dir, out, if out == "bare" { Arch::X86_64 } else { host });
    }
}

#[test]
fn space_and_authority() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    for a in ALGS {
        for (op, params, args) in [
            (
                "open",
                "let c:Slice[u8]@host,let t:Slice[u8]@host,inout p:MutSlice[u8]@enclave",
                "c,t,inout p",
            ),
            (
                "seal",
                "let p:Slice[u8]@enclave,inout c:MutSlice[u8]@host,inout t:MutSlice[u8]@host",
                "p,inout c,inout t",
            ),
        ] {
            let f = format!("{a}_{op}_enclave");
            let check = |signature: &str, cap: bool, code: Option<&str>| {
                let (decl, arg) = if cap {
                    (",let d:cap Declassify", ",d")
                } else {
                    ("", "")
                };
                dir.source(&format!("import std.crypto.aead {{{f}}}; fn test(let k:Slice[u8]@enclave,let n:Slice[u8],{signature}{decl})->bool{{{f}(k,n,n,{args}{arg})}}"));
                compile(&dir, &["check", "m.sx"], code);
            };
            check(params, true, None);
            check(params, false, Some("E0502_MISSING_CAP"));
            if op == "open" {
                check(
                    &params.replace("@enclave", "@host"),
                    true,
                    Some("E0401_SPACE_MISMATCH"),
                );
            }
            for output in ["c", "t"] {
                let ty = if op == "seal" { "MutSlice" } else { "Slice" };
                let param = format!("{output}:{ty}[u8]");
                check(
                    &params.replace(&format!("{param}@host"), &format!("{param}@enclave")),
                    true,
                    Some(if op == "open" {
                        "E0412_SPACE_LEAK"
                    } else {
                        "E0401_SPACE_MISMATCH"
                    }),
                );
            }
        }
    }
}

#[test]
fn dma_rejections() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    let mut missing = Vec::new();
    for alg in ALGS {
        let code = "E0414_DMA_DIRECT_ACCESS";
        for (op, args, params) in [
            (
                "open",
                "c,t,inout p",
                "let c:Slice[u8],let t:Slice[u8],inout p:MutSlice[u8]@dma_shared",
            ),
            (
                "seal",
                "p,inout c,inout t",
                "let p:Slice[u8]@dma_shared,inout c:MutSlice[u8],inout t:MutSlice[u8]",
            ),
        ] {
            let f = format!("{alg}_{op}_enclave");
            let source = format!(
                "import std.crypto.aead {{{f}}}; fn test(let k:Slice[u8]@enclave,let n:Slice[u8],{params},let d:cap Declassify)->bool{{{f}(k,n,n,{args},d)}}"
            );
            dir.source(&source.replace("@dma_shared", "@enclave"));
            compile(&dir, &["check", "m.sx"], None);
            dir.source(&source);
            let msg = invoke(&dir, &["check", "m.sx"], false);
            if !msg.contains(&format!(r#""code":"{code}""#)) {
                missing.push(format!("{f} expected {code}, got {msg}"));
            }
        }
    }
    assert!(missing.is_empty(), "{}", missing.join("\n"));
}

// The fixture uses OpenSSL 3 EVP only in the Python process.
const EVP: &str = r"
import ctypes as c
from ctypes.util import find_library
import sys
lib = c.CDLL('/opt/homebrew/opt/openssl@3/lib/libcrypto.3.dylib' if sys.platform == 'darwin' else find_library('crypto'))
assert lib.OPENSSL_version_major() == 3
lib.EVP_CIPHER_CTX_new.restype = c.c_void_p
for alg in ('aes_128_gcm',):
    cipher = getattr(lib,'EVP_'+alg)
    cipher.restype = c.c_void_p
    for n in (0,1,15,16,17,32,55,56,63,64,65,111,112,127,128,129,513,1024):
        for aad in (b'',bytes(range(19))):
            key, nonce = bytes(range(16)), bytes(range(12))
            pt = bytes((17*i+3)%256 for i in range(n))
            ctx = c.c_void_p(lib.EVP_CIPHER_CTX_new())
            assert ctx.value
            buf, tag = c.create_string_buffer(n+16), c.create_string_buffer(16)
            size = c.c_int()
            assert lib.EVP_EncryptInit_ex(ctx,c.c_void_p(cipher()),None,key,nonce)==1
            assert lib.EVP_EncryptUpdate(ctx,None,c.byref(size),aad,len(aad))==1
            assert lib.EVP_EncryptUpdate(ctx,buf,c.byref(size),pt,n)==1 and size.value==n
            assert lib.EVP_EncryptFinal_ex(ctx,c.byref(buf,n),c.byref(size))==1 and size.value==0
            assert lib.EVP_CIPHER_CTX_ctrl(ctx,0x10,16,tag)==1
            lib.EVP_CIPHER_CTX_free(ctx)
            print(':'.join(x.hex() for x in (key,nonce,aad,pt,buf.raw[:n],tag.raw)))
";

#[test]
fn vectors() {
    let out = Command::new("python3")
        .args(["-I", "-c", EVP])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let output = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<_> = output.lines().collect();

    assert_eq!(rows.len(), 36);
    let a = "aes128_gcm";
    let mut cases = rows;
    // NIST AES-128-GCM test cases 1–4.
    cases.extend([
        "00000000000000000000000000000000:000000000000000000000000::::58e2fccefa7e3061367f1d57a4e7455a",
        "00000000000000000000000000000000:000000000000000000000000::00000000000000000000000000000000:0388dace60b6a392f328c2b971b2fe78:ab6e47d42cec13bdf53a67b21257bddf",
        "feffe9928665731c6d6a8f9467308308:cafebabefacedbaddecaf888::d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255:42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985:4d5c2af327cd64a62cf35abd2ba6fab4",
        "feffe9928665731c6d6a8f9467308308:cafebabefacedbaddecaf888:feedfacedeadbeeffeedfacedeadbeefabaddad2:d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39:42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091:5bc94fbc3221a5db94fae95ae7121a47",
    ]);
    let mut s = format!(
        r"
 import std.crypto.aead {{{a}_open_enclave,{a}_seal_enclave}};
 import std.crypto.hash {{ct_eq,ct_eq_enclave}};
 fn verify(let k:Slice[u8]@enclave,let n:Slice[u8],let a:Slice[u8],let p:Slice[u8]@host,let c:Slice[u8],let t:Slice[u8],let d:cap Declassify)->bool{{
 let count=p.len;var dst=[90u8;1024];var tag=[90u8;16];var secret:[u8;1024]@enclave=[165u8;1024];
 if !{a}_seal_enclave(k,n,a,p,inout dst[..count],inout tag[..],d)||!ct_eq(dst[..count],c)||!ct_eq(tag[..],t){{return false;}}
 if !{a}_open_enclave(k,n,a,c,t,inout secret[..count],d)||!ct_eq_enclave(secret[..count],p,d){{return false;}}
 secure_zero(inout dst[..]);secure_zero(inout tag[..]);
 let ok={a}_seal_enclave(k,n,a,secret[..count],inout dst[..count],inout tag[..],d);
 secure_zero(inout secret[..]);
 ok && ct_eq(dst[..count],c) && ct_eq(tag[..],t)
 }}
 "
    );
    let mut main = String::from("fn main(sink root:RootCap)->i32{let d=cap_declassify(root);");
    for (i, row) in cases.into_iter().enumerate() {
        let fields: [&str; 6] = row.split(':').collect::<Vec<_>>().try_into().unwrap();
        let len = fields[3].len() / 2;
        let alen = fields[2].len() / 2;
        let [key, nonce, aad, plain, cipher, tag] = fields.map(array);
        writeln!(s,"fn v{i}(let d:cap Declassify)->bool{{var k:[u8;16]@enclave={key};let n={nonce};let a={aad};let p={plain};let c={cipher};let t={tag};let ok=verify(k[..],n[..],a[..{alen}],p[..{len}],c[..{len}],t[..],d);secure_zero(inout k[..]);ok}}").unwrap();
        writeln!(main, "if !v{i}(d){{return {}i32;}}", i + 1).unwrap();
    }
    run(&format!("{s}{main}0i32}}"));
}
#[test]
fn failures_wipe_entire_outputs() {
    for a in ALGS {
        run(&format!(
            r"
 import std.crypto.aead {{{a}_open_enclave,{a}_seal_enclave}};
 import std.crypto.hash {{ct_is_zero_enclave}};
 fn main(sink root:RootCap)->i32{{
 let d=cap_declassify(root);
 for j in 0..13{{
 var k:[u8;17]@enclave=[42u8;17];var iv=[2u8;13];var aad=[3u8;19];
 var p:[u8;66]@enclave=[165u8;66];var c=[165u8;65];var t=[165u8;17];
 var kl=16usize;var nl=12usize;var tl=16usize;var pl=65usize;
 if j<5usize{{
 if !{a}_seal_enclave(k[..16],iv[..12],aad[..],p[..65],inout c[..],inout t[..16],d){{return 1i32;}}
 if j==0usize{{t[15]=t[15]^1u8;}}
 if j==1usize{{c[64]=c[64]^1u8;}}
 if j==2usize{{aad[18]=aad[18]^1u8;}}
 if j==3usize{{iv[11]=iv[11]^1u8;}}
 if j==4usize{{k[15]=k[15]^1u8;}}
 }}else{{
 if j==5usize{{kl=15usize;}}
 if j==6usize{{kl=17usize;}}
 if j==7usize{{nl=11usize;}}
 if j==8usize{{nl=13usize;}}
 if j==9usize{{tl=15usize;}}
 if j==10usize{{tl=17usize;}}
 if j==11usize{{pl=64usize;}}
 if j==12usize{{pl=66usize;}}
 if {a}_seal_enclave(k[..kl],iv[..nl],aad[..],p[..pl],inout c[..],inout t[..tl],d){{return 2i32;}}
 for i in 0..65{{if c[i]!=0u8{{return 3i32;}}}}
 for i in 0..tl{{if t[i]!=0u8{{return 4i32;}}}}
 }}
 for i in 0..66{{p[i]=165u8;}}
 if {a}_open_enclave(k[..kl],iv[..nl],aad[..],c[..],t[..tl],inout p[..pl],d){{return 5i32;}}
 if !ct_is_zero_enclave(p[..pl],d){{return 6i32;}}
 secure_zero(inout k[..]);secure_zero(inout p[..]);
 }}
 0i32}}"
        ));
    }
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
    assert!((1..=8192).contains(&n));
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
fn audit_code(ir: &str, ll: &str, dump: &str, inspect: &str, arch: Arch) {
    // Debug linkage names identify the numbered functions. Cranelift reserves
    // the first three local IDs for the constant-time runtime.
    let names: Vec<_> = ll
        .lines()
        .filter(|l| {
            l.contains("!DISubprogram(")
                && l.contains("linkageName: \"sx.")
                && !l.contains("sx.dma")
        })
        .map(|l| l.split('"').nth(1).unwrap())
        .collect();
    for name in [
        "aes128_gcm_open_enclave",
        "aes128_gcm_seal_enclave",
        "gcrypt_to_enclave",
        "gcrypt_from_enclave",
        "ct_eq_enclave",
        "gtag",
        "aes",
        "gmul",
    ] {
        assert!(names.contains(&name), "missing {name}");
    }
    assert_eq!(names.len(), ir.matches("InternalFast fn ").count());
    for (id, &name) in names.iter().enumerate() {
        assert!(ll.contains(&format!(
            "!DISubprogram(name: \"{name}\", linkageName: \"sx.{id}\""
        )));
        function_stack(inspect, name);
        let typed = symbol(ir, &format!("InternalFast fn sx.{id}("), "InternalFast fn ");
        let def = ll
            .lines()
            .find(|l| l.starts_with("define ") && l.contains(&format!("@sx.{id}(")))
            .unwrap();
        let body = symbol(ll, def, "\n}");
        let asm = asm_body(dump, &format!(".Lfn{:x}", id + 3));
        assert!(arch.has_return(asm) && body.contains("  ret "), "{name}");
        if name == "main" {
            continue;
        }
        audit_bounds(name, typed, &names);
        audit_flow(name, typed, body, asm, arch);
        let locals = typed
            .lines()
            .filter(|l| l.contains("alloca ") && l.ends_with("@enclave"))
            .count();
        audit_paths(name, body, None, &names, locals);
        audit_paths(name, asm, Some(arch), &names, locals);
    }
    let eq = symbol(ll, "define internal i8 @__silex_ct_eq_bytes(", "\n}");
    assert_eq!(eq.matches("br i1").count(), 2);
    for op in [
        "br i1 %same,",
        "br i1 %done,",
        "xor i8 %l, %r",
        "or i64 %acc, %wide",
    ] {
        assert!(eq.contains(op));
    }

    let cmp = asm_body(dump, "__silex_ct_eq_bytes");
    let expected = match arch {
        Arch::Arm64 => ["b.ne", "b.lo", "eor", "orr"],
        Arch::X86_64 => ["jne", "jb", "xorl", "orq"],
    };
    assert!(arch.has_return(cmp));
    assert_eq!(arch.branches(cmp), 2);
    for op in expected {
        assert!(cmp.contains(&format!("\t{op}\t")), "{op}");
    }
}

fn audit_flow(name: &str, ir: &str, ll: &str, asm: &str, arch: Arch) {
    audit_guards(ir);
    let dynamic = ir.matches("SecureZero {").count();
    let fixed = ir.matches("VolatileZeroize {").count();
    // Dynamic wipes have a constant-size and a byte-at-a-time path. The
    // final i1 argument on llvm.memset is the volatile flag.
    assert_eq!(
        ll.lines()
            .filter(|l| l.contains("@llvm.memset.")
                && l.contains(", i8 0,")
                && l.contains("i1 true)"))
            .count(),
        2 * dynamic + fixed,
        "{name}"
    );
    assert_eq!(
        asm.matches(match arch {
            Arch::Arm64 => "\tstlrb\t",
            Arch::X86_64 => "\tmfence",
        })
        .count(),
        dynamic + fixed,
        "{name}"
    );
    let guards = ir.matches("Some(Branch(").count() + ir.matches("TrapIf {").count();
    assert_eq!(ll.matches("br i1 ").count(), guards + 3 * dynamic, "{name}");
    // Each descending wipe loop has an empty guard and a termination test.
    // schedule also checks the two public divisors.
    assert_eq!(
        arch.branches(asm),
        guards
            + 2 * (fixed + dynamic)
            + if arch == Arch::Arm64 && name == "schedule" {
                2
            } else {
                0
            },
        "{name}"
    );
    let seal = name.ends_with("_seal_enclave");
    let open = name.ends_with("_open_enclave");
    let from = name.ends_with("_from_enclave");
    let stream = from || name.ends_with("_to_enclave");
    let releases = if seal {
        3
    } else if open {
        2
    } else {
        usize::from(from || name == "ct_eq_enclave")
    };
    assert_eq!(ir.matches("DeclassifyBarrier").count(), releases, "{name}");
    assert_eq!(
        ll.matches("call i8 asm sideeffect \"\", \"=r,0,~{memory}\"")
            .count(),
        releases,
        "{name}"
    );
    if open || seal || stream {
        audit_outputs(name, ir, ll, asm, arch);
    }
}

// Check the byte-producing instruction and its consumer, including the
// no-op barrier that disappears during Cranelift instruction selection.
fn audit_outputs(name: &str, ir: &str, ll: &str, asm: &str, arch: Arch) {
    let open = name.ends_with("_open_enclave");
    let seal = name.ends_with("_seal_enclave");
    let stream = !open && !seal;
    let local = if stream {
        usize::from(name.starts_with('c'))
    } else if name.starts_with("aes") {
        2
    } else {
        1
    };
    let stores: Vec<_> = ir
        .lines()
        .filter(|l| l.contains("Store(") && l.contains(":i8@"))
        .collect();
    assert_eq!(stores.len(), local + 1, "{name}");
    for store in &stores[..local] {
        let v = symbol(store, "Store(", ",");
        assert!(ir.contains(&format!("{v} =  Const(0)")), "{store}");
    }
    let store = stores[local];
    let dest = if name.ends_with("_to_enclave") {
        "@enclave"
    } else {
        "@host"
    };
    assert!(store.contains(&format!(":i64{dest}, 0)")));
    let value = symbol(store, "Store(", ":");
    assert_eq!(ll.matches("store i8 ").count(), local + 1);
    assert!(ll.contains(&format!("store i8 {value},")));
    let def = |v: &str| {
        ll.lines()
            .find(|l| l.trim_start().starts_with(&format!("{v} = ")))
            .unwrap()
    };
    let producer = if seal || name.ends_with("_from_enclave") {
        let barrier = def(value);
        assert!(barrier.contains("call i8 asm sideeffect"));
        def(symbol(barrier, "(i8 ", ")"))
    } else {
        def(value)
    };
    let output = if stream {
        "xor i8 "
    } else if seal {
        "load i8,"
    } else {
        "call fastcc zeroext i8 "
    };
    assert!(producer.contains(output), "{name} {producer}");
    if stream {
        for operand in producer
            .split_once("xor i8 ")
            .unwrap()
            .1
            .split(", ")
            .take(2)
        {
            assert!(def(operand).contains("load i8,"));
        }
    }
    let ops: Vec<_> = asm
        .lines()
        .filter_map(|l| l.split_once('\t').map(|(_, x)| x))
        .collect();
    if arch == Arch::X86_64 {
        audit_x86_outputs(&ops, local, stream, seal);
        return;
    }
    let bytes: Vec<_> = ops.iter().filter(|x| x.starts_with("strb\t")).collect();
    assert_eq!(bytes.len(), local + 1);
    let reg = |op: &str| {
        op.split_whitespace()
            .nth(1)
            .unwrap()
            .trim_end_matches(',')
            .to_owned()
    };
    for st in &bytes[..local] {
        assert!(asm.contains(&format!("mov\t{}, #0x0", reg(st))));
    }
    let last = ops.iter().rposition(|x| x.starts_with("strb\t")).unwrap();
    let loads: Vec<_> = ops.iter().filter(|x| x.starts_with("ldrb\t")).collect();
    if stream {
        assert_eq!(loads.len(), 2);
        assert_eq!(
            ops[last - 1],
            format!(
                "eor\t{}, {}, {}",
                reg(ops[last]),
                reg(loads[0]),
                reg(loads[1])
            )
        );
    } else if seal {
        assert_eq!(loads, [&ops[last - 1]]);
        assert_eq!(reg(ops[last]), reg(ops[last - 1]));
    } else {
        // Only the Boolean result is spilled and reloaded.
        assert_eq!(reg(ops[last]), "w0");
        assert_eq!(loads.len(), 1);
        assert_eq!(
            loads[0].split_once('[').unwrap().1,
            ops[last].split_once('[').unwrap().1
        );
    }
}

// Check every conditional on a protected value. Silex inserts bounds checks
// on the already matched slice lengths and shift-width checks on constants.
fn audit_guards(ir: &str) {
    let lines: Vec<_> = ir.lines().map(str::trim).collect();
    for (i, line) in lines.iter().enumerate() {
        if line.contains("TrapIf {") {
            assert!(symbol(line, "cond: ", ",").ends_with("@host"), "{line}");
        }
        if !line.starts_with("Some(Branch(")
            || !line.split_once(',').unwrap().0.contains("@enclave")
        {
            continue;
        }
        let cmp = lines[i - 1];
        let lhs = symbol(line, "Branch(", ",");
        assert!(cmp.starts_with(lhs));
        if cmp.contains("Compare(\"uge\"") {
            let (_, args) = cmp.split_once("uge\", ").unwrap();
            let (index, bound) = args.trim_end_matches(')').split_once(", ").unwrap();
            assert!(index.ends_with("@host"));
            let def = lines
                .iter()
                .find(|l| l.starts_with(&format!("{bound} =")))
                .unwrap();
            assert!(
                def.contains("Const(")
                    || (def.ends_with(", 8)")
                        && lines[i - 2]
                            .contains(&format!("BoundsCheck {{ index: {index}, len: {bound},"))),
                "{def}"
            );
        } else {
            // Widening a byte masked with 255 after truncation is lossless.
            assert!(
                cmp.contains("Compare(\"ne\"")
                    && lines[i - 2].contains("Cast(\"zext\"")
                    && lines[i - 3].contains("Cast(\"trunc\"")
                    && lines[i - 4].contains("Binary(\"and\"")
                    && lines[i - 5].contains("Const(255)")
            );
        }
    }
}

// Follow both edges of each branch. Collapse the zero-length guard and
// the wipe loop into a single event. Count each site once per path so
// that loops reach a fixed point. Track authentication and decryption
// separately to distinguish the two exits that return the tag verdict.
fn audit_paths(name: &str, code: &str, arch: Option<Arch>, names: &[&str], locals: usize) {
    use std::collections::{HashMap, HashSet};
    let mut labels = HashMap::new();
    let mut ops = Vec::new();
    for line in code.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(arch) = arch {
            let (addr, inst) = line.split_once(':').unwrap();
            if arch.relocation(inst.trim()) {
                *ops.last_mut().unwrap() = inst.trim();
            } else {
                labels.insert(addr, ops.len());
                ops.push(inst.split_once('\t').unwrap().1);
            }
        } else if let Some(label) = line.strip_suffix(':') {
            labels.insert(label, ops.len());
        } else {
            ops.push(line);
        }
    }
    let mut wipes = HashMap::new();
    for (i, op) in ops.iter().enumerate() {
        let site = if arch == Some(Arch::Arm64) && op.starts_with("stlrb\t") {
            let guard = ops[..i]
                .iter()
                .rposition(|l| !l.starts_with("mov\t"))
                .unwrap();
            assert!(
                ops[guard].starts_with("cbnz") || ops[guard].starts_with("b.eq"),
                "{name} {}",
                ops[guard]
            );
            let reg = op.split_whitespace().nth(1).unwrap();
            assert!(
                ops[..i]
                    .iter()
                    .any(|l| l.starts_with(&format!("mov\t{reg} #0x0"))),
                "{op}"
            );
            guard
        } else if arch == Some(Arch::X86_64) && op.starts_with("mfence") {
            let store = ops[i - 1].strip_prefix("movb\t").unwrap();
            let reg = x86_reg(store.split_once(',').unwrap().0);
            assert!(
                ops[..i - 1]
                    .iter()
                    .any(|l| l == &format!("xorl\t{reg}, {reg}")),
                "{name} {store}"
            );
            let guard = ops[..i - 1]
                .iter()
                .rposition(|op| Arch::X86_64.conditional(mnemonic(op)))
                .unwrap();
            assert!(
                matches!(mnemonic(ops[guard]), "je" | "jne") && i - guard <= 6,
                "{name} {}",
                ops[guard]
            );
            guard
        } else if op.starts_with("br i1") && op.contains("empty,")
            || op.contains("@llvm.memset.") && op.contains("ptr align 1") && op.contains("i1 true)")
        {
            i
        } else {
            continue;
        };
        wipes.insert(site, 1u64 << wipes.len());
    }
    let stream = name.contains("crypt_");
    let mut todo = vec![(0usize, 0u64, false, false, false)];
    let mut seen = HashSet::new();
    let mut exits = HashSet::new();
    while let Some((i, mut mask, mut compared, mut crypt, mut dirty)) = todo.pop() {
        if !seen.insert((i, mask, compared, crypt, dirty)) {
            continue;
        }
        let op = ops[i];
        if let Some(bit) = wipes.get(&i) {
            mask |= bit;
            dirty = false;
        }
        if op.starts_with("ret") {
            assert!(!dirty, "{name} unwiped block");
            exits.insert((mask.count_ones() as usize, compared, crypt));
            continue;
        }
        if op.starts_with("brk")
            || op.starts_with("udf")
            || op.starts_with("ud2")
            || op == "unreachable"
            || op.starts_with("unreachable,")
        {
            continue;
        }
        let callee = if let Some((_, id)) = op
            .split_once(".Lfn")
            .filter(|_| arch.is_some_and(|a| a.relocation(op)))
        {
            Some(usize::from_str_radix(id.split(['-', '+']).next().unwrap(), 16).unwrap() - 3)
        } else if let Some((_, id)) = op.split_once("@sx.").filter(|_| op.contains("call ")) {
            Some(id.split_once('(').unwrap().0.parse().unwrap())
        } else {
            None
        };
        if let Some(id) = callee {
            let f = names[id];
            if stream && f == "aes" {
                assert!(!dirty, "{name} reused an unwiped block");
                dirty = true;
                crypt = true;
            }
            compared |= f == "ct_eq_enclave";
            if f.ends_with("_to_enclave") {
                assert!(compared, "{name}");
                crypt = true;
            }
            if f.ends_with("_from_enclave") {
                crypt = true;
            }
        }
        let mut push = |j| todo.push((j, mask, compared, crypt, dirty));
        let mnemonic = op.split_whitespace().next().unwrap();
        if arch.is_none() && mnemonic == "br" {
            for target in op.split("label %").skip(1) {
                push(labels[target.split(',').next().unwrap()]);
                if wipes.contains_key(&i) {
                    break;
                }
            }
        } else if arch.is_some_and(|a| a.conditional(mnemonic) || a.jump(mnemonic)) {
            let addr = op.split_whitespace().nth(1).unwrap();
            let addr = if addr.ends_with(',') {
                op.split_whitespace()
                    .skip(2)
                    .find(|s| !s.ends_with(','))
                    .unwrap()
            } else {
                addr
            };
            let addr = addr.trim_start_matches("0x");
            push(labels[addr]);
            if arch.unwrap().conditional(mnemonic) && !wipes.contains_key(&i) {
                push(i + 1);
            }
        } else {
            push(i + 1);
        }
    }
    assert!(!exits.is_empty(), "{name}");
    let temps = 1 + usize::from(name.starts_with("aes128"));
    if name.ends_with("_open_enclave") {
        assert_eq!(
            exits,
            HashSet::from([
                (locals + 1, false, false),
                (locals + temps + 1, true, false),
                (locals + temps, true, true)
            ]),
            "{name}"
        );
    } else if name.ends_with("_seal_enclave") {
        assert_eq!(
            exits,
            HashSet::from([(locals + 2, false, false), (locals + temps, false, true)]),
            "{name}"
        );
    } else if stream {
        assert_eq!(
            exits,
            HashSet::from([(locals, false, false), (locals + 1, false, true)]),
            "{name}"
        );
    } else {
        assert!(
            exits.iter().all(|(n, _, _)| *n >= locals),
            "{name} {locals} {exits:?}"
        );
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arch {
    Arm64,
    X86_64,
}

fn mnemonic(op: &str) -> &str {
    op.split_whitespace().next().unwrap()
}

impl Arch {
    fn conditional(self, op: &str) -> bool {
        match self {
            Self::Arm64 => op.starts_with("b.") || matches!(op, "cbz" | "cbnz" | "tbz" | "tbnz"),
            Self::X86_64 => op.starts_with('j') && !self.jump(op) || op.starts_with("loop"),
        }
    }
    fn jump(self, op: &str) -> bool {
        match self {
            Self::Arm64 => op == "b",
            Self::X86_64 => matches!(op, "jmp" | "jmpq"),
        }
    }
    fn relocation(self, op: &str) -> bool {
        match self {
            Self::Arm64 => op.starts_with("ARM64_RELOC_") || op.starts_with("R_AARCH64_"),
            Self::X86_64 => op.starts_with("R_X86_64_") || op.starts_with("X86_64_RELOC_"),
        }
    }
    fn branches(self, asm: &str) -> usize {
        instructions(asm)
            .filter(|op| self.conditional(mnemonic(op)))
            .count()
    }
    fn has_return(self, asm: &str) -> bool {
        instructions(asm).any(|op| match self {
            Self::Arm64 => mnemonic(op) == "ret",
            Self::X86_64 => matches!(mnemonic(op), "ret" | "retq"),
        })
    }
}

fn instructions(asm: &str) -> impl Iterator<Item = &str> {
    asm.lines()
        .filter_map(|l| l.split_once(':').map(|(_, op)| op.trim()))
}
fn asm_body<'a>(dump: &'a str, name: &str) -> &'a str {
    dump.split_once(&format!("<{name}>:"))
        .or_else(|| dump.split_once(&format!("<_{name}>:")))
        .unwrap_or_else(|| panic!("missing {name}"))
        .1
        .split("\n\n")
        .next()
        .unwrap()
}

fn disassemble(dir: &wasi::Temp, path: &str) -> (Arch, String) {
    let bytes = std::fs::read(dir.0.join(path)).unwrap();
    let arch = if bytes.starts_with(b"\x7fELF") {
        match bytes[18] {
            62 => Arch::X86_64,
            183 => Arch::Arm64,
            _ => panic!("unknown ELF architecture"),
        }
    } else {
        assert!(bytes.starts_with(b"\xcf\xfa\xed\xfe"));
        match bytes[4] {
            12 => Arch::Arm64,
            7 => Arch::X86_64,
            _ => panic!("unknown Mach-O architecture"),
        }
    };
    for tool in ["llvm-objdump", "objdump"] {
        let mut cmd = Command::new(tool);
        cmd.current_dir(&dir.0).args(["-dr", "--no-show-raw-insn"]);
        let gnu = tool == "objdump" && cfg!(target_os = "linux");
        if gnu && arch == Arch::X86_64 {
            cmd.args(["-M", "suffix"]);
        }
        let Ok(o) = cmd.arg(path).output() else {
            continue;
        };
        let text = String::from_utf8(o.stdout).unwrap();
        if !o.status.success() || !text.contains(">:") {
            continue;
        }
        // GNU and LLVM use different whitespace, hex prefixes and operand spacing.
        let mut dump = String::new();
        for line in text.lines() {
            if let Some((addr, inst)) = line.trim().split_once(':')
                && !addr.is_empty()
                && addr.bytes().all(|c| c.is_ascii_hexdigit())
            {
                let mut fields = inst.split_whitespace();
                let op = fields.next().unwrap();
                let mut args = fields.collect::<Vec<_>>().join(" ");
                if arch == Arch::X86_64 {
                    args = args
                        .replace(",%", ", %")
                        .replace(",(", ", (")
                        .replace("$0,", "$0x0,");
                }
                writeln!(dump, "{addr}:\t{op}\t{args}").unwrap();
            } else {
                writeln!(dump, "{line}").unwrap();
            }
        }
        return (arch, dump);
    }
    panic!("need objdump for {path}")
}

// Map byte and quad registers to the 32-bit alias used by Cranelift XORs.
fn x86_reg(reg: &str) -> String {
    let r = reg.trim_start_matches('%');
    if r.starts_with('r') && r.as_bytes()[1].is_ascii_digit() {
        return format!("%{}d", r.trim_end_matches(['b', 'd']));
    }
    let base = match r {
        "al" => "ax",
        "bl" => "bx",
        "cl" => "cx",
        "dl" => "dx",
        "sil" => "si",
        "dil" => "di",
        "bpl" => "bp",
        "spl" => "sp",
        _ => r.trim_start_matches(['r', 'e']),
    };
    format!("%e{base}")
}

fn audit_x86_outputs(ops: &[&str], local: usize, stream: bool, seal: bool) {
    let stores: Vec<_> = ops
        .iter()
        .enumerate()
        .filter(|(i, op)| op.starts_with("movb\t") && !ops[i + 1].starts_with("mfence"))
        .collect();
    assert_eq!(stores.len(), local + 1, "{stores:?}");
    for (_, op) in &stores[..local] {
        assert!(op.starts_with("movb\t$0x0,"));
    }
    let (last, store) = stores[local];
    let (src, dst) = store.split_once('\t').unwrap().1.split_once(", ").unwrap();
    let loads: Vec<_> = ops
        .iter()
        .copied()
        .filter(|op| op.starts_with("movzb") && op.contains('('))
        .collect();
    let loaded_reg = |op: &str| x86_reg(op.rsplit_once(", ").unwrap().1);
    if stream {
        assert_eq!(loads.len(), 2);
        assert_eq!(
            ops[last - 1],
            format!("xorl\t{}, {}", loaded_reg(loads[1]), loaded_reg(loads[0]))
        );
        assert_eq!(x86_reg(src), loaded_reg(loads[0]));
    } else if seal {
        assert_eq!(loads, [ops[last - 1]]);
        assert_eq!(x86_reg(src), loaded_reg(loads[0]));
    } else {
        assert_eq!(src, "%al");
        assert_eq!(loads.len(), 1);
        assert_eq!(
            loads[0]
                .split_once('\t')
                .unwrap()
                .1
                .rsplit_once(", ")
                .unwrap()
                .0,
            dst
        );
    }
}

fn audit_bounds(name: &str, ir: &str, names: &[&str]) {
    if !name.ends_with("_open_enclave") && !name.ends_with("_seal_enclave") {
        return;
    }
    let bounds = "aead_gcm_bounds_ok";
    let call = |line: &str| {
        line.split_once("Call(")
            .map(|(_, args)| names[args.split_once(',').unwrap().0.parse::<usize>().unwrap()])
    };
    let blocks: Vec<_> = ir.split("\nbb").skip(1).collect();
    let checks: Vec<_> = ir
        .lines()
        .filter_map(call)
        .filter(|&f| f == bounds || f == "aead_block_len_ok")
        .collect();
    assert_eq!(checks.len(), 3, "{name}");
    assert_eq!(checks.iter().filter(|&&f| f == bounds).count(), 1, "{name}");

    // Block numbers are not execution order. Track the Boolean forwarded
    // on short-circuit edges, so a failed length check cannot reach crypto.
    let mut todo = vec![(0usize, None, 0, 0)];
    let mut seen = std::collections::HashSet::new();
    let mut reached = false;
    while let Some((id, known, mut limits, mut lengths)) = todo.pop() {
        if !seen.insert((id, known, limits, lengths)) {
            continue;
        }
        let block = blocks[id];
        assert!(block.starts_with(&format!("{id}(")));
        let param = symbol(block, "[", "]");
        for f in block.lines().filter_map(call) {
            match f {
                f if f == bounds => limits += 1,
                "aead_block_len_ok" => lengths += 1,
                "schedule" | "gtag" | "gcrypt_to_enclave" | "gcrypt_from_enclave" => {
                    assert_eq!((limits, lengths), (1, 2), "{name} before {f}");
                    reached = true;
                }
                _ => (),
            }
            assert!(limits <= 1 && lengths <= 2, "{name}");
        }
        let end = block.lines().last().unwrap().trim();
        if end.starts_with("Some(Jump(") {
            todo.push((
                symbol(end, "Jump((", ",").parse().unwrap(),
                None,
                limits,
                lengths,
            ));
        } else if end.starts_with("Some(Branch(") {
            let cond = symbol(end, "Branch(", ",");
            for (edge, arg) in end.split(", (").skip(1).enumerate() {
                let taken = edge == 0;
                if cond == param && known.is_some_and(|v| v != taken) {
                    continue;
                }
                let target = arg.split_once(',').unwrap().0.parse().unwrap();
                todo.push((
                    target,
                    (symbol(arg, "[", "]") == cond).then_some(taken),
                    limits,
                    lengths,
                ));
            }
        }
    }
    assert!(reached, "{name}");
}

// The compiler checks every defined function's .stack_sizes record and
// the full call chain. Decode the ELF64 records to report actual frame sizes
// separately from the conservative budget (which also includes IR estimates).
/// The frames that `clang` wrote to `.stack_sizes` of an x86-64 ELF object.
/// This decoder does not use the one in the compiler.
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

fn report_frames(dir: &wasi::Temp) -> usize {
    let frames = stack_sizes(&std::fs::read(dir.0.join("bare/m.o")).unwrap());
    assert!(frames.len() >= 2 && frames.values().all(|v| *v <= 8192));
    let largest = *frames.values().max().unwrap();
    assert!(largest > 0);
    eprintln!("ELF probe={} largest={largest}", frames["probe"]);
    usize::try_from(frames["probe"]).unwrap()
}

fn audit_release(dir: &wasi::Temp, out: &str, expected: Arch) {
    let (arch, dump) = disassemble(dir, &format!("{out}/m.o"));
    assert_eq!(arch, expected);
    assert!(arch.has_return(asm_body(&dump, "probe")));
    if out == "bare" {
        assert!(dump.contains("elf64-x86-64"));
        report_frames(dir);
    }
    let eq = asm_body(&dump, "__silex_ct_eq_bytes");
    assert!(arch.has_return(eq));
    assert!(!eq.contains("memcmp") && !eq.contains("bcmp"));
    let ops: Vec<_> = instructions(eq).collect();
    // Only pointer-width length/counter checks may branch in constant-time compare.
    let mut eq_branches = 0usize;
    for (i, &op) in ops.iter().enumerate() {
        let m = mnemonic(op);
        if arch.conditional(m) {
            eq_branches += 1;
            assert!(
                valid_length_branch(arch, &ops, i),
                "__silex_ct_eq_bytes unexpected branch at {op}"
            );
        }
    }
    assert!(
        (2..=4).contains(&eq_branches),
        "__silex_ct_eq_bytes unexpected branch count: {eq_branches}"
    );
    match arch {
        Arch::Arm64 => {
            assert!(eq.contains("\teor\t") && eq.contains("\torr\t"));
        }
        Arch::X86_64 => {
            assert!(eq.contains("\txorb\t(") && eq.contains("\torq\t"));
        }
    }

    // Each private stream has a single caller and can disappear through
    // inlining. Keep addressable copies at -O3 without changing any body
    // or disabling inlining in the actual caller.
    let mut ll = std::fs::read_to_string(dir.0.join(out).join("m.ll")).unwrap();
    let streams = ["gcrypt_to_enclave", "gcrypt_from_enclave"];
    let ids = streams.map(|name| {
        symbol(
            &ll,
            &format!("!DISubprogram(name: \"{name}\", linkageName: \""),
            "\"",
        )
        .to_owned()
    });
    for (name, id) in streams.iter().zip(&ids) {
        if dump.contains(&format!("<{id}>:")) || dump.contains(&format!("<_{id}>:")) {
            audit_stream(arch, name, asm_body(&dump, id));
        }
    }
    let refs = ids.each_ref().map(|id| format!("ptr @{id}")).join(", ");
    writeln!(
        ll,
        "@llvm.compiler.used = appending global [2 x ptr] [{refs}], section \"llvm.metadata\""
    )
    .unwrap();
    std::fs::write(dir.0.join(out).join("streams.ll"), ll).unwrap();
    // On macOS with Apple clang, also test `-Xclang -fno-split-cold-code` so the
    // inline trap-block layout emitted by upstream Linux clang 18 is verified live.
    let apple_clang = cfg!(target_os = "macos")
        && Command::new("clang")
            .arg("--version")
            .output()
            .ok()
            .is_some_and(|o| String::from_utf8_lossy(&o.stdout).contains("Apple clang"));
    let variants: &[(&str, &[&str])] = if apple_clang {
        &[
            ("streams.o", &[]),
            ("streams_nocold.o", &["-Xclang", "-fno-split-cold-code"]),
        ]
    } else {
        &[("streams.o", &[])]
    };
    for (obj, extra_flags) in variants {
        let mut clang = Command::new("clang");
        clang
            .current_dir(dir.0.join(out))
            .env("TMPDIR", &dir.0)
            .args(["-O3", "-ffp-contract=off", "-c", "streams.ll", "-o", obj]);
        clang.args(*extra_flags);
        if out == "bare" {
            clang.args(["-target", "x86_64-unknown-none-elf", "-ffreestanding"]);
        } else {
            clang.arg("-fPIC");
        }
        let o = clang.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        let (target, retained) = disassemble(dir, &format!("{out}/{obj}"));
        assert_eq!(target, arch);
        for (name, id) in streams.iter().zip(&ids) {
            audit_stream(arch, name, asm_body(&retained, id));
        }
    }
}

fn last_flag_setter<'a>(arch: Arch, ops: &[&'a str], branch_idx: usize) -> Option<&'a str> {
    for &op in ops[..branch_idx].iter().rev() {
        let m = mnemonic(op);
        if arch.conditional(m)
            || arch.jump(m)
            || matches!(
                m,
                "bl" | "call" | "callq" | "ret" | "retq" | "ud2" | "brk" | "udf"
            )
        {
            return None;
        }
        let sets_flags = match arch {
            Arch::Arm64 => matches!(
                m,
                "cmp" | "cmn" | "tst" | "adds" | "subs" | "ands" | "bics" | "ccmp" | "ccmn"
            ),
            Arch::X86_64 => matches!(
                m,
                "cmpb"
                    | "cmpw"
                    | "cmpl"
                    | "cmpq"
                    | "testb"
                    | "testw"
                    | "testl"
                    | "testq"
                    | "addb"
                    | "addw"
                    | "addl"
                    | "addq"
                    | "subb"
                    | "subw"
                    | "subl"
                    | "subq"
                    | "incb"
                    | "incw"
                    | "incl"
                    | "incq"
                    | "decb"
                    | "decw"
                    | "decl"
                    | "decq"
                    | "andb"
                    | "andw"
                    | "andl"
                    | "andq"
                    | "orb"
                    | "orw"
                    | "orl"
                    | "orq"
                    | "xorb"
                    | "xorw"
                    | "xorl"
                    | "xorq"
                    | "negb"
                    | "negw"
                    | "negl"
                    | "negq"
            ),
        };
        if sets_flags {
            return Some(op);
        }
        // Fail closed (M5): only skip instructions provably known not to modify
        // CPU flags (loads/stores/moves/addressing/nops/vector-zero/arm64 non-S alu).
        let flag_preserving = match arch {
            Arch::Arm64 => matches!(
                m,
                "mov"
                    | "movz"
                    | "movk"
                    | "movn"
                    | "movi"
                    | "adr"
                    | "adrp"
                    | "add"
                    | "sub"
                    | "lsl"
                    | "lsr"
                    | "asr"
                    | "uxtb"
                    | "uxth"
                    | "uxtw"
                    | "sxtb"
                    | "sxth"
                    | "sxtw"
                    | "ldr"
                    | "ldrb"
                    | "ldrh"
                    | "ldur"
                    | "ldurb"
                    | "ldp"
                    | "str"
                    | "strb"
                    | "strh"
                    | "stur"
                    | "sturb"
                    | "stp"
                    | "nop"
            ),
            Arch::X86_64 => matches!(
                m,
                "movb"
                    | "movw"
                    | "movl"
                    | "movq"
                    | "movzbl"
                    | "movzbq"
                    | "movzwl"
                    | "movzwq"
                    | "movsbl"
                    | "movsbq"
                    | "movswl"
                    | "movswq"
                    | "movslq"
                    | "movaps"
                    | "movups"
                    | "movdqa"
                    | "movdqu"
                    | "leal"
                    | "leaq"
                    | "pxor"
                    | "xorps"
                    | "xorpd"
                    | "nop"
                    | "nopw"
                    | "nopl"
            ),
        };
        if !flag_preserving {
            return None;
        }
    }
    None
}

fn valid_length_branch(arch: Arch, ops: &[&str], branch_idx: usize) -> bool {
    let op = ops[branch_idx];
    let m = mnemonic(op);
    match arch {
        Arch::Arm64 => {
            if matches!(m, "cbz" | "cbnz") {
                return op
                    .split_once('\t')
                    .is_some_and(|(_, a)| a.trim_start().starts_with('x'));
            }
            if !matches!(m, "b.hs" | "b.lo" | "b.eq" | "b.ne" | "b.hi" | "b.ls") {
                return false;
            }
            last_flag_setter(arch, ops, branch_idx).is_some_and(|setter| {
                matches!(mnemonic(setter), "cmp" | "adds" | "subs") && setter.contains("\tx")
            })
        }
        Arch::X86_64 => {
            if !matches!(m, "jb" | "jae" | "je" | "jne" | "ja" | "jbe") {
                return false;
            }
            last_flag_setter(arch, ops, branch_idx).is_some_and(|setter| {
                matches!(
                    mnemonic(setter),
                    "cmpq" | "addq" | "subq" | "incq" | "decq" | "testq"
                )
            })
        }
    }
}

fn audit_stream(arch: Arch, name: &str, asm: &str) {
    assert!(arch.has_return(asm), "{name}");
    let ops: Vec<_> = instructions(asm).collect();
    let mut outputs = 0;
    let mut loads = 0;
    let mut zero_vector = None;
    let mut zeros = std::collections::HashMap::new();
    let mut past_entry = false;
    for (i, &op) in ops.iter().enumerate() {
        let m = mnemonic(op);
        if arch.conditional(m) {
            past_entry = true;
            // Require a pointer-width length/counter flag producer (scanning past
            // harmless non-flag-setting moves). Byte/secret XOR flags are invalid.
            assert!(
                valid_length_branch(arch, &ops, i),
                "{name} unexpected conditional branch: {op}"
            );
        }
        if matches!(m, "ldrb" | "ldurb") || (m.starts_with("movzb") && op.contains('(')) {
            loads += 1;
        }
        if matches!((arch, m), (Arch::Arm64, "eor") | (Arch::X86_64, "xorb")) {
            outputs += 1;
            let reg = match arch {
                Arch::Arm64 => op.split_whitespace().nth(1).unwrap().trim_end_matches(','),
                Arch::X86_64 => {
                    assert!(op.contains('('), "{name} {op}");
                    op.split_whitespace().last().unwrap()
                }
            };
            let stored = ops[i + 1..].iter().take(4).any(|&next| {
                let nm = mnemonic(next);
                let ok_op = match arch {
                    Arch::Arm64 => matches!(nm, "strb" | "sturb"),
                    Arch::X86_64 => nm == "movb",
                };
                ok_op
                    && next
                        .split_whitespace()
                        .nth(1)
                        .is_some_and(|r| r.trim_end_matches(',') == reg)
            });
            assert!(stored, "{name} unstored masked byte after {op}");
        }
        // Match zero stores to the same stack slots at loop cleanup and
        // function exit. Initializing the ChaCha buffer alone cannot pass.
        if matches!(m, "bl" | "call" | "callq") {
            zero_vector = None;
        }
        let args = op.split_once('\t').map_or("", |(_, a)| a);
        if let Some((src, dst)) = args.split_once(", ") {
            if matches!(m, "xorps" | "pxor") && src == dst {
                zero_vector = Some(src.to_owned());
            }
            if m.starts_with("movi") && dst.trim_start_matches(['#', '0', 'x']).is_empty() {
                zero_vector = Some(src.split('.').next().unwrap().replace('v', "q"));
            }
            let width = match m {
                "str" | "stur" if src == "xzr" => 8,
                "movq" if matches!(src, "$0" | "$0x0") => 8,
                "str" | "stur" | "movaps" | "movups" | "movdqa" | "movdqu"
                    if zero_vector.as_deref() == Some(src) =>
                {
                    16
                }
                _ => continue,
            };
            if past_entry && (dst.contains("[sp") || dst.contains("(%rsp)")) {
                let end = ops[i + 1..]
                    .iter()
                    .map(|op| mnemonic(op))
                    .find(|m| {
                        arch.conditional(m)
                            || arch.jump(m)
                            || matches!(*m, "ret" | "retq" | "ud2" | "brk" | "udf")
                    })
                    .unwrap_or_else(|| panic!("{name} no terminator after wipe {op}"));
                // Inline trap blocks (upstream clang default when cold splitting is off)
                // end in ud2/brk/udf; do not count them as loop or return wipes.
                if !matches!(end, "ud2" | "brk" | "udf") {
                    *zeros.entry((dst, width)).or_insert(0u8) |=
                        if matches!(end, "ret" | "retq") { 1 } else { 2 };
                }
            }
        }
    }
    let block = if name.starts_with('c') { 64 } else { 16 };
    let wiped: usize = zeros
        .iter()
        .filter(|(_, mask)| **mask == 3)
        .map(|((_, width), _)| width)
        .sum();
    assert!(wiped >= block, "{name} {zeros:?}");
    assert!(outputs > 0, "{name}");
    assert!(loads >= outputs, "{name}");
    assert!(arch.branches(asm) > 0, "{name}");
}

const ROOTS: [&str; 9] = [
    "sha256_enclave",
    "sha384_enclave",
    "sha512_enclave",
    "hmac_sha256_enclave",
    "hmac_sha384_enclave",
    "hkdf_expand_sha256_enclave",
    "hkdf_expand_sha384_enclave",
    "aes128_gcm_open_enclave",
    "aes128_gcm_seal_enclave",
];

fn probe(name: &str) -> String {
    let (module, params, body) = if name.starts_with("sha") {
        (
            "hash",
            "let a:Slice[u8]@enclave",
            format!("var h={name}(a);secure_zero(inout h[..]);true"),
        )
    } else if name.starts_with("aes") {
        if name.contains("open") {
            (
                "aead",
                "let k:Slice[u8]@enclave,let n:Slice[u8],let a:Slice[u8],let c:Slice[u8],let t:Slice[u8],let d:cap Declassify",
                format!("var p:[u8;16]@enclave=[0u8;16];{name}(k,n,a,c,t,inout p[..],d)"),
            )
        } else {
            (
                "aead",
                "let k:Slice[u8]@enclave,let n:Slice[u8],let a:Slice[u8],let p:Slice[u8]@enclave,inout c:MutSlice[u8],inout t:MutSlice[u8],let d:cap Declassify",
                format!("{name}(k,n,a,p,inout c,inout t,d)"),
            )
        }
    } else {
        let n = if name.contains("256") { 32 } else { 48 };
        (
            "hkdf",
            "let k:Slice[u8]@enclave,let a:Slice[u8]@enclave,let d:cap Declassify",
            format!("var o:[u8;{n}]@enclave=[0u8;{n}];{name}(k,a,inout o[..],d)"),
        )
    };
    format!("import std.crypto.{module} {{{name}}};export \"C\" fn probe({params})->bool{{{body}}}")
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
    for name in ROOTS {
        dir.source(&probe(name));
        let inspect = compile(&dir, &["inspect", "m.sx", "--json"], None);
        let root = function_stack(&inspect, name);
        let chain = function_stack(&inspect, "probe");
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            let build = |limit: usize| {
                let budget = format!("--max-stack-bytes={limit}");
                let mut args = vec!["build", "m.sx", mode, &budget, "--out", "bare"];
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
            let (ok, msg) = build(8192);
            assert!(ok, "{msg}");
            let mut caller = chain - root;
            if bare {
                let frame = report_frames(&dir);
                let ll = std::fs::read_to_string(dir.0.join("bare/m.ll")).unwrap();

                // The stack verifier keeps the greater of the estimated and
                // native frames, plus the 256-byte helper reserve for wipes.
                let probe_body = symbol(&ll, "@probe(", "\n}");
                let reserve =
                    if probe_body.contains("@llvm.memset.") && probe_body.contains("i1 true)") {
                        256
                    } else {
                        0
                    };
                caller = caller.max(frame + reserve);
                if name.starts_with("sha") {
                    audit_hash_failure(&ll, name);
                    audit_zeros(&ll, &format!("{name}_finalize"), 3);
                } else if name.starts_with("hkdf_expand") {
                    let n = if name.contains("256") { 256 } else { 384 };
                    audit_mac_guard(&ll, n);
                    for (prefix, count) in [("digest", 4), ("mac", 3), ("expand", 4)] {
                        audit_zeros(&ll, &format!("{prefix}{n}"), count);
                    }
                }
                if name == "aes128_gcm_open_enclave" {
                    audit_tag_edge(&ll);
                }
            }

            let mut measured = chain;
            loop {
                let (ok, msg) = build(measured);
                if ok {
                    break;
                }
                assert!(bare && msg.contains("E0606_STACK_BUDGET_EXCEEDED"), "{msg}");
                let next = symbol(&msg, " requires ", " bytes").parse().unwrap();
                assert!(next > measured && next <= 8192);
                measured = next;
            }
            let (ok, rejection) = build(measured - 1);
            assert!(
                !ok && rejection.contains("E0606_STACK_BUDGET_EXCEEDED")
                    && rejection.contains(&format!("probe -> {name}"))
                    && rejection.contains(&format!("requires {measured} bytes")),
                "{rejection}"
            );
            assert!(measured >= caller + root);
            eprintln!(
                "{mode} bare={bare} {name} root={} with probe={measured}",
                measured - caller
            );
        }
    }
}

#[test]
fn expand_over_budget_wipes() {
    for (n, h, info) in [(256, 32, 262_935), (384, 48, 262_719)] {
        let len = h * 255;
        let last = info - 1;
        run(&format!(
            r"
import std.crypto.hkdf {{hkdf_expand_work_ok,hkdf_expand_sha{n}_enclave}};
import std.crypto.hash {{ct_is_zero_enclave}};
fn main(sink root:RootCap)->i32{{
    let d=cap_declassify(root);
    let key:[u8;{h}]@enclave=[1u8;{h}];
    let info:[u8;{info}]@enclave=[2u8;{info}];
    var out:[u8;{len}]@enclave=[165u8;{len}];
    if !declassify(hkdf_expand_work_ok({h}usize,{h}usize,{last}usize,{len}usize),d){{return 1i32;}}
    if declassify(hkdf_expand_work_ok({h}usize,{h}usize,{info}usize,{len}usize),d){{return 2i32;}}
    if hkdf_expand_sha{n}_enclave(key[..],info[..],inout out[..],d){{return 3i32;}}
    if !ct_is_zero_enclave(out[..],d){{return 4i32;}}
    0i32
}}"
        ));
    }
}

#[test]
fn hkdf_limits_and_wipes() {
    let mut s = String::from(
        r"
import std.crypto.hkdf {hkdf_sha256_input_ok,hkdf_sha384_input_ok,hkdf_expand_work_ok,hmac_sha256_enclave,hmac_sha384_enclave,hkdf_expand_sha256_enclave,hkdf_expand_sha384_enclave};
import std.crypto.hash {ct_is_zero_enclave};
fn main(sink root:RootCap)->i32{
let d=cap_declassify(root);
let max= !0usize;
if !declassify(hkdf_expand_work_ok(32usize,32usize,67_108_662usize,32usize),d) || declassify(hkdf_expand_work_ok(32usize,32usize,67_108_663usize,32usize),d){return 13i32;}
if declassify(hkdf_expand_work_ok(max,max,max,max) || hkdf_expand_work_ok(0usize,32usize,0usize,0usize),d){return 1i32;}
",
    );
    for (n, h, b, pad) in [(256, 32usize, 64, 72), (384, 48, 128, 144)] {
        let cap = 1usize << 26;
        for i in 0..3 {
            for bad in ["67108865usize", "max"] {
                let mut args = ["67108864usize"; 3];
                args[i] = bad;
                writeln!(
                    s,
                    "if declassify(hkdf_sha{n}_input_ok({}),d){{return 2i32;}}",
                    args.join(",")
                )
                .unwrap();
            }
        }
        writeln!(s,r"
if !declassify(hkdf_sha{n}_input_ok({cap}usize,{cap}usize,{cap}usize),d){{return 3i32;}}
if !declassify(hkdf_expand_work_ok({h}usize,{cap}usize,{cap}usize,0usize),d){{return 4i32;}}
if declassify(hkdf_expand_work_ok({h}usize,max,0usize,0usize) || hkdf_expand_work_ok({h}usize,{h}usize,max,0usize) || hkdf_expand_work_ok({h}usize,{h}usize,0usize,max),d){{return 5i32;}}
").unwrap();
        // Count each iteration independently, including key normalization.
        for blocks in [1, 2, 255] {
            for key in [h, b, b + 1, 2 * b + 11] {
                let cost = |info: usize| -> usize {
                    (0..blocks)
                        .map(|k| {
                            let used = if k == 0 { 0 } else { h };
                            let normalize = if key > b { (key + pad) / b } else { 0 };
                            normalize + 2 + (b + used + info + 1 + pad) / b
                        })
                        .sum()
                };
                let (mut lo, mut hi) = (0, cap);
                while hi - lo > 1 {
                    let mid = usize::midpoint(hi, lo);
                    if cost(mid) <= cap / b {
                        lo = mid;
                    } else {
                        hi = mid;
                    }
                }
                assert!(cost(lo) <= cap / b && cost(hi) > cap / b);
                let len = blocks * h;
                writeln!(s,"if !declassify(hkdf_expand_work_ok({h}usize,{key}usize,{lo}usize,{len}usize),d)||declassify(hkdf_expand_work_ok({h}usize,{key}usize,{hi}usize,{len}usize),d){{return 6i32;}}").unwrap();
            }
        }
        let large = 255 * h + 1;
        let short = h - 1;
        writeln!(s,r"
let k{n}:[u8;{h}]@enclave=[1u8;{h}];
var o{n}:[u8;{large}]@enclave=[165u8;{large}];
if hkdf_expand_sha{n}_enclave(k{n}[..],k{n}[..],inout o{n}[..],d)||!ct_is_zero_enclave(o{n}[..],d){{return 7i32;}}
for i in 0..{h}{{o{n}[i]=165u8;}}
if hkdf_expand_sha{n}_enclave(k{n}[..{short}],k{n}[..],inout o{n}[..{h}],d)||!ct_is_zero_enclave(o{n}[..{h}],d){{return 8i32;}}
for i in 0..{short}{{o{n}[i]=165u8;}}
if hmac_sha{n}_enclave(k{n}[..],k{n}[..],inout o{n}[..{short}],d)||!ct_is_zero_enclave(o{n}[..{short}],d){{return 9i32;}}
if !hmac_sha{n}_enclave(k{n}[..0],k{n}[..0],inout o{n}[..{h}],d){{return 10i32;}}
if !hkdf_expand_sha{n}_enclave(k{n}[..],k{n}[..],inout o{n}[..0],d){{return 11i32;}}
if !hkdf_expand_sha{n}_enclave(k{n}[..],k{n}[..],inout o{n}[..{}],d){{return 12i32;}}
",large-1).unwrap();
    }
    run(&(s + "0i32}"));
}

// Independent FIPS 180-4 compression for a synthetic transcript. The initial
// chaining words are the IV. The partial block ends in A5 after the last update.
fn reference_limit(n: usize) -> String {
    const K: [u64; 80] = [
        0x428a_2f98_d728_ae22,
        0x7137_4491_23ef_65cd,
        0xb5c0_fbcf_ec4d_3b2f,
        0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538,
        0x59f1_11f1_b605_d019,
        0x923f_82a4_af19_4f9b,
        0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242,
        0x1283_5b01_4570_6fbe,
        0x2431_85be_4ee4_b28c,
        0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f,
        0x80de_b1fe_3b16_96b1,
        0x9bdc_06a7_25c7_1235,
        0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2,
        0xefbe_4786_384f_25e3,
        0x0fc1_9dc6_8b8c_d5b5,
        0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275,
        0x4a74_84aa_6ea6_e483,
        0x5cb0_a9dc_bd41_fbd4,
        0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab,
        0xa831_c66d_2db4_3210,
        0xb003_27c8_98fb_213f,
        0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2,
        0xd5a7_9147_930a_a725,
        0x06ca_6351_e003_826f,
        0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc,
        0x2e1b_2138_5c26_c926,
        0x4d2c_6dfc_5ac4_2aed,
        0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de,
        0x766a_0abb_3c77_b2a8,
        0x81c2_c92e_47ed_aee6,
        0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364,
        0xa81a_664b_bc42_3001,
        0xc24b_8b70_d0f8_9791,
        0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218,
        0xd699_0624_5565_a910,
        0xf40e_3585_5771_202a,
        0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8,
        0x1e37_6c08_5141_ab53,
        0x2748_774c_df8e_eb99,
        0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63,
        0x4ed8_aa4a_e341_8acb,
        0x5b9c_ca4f_7763_e373,
        0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc,
        0x78a5_636f_4317_2f60,
        0x84c8_7814_a1f0_ab72,
        0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28,
        0xa450_6ceb_de82_bde9,
        0xbef9_a3f7_b2c6_7915,
        0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c,
        0xd186_b8c7_21c0_c207,
        0xeada_7dd6_cde0_eb1e,
        0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba,
        0x0a63_7dc5_a2c8_98a6,
        0x113f_9804_bef9_0dae,
        0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84,
        0x32ca_ab7b_40c7_2493,
        0x3c9e_be0a_15c9_bebc,
        0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6,
        0x597f_299c_fc65_7e2a,
        0x5fcb_6fab_3ad6_faec,
        0x6c44_198c_4a47_5817,
    ];
    const IV: [u64; 16] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
        0xcbbb_9d5d_c105_9ed8,
        0x629a_292a_367c_d507,
        0x9159_015a_3070_dd17,
        0x152f_ecd8_f70e_5939,
        0x6733_2667_ffc0_0b31,
        0x8eb4_4a87_6858_1511,
        0xdb0c_2e0d_64f9_8fa7,
        0x47b5_481d_befa_4fa4,
    ];
    let small = n == 256;
    let width = if small { 32 } else { 64 };
    let bytes = width / 8;
    let block = 16 * bytes;
    let mask = u64::MAX >> (64 - width);
    let size = if small {
        (1u128 << 61) - 1
    } else {
        u128::from(u64::MAX)
    };
    let mut padded = vec![0; block * 2];
    padded[block - 2] = 0xa5;
    padded[block - 1] = 0x80;
    padded[block * 2 - 16..].copy_from_slice(&(size * 8).to_be_bytes());
    let start = if n == 384 { 8 } else { 0 };
    let mut state: [u64; 8] = std::array::from_fn(|i| IV[start + i] >> (64 - width));
    let sigma = |x: u64, [word_a, word_b, word_c]: [usize; 3], shift: bool| {
        let r = |v: usize| ((x >> v) | (x << (width - v))) & mask;
        r(word_a) ^ r(word_b) ^ if shift { x >> word_c } else { r(word_c) }
    };
    let [s0, s1, b0, b1] = if small {
        [[7, 18, 3], [17, 19, 10], [2, 13, 22], [6, 11, 25]]
    } else {
        [[1, 8, 7], [19, 61, 6], [28, 34, 39], [14, 18, 41]]
    };
    for chunk in padded.chunks_exact(block) {
        let mut w = [0u64; 80];
        for (i, word) in chunk.chunks_exact(bytes).enumerate() {
            w[i] = word
                .iter()
                .fold(0, |x, &word_b| (x << 8) | u64::from(word_b));
        }
        let mut row = state;
        for i in 0..if small { 64 } else { 80 } {
            if i >= 16 {
                w[i] = w[i - 16]
                    .wrapping_add(sigma(w[i - 15], s0, true))
                    .wrapping_add(w[i - 7])
                    .wrapping_add(sigma(w[i - 2], s1, true))
                    & mask;
            }
            let [
                word_a,
                word_b,
                word_c,
                word_d,
                word_e,
                word_f,
                word_g,
                word_h,
            ] = row;
            let t1 = word_h
                .wrapping_add(sigma(word_e, b1, false))
                .wrapping_add((word_e & word_f) ^ (!word_e & word_g))
                .wrapping_add(K[i] >> (64 - width))
                .wrapping_add(w[i]);
            let t2 = sigma(word_a, b0, false)
                .wrapping_add((word_a & word_b) ^ (word_a & word_c) ^ (word_b & word_c));
            row = [
                t1.wrapping_add(t2) & mask,
                word_a,
                word_b,
                word_c,
                word_d.wrapping_add(t1) & mask,
                word_e,
                word_f,
                word_g,
            ];
        }
        for (x, y) in state.iter_mut().zip(row) {
            *x = x.wrapping_add(y) & mask;
        }
    }
    let mut hex = String::new();
    for x in &state[..n / width] {
        write!(hex, "{x:0digits$x}", digits = bytes * 2).unwrap();
    }
    hex
}

#[test]
fn exact_limit_streaming() {
    for (n, pin) in [
        (
            256,
            "b970f61c1bd08780fb8ead27795e4f598d294891c1d9db0e27cd7897ff69b93c",
        ),
        (
            384,
            "cad3c34eb1fc1983a8762bb9b903a4c1d3b5877c06ae909a002d16838d75dd022c2c27a517b0c34a016f4dc625bc8029",
        ),
        (
            512,
            "9927a31ca664b9db712fe3d5e2fec991c94832edfa659238034026a5d0a987c7e567ca9de5bdb7af4619c4b9a379b46d30e0e53cf6e2020a2ceca718810e55ee",
        ),
    ] {
        assert_eq!(reference_limit(n), pin);
        let f = format!("sha{n}_enclave");
        let size = if n == 384 { "size" } else { "size[0]" };
        let (limit, block) = if n == 256 {
            ("SHA256_ENCLAVE_MAX_BYTES", 64)
        } else {
            ("SHA512_ENCLAVE_MAX_BYTES", 128)
        };
        let module = include_str!("../std/crypto/hash.sx")
            .strip_prefix("module std.crypto.hash")
            .unwrap();
        let invalid = if n == 256 {
            r"
st.size[0]=SHA256_ENCLAVE_MAX_BYTES+1;
let invalid=sha256_enclave_clone(st);
if declassify(sha256_enclave_update(inout st,x[..0]) || !same(st,invalid),d){return 5i32;}
"
        } else {
            ""
        };
        run(&format!(
            r"
{module}
fn same(let a:Sha{n}State@enclave,let b:Sha{n}State@enclave)->bool@enclave{{
    var eq=a.{size}==b.{size};
    for i in 0..8{{eq=eq && a.h[i]==b.h[i];}}
    for i in 0..{block}{{eq=eq && a.block[i]==b.block[i];}}
    eq
}}
fn main(sink root:RootCap)->i32{{
    let d=cap_declassify(root);
    var st={f}_init();
    let x:[u8;2]@enclave=[165u8;2];
    st.{size}={limit}-1;
    let before={f}_clone(st);
    if declassify({f}_update(inout st,x[..]) || !same(st,before),d){{return 1i32;}}
    if !declassify({f}_update(inout st,x[..1]) && st.{size}=={limit},d){{return 2i32;}}
    let full={f}_clone(st);
    if declassify({f}_update(inout st,x[..1]) || !same(st,full),d){{return 3i32;}}
    let h={f}_finalize(st);
    let expected={};
    if !ct_eq_enclave(h[..],expected[..],d)||!declassify(same(st,full),d){{return 4i32;}}
    {invalid}
    {f}_wipe(inout st);
    0i32
}}",
            array(pin)
        ));
    }
}

#[test]
fn rejected_exports_dma_and_missing_caps() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    for n in [256, 384, 512] {
        let f = format!("sha{n}_enclave");
        let header = format!("import std.crypto.hash {{{f},{f}_init,{f}_update}};");
        for body in [
            format!("fn f(let a:Slice[u8]@enclave)->[u8;{}]{{{f}(a)}}", n / 8),
            format!(
                "fn f(let a:Slice[u8]@enclave)->bool{{var st={f}_init();{f}_update(inout st,a)}}"
            ),
        ] {
            dir.source(&format!("{header}{body}"));
            let err = invoke(&dir, &["check", "m.sx"], false);
            assert!(
                err.contains("E0412_SPACE_LEAK") || err.contains("E0401_SPACE_MISMATCH"),
                "{err}"
            );
        }
        dir.source(&format!(
            "{header}fn f(let a:Slice[u8]@dma_shared)->[u8;{}]@enclave{{{f}(a)}}",
            n / 8
        ));
        compile(&dir, &["check", "m.sx"], Some("E0414_DMA_DIRECT_ACCESS"));
    }
    for name in &ROOTS[3..7] {
        let src = format!(
            "import std.crypto.hkdf {{{name}}}; fn f(let a:Slice[u8]@enclave,let b:Slice[u8]@enclave,inout o:MutSlice[u8]@enclave,let d:cap Declassify)->bool{{{name}(a,b,inout o,d)}}"
        );
        dir.source(
            &src.replace(",let d:cap Declassify", "")
                .replace("o,d)", "o)"),
        );
        compile(&dir, &["check", "m.sx"], Some("E0502_MISSING_CAP"));
        dir.source(&src.replace("b:Slice[u8]@enclave", "b:Slice[u8]@dma_shared"));
        compile(&dir, &["check", "m.sx"], Some("E0414_DMA_DIRECT_ACCESS"));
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

fn varied(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| u8::try_from((17 * i + 3) % 256).unwrap())
        .collect()
}

fn hex_bytes(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for b in bytes {
        write!(hex, "{b:02x}").unwrap();
    }
    hex
}

fn openssl(args: &[&str], data: &[u8]) -> String {
    use std::{io::Write as _, process::Stdio};
    let mut cmd = Command::new(openssl_bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin.take().unwrap().write_all(data).unwrap();
    let out = cmd.wait_with_output().unwrap();
    assert!(out.status.success(), "{args:?}");
    hex_bytes(&out.stdout)
}

#[test]
fn streaming_splits_and_clone_divergence() {
    let msg = varied(513);
    let mut alternate = msg.clone();
    for b in &mut alternate[257..] {
        *b ^= 0xff;
    }
    for n in [256, 384, 512] {
        let f = format!("sha{n}_enclave");
        let digest = |data: &[u8]| array(&openssl(&["dgst", &format!("-sha{n}"), "-binary"], data));
        let expected = digest(&msg);
        let other = digest(&alternate);
        let input = array(&hex_bytes(&msg));
        let suffix = array(&hex_bytes(&alternate[257..]));
        run(&format!(
            r"
import std.crypto.hash {{ct_eq_enclave,{f}_init,{f}_update,{f}_clone,{f}_finalize}};
fn main(sink root:RootCap)->i32{{
    let d=cap_declassify(root);
    let a:[u8;513]@enclave={input};
    let expected={expected};
    let splits=[0usize,1usize,55usize,56usize,63usize,64usize,65usize,111usize,112usize,127usize,128usize,129usize];
    for i in 0..12{{
        let pos=splits[i];
        var st={f}_init();
        if !declassify({f}_update(inout st,a[..pos]),d){{return 1i32;}}
        if !declassify({f}_update(inout st,a[pos..]),d){{return 2i32;}}
        let got={f}_finalize(st);
        if !ct_eq_enclave(got[..],expected[..],d){{return 3i32;}}
    }}
    let widths=[1usize,7usize];
    for j in 0..2{{
        var chunks={f}_init();
        var start=0usize;
        while start<513usize{{
            var end=start+widths[j];
            if end>513usize{{end=513usize;}}
            if !declassify({f}_update(inout chunks,a[start..end]),d){{return 4i32;}}
            start=end;
        }}
        let actual={f}_finalize(chunks);
        if !ct_eq_enclave(actual[..],expected[..],d){{return 5i32;}}
    }}
    let suffix:[u8;256]@enclave={suffix};
    let other={other};
    var original={f}_init();
    if !declassify({f}_update(inout original,a[..257]),d){{return 6i32;}}
    var fork={f}_clone(original);
    if !declassify({f}_update(inout original,a[257..]),d){{return 7i32;}}
    if !declassify({f}_update(inout fork,suffix[..]),d){{return 8i32;}}
    let left={f}_finalize(original);
    let right={f}_finalize(fork);
    if !ct_eq_enclave(left[..],expected[..],d){{return 9i32;}}
    if !ct_eq_enclave(right[..],other[..],d){{return 10i32;}}
    0i32
}}"
        ));
    }
}

#[test]
fn openssl_differential_and_core_parity() {
    let dir = wasi::temp();
    dir.grant("\"Declassify\"");
    // Keep the two sha256_enclave imports in separate modules.
    std::fs::write(dir.0.join("minimal.sx"),"module minimal import core.hash {sha256_enclave}; pub fn minimal_hash(let a:Slice[u8]@enclave)->[u8;32]@enclave{sha256_enclave(a)}").unwrap();
    let mut s = String::from(
        r"
import minimal {minimal_hash};
import std.crypto.hash {ct_eq_enclave,sha256_enclave,sha384_enclave,sha512_enclave};
import std.crypto.hkdf {hmac_sha256_enclave,hmac_sha384_enclave,hkdf_expand_sha256_enclave,hkdf_expand_sha384_enclave};
",
    );
    let mut main = String::from("fn main(sink root:RootCap)->i32{let d=cap_declassify(root);");
    let key = hex_bytes(
        &(0..137)
            .map(|i| u8::try_from((29 * i + 7) % 256).unwrap())
            .collect::<Vec<_>>(),
    );
    for len in [0, 55, 56, 63, 64, 65, 111, 112, 127, 128, 129, 513] {
        let msg = varied(len);
        let info = hex_bytes(&msg);
        let size = len.max(1);
        writeln!(s,"fn v{len}(let d:cap Declassify)->bool{{let a:[u8;{size}]@enclave={};let k:[u8;137]@enclave={};",array(&info),array(&key)).unwrap();
        for n in [256, 384, 512] {
            let alg = format!("-sha{n}");
            let hash = array(&openssl(&["dgst", &alg, "-binary"], &msg));
            writeln!(s,"let h{n}=sha{n}_enclave(a[..{len}]);let e{n}={hash};if !ct_eq_enclave(h{n}[..],e{n}[..],d){{return false;}}").unwrap();
            if n == 256 {
                writeln!(s,"let core_digest=minimal_hash(a[..{len}]);if !ct_eq_enclave(h256[..],core_digest[..],d){{return false;}}").unwrap();
            }
            if n == 512 {
                continue;
            }
            let h = n / 8;
            if len == 0 || len == 513 {
                let lengths: &[usize] = if len == 0 { &[0] } else { &[64, 65, 128, 129] };
                writeln!(s, "var tmp{n}:[u8;{h}]@enclave=[0u8;{h}];").unwrap();
                for &size in lengths {
                    let expected = array(&openssl(
                        &[
                            "mac",
                            "-binary",
                            "-digest",
                            &format!("SHA{n}"),
                            "-macopt",
                            &format!("hexkey:{}", &key[..2 * size]),
                            "HMAC",
                        ],
                        &msg,
                    ));
                    writeln!(s,"let ref{n}_{size}={expected};if !hmac_sha{n}_enclave(k[..{size}],a[..{len}],inout tmp{n}[..],d)||!ct_eq_enclave(tmp{n}[..],ref{n}_{size}[..],d){{return false;}}").unwrap();
                }
            }
            let mac = array(&openssl(
                &[
                    "dgst",
                    &alg,
                    "-binary",
                    "-mac",
                    "HMAC",
                    "-macopt",
                    &format!("hexkey:{key}"),
                ],
                &msg,
            ));
            let okm = array(&openssl(
                &[
                    "kdf",
                    "-binary",
                    "-keylen",
                    "97",
                    "-kdfopt",
                    &format!("digest:SHA{n}"),
                    "-kdfopt",
                    "mode:EXPAND_ONLY",
                    "-kdfopt",
                    &format!("hexkey:{key}"),
                    "-kdfopt",
                    &format!("hexinfo:{info}"),
                    "HKDF",
                ],
                &[],
            ));
            writeln!(s,r"
let mac{n}={mac};let okm{n}={okm};var out{n}:[u8;97]@enclave=[0u8;97];
if !hmac_sha{n}_enclave(k[..],a[..{len}],inout out{n}[..{h}],d)||!ct_eq_enclave(out{n}[..{h}],mac{n}[..],d){{return false;}}
if !hkdf_expand_sha{n}_enclave(k[..],a[..{len}],inout out{n}[..],d)||!ct_eq_enclave(out{n}[..],okm{n}[..],d){{return false;}}
").unwrap();
        }
        s.push_str("true}\n");
        writeln!(main, "if !v{len}(d){{return 1i32;}}").unwrap();
    }
    run_in(&dir, ".", &format!("{s}{main}0i32}}"));
}

#[test]
fn rfc4231_and_5869() {
    for (n, mac, prk, okm) in [
        (
            256,
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865",
        ),
        (
            384,
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
            "704b39990779ce1dc548052c7dc39f303570dd13fb39f7acc564680bef80e8dec70ee9a7e1f3e293ef68eceb072a5ade",
            "9b5097a86038b805309076a44b3a9f38063e25b516dcbf369f394cfab43685f748b6457763e4f0204fc5",
        ),
    ] {
        let h = n / 8;
        run(&format!(
            r#"
import std.crypto.hash {{ct_eq_enclave}};
import std.crypto.hkdf {{hmac_sha{n}_enclave,hkdf_expand_sha{n}_enclave}};
fn main(sink root:RootCap)->i32{{
let d=cap_declassify(root);
let key:[u8;20]@enclave=[11u8;20];let msg:[u8;8]@enclave=b"Hi There";
let prk:[u8;{h}]@enclave={};let info:[u8;10]@enclave=[240u8,241u8,242u8,243u8,244u8,245u8,246u8,247u8,248u8,249u8];
let mac={};let okm={};var out:[u8;48]@enclave=[0u8;48];
if !hmac_sha{n}_enclave(key[..],msg[..],inout out[..{h}],d)||!ct_eq_enclave(out[..{h}],mac[..],d){{return 1i32;}}
if !hkdf_expand_sha{n}_enclave(prk[..],info[..],inout out[..42],d)||!ct_eq_enclave(out[..42],okm[..],d){{return 2i32;}}
0i32}}"#,
            array(prk),
            array(mac),
            array(okm)
        ));
    }
}

fn llvm_call(ll: &str, name: &str) -> String {
    let id = symbol(
        ll,
        &format!("!DISubprogram(name: \"{name}\", linkageName: \""),
        "\"",
    );
    format!("@{id}(")
}

// Walk both branches of every subsequent conditional, including wipe loops.
fn reachable<'a>(body: &'a str, entry: &'a str) -> BTreeSet<&'a str> {
    let mut seen = BTreeSet::new();
    let mut pending = vec![entry];
    while let Some(label) = pending.pop() {
        if !seen.insert(label) {
            continue;
        }
        let block = body.split_once(&format!("\n{label}:\n")).unwrap().1;
        let last = block
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("br ") || l.starts_with("ret ") || l.starts_with("unreachable"))
            .unwrap();
        for edge in last.split("label %").skip(1) {
            pending.push(edge.split(',').next().unwrap());
        }
    }
    seen
}

// Each explicit slice wipe emits a volatile memset for the full slice
// and one for the byte loop. Exclude automatic fixed-size frame wipes.
fn audit_zeros(ll: &str, name: &str, count: usize) {
    let body = llvm_body(ll, name);
    for size in ["i64 %", "i64 1,"] {
        let zeros = body
            .lines()
            .filter(|l| {
                l.contains("@llvm.memset.p0.i64(ptr %")
                    && l.contains(", i8 0,")
                    && l.contains(size)
                    && l.contains("i1 true)")
            })
            .count();
        assert!(
            zeros >= count,
            "{name}: {zeros} volatile zero writes for {size}"
        );
    }
}

fn audit_mac_guard(ll: &str, n: usize) {
    let body = llvm_body(ll, &format!("mac{n}"));
    let check = llvm_call(ll, &format!("hkdf_sha{n}_input_ok"));
    let digest = llvm_call(ll, &format!("digest{n}"));
    // Follow the short-circuit result through declassification and negation.
    let mut lines = body.lines();
    let mut result = |pattern: &str| {
        lines
            .find(|l| l.contains(pattern))
            .unwrap_or_else(|| panic!("mac{n}: missing {pattern}"))
            .split_whitespace()
            .next()
            .unwrap()
    };
    let ok = result(&check);
    let joined = result(&format!("[ {ok}, %tail1 ]"));
    let zero = result("add i8 0, 0,");
    let flag = result(&format!("icmp ne i8 {joined}, {zero},"));
    let byte = result(&format!("zext i1 {flag} to i8"));
    let public = result(&format!(
        r#"call i8 asm sideeffect "", "=r,0,~{{memory}}"(i8 {byte})"#
    ));
    let zero = result("add i8 0, 0,");
    let failed = result(&format!("icmp eq i8 {public}, {zero},"));
    let byte = result(&format!("zext i1 {failed} to i8"));
    let cond = result(&format!("icmp ne i8 {byte}, 0,"));
    let branch = format!("br i1 {cond}, label %b3, label %b4,");
    assert!(!body.split_once(&branch).unwrap().0.contains(&digest));
    let rejected = reachable(body, "b3");
    let accepted = reachable(body, "b4");
    let mut label = "";
    assert_eq!(body.matches(&digest).count(), 3);
    for line in body.lines() {
        if let Some(block) = line.strip_suffix(':') {
            label = block;
        }
        if line.contains(&digest) {
            assert!(
                accepted.contains(label) && !rejected.contains(label),
                "mac{n}: {label}"
            );
        }
    }
}

fn audit_hash_failure(ll: &str, name: &str) {
    let body = llvm_body(ll, name);
    let update = llvm_call(ll, &format!("{name}_update"));
    let wipe = llvm_call(ll, &format!("{name}_wipe"));
    let finish = llvm_call(ll, &format!("{name}_finalize"));
    let line = body.lines().find(|l| l.contains(&update)).unwrap();
    let result = line.split_whitespace().next().unwrap();
    let cmp = body
        .lines()
        .find(|l| l.contains(&format!("icmp eq i8 {result},")))
        .unwrap();
    let zero = symbol(cmp, ", ", ",");
    assert!(body.contains(&format!("{zero} = add i8 0, 0,")));
    let flag = cmp.split_whitespace().next().unwrap();
    let extended = body
        .lines()
        .find(|l| l.contains(&format!("zext i1 {flag} to i8")))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(body.contains(&format!("%c0 = icmp ne i8 {extended}, 0,")));
    assert!(body.contains("br i1 %c0, label %b1, label %b2,"));
    let failed = reachable(body, "b1");
    assert!(failed.contains("trap"));
    let first = symbol(body, "\nb1:\n", "\ntail1:");
    assert!(first.contains(&wipe) && first.find(&wipe) < first.find("br label"));
    for label in failed {
        let block = symbol(body, &format!("\n{label}:\n"), "\n").trim();
        assert!(!block.starts_with("ret "));
        let lines = body
            .split_once(&format!("\n{label}:\n"))
            .unwrap()
            .1
            .lines()
            .take_while(|l| !l.ends_with(':'));
        for op in lines {
            assert!(!op.contains(&finish) && !op.trim().starts_with("ret "));
        }
    }
    assert!(body.contains("trap:\n  call void @llvm.trap()") && body.contains("unreachable"));
    assert_eq!(body.matches(&finish).count(), 1);
    let wipe_body = llvm_body(ll, &format!("{name}_wipe"));
    assert!(wipe_body.matches("i1 true)").count() >= if name == "sha384_enclave" { 4 } else { 6 });
}

fn audit_tag_edge(ll: &str) {
    let body = llvm_body(ll, "aes128_gcm_open_enclave");
    let compare = llvm_call(ll, "ct_eq_enclave");
    let decrypt = llvm_call(ll, "gcrypt_to_enclave");
    let line = body.lines().find(|l| l.contains(&compare)).unwrap();
    let result = line.split_whitespace().next().unwrap();
    let tail = body.split_once(line).unwrap().1;
    let slot = symbol(tail, "inttoptr i64 ", " to ptr");
    let store = symbol(tail, &format!("store i8 {result}, ptr "), ",");
    assert!(tail.contains(&format!("{store} = inttoptr i64 {slot} to ptr")));
    let test = symbol(tail, "\nb22:\n", "\nb23:");
    let load = symbol(test, "load i8, ptr ", ",");
    assert!(test.contains(&format!("{load} = inttoptr i64 {slot} to ptr")));
    let flag = test
        .lines()
        .find(|l| l.contains("load i8,"))
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap();
    assert!(test.contains(&format!("%c22 = icmp ne i8 {flag}, 0,")));
    assert!(test.contains("br i1 %c22, label %b23, label %b24,"));
    assert_eq!(body.matches(&decrypt).count(), 1);
    assert!(symbol(body, "\nb23:\n", "\ntail23:").contains(&decrypt));
    assert_eq!(body.matches("label %b23,").count(), 1);
    assert!(!reachable(body, "b24").contains("b23"));
}
