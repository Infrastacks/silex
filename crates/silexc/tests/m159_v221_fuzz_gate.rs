//! M159 release gate. Shared regression tests retain all M155 budgets and pins.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[path = "../src/sha256.rs"]
mod sha256;
#[rustfmt::skip]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, process::Command};
const X86: &str = "x86_64-unknown-none-elf";
const MODES: [&str; 2] = ["--dev", "--release"];
const DEFAULT_SEED: u64 = 0x511e_7221;
const GATE: &str = "m159_v221_fuzz_gate";

include!("common/fuzz_gate.rs");
fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let size = items.len().div_ceil(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = items
            .chunks(size)
            .map(|part| scope.spawn(|| part.iter().map(&f).collect::<Vec<_>>()))
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    })
}
const VERSION: &str = "2.21.0";
include!("common/release_regression.rs");

#[test]
fn boundaries() {
    let _seed = Seed::new();
    let mut jobs = Vec::new();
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
        jobs.push((
            name,
            format!(
                "import {module} {{{name}}};export \"C\" fn probe({params})->bool{{{body}}}{other}"
            ),
            true,
            limit,
        ));
    }
    let chain = "let a:Slice[u8],let l:Slice[usize]";
    let wire = "inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify";
    for (name, params, ret, args, limit) in [
        (
            "x509_valid_trust_domain",
            "let a:Slice[u8]".into(),
            "bool",
            "a",
            2048,
        ),
        (
            "x509_verify_chain_server_spiffe",
            chain.into(),
            "Result[X509LeafKey,X509Error]",
            "a,l,a,l,a,a,1u64",
            48128,
        ),
        (
            "x509_verify_step_server_spiffe",
            format!("inout v:X509ChainVerifier,{chain}"),
            "X509Step",
            "inout v,a,l,a,l,a,a,1u64",
            48128,
        ),
        (
            "tls_client_init_spiffe_strict",
            format!("inout e:[u8;64]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,inout e,a,l,a,a,1u8,1u64,d",
            65536,
        ),
        (
            "tls_client_init_mtls_spiffe_strict",
            format!("inout e:[u8;64]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,inout e,TlsSignKeyKind::Ed25519,a,l,a,a,1u8,1u64,d",
            65536,
        ),
        (
            "tls_client_step_spiffe",
            wire.into(),
            "TlsStep",
            "inout w,inout s,a,l,a,a,1u8,1u64,d",
            65_536,
        ),
        (
            "tls_client_step_mtls_spiffe",
            format!("let k:Slice[u8]@enclave,{wire}"),
            "TlsStep",
            "inout w,inout s,a,l,a,a,1u8,1u64,a,l,k,d",
            65_536,
        ),
    ] {
        let x = name.starts_with("x509");
        let imports = if x {
            "std.crypto.x509 {X509ChainVerifier,X509Step,X509LeafKey,X509Error"
        } else {
            "std.tls {TlsSecrets,TlsWireBuf,TlsStep,TlsSignKeyKind"
        };
        let host = format!("import {imports},{name}}};fn probe({params})->{ret}{{{name}({args})}}");
        jobs.push((name, host, false, limit));
        if x {
            let body = match ret {
                "bool" => format!("{name}(a)"),
                "X509Step" => format!(
                    "var v=x509_verify_init();match {name}({args}){{X509Step::Verified(_)=>true,_=>false}}"
                ),
                _ => format!("match {name}({args}){{Ok(_)=>true,_=>false}}"),
            };
            jobs.push((name,format!("import {imports},x509_verify_init,{name}}}; export \"C\" fn probe({chain})->bool{{{body}}}"),true,limit));
        }
    }
    for (name, args) in [
        ("tls_server_step_with_key", "a,l,k"),
        ("tls_server_step_mtls", "a,l,k,a,l,1u64"),
        ("tls_client_step_mtls", "a,l,a,false,1u64,a,l,k"),
    ] {
        jobs.push((name,format!("import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,{name}}};
 fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let d:cap Declassify)->TlsStep{{{name}(inout w,inout s,{args},d)}}"),false,65536));
    }
    for name in ["ecdsa_p384_public_key", "ecdsa_p384_sign_rfc6979"] {
        let (hash, call) = if name.ends_with("key") {
            ("", format!("{name}(k,inout o,d)"))
        } else {
            (
                "let h:Slice[u8],",
                format!("var n=0usize;{name}(k,h,inout o,inout n,d)"),
            )
        };
        jobs.push((name,format!(r#"import std.crypto.ecdsa {{{name}}};export "C" fn probe(let k:Slice[u8]@enclave,{hash}inout o:MutSlice[u8],let d:cap Declassify)->bool{{{call}}}"#),true,16384));
    }
    each(&jobs, |(name, src, native, limit)| {
        let d = wasi::temp();
        d.grant("\"Declassify\"");
        d.source(src);
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            if bare != *native && (bare || name.starts_with("x509")) {
                continue;
            }
            let mut flags = vec![mode, "--emit=obj"];
            if bare {
                flags.extend(["--target", X86, "--freestanding", "-g"]);
            }
            let report = d.run(
                &[
                    "inspect",
                    "m.sx",
                    "--json",
                    "--no-cache",
                    "--max-stack-bytes=65536",
                ],
                if bare { X86 } else { "" },
                None,
            );
            let chain = |id: &str| {
                stack::number(
                    report
                        .split_once(&format!("\"name\":\"{id}\",\"module\":"))
                        .unwrap()
                        .1,
                    "\"max_call_chain_bytes\":",
                )
            };
            let root = chain(name);
            let wrapper = chain("probe");
            // Pin IR and the smallest accepted budget including the caller.
            let (ir, host, elf) = match *name {
                "ecdsa_p384_public_key" => (9296, 9792, 13208),
                "ecdsa_p384_sign_rfc6979" => (11040, 11648, 16152),
                "encode_sealed_blob_header_v1" => (960, 1376, 1376),
                "hkdf_expand_label_sha256_enclave" => (7040, 7728, 8176),
                "hkdf_expand_label_sha384_enclave" => (7328, 8016, 8576),
                "parse_sealed_blob_header_v1" => (1696, 2320, 2320),
                "tee_open_enclave_blob_v1" => (8992, 9744, 10176),
                "tee_seal_enclave_blob_v1" => (9312, 10160, 10296),
                "tls_client_init_mtls_spiffe_strict" => (42720, 43376, 0),
                "tls_client_init_spiffe_strict" => (42720, 43088, 0),
                "tls_client_step_mtls" => (60368, 61088, 0),
                "tls_client_step_mtls_spiffe" => (60368, 61120, 0),
                "tls_client_step_spiffe" => (60336, 60688, 0),
                "tls_server_step_mtls" => (60144, 60816, 0),
                "tls_server_step_with_key" => (60096, 60688, 0),
                "x509_valid_trust_domain" => (448, 592, 656),
                "x509_verify_chain_server_spiffe" => (41152, 41520, 46616),
                "x509_verify_step_server_spiffe" => (39648, 40032, 44072),
                _ => panic!("{name}"),
            };
            assert_eq!(root, ir, "{name}");
            let total = if bare { elf } else { host };
            if !bare {
                assert_eq!(wrapper, total, "{name} {mode}");
            }
            assert!(total >= wrapper);
            stack::limited(&d, &flags, total).unwrap();
            assert_eq!(stack::limited(&d, &flags, total - 1), Err(total), "{name}");
            let overhead = if bare {
                let frames = stack::stack_sizes(&fs::read(d.0.join("m.o")).unwrap());
                eprintln!("frame {name} {}", frames["probe"]);
                (wrapper - root).max(frames["probe"])
            } else {
                wrapper - root
            };
            let size = total - overhead;
            eprintln!(
                "M159 {name} {mode} bare={bare} IR={root} chain={size} total={total} overhead={overhead}"
            );
            assert!(size <= *limit);
            if bare {
                let expected = match *name {
                    "hkdf_expand_label_sha256_enclave" => 7488,
                    "hkdf_expand_label_sha384_enclave" => 7888,
                    "tee_seal_enclave_blob_v1" => 9448,
                    "tee_open_enclave_blob_v1" => 9424,
                    _ => root,
                };
                if name.starts_with("tee_") || name.starts_with("hkdf") || name.contains("header") {
                    assert_eq!(size, expected, "{name}");
                } else {
                    assert!(total <= *limit);
                }
            }
        }
    });
}

mod interop {
    use super::{Seed, wasi};
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    include!("common/p384_interop.rs");
    pub(super) fn handshake_setup() -> String {
        fixture(&wasi::temp()).0
    }
    #[test]
    fn lane3_openssl_interop() {
        let _seed = Seed::new();
        run_openssl_interop();
    }
}
include!("common/spiffe.rs");

const TLS: &str = include_str!("../std/tls.sx");
const X509: &str = include_str!("../std/crypto/x509.sx");
const EC: &str = include_str!("../std/crypto/ecdsa.sx");
const HK: &str = include_str!("../std/crypto/hkdf.sx");
const CORE: &str = include_str!("../core/tee.sx");

struct Mutation {
    name: String,
    case: i32,
    source: String,
}
struct Group {
    control: String,
    mutants: Vec<Mutation>,
}
fn patch(src: &str, function: &str, old: &str, new: &str) -> String {
    let start = src.find(&format!("fn {function}(")).expect(function);
    let end = start + src[start..].find("\n}").unwrap();
    let mut out = src.to_owned();
    out.replace_range(start..end, &swap(&src[start..end], old, new));
    out
}
impl Group {
    fn new(src: &str, driver: &str) -> Self {
        let (_, body) = src.split_once('\n').unwrap();
        Self {
            control: format!("{body}\n{driver}"),
            mutants: vec![],
        }
    }
    fn add(&mut self, name: &str, case: i32, function: &str, old: &str, new: &str) {
        self.mutants.push(Mutation {
            name: name.into(),
            case,
            source: patch(&self.control, function, old, new),
        });
    }
}
const COMPLETE: i32 = 91;
fn verdict(expected: &[(String, i32)], actual: &[(String, Option<i32>)]) -> bool {
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual)
            .all(|((name, case), (got, status))| name == got && *status == Some(*case))
}
#[test]
fn harness_error_is_no_kill() {
    let _seed = Seed::new();
    let expected = vec![("a".into(), 11), ("b".into(), 12)];
    let mut actual = vec![("a".into(), Some(11)), ("b".into(), Some(12))];
    assert!(verdict(&expected, &actual));
    assert!(!verdict(&expected, &actual[..1]));
    for wrong in [None, Some(0), Some(1), Some(COMPLETE), Some(12)] {
        actual[0].1 = wrong;
        assert!(!verdict(&expected, &actual));
    }
    actual[1].1 = Some(11);
    assert!(!verdict(&expected, &actual));
}
fn run_group(group: &Group) {
    // Each group builds up to eight temporary programs at once.
    static BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _slot = BUILD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut jobs = vec![("control", COMPLETE, &group.control)];
    jobs.extend(
        group
            .mutants
            .iter()
            .map(|m| (m.name.as_str(), m.case, &m.source)),
    );
    let mut expected = vec![];
    for (name, case, _) in &jobs {
        for mode in MODES {
            expected.push((format!("{name}{mode}"), *case));
        }
    }
    let actual: Vec<_> = each(&jobs, |(name, case, src)| {
        let d = wasi::temp();
        d.grant("\"Declassify\"");
        d.source(src);
        MODES.map(|mode| {
            let key = format!("{name}{mode}");
            if src.contains("fn check_header(") {
                d.run(
                    &[
                        "build",
                        "m.sx",
                        mode,
                        "--no-cache",
                        "--emit=obj,header",
                        "--out",
                        "out",
                    ],
                    "",
                    None,
                );
                fs::write(
                    d.0.join("header.c"),
                    r#"#include "m.h"
#include <stdlib.h>
int main(void){
 unsigned char *b=calloc(67108921,1);
 if(!b)return 1;
 int result=check_header(b,67108921);free(b);return result;
}"#,
                )
                .unwrap();
                assert!(
                    Command::new("cc")
                        .current_dir(&d.0)
                        .args(["-Iout", "header.c", "out/m.o", "-o", "out/m"])
                        .status()
                        .unwrap()
                        .success()
                );
            } else {
                d.run(
                    &[
                        "build",
                        "m.sx",
                        mode,
                        "--no-cache",
                        "--emit=exe",
                        "--out",
                        "out",
                        "--max-stack-bytes=1572864",
                    ],
                    "",
                    None,
                );
            }
            let out = Command::new(d.0.join("out/m")).output().unwrap();
            assert!(
                out.stderr.is_empty() && out.stdout.is_empty(),
                "{key} {out:?}"
            );
            eprintln!("{key}: expected {case} got {:?}", out.status.code());
            (key, out.status.code())
        })
    })
    .into_iter()
    .flatten()
    .collect();
    assert!(verdict(&expected, &actual), "{expected:?} vs {actual:?}");
}
fn main_driver(body: &str) -> String {
    format!("fn main(sink root:RootCap)->i32{{let d=cap_declassify(root);{body}\n{COMPLETE}i32\n}}")
}

fn labels(n: usize, seed: &mut Seed) -> Group {
    let f = format!("hkdf_expand_label_sha{n}_enclave");
    let max = n / 8 * 255;
    // Observe the explicit wipe before scope exit and early rejection before
    // the independent output limit in expand256/384.
    let text = patch(
        HK,
        &f,
        "secure_zero(inout info[..]);\n    ok",
        "secure_zero(inout info[..]);\n    ok && declassify(info[3]==0u8,d)",
    );
    let text = patch(
        &text,
        &f,
        "var info:",
        &format!(
            "if declassify(label.len>249usize || context.len>255usize || okm.len>{max}usize,d){{return true;}} var info:"
        ),
    );
    let mut body = format!(
        "let a:[u8;256]@enclave=[5u8;256];var o:[u8;{}]@enclave=[77u8;{}];",
        max + 1,
        max + 1
    );
    for (l, c, k, id) in [
        (250, 0, 1, 11),
        (1, 256, 1, 12),
        (1, 0, max + 1, 13),
        (0, 0, 1, 14),
    ] {
        write!(body,"o[0]=77u8;if {f}(a[..48],a[..{l}],a[..{c}],inout o[..{k}],d){{return {id}i32;}} if declassify(o[0]!=0u8,d){{return 15i32;}}").unwrap();
    }
    for i in 0..3 {
        let l = 1 + seed.index(249);
        let c = 1 + seed.index(255);
        let len = 1 + seed.index(150);
        let label: Vec<_> = (0..l).map(|_| seed.byte()).collect();
        let ctx: Vec<_> = (0..c).map(|_| seed.byte()).collect();
        let expected = label_oracle(n, n / 8, &label, &ctx, len);
        write!(body,"let l{i}:[u8;{l}]@enclave={};let c{i}:[u8;{c}]@enclave={};let k{i}:[u8;{}]@enclave=[11u8;{}];let want{i}={};if !{f}(k{i}[..],l{i}[..],c{i}[..],inout o[..{len}],d){{return 16i32;}}for j in 0..{len}{{if declassify(o[j],d)!=want{i}[j]{{return 17i32;}}}}",bytes(&label),bytes(&ctx),n/8,n/8,bytes(&expected)).unwrap();
    }
    let mut g = Group::new(&text, &main_driver(&body));
    for (name, id, old) in [
        ("label", 11, "label.len > 249usize"),
        ("context", 12, "context.len > 255usize"),
        ("okm", 13, &format!("okm.len > {max}usize")),
        ("empty", 14, "label.len == 0usize"),
        ("wipe-output", 15, "secure_zero(inout okm);"),
        ("wipe-info", 16, "secure_zero(inout info[..]);"),
    ] {
        g.add(
            &format!("sha{n}-{name}"),
            id,
            &f,
            old,
            if id < 15 { "false" } else { "" },
        );
    }
    g
}
#[test]
fn lane1_labels() {
    let mut seed = Seed::new();
    for n in [256, 384] {
        run_group(&labels(n, &mut seed));
    }
}

include!("common/label_oracle.rs");

fn headers() -> Group {
    let src = r#"
fn accepts(let b:Slice[u8])->bool{match parse_sealed_blob_header_v1(b){Option::Some(_)=>true,_=>false}}
export "C" fn check_header(inout b:MutSlice[u8])->i32{
 let salt=[1u8;16];let zero=[0u8;16];let n=[3u8;12];
 if encode_sealed_blob_header_v1(2u16,salt[..],n[..],zero[..],inout b[..56]){return 21i32;}
 if encode_sealed_blob_header_v1(1u16,zero[..],n[..],zero[..],inout b[..56]){return 22i32;}
 if !encode_sealed_blob_header_v1(1u16,salt[..],n[..],zero[..],inout b[..56])||!accepts(b[..67108920]){return 1i32;}
 if accepts(b[..]){return 23i32;}
 let offsets=[0usize,4usize,6usize,8usize];
 for i in 0..4{
 let at=offsets[i];let old=b[at];b[at]=9u8;
 if accepts(b[..56]){return 24i32+(i as i32);}
 b[at]=old;
 }
 for i in 12..28{b[i]=0u8;}
 if accepts(b[..56]){return 28i32;}
 91i32
}"#;
    let mut g = Group::new(CORE, src);
    let enc = "encode_sealed_blob_header_v1";
    let parse = "parse_sealed_blob_header_v1";
    let alg = "alg != SEALED_BLOB_V1_ALG_HKDF_SHA256_AES256_GCM";
    for (name, id, f, old) in [
        ("encode-alg", 21, enc, alg),
        ("encode-salt", 22, enc, "sealed_salt_zero(salt)"),
        (
            "64MiB",
            23,
            parse,
            "blob.len - SEALED_BLOB_V1_HEADER_BYTES > SEALED_BLOB_V1_MAX_PLAINTEXT_BYTES",
        ),
        ("magic", 24, parse, "blob[i] != magic[i]"),
        ("version", 25, parse, "version != SEALED_BLOB_V1_VERSION"),
        ("parse-alg", 26, parse, alg),
        ("flags", 27, parse, "flags != 0u32"),
        ("parse-salt", 28, parse, "sealed_salt_zero(blob[12..28])"),
    ] {
        g.add(name, id, f, old, "false");
    }
    g
}
#[test]
fn lane1_headers() {
    let _seed = Seed::new();
    run_group(&headers());
}

// Independent OpenSSL 3 fixture. Concatenate the exact header, tag and ciphertext.
fn reference_blob(
    key: &[u8],
    salt: &[u8],
    nonce: &[u8],
    binding: &[u8],
    plaintext: &[u8],
) -> Vec<u8> {
    let dir = wasi::temp();
    let array = |b: &[u8]| b.iter().map(u8::to_string).collect::<Vec<_>>().join(",");
    let mut prefix = b"SXSB\x01\0\x01\0\0\0\0\0".to_vec();
    prefix.extend(salt);
    prefix.extend(nonce);
    let c = format!(
        r#"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#if OPENSSL_VERSION_MAJOR != 3
#error OpenSSL 3 required
#endif
int main(void){{
 unsigned char key[]={{{}}},binding[]={{{}}},pt[]={{{}}},blob[56+sizeof pt]={{{}}};
 unsigned char info[100]="silex.tee.sealed.v1",dek[32];size_t len=32;
 memcpy(info+20,blob,40);
 unsigned long long size={};
 for(int i=0;i<8;i++) info[60+i]=size>>(8*i);
 assert(SHA256(binding,size,info+68));
 EVP_PKEY_CTX *k=EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,NULL);
 assert(k && EVP_PKEY_derive_init(k)>0 && EVP_PKEY_CTX_set_hkdf_md(k,EVP_sha256())>0);
 assert(EVP_PKEY_CTX_set1_hkdf_salt(k,blob+12,16)>0 && EVP_PKEY_CTX_set1_hkdf_key(k,key,32)>0);
 assert(EVP_PKEY_CTX_add1_hkdf_info(k,info,100)>0 && EVP_PKEY_derive(k,dek,&len)>0 && len==32);
 EVP_PKEY_CTX_free(k);
 EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();int n;
 assert(c && EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,dek,blob+28));
 assert(EVP_EncryptUpdate(c,NULL,&n,info+20,80));
 assert(EVP_EncryptUpdate(c,blob+56,&n,pt,sizeof pt) && n==sizeof pt);
 assert(EVP_EncryptFinal_ex(c,blob+56+n,&n) && n==0);
 assert(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,blob+40));
 EVP_CIPHER_CTX_free(c);
 assert(fwrite(blob,1,sizeof blob,stdout)==sizeof blob);
}}
"#,
        array(key),
        if binding.is_empty() {
            "0".into()
        } else {
            array(binding)
        },
        array(plaintext),
        array(&prefix),
        binding.len()
    );
    fs::write(dir.0.join("fixture.c"), c).unwrap();
    let mut cc = Command::new("cc");
    if let Some(p) = std::path::Path::new(openssl_bin())
        .parent()
        .and_then(std::path::Path::parent)
    {
        cc.arg("-I")
            .arg(p.join("include"))
            .arg("-L")
            .arg(p.join("lib"));
    }
    assert!(
        cc.current_dir(&dir.0)
            .args(["fixture.c", "-lcrypto", "-o", "fixture"])
            .status()
            .unwrap()
            .success()
    );
    let out = Command::new(dir.0.join("fixture")).output().unwrap();
    assert!(out.status.success());
    assert_eq!(out.stdout.len(), 56 + plaintext.len());
    out.stdout
}
fn blobs(seed: &mut Seed) -> Group {
    let key = seed.bytes::<32>();
    let salt = seed.bytes::<16>();
    let nonce = seed.bytes::<12>();
    let a: Vec<_> = (0..=seed.index(512)).map(|_| seed.byte()).collect();
    let p: Vec<_> = (0..=seed.index(128)).map(|_| seed.byte()).collect();
    let expected = reference_blob(&key, &salt, &nonce, &a, &p);
    let unauth = reference_blob(&key, &salt, &nonce, &[], &p);
    let body = format!(
        r"
 let k:[u8;32]@enclave={};let z:[u8;32]@enclave=[0u8;32];let salt={};let iv={};let a={};
 let p:[u8;{}]@enclave={};let want={};let invalid={};
 var b=[77u8;200];var len=0usize;var q:[u8;160]@enclave=[77u8;160];
 if tee_seal_enclave_blob_v1(z[..],salt[..],iv[..],a[..],p[..],inout b[..],inout len,d){{return 31i32;}}
 if tee_seal_enclave_blob_v1(k[..],salt[..],iv[..],a[..0],p[..],inout b[..],inout len,d){{return 32i32;}}
 b=[77u8;200];
 if !tee_seal_enclave_blob_v1(k[..],salt[..],iv[..],a[..],p[..],inout b[..],inout len,d)||len!=want.len{{return 1i32;}}
 for i in 0..len{{if b[i]!=want[i]{{return 33i32;}}}}
 for i in len..200{{if b[i]!=0u8{{return 34i32;}}}}
 if !tee_open_enclave_blob_v1(k[..],a[..],want[..],inout q[..],inout len,d)||len!={}usize{{return 2i32;}}
 for i in 0..len{{if declassify(q[i]!=p[i],d){{return 3i32;}}}}
 for i in len..160{{if declassify(q[i]!=0u8,d){{return 35i32;}}}}
 if tee_open_enclave_blob_v1(k[..],a[..0],invalid[..],inout q[..],inout len,d){{return 36i32;}}
 q=[77u8;160];
 if tee_open_enclave_blob_v1(k[..],a[..],want[..55],inout q[..],inout len,d)||len!=0usize{{return 4i32;}}
 for i in 0..160{{if declassify(q[i]!=0u8,d){{return 37i32;}}}}
 ",
        bytes(&key),
        bytes(&salt),
        bytes(&nonce),
        bytes(&a),
        p.len(),
        bytes(&p),
        bytes(&expected),
        bytes(&unauth),
        p.len()
    );
    let mut g = Group::new(STD_TEE, &main_driver(&body));
    let open = "tee_open_enclave_blob_v1";
    for (name, id, f, old, new) in [
        (
            "zero-root",
            31,
            "sealed_inputs_ok",
            "!ct_is_zero_enclave(root_key, d)",
            "true",
        ),
        (
            "empty-binding",
            32,
            "sealed_inputs_ok",
            "binding_aad.len > 0usize",
            "true",
        ),
        (
            "header-prefix",
            33,
            "sealed_key",
            "aad80[i] = prefix[i];",
            "aad80[i] = 0u8;",
        ),
        (
            "binding-sha256",
            33,
            "sealed_key",
            "aad80[48 + i] = digest[i];",
            "aad80[48 + i] = 0u8;",
        ),
        (
            "seal-tail",
            34,
            "tee_seal_enclave_blob_v1",
            "secure_zero(inout out_blob[out_len..]);",
            "",
        ),
        (
            "open-tail",
            35,
            open,
            "secure_zero(inout out_plaintext[out_len..]);",
            "",
        ),
        (
            "open-inputs",
            36,
            open,
            "sealed_inputs_ok(root_key, binding_aad, d)",
            "true",
        ),
        (
            "open-error",
            37,
            open,
            "secure_zero(inout out_plaintext);",
            "",
        ),
    ] {
        g.add(name, id, f, old, new);
    }
    g
}
#[test]
fn lane1_blobs() {
    let mut seed = Seed::new();
    run_group(&blobs(&mut seed));
}

fn certificates() -> Group {
    let d = wasi::temp();
    let root = cert(&d, "root", "root", CA);
    let leaf = cert(&d, "good", "root", LEAF);
    let no_eku = cert(
        &d,
        "missing",
        "root",
        &LEAF.replace("extendedKeyUsage=serverAuth\n", ""),
    );
    let double = cert(
        &d,
        "double",
        "root",
        &format!("{LEAF},URI:spiffe://example.org/second"),
    );
    let v1 = cert(&d, "v1", "v1", "");
    let child = cert(&d, "child", "v1", LEAF);
    let mut body = String::new();
    for (id, b, a, count, h, p, error) in [
        (41, &no_eku, &root, 1, "example.org", "", "Usage"),
        (42, &double, &root, 1, "example.org", "", "Identity"),
        (43, &leaf, &root, 1, "other.org", "", "Identity"),
        (44, &leaf, &root, 1, "example.org", "/other", "Identity"),
        (45, &child, &v1, 1, "example.org", "", "Untrusted"),
        (46, &leaf, &leaf, 1, "example.org", "", "Untrusted"),
        (47, &leaf, &root, 5, "example.org", "", "Bounds"),
        (48, &leaf, &root, 1, "example.org", "/ns/a/sa/svc1", ""),
    ] {
        let sizes = vec![format!("{}usize", a.len()); count].join(",");
        let want = if error.is_empty() {
            "Ok(_)".into()
        } else {
            format!("Err(X509Error::{error})")
        };
        write!(body,r#"let b{id}={};let a{id}={};let h{id}=b"{h}";let p{id}=b"{p}";let l{id}=[b{id}.len];let n{id}=[{sizes}];
 match x509_verify_chain_server_spiffe(b{id}[..],l{id}[..],a{id}[..],n{id}[..],h{id}[..],p{id}[..],1704067200u64){{{want}=>{{}},_=>return {id}i32}}"#,bytes(b),bytes(&a.repeat(count))).unwrap();
    }
    let mut g = Group::new(X509, &main_driver(&body));
    for (name, id, f, old, new) in [
        (
            "explicit-serverAuth",
            41,
            "start_leaf",
            "!policy.explicit_eku || !policy.permitted",
            "false",
        ),
        (
            "single-uri",
            42,
            "start_leaf",
            "uris.count != 1usize",
            "false",
        ),
        (
            "trust-domain",
            43,
            "start_leaf",
            "!ct_eq(uri[9..path], host)",
            "false",
        ),
        (
            "exact-path",
            44,
            "start_leaf",
            "!ct_eq(uri[path..], workload)",
            "false",
        ),
        (
            "strict-ca",
            45,
            "strict_ca",
            "ca.v3 && ca.policy.ca && ca.policy.cert_sign",
            "true",
        ),
        (
            "leaf-shortcut",
            46,
            "advance",
            "(!state.spiffe_server || (state.index > 0usize && strict_ca(current)))",
            "true",
        ),
        (
            "anchor-count",
            47,
            "verify_step",
            "anchor_lengths.len == 0usize || anchor_lengths.len > 4usize",
            "false",
        ),
    ] {
        g.add(name, id, f, old, new);
    }
    g
}

#[test]
fn lane2_x509() {
    let _seed = Seed::new();
    run_group(&certificates());
}

fn mutual() -> Group {
    // Run only the mutual client rows for the two attacks, including decryption
    // of the fatal alert and the check that no client certificate was sent.
    let src = handshake_fixture()
        .replace(
            "for j in 0..26{",
            "for j in 0..26{if j!=15usize&&j!=21usize{continue;}",
        )
        .replace(
            "if reject&&(a.phase==SIGNATURE",
            "if j==21usize&&added&&before==EXTENSIONS&&a.phase==CERT{return 32i32;}
             if reject&&(a.phase==SIGNATURE",
        )
        .replace(
            "tls_secrets_drop(sink y);code",
            "tls_secrets_drop(sink y);if code==0i32{91i32}else{code}",
        );
    let mut g = Group::new(TLS, &src);
    g.add("sni", 12, "hello", "if !ip {", "if true {");
    g.add(
        "encrypted-extensions-sni",
        32,
        "encrypted_extensions",
        "t == 0usize && !ip && !name",
        "t == 0usize && !name",
    );
    g.add(
        "mask-before-client-cert",
        15,
        "verify_peer",
        "if w.spiffe_server && (anchor",
        "if false && (anchor",
    );
    g.add(
        "alert-48",
        10,
        "verify_peer",
        "TlsError::Authentication, 48u8",
        "TlsError::Authentication, 42u8",
    );
    g
}
#[test]
fn lane2_mtls() {
    let _seed = Seed::new();
    run_group(&mutual());
}

fn unhex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
const DIGESTS: [(u8, &str); 6] = [
    (
        0,
        "469305799f8e9299de1a38550380d55fb41e64d5c0968806aee26c5c748f1e93",
    ),
    (
        1,
        "dca3bc6e646032f1c6819248440bc09f093e528376291271b3fe38e550a5bb3a",
    ),
    (
        2,
        "bdd8822109a0d6d914967c7ef1075a3e6d9c291f99574a4fb439097df6d1281b",
    ),
    (
        3,
        "37e3f9e935f5b57755ab224995c4d0e886c8be60acdf5e73c3c2908ec6784825",
    ),
    (
        6,
        "07b4ae5c12178618188566d7f75bed4b062426248a1e116c40bb0d1779c95909",
    ),
    (
        7,
        "fe23336ab2e6b8e76a9c61e00e38a00ff3ec5d2cd87816b8dbb5351751cd1d78",
    ),
];
fn commitments() -> Group {
    let mut body = String::from(
        r#"var w=tls_wire();let a=b"abc";let l=[1usize,2usize];let h=b"example.org";let p=b"/a";
 var out=[99u8;8];var n=1usize;
 if tls_server_peer_leaf_der(w,inout out[..],inout n)||n!=0usize{return 1i32;}
 for j in 0..8{if out[j]!=0u8{return 51i32;}}
 out=[99u8;8];
 match tls_server_peer_spiffe_id(w,h[..],1u8,inout out[..],inout n){Err(_)=>{},_=>return 2i32}
 for j in 0..8{if out[j]!=0u8{return 52i32;}}
 w.phase=OPEN;w.count=1usize;w.total=1usize;w.lengths[0]=1usize;
 if !tls_server_peer_leaf_der(w,inout out[..],inout n){return 3i32;}
 w.closing=true;
 if tls_server_peer_leaf_der(w,inout out[..],inout n){return 53i32;}
 "#,
    );
    let mut unique = std::collections::BTreeSet::new();
    for (mode, pin) in DIGESTS {
        let mut wire = vec![0, mode];
        for x in [2055u64, 3] {
            wire.extend(x.to_be_bytes());
        }
        wire.extend(b"abc");
        for x in [2u64, 1, 2, 11] {
            wire.extend(x.to_be_bytes());
        }
        wire.extend(b"example.org");
        let call = if mode < 4 {
            wire.extend(0u64.to_be_bytes());
            "verification_digest(w,a[..],l[..],h[..],false,1704067200u64)"
        } else {
            wire.extend(2u64.to_be_bytes());
            wire.extend(b"/a");
            wire.extend(1u64.to_be_bytes());
            "spiffe_verification_digest(w,a[..],l[..],h[..],p[..],1u8,1704067200u64)"
        };
        wire.extend(1_704_067_200_u64.to_be_bytes());
        assert_eq!(sha256::digest(wire), pin);
        assert!(unique.insert(pin));
        write!(body,"w.require_client_eku={};w.require_client_auth={};let got{mode}={call};let want{mode}={};if !ct_eq(got{mode}[..],want{mode}[..]){{return {}i32;}}",mode&2!=0,mode&1!=0,bytes(&unhex(pin)),60+mode).unwrap();
    }
    let mut g = Group::new(TLS, &main_driver(&body));
    g.add(
        "der-wipe",
        51,
        "tls_server_peer_leaf_der",
        "secure_zero(inout out);",
        "",
    );
    g.add(
        "uri-wipe",
        52,
        "tls_server_peer_spiffe_id",
        "secure_zero(inout out);",
        "",
    );
    g.add("instant-close", 53, "open_peer", "!w.closing", "true");
    g.add(
        "mode-6",
        66,
        "spiffe_verification_digest",
        "[0u8, 6u8]",
        "[0u8, 2u8]",
    );
    g.add(
        "mode-7",
        67,
        "spiffe_verification_digest",
        "mode[1] = 7u8",
        "mode[1] = 6u8",
    );
    g
}
#[test]
fn lane2_commitments() {
    let _seed = Seed::new();
    run_group(&commitments());
}

const ORDER: &str = "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973";

fn arithmetic() -> Group {
    let body=r"
 var k:[u8;48]@enclave=[0u8;48];let order=ORDER;
 var point=[0u8;97];var der=[77u8;104];var n=7usize;let zero=[0u8;48];
 if ecdsa_p384_sign_rfc6979(k[..],zero[..47],inout der[..],inout n,d)||n!=0usize{return 1i32;}
 for i in 0..104{if der[i]!=0u8{return 71i32;}}
 k[15]=1u8;
 if !ecdsa_p384_public_key(k[..],inout point[..],d){return 72i32;}
 let expected=UPPER;
 if !ct_eq(expected[..],point[..]){return 73i32;}
 let invalid:[u8;48]@enclave=ORDER;
 if ecdsa_p384_public_key(invalid[..],inout point[..],d){return 74i32;}
 var second=[0u8;104];var m=0usize;
 if !ecdsa_p384_sign_rfc6979(k[..],zero[..],inout der[..],inout n,d)||!ecdsa_p384_sign_rfc6979(k[..],order[..],inout second[..],inout m,d){return 2i32;}
 if n!=m||!ct_eq(der[..n],second[..m]){return 75i32;}
 ".replace("ORDER",&bytes(&unhex(ORDER))).replace("UPPER",&bytes(&unhex(concat!(
 "04e7b3f42dcad3d10923eaf4cdedfb898d39acb8f22aaa34511af000f8cd3d0497da74bdf2bb0f6ca731efc1321a9bb0aa",
 "5a5d5c5ffc212920b18e3fba8615e7a5bbb25c8fc463e3b880a93ec7216b71d56f5911020e70a63398ca61b55e695394"))));
    let mut g = Group::new(EC, &main_driver(&body));
    let sign = "ecdsa_p384_sign_rfc6979";
    for (name, id, f, old, new) in [
        ("nonzero-8", 72, "nonzero", "0..12", "0..8"),
        (
            "scalar-order",
            74,
            "valid_scalar",
            "borrow & nonzero(a)",
            "nonzero(a)",
        ),
        ("mul-limb7", 73, "ct_mul", "t[m.count - 1]", "t[7]"),
        ("inverse-256", 73, "ct_inverse", "m.count * 32", "256usize"),
        (
            "bits2octets",
            75,
            sign,
            "data[97 + i] = h[i];",
            "data[97 + i] = digest48[i];",
        ),
        ("der-error", 71, sign, "secure_zero(inout out_der);", ""),
    ] {
        g.add(name, id, f, old, new);
    }
    g
}
#[test]
fn lane3_arithmetic() {
    let _seed = Seed::new();
    run_group(&arithmetic());
}

fn signing_kind() -> Group {
    let driver = main_driver(
            r"
 let kind=TlsSignKeyKind::EcdsaP384;
 if scheme(kind)!=1283usize{return 81i32;}
 var w=tls_wire();var s:TlsSecrets@enclave=tls_secrets();
 var entropy:[u8;64]@enclave=[4u8;64];let old:[u8;32]@enclave=[1u8;32];
 let a=[1u8];let l=[1usize];
 let init_step=tls_server_init_with_kind(inout w,inout s,inout entropy,kind,d);
 let step=tls_server_step(inout w,inout s,a[..],l[..],old,d);
 tls_secrets_drop(sink s);
 match init_step{TlsStep::Continue=>{},_=>return 1i32}
 match step{TlsStep::Failed(TlsError::State)=>{},_=>return 82i32}
 if w.phase!=FAILED||w.tx_end!=0usize{return 2i32;}
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=handshake(inout x,inout y,d);
 tls_secrets_drop(sink x);tls_secrets_drop(sink y);
 if rc!=0i32{return rc;}
 ",
        ) + &r"
fn handshake(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 SETUP
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[3u8;64];
 match tls_client_init_mtls(inout a,inout x,inout e,kind,anchor[..],pins[..],host[..],false,now,d){
    TlsStep::Continue=>{},_=>return 3i32}
 e=[7u8;64];
 match tls_server_init_mtls(inout b,inout y,inout e,kind,anchor[..],pins[..],now,d){
    TlsStep::Continue=>{},_=>return 4i32}
 for i in 0..100{
    let before=a.phase;
    match tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],ck[..],d){
        TlsStep::Failed(TlsError::Authentication)=>{if before==SIGNATURE{return 83i32;}return 5i32;},
        TlsStep::Failed(_)=>return 6i32,
        TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 7i32;}},_=>{}
    }
    match tls_server_step_mtls(inout b,inout y,server_chain[..],sl[..],sk[..],anchor[..],pins[..],now,d){
        TlsStep::Failed(_)=>return 8i32,
        TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 9i32;}},_=>{}
    }
    if a.phase==OPEN&&b.phase==OPEN{return 0i32;}
 }
 10i32
}
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;
 tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}
 ".replace("SETUP",&interop::handshake_setup());
    let mut g = Group::new(TLS, &driver);
    g.add(
        "scheme-0503",
        81,
        "scheme",
        "EcdsaP384 => 1283usize",
        "EcdsaP384 => 1027usize",
    );
    g.add(
        "legacy-width",
        82,
        "valid_key_width",
        "EcdsaP384 => 48usize",
        "EcdsaP384 => 32usize",
    );
    g.add(
        "flight-p384-dispatch",
        83,
        "flight",
        "sha384(ctx[..n])",
        "sha384(ctx[..n - 1])",
    );
    g
}
#[test]
fn lane3_dispatch() {
    let _seed = Seed::new();
    run_group(&signing_kind());
}

#[test]
fn lane3_seeded_openssl() {
    let mut seed = Seed::new();
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Declassify\"");
    assert!(openssl(&d, "version").starts_with(b"OpenSSL 3."));
    let mut key = seed.bytes::<48>();
    key[0] = (key[0] & 127) | 1;
    let msg: Vec<_> = (0..=seed.index(256)).map(|_| seed.byte()).collect();
    // SEC1 ECPrivateKey with named curve secp384r1 and no optional public point.
    let mut sec1 = unhex("303e0201010430");
    sec1.extend(key);
    sec1.extend(unhex("a00706052b81040022"));
    fs::write(d.0.join("key.der"), sec1).unwrap();
    fs::write(d.0.join("msg"), &msg).unwrap();
    openssl(&d, "pkey -inform DER -in key.der -out key.pem");
    openssl(&d, "pkey -in key.pem -pubout -out pub.pem");
    let public = openssl(&d, "pkey -in key.pem -pubout -outform DER");
    let sig = openssl(&d, "dgst -sha384 -sign key.pem msg");
    d.source(&format!(r"
 import std.crypto.ecdsa {{ecdsa_p384_public_key,ecdsa_p384_sign_rfc6979,ecdsa_p384_verify_der}};
 import std.crypto.hash {{ct_eq,sha384}};
 fn main(sink root:RootCap)->i32{{
 let d=cap_declassify(root);let k:[u8;48]@enclave={};let msg={};let expected={};let sig={};
 var point=[0u8;97];var der=[0u8;104];var n=0usize;let h=sha384(msg[..]);
 if !ecdsa_p384_public_key(k[..],inout point[..],d)||!ct_eq(point[..],expected[..]){{return 1i32;}}
 if !ecdsa_p384_verify_der(point[..],msg[..],sig[..])||ecdsa_p384_verify_der(point[..],msg[..0],sig[..]){{return 2i32;}}
 if !ecdsa_p384_sign_rfc6979(k[..],h[..],inout der[..],inout n,d){{return 3i32;}}
 let c=cap_stdio(root);let first=stdio_take(sink c);
 let pair=match sink first{{Ok(x)=>sink x,Err(e)=>return e}};
 let StdioPair{{stdin,stdout}}=sink pair;let _=stdin_close(sink stdin);
 var output:Stdout=sink stdout;
 let count=match stdout_write(inout output,der[..n]){{Ok(x)=>x,Err(_)=>0usize}};
 let _=stdout_close(sink output);if count==n{{0i32}}else{{4i32}}
 }}",bytes(&key),bytes(&msg),bytes(&public[public.len()-97..]),bytes(&sig)));
    let signatures = MODES.map(|mode| {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ],
            "",
            None,
        );
        let result = Command::new(d.0.join("out/m"))
            .stdin(std::process::Stdio::piped())
            .output()
            .unwrap();
        assert!(result.status.success(), "{mode} {result:?}");
        fs::write(d.0.join("signature"), &result.stdout).unwrap();
        openssl(&d, "dgst -sha384 -verify pub.pem -signature signature msg");
        result.stdout
    });
    assert_eq!(signatures[0], signatures[1]);
}

// Independent names and case numbers. Require every group on both backends.
const INVENTORY: [&str; 9] = [
    "sha256-label:11 sha256-context:12 sha256-okm:13 sha256-empty:14 sha256-wipe-output:15 sha256-wipe-info:16",
    "sha384-label:11 sha384-context:12 sha384-okm:13 sha384-empty:14 sha384-wipe-output:15 sha384-wipe-info:16",
    "encode-alg:21 encode-salt:22 64MiB:23 magic:24 version:25 parse-alg:26 flags:27 parse-salt:28",
    "zero-root:31 empty-binding:32 header-prefix:33 binding-sha256:33 seal-tail:34 open-tail:35 open-inputs:36 open-error:37",
    "explicit-serverAuth:41 single-uri:42 trust-domain:43 exact-path:44 strict-ca:45 leaf-shortcut:46 anchor-count:47",
    "sni:12 encrypted-extensions-sni:32 mask-before-client-cert:15 alert-48:10",
    "der-wipe:51 uri-wipe:52 instant-close:53 mode-6:66 mode-7:67",
    "nonzero-8:72 scalar-order:74 mul-limb7:73 inverse-256:73 bits2octets:75 der-error:71",
    "scheme-0503:81 legacy-width:82 flight-p384-dispatch:83",
];
#[test]
fn mutant_inventory() {
    let mut seed = Seed::new();
    let groups = [
        labels(256, &mut seed),
        labels(384, &mut seed),
        headers(),
        blobs(&mut seed),
        certificates(),
        mutual(),
        commitments(),
        arithmetic(),
        signing_kind(),
    ];
    let mut names = std::collections::BTreeSet::new();
    for (g, expected) in groups.iter().zip(INVENTORY) {
        let mut sources = std::collections::BTreeSet::new();
        let actual: Vec<_> = g
            .mutants
            .iter()
            .map(|m| {
                assert!(
                    names.insert(&m.name) && sources.insert(&m.source) && m.source != g.control
                );
                format!("{}:{}", m.name, m.case)
            })
            .collect();
        assert_eq!(actual.join(" "), expected);
    }
    assert_eq!(names.len(), 53);
}
#[test]
fn layout_and_lists() {
    let _seed = Seed::new();
    let d = wasi::temp();
    d.source(
        r"
 import std.tls {TlsWireBuf,TlsSignKeyKind};
 import std.crypto.x509 {X509ChainVerifier};
 fn main(sink root:RootCap)->i32{
 if size_of[TlsWireBuf]()!=108680usize||align_of[TlsWireBuf]()!=8usize{return 1i32;}
 if size_of[X509ChainVerifier]()!=360usize||align_of[X509ChainVerifier]()!=8usize{return 2i32;}
 if size_of[TlsSignKeyKind]()!=1usize||align_of[TlsSignKeyKind]()!=1usize{return 3i32;}
 0i32
 }",
    );
    for mode in MODES {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ],
            "",
            None,
        );
        assert_eq!(
            Command::new(d.0.join("out/m")).status().unwrap().code(),
            Some(0),
            "{mode}"
        );
    }
    let required = include_str!("m49.rs")
        .split_once("const REQUIRED: [&str; 33] = [")
        .unwrap()
        .1
        .split_once("];")
        .unwrap()
        .0;
    for workflow in [
        include_str!("../../../.github/workflows/ci.yml"),
        include_str!("../../../.github/workflows/release.yml"),
    ] {
        let lists = release::test_lists(workflow);
        assert!(!lists.is_empty());
        for name in [
            "m156_enclave_sealed_blob",
            "m157_tls_spiffe_server",
            "m158_ecdsa_p384_sign",
            "m158_ecdsa_p384_tls",
            GATE,
        ] {
            assert_eq!(required.matches(&format!("\"{name}\"")).count(), 1);
            for list in &lists {
                assert_eq!(list.iter().filter(|n| **n == name).count(), 1, "{name}");
            }
        }
    }
}
