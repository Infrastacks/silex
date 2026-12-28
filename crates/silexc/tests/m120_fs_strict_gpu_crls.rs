#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

#[test]
fn strict_types() {
    let d = wasi::temp();
    d.grant(r#""Fs[ReadOnly, Root(\"/\")]""#);
    d.source(
        r#"fn f(sink h:FileHandle[ReadOnly,Root("/")]){
    let r=fs_mmap_ro_strict(sink h,8usize);
    match sink r{Ok(m)=>{let _=mmap_close(sink m);},Err(_)=>{}}
    }"#,
    );
    d.run(&["check", "m.sx"], "", None);
    for target in [
        "wasm32-wasip1",
        "wasm32-unknown-unknown",
        "x86_64-unknown-none-elf",
    ] {
        d.run(
            &["build", "m.sx", "--emit=obj", "--no-cache"],
            target,
            Some("E0604_UNSUPPORTED_TARGET"),
        );
    }
    d.run(
        &[
            "build",
            "m.sx",
            "--release",
            "--emit=obj",
            "--freestanding",
            "--no-cache",
        ],
        "",
        Some("E0604_UNSUPPORTED_TARGET"),
    );
    for (body, code) in [
        (
            "Ok(m)=>{let _=mmap_close(sink m);},Err(_)=>{let _=fs_close(sink h);}",
            "E0302",
        ),
        (
            "Ok(m)=>{let s=mmap_as_slice(m);let _=mmap_close(sink m);let _=s[0];},Err(_)=>{}",
            "E0204",
        ),
    ] {
        d.source(&format!(
            r#"fn f(sink h:FileHandle[ReadOnly,Root("/")]){{
        let r=fs_mmap_ro_strict(sink h,8usize);match sink r{{{body}}}
        }}"#
        ));
        d.run(&["check", "m.sx"], "", Some(code));
    }
    d.grant(wasi::RW);
    d.source(
        r#"fn f(sink h:FileHandle[ReadWrite,Root("/")]){let r=fs_mmap_ro_strict(sink h,1usize);}"#,
    );
    d.run(&["check", "m.sx"], "", Some("E0510"));
}

#[test]
fn strict_kernel_and_root() {
    let d = wasi::temp();
    let manifest = r#"[policy_aliases]
input_root="/a"
other_root="/b"
[policy]
capabilities=["Fs[ReadOnly, @input_root]", "Fs[ReadOnly, @other_root]"]
"#;
    fs::write(d.0.join("silex.toml"), manifest).unwrap();
    let load = "fn load(sink h:FileHandle[ReadOnly,@input_root])->Result[MmapRo[@input_root],i32]{fs_mmap_ro_strict(sink h,8usize)}";
    d.source(load);
    d.run(&["check", "m.sx"], "", None);
    d.source(&load.replace("MmapRo[@input_root]", "MmapRo[@other_root]"));
    d.run(&["check", "m.sx"], "", Some("E0202_TYPE_MISMATCH"));
    // FileHandle parameters fail kernel signature checks before the body is visited.
    // Require the snapshot diagnostic specifically, since h also has the wrong type.
    d.source("kernel fn k(copy h:i32){let r=fs_mmap_ro_strict(sink h,8usize);}");
    let diagnostics = d.run(&["check", "m.sx"], "", Some("E0604_UNSUPPORTED_TARGET"));
    assert!(
        diagnostics.contains("GPU kernels cannot use mapped snapshots"),
        "{diagnostics}"
    );
}

#[test]
fn strict_forged_ir() {
    use silex_codegen_mlir::native_verify::authorized_expected;
    use silex_diag::{DiagBag, FileId};
    use silex_ir::IrInst;
    use silex_typeck::intrinsics::FsOp;
    let mut diagnostics = DiagBag::new();
    let source = r#"module m
fn load(sink h:FileHandle[ReadOnly,Root("/a")])->Result[MmapRo[Root("/a")],i32]{
    fs_mmap_ro_strict(sink h,8usize)
}"#;
    let module = silex_parser::parse_module(FileId(0), source, &mut diagnostics).unwrap();
    let policy = silex_typeck::BuildPolicy::parse(
        r#"[policy]
capabilities=["Fs[ReadOnly, Root(\"/a\")]"]"#,
        FileId(1),
        &mut diagnostics,
    )
    .unwrap();
    let mut program = silex_typeck::check_package_for_target(
        &[("m.sx".into(), module)],
        policy,
        false,
        silex_ast::TargetLayout::default(),
        &mut diagnostics,
    )
    .unwrap()
    .pop()
    .unwrap();
    let ir = silex_ir::lower_program(&program, &mut diagnostics).unwrap();
    silex_ir::verify_ir(&ir).unwrap();
    let expected = authorized_expected(&program, &ir).unwrap();
    assert!(expected.externs.contains("__silex_fs_mmap_ro_strict"));
    for missing_fs in [true, false] {
        let mut forged = ir.clone();
        let (cap, args) = forged
            .functions
            .iter_mut()
            .flat_map(|f| &mut f.blocks)
            .flat_map(|b| &mut b.insts)
            .find_map(|i| match &mut i.kind {
                IrInst::Fs(FsOp::MmapRoStrict, cap, args) => Some((cap, args)),
                _ => None,
            })
            .unwrap();
        if missing_fs {
            *cap = silex_ast::CapKind::Clock;
        } else {
            args.pop();
        }
        assert!(silex_ir::verify_ir(&forged).is_err());
    }
    program
        .package_policies
        .get_mut(&silex_typeck::PackageId::Root)
        .unwrap()
        .capabilities
        .clear();
    assert!(authorized_expected(&program, &ir).is_err());
}

#[test]
fn strict_native_import() {
    use silex_codegen_mlir::native_verify::{NativeExpected, verify_native_object};
    let d = wasi::temp();
    fs::write(
        d.0.join("import.c"),
        r"
#include <stdint.h>
#include <stddef.h>
extern int32_t __silex_fs_mmap_ro_strict(int32_t, size_t, uint64_t *, size_t *);
int32_t probe(int32_t fd, uint64_t *p, size_t *n){return __silex_fs_mmap_ro_strict(fd,4,p,n);}
",
    )
    .unwrap();
    assert!(
        Command::new("clang")
            .current_dir(&d.0)
            .args(["-c", "import.c"])
            .status()
            .unwrap()
            .success()
    );
    let obj = fs::read(d.0.join("import.o")).unwrap();
    let mut expected = NativeExpected::default();
    expected.exports.insert("probe".into());
    expected.externs.insert("__silex_fs_mmap_ro_strict".into());
    verify_native_object(&obj, silex_ir::HOST, &expected).unwrap();
    expected.externs.clear();
    assert_eq!(
        verify_native_object(&obj, silex_ir::HOST, &expected).unwrap_err(),
        "undeclared import __silex_fs_mmap_ro_strict"
    );
}

// DER and SPDM fixture encoding follows the M110 signed evidence tests.
use std::{fs, path::PathBuf, process::Command};

const MODES: [&str; 2] = ["--dev", "--release"];
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
impl Fixture {
    fn new() -> Self {
        let dir = PathBuf::from(env!("CARGO_BIN_EXE_silexc"))
            .parent()
            .unwrap()
            .join(format!(
                "m120-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
const DRIVER: &str = r"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
extern uint32_t probe(const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv){
 static uint8_t data[5][262145];
 size_t n[5];
 if(argc!=6)return 3;
 for(int i=0;i<5;i++){
  n[i]=atoi(argv[i+1]);
  if(n[i]>sizeof data[i] || fread(data[i],1,n[i],stdin)!=n[i])return 3;
 }
 return probe(data[0],n[0],data[1],n[1],data[2],n[2],data[3],n[3],data[4],n[4]);
}";
use std::{
    io::Write,
    process::{Output, Stdio},
};
fn run(mut cmd: Command, input: &[u8]) -> Output {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}
impl Fixture {
    fn openssl(&self, args: &[&str], input: &[u8]) -> Vec<u8> {
        let mut cmd = Command::new("openssl");
        cmd.current_dir(&self.0).args(args);
        let o = run(cmd, input);
        assert!(
            o.status.success(),
            "{args:?} {}",
            String::from_utf8_lossy(&o.stderr)
        );
        o.stdout
    }
    fn build(&self, mode: &str, src: &str, exe: bool, private: bool) {
        fs::write(self.0.join("m.sx"), src).unwrap();
        let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .env("SILEX_CACHE_DIR", "")
            .args([
                "build",
                "m.sx",
                mode,
                "--diag=json",
                "--no-cache",
                "--max-stack-bytes=73728",
                if exe { "--emit=exe" } else { "--emit=obj" },
            ])
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        if private {
            assert!(
                !o.status.success() && msg.contains("E0308_PRIVATE_FIELD"),
                "{msg}"
            );
            return;
        }
        assert!(o.status.success(), "{mode} {msg}");
        if exe {
            // The compiler propagates an unknown frame or unresolved edge to
            // the entry total as "unbounded". Require numeric values for both.
            assert!(msg.contains("\"host_stack\":[{\"entry\":\"main\""));
            assert!(!msg.contains("unbounded") && !msg.contains("\"frame_bytes\":null"));
            let stack = msg
                .split_once("\"max_call_chain_bytes\":")
                .unwrap()
                .1
                .split([',', '}'])
                .next()
                .unwrap()
                .parse::<usize>()
                .expect("all frames and edges must be known");
            eprintln!("{mode} stack {stack}");
            assert!(stack > 0 && stack <= 73728, "{msg}");
        }
    }
    fn probes(&self) {
        fs::write(self.0.join("driver.c"), DRIVER).unwrap();
        for mode in MODES {
            self.build(mode, STACK, true, false);
            self.build(mode,"module m import std.tee {VerifiedGpuIdentityV2}; fn forge()->VerifiedGpuIdentityV2{VerifiedGpuIdentityV2{seal:0u8}}",false,true);
            self.build(mode, PROBE, false, false);
            assert!(
                Command::new("cc")
                    .current_dir(&self.0)
                    .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                    .status()
                    .unwrap()
                    .success()
            );
        }
    }
    fn check(&self, label: &str, parts: [&[u8]; 5], ok: bool) {
        for mode in MODES {
            let mut cmd = Command::new(self.0.join(format!("probe{mode}")));
            cmd.args(parts.map(|p| p.len().to_string()));
            let o = run(cmd, &parts.concat());
            assert_eq!(
                o.status.code(),
                Some(i32::from(ok)),
                "{mode} {label} {} {}",
                o.status,
                String::from_utf8_lossy(&o.stderr)
            );
        }
    }
}

const STACK: &str = r"module m
import std.tee {verify_gpu_evidence_v2}
fn main(sink root:RootCap)->i32{
 let b=[0u8;48];
 match verify_gpu_evidence_v2(b[..],b[..],b[..],1u8,1800000000u64,b[..32],b[..]){
 Option::None=>0i32,Option::Some(id)=>1i32}
}";
const PROBE: &str = r#"module m
import std.tee {verify_gpu_evidence_v2,VerifiedGpuIdentityV2}
export "C" fn probe(let raw:Slice[u8],let root:Slice[u8],let a:Slice[u8],let b:Slice[u8],let want:Slice[u8])->u32 {
 let nonce=[b[2];32];
 match verify_gpu_evidence_v2(raw,root,a,b[0],1800000000u64,nonce[..],want[..48]){
 Option::None=>0u32,
 Option::Some(id)=>{
 let envelope=id.envelope_sha256();
 let n=id.nonce();
 let r=id.responder_nonce();
 let m=id.measurement_record_sha384();
 let o=id.opaque_data_sha384();
 let f=id.fwid();
 let h=id.leaf_cert_sha256();
 let responder=[8u8;32];
 let fw=[9u8;48];
 if id.chain_len()==b[1] && id.covered_edge_mask()==b[0] && id.all_edges_covered()==(b[3]==1u8) && ct_eq_bytes(envelope[..],want[129..])==1u8 && id.unverified_device_ordinal()==3u32 && id.measurement_block_count()==want[128] && ct_eq_bytes(n[..],nonce[..])==1u8 && ct_eq_bytes(r[..],responder[..])==1u8 && ct_eq_bytes(m[..],want[..48])==1u8 && ct_eq_bytes(o[..],want[48..96])==1u8 && ct_eq_bytes(f[..],fw[..])==1u8 && ct_eq_bytes(h[..],want[96..128])==1u8 {1u32}else{2u32}
 }}
}"#;
type Bytes = Vec<u8>;
fn der(tag: u8, value: &[u8]) -> Bytes {
    let mut v = vec![tag];
    match value.len() {
        n @ 0..128 => v.push(u8::try_from(n).unwrap()),
        n @ 128..256 => v.extend([129, u8::try_from(n).unwrap()]),
        n => {
            v.push(130);
            v.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    v.extend(value);
    v
}
fn seq(items: &[Bytes]) -> Bytes {
    der(48, &items.concat())
}
fn oid(b: &[u8]) -> Bytes {
    der(6, b)
}
fn int(n: u8) -> Bytes {
    if n < 128 {
        der(2, &[n])
    } else {
        der(2, &[0, n])
    }
}
fn dn(name: &str) -> Bytes {
    seq(&[der(49, &seq(&[oid(&[85, 4, 3]), der(12, name.as_bytes())]))])
}
fn ext(id: &[u8], critical: bool, v: &[u8]) -> Bytes {
    let mut fields = vec![oid(id)];
    if critical {
        fields.push(der(1, &[255]));
    }
    fields.push(der(4, v));
    seq(&fields)
}
impl Fixture {
    fn pem(&self, cert: &[u8]) -> Bytes {
        let body = self.openssl(&["base64"], cert);
        [
            b"-----BEGIN CERTIFICATE-----\n".as_slice(),
            &body,
            b"-----END CERTIFICATE-----\n",
        ]
        .concat()
    }
    fn key(&self, name: &str) -> Bytes {
        self.openssl(
            &[
                "genpkey",
                "-algorithm",
                "EC",
                "-pkeyopt",
                "ec_paramgen_curve:secp384r1",
                "-pkeyopt",
                "ec_param_enc:named_curve",
                "-out",
                name,
            ],
            &[],
        );
        self.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
    }
    fn signed(&self, key: &str, tbs: Bytes, sha384: bool) -> Bytes {
        let mut sig = vec![0];
        sig.extend(self.openssl(
            &[
                "dgst",
                if sha384 { "-sha384" } else { "-sha256" },
                "-sign",
                key,
            ],
            &tbs,
        ));
        seq(&[tbs, algo(sha384), der(3, &sig)])
    }

    fn cert(
        &self,
        name: &str,
        parent: &str,
        key: &[u8],
        serial: u8,
        extensions: &[Bytes],
        case: &str,
    ) -> Bytes {
        let start = if case == "not yet valid" {
            b"280101000000Z"
        } else {
            b"240101000000Z"
        };
        let end = if case == "expired" {
            b"260101000000Z"
        } else {
            b"350101000000Z"
        };
        let tbs = seq(&[
            der(160, &int(2)),
            int(serial),
            algo(true),
            dn(parent),
            seq(&[der(23, start), der(23, end)]),
            dn(if case == "self-issued" { parent } else { name }),
            key.to_vec(),
            der(163, &seq(extensions)),
        ]);
        self.signed(parent, tbs, true)
    }
    fn ca(&self, name: &str, parent: &str, key: &[u8], serial: u8, case: &str) -> Bytes {
        let path = if case == "path zero" { 0 } else { 4 };
        let mut extensions = vec![ext(&[85, 29, 19], true, &seq(&[der(1, &[255]), int(path)]))];
        if case != "missing usage" {
            let usage = if case == "no crl sign" {
                [2, 4]
            } else {
                [1, 6]
            };
            extensions.push(ext(&[85, 29, 15], true, &der(3, &usage)));
        }
        self.cert(name, parent, key, serial, &extensions, case)
    }
    fn leaf(&self, key: &[u8], parent: &str, issuer_key: &[u8], case: &str) -> Bytes {
        let fw = seq(&[
            int(1),
            issuer_key.to_vec(),
            seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(4, &[9; 48])]),
        ]);
        let mut extensions = Vec::new();
        if case != "missing usage" {
            extensions.push(ext(&[85, 29, 15], true, &der(3, &[7, 128])));
        }
        extensions.push(ext(&[103, 129, 5, 5, 4, 1], false, &fw));
        self.cert("leaf", parent, key, 5, &extensions, case)
    }
    fn crl(&self, issuer: &str, serial: u8, case: &str) -> Bytes {
        let strong = case == "sha384";
        let this_update = if case == "future" {
            b"280101000000Z"
        } else {
            b"260101000000Z"
        };
        let mut fields = vec![int(1), algo(strong), dn(issuer), der(23, this_update)];
        if case != "no next" {
            fields.push(der(
                23,
                match case {
                    "expired" => b"260201000000Z",
                    "equal" => b"270115080000Z",
                    _ => b"300101000000Z",
                },
            ));
        }
        let mut entry = vec![
            int(if case == "revoked" { serial } else { 99 }),
            der(23, b"260101000000Z"),
        ];
        if matches!(case, "indirect" | "entry critical") {
            entry.push(seq(&[ext(
                &[85, 29, if case == "indirect" { 29 } else { 100 }],
                case == "entry critical",
                &seq(&[der(164, &dn("other"))]),
            )]));
        }
        fields.push(seq(&[seq(&entry)]));
        let mut extensions = vec![ext(&[85, 29, 20], false, &int(1))];
        match case {
            "delta" => extensions.push(ext(&[85, 29, 27], false, &int(1))),
            "idp" => extensions.push(ext(&[85, 29, 28], false, &seq(&[der(132, &[255])]))),
            "critical" => extensions.push(ext(&[42, 3, 6], true, &int(1))),
            _ => (),
        }
        if matches!(case, "large" | "oversized") {
            // Keep the outer DER length representable in two octets even for
            // a maximum-length P-384 signature (104 bytes plus BIT STRING framing).
            let padded = |n| {
                let mut exts = extensions.clone();
                exts.push(ext(&[42, 3, 6], false, &der(4, &vec![0; n])));
                let mut body = fields.clone();
                body.push(der(160, &seq(&exts)));
                seq(&body)
            };
            let overhead = padded(64000).len() - 64000;
            let target = if case == "large" { 65_536 } else { 65_537 };
            // Aim for a 103-byte DER signature plus three BIT STRING bytes.
            // Re-sign the same body until the variable-length signature fits.
            let tbs = padded(target - 4 - algo(false).len() - 106 - overhead);
            for _ in 0..64 {
                let crl = self.signed(issuer, tbs.clone(), false);
                if crl.len() == target {
                    return crl;
                }
            }
            panic!("could not produce a {target}-byte CRL");
        }
        fields.push(der(160, &seq(&extensions)));
        self.signed(
            if case == "wrong signer" {
                "leaf"
            } else {
                issuer
            },
            seq(&fields),
            strong,
        )
    }
    fn report(&self, record: &[u8], opaque: &[u8], count: u8, changes: &[(usize, u8)]) -> Bytes {
        let mut r = vec![17, 224, 1, 255];
        r.extend([7; 32]);
        r.extend([3, 17, 96, 0, 3, count]);
        r.extend(&record.len().to_le_bytes()[..3]);
        r.extend(record);
        r.extend([8; 32]);
        r.extend(u16::try_from(opaque.len()).unwrap().to_le_bytes());
        r.extend(opaque);
        for &(i, v) in changes {
            r[i] = v;
        }
        let sig = self.openssl(&["dgst", "-sha384", "-sign", "leaf"], &r);
        let mut p = 2;
        for _ in 0..2 {
            assert_eq!(sig[p], 2);
            let end = p + 2 + usize::from(sig[p + 1]);
            let scalar = &sig[(p + 2).max(end.saturating_sub(48))..end];
            r.resize(r.len() + 48 - scalar.len(), 0);
            r.extend(scalar);
            p = end;
        }
        assert_eq!(p, sig.len());
        r
    }
    fn expected(&self, record: &[u8], opaque: &[u8], leaf: &[u8], count: u8) -> Bytes {
        [
            self.openssl(&["dgst", "-sha384", "-binary"], record),
            self.openssl(&["dgst", "-sha384", "-binary"], opaque),
            self.openssl(&["dgst", "-sha256", "-binary"], leaf),
            vec![count],
        ]
        .concat()
    }
}
fn algo(sha384: bool) -> Bytes {
    seq(&[oid(&[
        42,
        134,
        72,
        206,
        61,
        4,
        3,
        if sha384 { 3 } else { 2 },
    ])])
}
fn envelope(report: &[u8], pem: &[u8]) -> Bytes {
    let mut raw = b"SXGA".to_vec();
    raw.extend(1u32.to_le_bytes());
    raw.extend(3u32.to_le_bytes());
    raw.extend([7; 32]);
    for part in [report, pem] {
        raw.extend(u32::try_from(part.len()).unwrap().to_le_bytes());
    }
    raw.extend(report);
    raw.extend(pem);
    raw
}

#[test]
fn gpu_edges() {
    let f = Fixture::new();
    f.probes();
    let names = ["root", "l1", "l2", "l3"];
    let keys = names.map(|name| f.key(name));
    let lk = f.key("leaf");
    let root = f.ca("root", "root", &keys[0], 1, "");
    let record = [1, 1, 5, 0, 1, 2, 0, 11, 12, 254, 1, 3, 0, 128, 0, 0];
    let opaque = [&[7, 0, 1, 0, 12, 20, 0, 48, 0][..], &[9; 48]].concat();
    let report = f.report(&record, &opaque, 2, &[]);
    let crls = names.map(|name| f.crl(name, 99, ""));
    for depth in 1..=4 {
        let k = u8::try_from(depth + 1).unwrap();
        let full = (1u8 << depth) - 1;
        let leaf = f.leaf(&lk, names[depth - 1], &keys[depth - 1], "");
        let mut certs = vec![leaf.clone()];
        for i in (1..depth).rev() {
            certs.push(f.ca(
                names[i],
                names[i - 1],
                &keys[i],
                u8::try_from(i + 1).unwrap(),
                "",
            ));
        }
        let pem = |chain: &[Bytes]| chain.iter().flat_map(|cert| f.pem(cert)).collect::<Bytes>();
        let omitted = pem(&certs);
        certs.push(root.clone());
        let chain = [omitted.clone(), f.pem(&root)].concat();
        let raw = envelope(&report, &chain);
        let bundle = crls[..depth].concat();
        let want = |raw: &[u8]| {
            [
                f.expected(&record, &opaque, &leaf, 2),
                f.openssl(&["dgst", "-sha256", "-binary"], raw),
            ]
            .concat()
        };
        let expected = want(&raw);
        let check = |label: &str, crl: &[u8], mask: u8, ok| {
            f.check(
                label,
                [
                    &raw,
                    &root,
                    crl,
                    &[mask, k, 7, u8::from(mask == full)],
                    &expected,
                ],
                ok,
            );
        };
        check("full", &bundle, full, true);
        if depth != 4 {
            continue;
        }
        check("three edges", &crls[..3].concat(), 14, true);
        check("sparse", &[&crls[0][..], &crls[3]].concat(), 9, true);
        check("root edge only", &crls[0], 0b1000, true);
        check("large single CRL", &f.crl("root", 2, "large"), 0b1000, true);
        check(
            "oversized single CRL",
            &f.crl("root", 2, "oversized"),
            0b1000,
            false,
        );

        // Only the root issues a required CRL. A missing non-root KeyUsage
        // therefore cannot fail the cRLSign check. The root needs both.
        let root_only = [0b1000, k, 7, 0];
        let reject_cert = |label: &str, index: usize, replacement: Bytes| {
            let mut changed = certs.clone();
            changed[index] = replacement;
            let evidence = envelope(&report, &pem(&changed));
            let expected = [
                f.expected(&record, &opaque, &changed[0], 2),
                f.openssl(&["dgst", "-sha256", "-binary"], &evidence),
            ]
            .concat();
            // Pin the replacement too, so a bad root reaches self-verification.
            f.check(
                label,
                [&evidence, &changed[4], &crls[0], &root_only, &expected],
                false,
            );
        };
        for (label, index) in [("intermediate signature", 2), ("pinned root signature", 4)] {
            let mut bad = certs[index].clone();
            *bad.last_mut().unwrap() ^= 1;
            reject_cert(label, index, bad);
        }
        reject_cert(
            "L2 pathLen zero above L3",
            2,
            f.ca("l2", "l1", &keys[2], 3, "path zero"),
        );
        reject_cert(
            "intermediate missing usage",
            2,
            f.ca("l2", "l1", &keys[2], 3, "missing usage"),
        );
        reject_cert(
            "root missing usage",
            4,
            f.ca("root", "root", &keys[0], 1, "missing usage"),
        );
        for case in ["missing usage", "self-issued", "expired", "not yet valid"] {
            reject_cert(case, 0, f.leaf(&lk, "l3", &keys[3], case));
        }
        reject_cert(
            "FWID bound to another SPKI",
            0,
            f.leaf(&lk, "l3", &keys[2], ""),
        );

        let mut other_fw = opaque.clone();
        *other_fw.last_mut().unwrap() ^= 1;
        // report() applies edits before signing. The SXGA nonce and the
        // expected nonce stay at [7; 32] when the request nonce changes.
        for (label, data, edits) in [
            ("SPDM FWID mismatch", &other_fw, &[][..]),
            ("signed request nonce mismatch", &opaque, &[(4, 6)][..]),
        ] {
            let evidence = envelope(&f.report(&record, data, 2, edits), &chain);
            let expected = [
                f.expected(&record, data, &leaf, 2),
                f.openssl(&["dgst", "-sha256", "-binary"], &evidence),
            ]
            .concat();
            f.check(
                label,
                [&evidence, &root, &crls[0], &root_only, &expected],
                false,
            );
        }
        let mut no_sign = certs.clone();
        no_sign[1] = f.ca("l3", "l2", &keys[3], 4, "no crl sign");
        let hopper = envelope(&report, &pem(&no_sign));
        let hw = want(&hopper);
        f.check(
            "H100",
            [&hopper, &root, &crls[..2].concat(), &[12, 5, 7, 0], &hw],
            true,
        );
        f.check(
            "no BROM cRLSign",
            [&hopper, &root, &bundle, &[15, 5, 7, 1], &hw],
            false,
        );
        for i in 0..4 {
            let mut revoked = crls.clone();
            revoked[i] = f.crl(names[i], u8::try_from(i + 2).unwrap(), "revoked");
            check(names[i], &revoked.concat(), full, false);
        }
        for case in [
            "future",
            "equal",
            "expired",
            "entry critical",
            "indirect",
            "delta",
            "idp",
            "critical",
            "wrong signer",
            "no next",
        ] {
            let mut bad = crls.clone();
            bad[0] = f.crl("root", 2, case);
            check(case, &bad.concat(), full, false);
        }
        for mask in [0, 7, 31] {
            check("invalid mask", &bundle, mask, false);
        }
        // These bundles have exactly the CRLs a verifier ignoring bad bits would use.
        check("missing root edge", &crls[1..].concat(), 7, false);
        check("out of range", &crls[0], 24, false);
        check("trailing byte", &[&crls[0][..], &[0]].concat(), 8, false);
        let mut strong = crls.clone();
        strong[0] = f.crl("root", 2, "sha384");
        check("SHA-384 CRL", &strong.concat(), full, true);
        check("short", &crls[..3].concat(), full, false);
        check("extra", &bundle, 14, false);
        let mut swapped = crls.clone();
        swapped.swap(0, 1);
        check("order", &swapped.concat(), full, false);
        for bad in [
            vec![],
            vec![48, 128, 0, 0],
            vec![48, 129, 1, 0],
            vec![0; 262_145],
            [&bundle[..], &[0]].concat(),
            [&bundle[..], &crls[0]].concat(),
        ] {
            check("framing", &bad, full, false);
        }
        let params = [full, k, 7, 1];
        let mut other_pin = root.clone();
        *other_pin.last_mut().unwrap() ^= 1;
        f.check(
            "different pin",
            [&raw, &other_pin, &bundle, &params, &expected],
            false,
        );
        f.check(
            "omitted root",
            [
                &envelope(&report, &omitted),
                &root,
                &bundle,
                &params,
                &expected,
            ],
            false,
        );
        let mut wrong = expected.clone();
        wrong[0] ^= 1;
        f.check(
            "digest only",
            [&raw, &root, &bundle, &params, &wrong],
            false,
        );
        f.check(
            "nonce only",
            [&raw, &root, &bundle, &[full, k, 6, 1], &expected],
            false,
        );
        let mut bad = raw.clone();
        bad[52 + report.len() - 1] ^= 1;
        f.check(
            "signature",
            [&bad, &root, &bundle, &params, &expected],
            false,
        );
    }
}

const SNAPSHOT: &str = r#"
fn main(sink root:RootCap)->i32 {
 let fs:cap Fs[ReadOnly,Root("ROOT")]=cap_fs(root);
 let path=b"data";
 let r=fs_open(fs,path[..],FS_OPEN_READ);
 let h=match sink r{Ok(x)=>sink x,Err(e)=>return 100i32+e};
 let mapped=fs_mmap_ro_strict(sink h,4usize);
 let m=match sink mapped{Ok(x)=>sink x,Err(e)=>return e};
 let bytes=mmap_as_slice(m);
 let expected=b"abcd";
 let ok=ct_eq_bytes(bytes,expected[..]);
 match mmap_close(sink m){Ok(_)=>if ok==1u8 {42i32}else{88i32},Err(_)=>99i32}
}
"#;

fn snapshots(sandbox: bool) {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let d = wasi::temp();
    let root = d.0.canonicalize().unwrap();
    let root = root.to_str().unwrap();
    let grant = format!(r#"Fs[ReadOnly, Root("{root}")]"#);
    let extra = if sandbox { r#""Sandbox","# } else { "" };
    d.grant(&format!("{extra}{grant:?}"));
    let path = d.0.join("data");
    let run = |code| {
        let o = Command::new(d.0.join("out/m")).output().unwrap();
        assert_eq!(o.status.code(), Some(code), "{o:?}");
    };
    for mode in MODES {
        for name in ["fs_mmap_ro", "fs_mmap_ro_strict"] {
            d.source(
                &SNAPSHOT
                    .replace("ROOT", root)
                    .replace("fs_mmap_ro_strict", name),
            );
            d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--emit=exe",
                    "--out",
                    "out",
                    "--no-cache",
                ],
                "",
                None,
            );
            d.run(&["verify", "out/m", "--manifest", "silex.toml"], "", None);
        }
        if !sandbox {
            use silex_codegen_mlir::native_verify::verify_native_executable;
            let image = fs::read(d.0.join("out/m")).unwrap();
            verify_native_executable(&image, silex_ir::HOST, true).unwrap();
            assert_eq!(
                verify_native_executable(&image, silex_ir::HOST, false).unwrap_err(),
                "unauthorized or missing runtime unit"
            );
        }
        fs::write(&path, b"abcd").unwrap();
        let chmod = |bits| fs::set_permissions(&path, fs::Permissions::from_mode(bits)).unwrap();
        for bits in [0o600, 0o400, 0o644, 0o620, 0o602, 0o2600, 0o4600] {
            chmod(bits);
            if bits & 0o6000 != 0 && fs::metadata(&path).unwrap().permissions().mode() & 0o6000 == 0
            {
                continue;
            }
            run(if bits & 0o6022 == 0 { 42 } else { 1 });
        }
        chmod(0o600);
        let link = d.0.join("link");
        fs::hard_link(&path, &link).unwrap();
        run(1);
        fs::remove_file(&link).unwrap();
        fs::write(&path, []).unwrap();
        run(22);
        fs::write(&path, b"abcde").unwrap();
        run(27);
        fs::rename(&path, &link).unwrap();
        symlink("link", &path).unwrap();
        run(140);
        fs::remove_file(&path).unwrap();
        fs::remove_file(&link).unwrap();
    }
}
#[test]
fn strict_host() {
    snapshots(false);
}
#[test]
fn strict_sandbox() {
    snapshots(true);
}

#[test]
fn strict_metadata_and_cleanup() {
    let d = wasi::temp();
    let (before, after) = silex_codegen_mlir::FS_RUNTIME
        .split_once("#define MMAP_RO_MAX_BYTES")
        .unwrap();
    let src = [
        before,
        r"
#include <assert.h>
static int fault, observations, closes, releases, seals;
static int observe(int fd,struct stat *s) {
    assert(!closes && !seals);
    int rc=fstat(fd,s);
    if (++observations==2) {
        switch(fault) {
        case 1: return -1;
        case 2: s->st_dev++; break;
        case 3: s->st_ino++; break;
        case 4: s->st_uid++; break;
        case 5: s->st_gid++; break;
        case 6: s->st_mode ^= 0100; break;
        case 7: s->st_nlink++; break;
        case 8: s->st_size++; break;
#ifdef __APPLE__
        case 9: s->st_mtimespec.tv_nsec++; break;
        case 10: s->st_ctimespec.tv_nsec++; break;
#else
        case 9: s->st_mtim.tv_nsec++; break;
        case 10: s->st_ctim.tv_nsec++; break;
#endif
        }
    }
    return rc;
}
static int finish(int fd) {
    assert(!closes++);
    assert(!close(fd));
    if(fault==11){errno=EIO;return -1;}
    return 0;
}
static int release(void *p,size_t n){releases++;return munmap(p,n);}
static int seal(void *p,size_t n,int prot) {
    assert(observations==2 && !closes && prot==PROT_READ);
    seals++;
    return mprotect(p,n,prot);
}
#define close finish
#define fstat(fd,s) observe(fd,s)
#define munmap release
#define mprotect seal
#define MMAP_RO_MAX_BYTES",
        after,
        r#"
int main(void) {
    struct stat st={.st_uid=123,.st_nlink=1,.st_mode=0600};
    assert(!silex_fs_strict_meta_ok(&st,456));
    assert(silex_fs_strict_meta_ok(&st,123));
    st.st_mode=0644;
    assert(silex_fs_strict_meta_ok(&st,123));
    st.st_mode=02600;
    assert(!silex_fs_strict_meta_ok(&st,123));
    st.st_mode=04600;
    assert(!silex_fs_strict_meta_ok(&st,123));
    st.st_mode=0620;
    assert(!silex_fs_strict_meta_ok(&st,123));
    st.st_mode=0602;
    assert(!silex_fs_strict_meta_ok(&st,123));
    st.st_mode=0600;
    st.st_nlink=2;
    assert(!silex_fs_strict_meta_ok(&st,123));
    st.st_nlink=0;
    assert(!silex_fs_strict_meta_ok(&st,123));
    st.st_nlink=1;
    st.st_uid=0;
    assert(silex_fs_strict_meta_ok(&st,456));
    st.st_mode=0444;
    assert(silex_fs_strict_meta_ok(&st,456));
    uint64_t ptr=1;
    size_t len=1;
    assert(__silex_fs_mmap_ro_strict(2,4,&ptr,&len)==SX_EBADF);
    assert(!ptr && !len && !closes);
    for(fault=1;fault<=13;fault++){
        observations=closes=releases=seals=0;
        ptr=len=1;
        int fd=open("data",O_RDWR|O_CREAT|O_TRUNC,0600);
        assert(fd>=3 && write(fd,"abcd",4)==4);
        int rc=__silex_fs_mmap_ro_strict(fd,4,fault==12?NULL:&ptr,fault==13?NULL:&len);
        assert(rc==(fault<=10?SX_EPERM:fault==11?SX_EIO:SX_EINVAL));
        assert(closes==1 && releases==(fault<=11) && seals==(fault==11));
        assert(ptr==(fault==12) && len==(fault==13));
    }
}
"#,
    ]
    .concat();
    fs::write(d.0.join("probe.c"), src).unwrap();
    for (bin, args) in [
        (
            "clang",
            &[
                "-std=c11",
                "-D_GNU_SOURCE",
                "-D_DARWIN_C_SOURCE",
                "-O2",
                "probe.c",
                "-o",
                "probe",
            ][..],
        ),
        ("./probe", &[]),
    ] {
        assert!(
            Command::new(bin)
                .current_dir(&d.0)
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    }
}
