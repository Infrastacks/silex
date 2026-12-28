#![forbid(unsafe_code)]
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
                "m103-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }
    fn build(&self, src: &str, args: &[&str], error: Option<&str>) {
        fs::write(self.0.join("m.sx"), src).unwrap();
        let input = if self.0.join("silex.toml").exists() {
            "."
        } else {
            "m.sx"
        };
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .current_dir(&self.0)
            .args(["build", input, "--emit=obj", "--diag=json", "--no-cache"])
            .args(args)
            .env("SILEX_CACHE_DIR", "")
            .output()
            .unwrap();
        let msg = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(out.status.success(), error.is_none(), "{args:?} {msg}");
        if let Some(e) = error {
            assert!(msg.contains(e), "{args:?} {src} {msg}");
        }
    }
}

#[test]
fn freestanding() {
    Fixture::new().build(
        r#"module m
import core.tee {parse_sev_snp_report,parse_tdx_tdreport,parse_tdx_quote_v4}
export "C" fn parse(let raw:Slice[u8])->u32 {
 match parse_sev_snp_report(raw){Option::Some(p)=>{return p.version;},Option::None=>{}};
 match parse_tdx_tdreport(raw){Option::Some(t)=>{return t.report_version as u32;},Option::None=>{}};
 match parse_tdx_quote_v4(raw){Option::Some(q)=>q.report_data[0] as u32,Option::None=>0u32}
}"#,
        &[
            "--release",
            "--freestanding",
            "--target=x86_64-unknown-none-elf",
        ],
        None,
    );
}
#[test]
fn sealed_identity() {
    let f = Fixture::new();
    for mode in MODES {
        let construct = "fn forge()->VerifiedSevSnpIdentity{
            VerifiedSevSnpIdentity{version:2u32,guest_svn:0u32,policy:0u64,reported_tcb:0u64,
                chip_id:[0u8;64],measurement:[0u8;48],report_data:[0u8;64]}
        }";
        let read = "fn read(let id:VerifiedSevSnpIdentity)->u64{id.reported_tcb}";
        let write = "fn change(inout id:VerifiedSevSnpIdentity){id.reported_tcb=0u64;}";
        let dma = "fn forge(let dma:Slice[u8]@dma_shared)->VerifiedSevSnpIdentity{
            dma_read_pod[VerifiedSevSnpIdentity](dma,0usize)
        }";
        for (body, code) in [
            (construct, "E0308"),
            (read, "E0308"),
            (write, "E0308"),
            (dma, "E0308"),
            (
                "fn forge(){var a:Arena[512]=Arena::new();arena_alloc_slice[VerifiedSevSnpIdentity](inout a,1);}",
                "E0225",
            ),
        ] {
            f.build(
                &format!("module m import std.tee {{VerifiedSevSnpIdentity}} {body}"),
                &[mode],
                Some(code),
            );
        }
    }
}

#[test]
fn arena_field_visibility() {
    let f = Fixture::new();
    fs::write(f.0.join("silex.toml"), "").unwrap();
    fs::write(
        f.0.join("other.sx"),
        r"module other
pub struct Sealed { n:u64, bytes:[u8;8] }
struct Hidden { pub x:u64 }
pub struct Token { pub seal:Hidden }
pub struct Open { pub n:u64 }
pub fn local(){var a:Arena[64]=Arena::new();arena_alloc_slice[Sealed](inout a,1);arena_alloc_slice[Token](inout a,1);}",
    )
    .unwrap();
    for mode in MODES {
        for ty in ["Open", "Sealed", "Token", "Wrapper", "[Sealed;2]", "Holder[Sealed]"] {
            f.build(&format!("module m import other {{Sealed,Token,Open,local}};
                struct Wrapper {{ pub inner:Sealed }}
                struct Holder[T] {{ pub inner:T }}
                fn test(){{local();var a:Arena[64]=Arena::new();arena_alloc_slice[{ty}](inout a,1);}}"),
                &[mode], (ty != "Open").then_some("E0225"));
        }
        f.build(
            "module m import other {Sealed};
             fn mk[T](){var a:Arena[64]=Arena::new();arena_alloc_slice[T](inout a,1);}
             fn test(){mk[Sealed]();}",
            &[mode],
            Some("E0225"),
        );
    }
}

// The probe returns 0 for None, 1 for exact field matches, 2 for a bad parse.
// A field mismatch must never satisfy a rejection case.
const PROBE: &str = r#"module m
import core.tee {parse_sev_snp_report, parse_tdx_tdreport, parse_tdx_quote_v4}
import std.tee {verify_sev_snp_report_with_vcek,verified_snp_version,verified_snp_guest_svn,
 verified_snp_policy,verified_snp_reported_tcb,verified_snp_chip_id,verified_snp_measurement,verified_snp_report_data}
fn same(let a:Slice[u8],let b:Slice[u8])->bool {ct_eq_bytes(a,b)==1u8}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let key:Slice[u8],let data:Slice[u8],let meas:Slice[u8])->u32 {
 if op==0u32 {
  return match parse_sev_snp_report(raw){
   Option::None=>0u32,
   Option::Some(p)=>if same(p.family_id[..],raw[16..32]) && same(p.image_id[..],raw[32..48])
    && same(p.sig_r[..],raw[672..720]) && same(p.sig_s[..],raw[744..792]) {1u32}else{2u32}
  };
 }
 if op==1u32 {
  return match verify_sev_snp_report_with_vcek(raw,key,data,meas){
   Option::None=>0u32,
   Option::Some(id)=>{
    let chip=verified_snp_chip_id(id);
    let m=verified_snp_measurement(id);
    let d=verified_snp_report_data(id);
    if verified_snp_version(id)==(raw[0] as u32) && verified_snp_guest_svn(id)==0x07060504u32
     && verified_snp_policy(id)==0x0f0e0d0c0b030908u64 && verified_snp_reported_tcb(id)==0x8c8b8a8988878685u64
     && same(chip[..],raw[416..480]) && same(m[..],raw[144..192]) && same(d[..],raw[80..144]) {1u32}else{2u32}
   }
  };
 }
 // Intel TDX Module v1.5 ABI 348551-004, Tables 3.29 (TDREPORT_STRUCT),
 // 3.31 (REPORTMACSTRUCT at 0), 3.30 (TEE_TCB_INFO at 256),
 // 3.33 and 3.34 (TDINFO_STRUCT and TDINFO_BASE at 512).
 if op==2u32 {
  return match parse_tdx_tdreport(raw){
   Option::None=>0u32,
   Option::Some(t)=>if t.report_type==0x81u8 && t.report_subtype==1u8 && t.report_version==2u8
    && same(t.cpu_svn[..],raw[16..32]) && same(t.tee_tcb_info_hash[..],raw[32..80])
    && same(t.tee_info_hash[..],raw[80..128]) && same(t.report_data[..],raw[128..192])
    && same(t.tee_tcb_svn[..],raw[264..280]) && same(t.mrseam[..],raw[280..328])
    && same(t.mrsignerseam[..],raw[328..376]) && t.seam_attributes==0x84838281807f7e7du64
    && t.td_attributes==0x11100f0e0d0c0b0au64 && t.xfam==0x1918171615141312u64
    && same(t.mrtd[..],raw[528..576]) && same(t.mrconfigid[..],raw[576..624])
    && same(t.mrowner[..],raw[624..672]) && same(t.mrownerconfig[..],raw[672..720])
    && same(t.rtmr0[..],raw[720..768])
    && same(t.rtmr1[..],raw[768..816])
    && same(t.rtmr2[..],raw[816..864])
    && same(t.rtmr3[..],raw[864..912]) {1u32}else{2u32}
  };
 }
 // Intel TDX DCAP Quote Library API 1.20, Appendix A.3, A.3.1 and A.3.2.
 // Quote v4 has a 48-byte header followed by the 584-byte TD10 body.
 match parse_tdx_quote_v4(raw){
  Option::None=>0u32,
  Option::Some(q)=>if same(q.tee_tcb_svn[..],raw[48..64]) && same(q.mrseam[..],raw[64..112])
   && same(q.mrsignerseam[..],raw[112..160]) && q.seam_attributes==0xa7a6a5a4a3a2a1a0u64
    && q.td_attributes==0xafaeadacabaaa9a8u64 && q.xfam==0xb7b6b5b4b3b2b1b0u64
   && same(q.mrtd[..],raw[184..232]) && same(q.mrconfigid[..],raw[232..280])
   && same(q.mrowner[..],raw[280..328]) && same(q.mrownerconfig[..],raw[328..376])
   && same(q.rtmr0[..],raw[376..424])
    && same(q.rtmr1[..],raw[424..472])
    && same(q.rtmr2[..],raw[472..520])
    && same(q.rtmr3[..],raw[520..568]) && same(q.report_data[..],raw[568..632]) {1u32}else{2u32}
 }
}
"#;

// Pass independent byte slices across the C ABI without embedding large
// literals in the compiler input or using unsafe Rust.
const DRIVER: &str = r"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
extern uint32_t probe(uint32_t, const uint8_t*,size_t,const uint8_t*,size_t,
                      const uint8_t*,size_t,const uint8_t*,size_t);
int main(int argc,char **argv) {
    uint8_t b[4096];
    if(argc!=5) return 3;
    size_t k=atoi(argv[2]),d=atoi(argv[3]),m=atoi(argv[4]);
    size_t n=fread(b,1,sizeof b,stdin);
    if(n>=sizeof b || n<k+d+m) return 3;
    return probe(atoi(argv[1]),b+k+d+m,n-k-d-m,b,k,b+k,d,b+k+d,m);
}
";

struct Probe {
    fixture: Fixture,
}
impl Probe {
    fn new(mode: &str) -> Self {
        let f = Fixture::new();
        f.build(PROBE, &[mode], None);
        fs::write(f.0.join("driver.c"), DRIVER).unwrap();
        assert!(
            Command::new("cc")
                .current_dir(&f.0)
                .args(["driver.c", "m.o", "-o", "probe"])
                .status()
                .unwrap()
                .success()
        );
        Self { fixture: f }
    }
    #[track_caller]
    fn check(&self, op: u32, raw: &[u8], args: [&[u8]; 3], valid: bool) {
        use std::{io::Write, process::Stdio};
        let mut child = Command::new(self.fixture.0.join("probe"))
            .arg(op.to_string())
            .args(args.map(|a| a.len().to_string()))
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        for bytes in args.into_iter().chain([raw]) {
            stdin.write_all(bytes).unwrap();
        }
        drop(stdin);
        assert_eq!(
            child.wait().unwrap().code(),
            Some(i32::from(valid)),
            "op={op} len={}",
            raw.len()
        );
    }
    #[track_caller]
    fn parse(&self, op: u32, raw: &[u8], valid: bool) {
        self.check(op, raw, [&[]; 3], valid);
    }
}
fn pattern(n: usize) -> Vec<u8> {
    (0u8..251).cycle().take(n).collect()
}

#[test]
fn tdreport() {
    let mut raw = pattern(1024);
    raw[0] = 0x81;
    raw[495..512].fill(0);
    for mode in MODES {
        let p = Probe::new(mode);
        p.parse(2, &raw, true);
        p.parse(2, &raw[..1023], false);
        p.parse(2, &[&raw[..], &[0]].concat(), false);
        for (offset, value) in [(0, 0), (0, 0x80), (512, 11)]
            .into_iter()
            .chain((495..512).map(|i| (i, 1)))
        {
            let mut bad = raw.clone();
            bad[offset] = value;
            p.parse(2, &bad, false);
        }
    }
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
const KEY: &str = "04298cc4b2d647d79cf1e9f2cc607a8cc7899923c78bea3724991030ffc2e31af9cbd4c251176b361965216d9c48b3856535c1ccd53111881d8fe47e76054716a83f386392ecca48339c6807609a39c4e544ffa3335e2fa4208b275b0f7baf3928";
const OTHER: &str = "048431041db829c6830021c82ff5b3f4d98321d0e4e244e8b0a0bd1c3cc0f988674bc136c83fc1ec666a1694db092dc44cd70f8b4e53c5e635f1cb5b90d14bceac67e3fb10f9cfdaff8bfbeb1284b038c6bbbd155e8e2b439cc7047fda646ed53b";

// OpenSSL secp384r1, dgst -sha384 -sign over the 672-byte prefix.
// v2 r has a sign octet, v3 r is only 47 bytes. Verify the DER independently.
const V2: &str = "3065023100f07c7a770b9da965c79c325a19d03131d398bd0a41d068e4851ad40a1a7bc950a40be456c5bf1fff0e330629ae109f9302304736389e62b70c8c4239d87a5071d884cb68724bc0d6d172453a31d05231703f912ab6207855f746b5b70f555c131527";
const V3: &str = "3063022f2761236b72918d371e581dd05dd12bebd5865cc038b65f90d4c4d087fa957fde0ef22343b99dd20a8fadd2c7b039f1023053b76da45430dd0a381f11ff6903267374a20c5e87946c258a8fcd5e6f77c9ded706ea98912c70e2c1728a670c2543b9";
const EDGE_KEY: &str = "0475900f5d0b89d7ebc21b9a8ac354f99deb627aad94c3270d058c63cf3f84514c6ea6c93e623579f05be47fc1481598a28e38326e282550b767fde1b872d868e71ede811cc823943a1d3266366abbd69d534768bb0aa3e2f5221a5b059a523bd2";
const MAX_DER: &str = "3066023100989b5428c2523cd7929c6b68b519b73e59eea3013557d142e5b078725748b3d79a62b0146c35c0ec03869903c1ca79b102310096e0b69e251733bf887f52b0e24f7b6c3cd10be98c8259a9108122207318756a48a4d3a2a6a3e62b4af6614c9cb3b676";
const SHORT_S: &str = "30630230303c4d9ce20bd0290e98c98ff28a839c4328f437bdf39bcd9aa83238c35325ed4bb360fb498771550f533d55f1b3f036022f7022d7518f290fe818805e42d4eaa0a60fad546f50a165ad091bdfd9a8f4ff6c4b7904a6bab5dde57fc65f0475ff38";

fn signed(f: &Fixture, version: u32, key: &str, der: &str) -> Vec<u8> {
    let sig = hex(der);
    let mut b = pattern(672);
    b[..4].copy_from_slice(&version.to_le_bytes());
    b[10] = 3;
    b[48..52].fill(0);
    b[52..56].copy_from_slice(&1u32.to_le_bytes());
    let spki = [
        hex("3076301006072a8648ce3d020106052b81040022036200"),
        hex(key),
    ]
    .concat();
    for (name, bytes) in [("pub.der", &spki), ("sig.der", &sig), ("msg", &b)] {
        fs::write(f.0.join(name), bytes).unwrap();
    }
    assert!(
        Command::new("openssl")
            .current_dir(&f.0)
            .args([
                "dgst",
                "-sha384",
                "-keyform",
                "DER",
                "-verify",
                "pub.der",
                "-signature",
                "sig.der",
                "msg"
            ])
            .status()
            .unwrap()
            .success()
    );
    b.resize(1184, 0);
    let mut pos = 2;
    for off in [672, 744] {
        let len = sig[pos + 1] as usize;
        pos += 2;
        for (i, byte) in sig[pos..pos + len].iter().rev().take(48).enumerate() {
            b[off + i] = *byte;
        }
        pos += len;
    }
    assert_eq!(pos, sig.len());
    b
}

#[test]
fn snp() {
    let f = Fixture::new();
    let raw = signed(&f, 2, KEY, V2);
    let v3 = signed(&f, 3, KEY, V3);
    let max = signed(&f, 2, EDGE_KEY, MAX_DER);
    let short = signed(&f, 2, EDGE_KEY, SHORT_S);
    // SNP stores each scalar little-endian. Bytes 719 and 791 are r_be[0] and s_be[0].
    assert!(raw[719] >= 128);
    assert_eq!(v3[719], 0);
    assert_eq!(hex(MAX_DER).len(), 104);
    assert!(max[719] >= 0x80 && max[791] >= 0x80);
    assert_eq!(short[791], 0);
    assert!((1..0x80).contains(&short[790]));
    drop(f);
    let key = hex(KEY);
    let data = &raw[80..144];
    let meas = &raw[144..192];
    let args = [key.as_slice(), data, meas];
    for mode in MODES {
        let p = Probe::new(mode);
        for good in [&raw, &v3] {
            p.parse(0, good, true);
            p.check(1, good, args, true);
        }
        for good in [&max, &short] {
            p.check(1, good, [&hex(EDGE_KEY), data, meas], true);
        }
        let reject = |b: &[u8]| {
            p.parse(0, b, false);
            p.check(1, b, args, false);
        };
        reject(&raw[..1183]);
        reject(&[&raw[..], &[0]].concat());
        for (off, val) in [
            (0, 1),
            (0, 4),
            (3, 1),
            (51, 1),
            (55, 1),
            (48, 1),
            (52, 0),
            (52, 2),
            (10, 7),
            (10, 11),
        ]
        .into_iter()
        .chain((720..744).chain(792..816).map(|i| (i, 1)))
        {
            let mut b = raw.clone();
            b[off] = val;
            reject(&b);
        }
        for off in [384, 672, 744] {
            let mut b = raw.clone();
            b[off] ^= 1;
            p.check(1, &b, args, false);
        }
        for off in [672, 744] {
            let mut b = raw.clone();
            b[off..off + 48].fill(0);
            p.check(1, &b, args, false);
        }
        p.check(1, &raw, [&hex(OTHER), data, meas], false);
        p.check(1, &raw, [&[], data, meas], false);
        for i in 0..3 {
            let mut bad = args;
            let mut bytes = args[i].to_vec();
            bytes[0] ^= 1;
            bad[i] = &bytes;
            p.check(1, &raw, bad, false);
            let long = [args[i], &[0]].concat();
            bad[i] = &long;
            p.check(1, &raw, bad, false);
            bad[i] = &args[i][1..];
            p.check(1, &raw, bad, false);
        }
    }
}

fn set_outer_lengths(b: &mut [u8]) {
    let n = u32::try_from(b.len()).unwrap();
    b[632..636].copy_from_slice(&(n - 636).to_le_bytes());
    b[766..770].copy_from_slice(&(n - 770).to_le_bytes());
}

#[test]
fn quote_v4() {
    // Three auth bytes, six-byte inner header, four certificate bytes.
    let mut raw = pattern(1233);
    raw[..8].copy_from_slice(&[4, 0, 2, 0, 0x81, 0, 0, 0]);
    raw[764..766].copy_from_slice(&6u16.to_le_bytes());
    raw[1218..1220].copy_from_slice(&3u16.to_le_bytes());
    raw[1223..1225].copy_from_slice(&5u16.to_le_bytes());
    raw[1225..1229].copy_from_slice(&4u32.to_le_bytes());
    set_outer_lengths(&mut raw);
    for mode in MODES {
        let p = Probe::new(mode);
        for kind in 1..=5 {
            let mut b = raw.clone();
            b[1223] = kind;
            p.parse(3, &b, true);
        }
        for (off, val) in [
            // Change only the high byte of each multi-byte field.
            (1, 1),
            (3, 1),
            (7, 1),
            (765, 1),
            (1224, 1),
            (0, 3),
            (0, 5),
            (2, 3),
            (4, 0),
            (168, 169),
            (764, 5),
            (764, 7),
            (1223, 0),
            (1223, 6),
        ] {
            let mut b = raw.clone();
            b[off] = val;
            p.parse(3, &b, false);
        }
        for (off, val) in [
            (632, 0u32),
            (632, 596),
            (632, 598),
            (632, u32::MAX),
            (766, 462),
            (766, 464),
            (766, u32::MAX),
            (1225, 0),
            (1225, 3),
            (1225, 5),
            (1225, u32::MAX),
        ] {
            let mut b = raw.clone();
            b[off..off + 4].copy_from_slice(&val.to_le_bytes());
            p.parse(3, &b, false);
        }
        for len in [8u16, u16::MAX] {
            let mut b = raw.clone();
            b[1218..1220].copy_from_slice(&len.to_le_bytes());
            p.parse(3, &b, false);
        }
        for n in [0, 47, 631, 635, 769, 1153, 1217, 1219, 1226, 1232, 1234] {
            let mut b = raw.clone();
            b.resize(n, 0);
            p.parse(3, &b, false);
            if n >= 770 {
                set_outer_lengths(&mut b);
                p.parse(3, &b, false);
            }
        }
        // Empty certificate with all enclosing lengths consistent.
        let mut empty = raw[..1229].to_vec();
        empty[1225..].fill(0);
        set_outer_lengths(&mut empty);
        p.parse(3, &empty, false);

        // Exact minimum with empty auth data and one certificate byte.
        let mut b = raw[..1227].to_vec();
        b[1218..].copy_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 42]);
        set_outer_lengths(&mut b);
        p.parse(3, &b, true);
    }
}
