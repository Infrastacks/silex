#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

const X86: &str = "x86_64-unknown-none-elf";
const VCEK: &str = "verify_sev_snp_report_with_cert_table";
const VLEK: &str = "verify_sev_snp_report_with_vlek_cert_table";
const CHAIN: &str = "verify_sev_snp_report_with_chain_ex";

fn call(name: &str, table: &str) -> String {
    let ca = if name == CHAIN { "b[..]," } else { "" };
    let csp = if name == VLEK { "b[..]," } else { "" };
    format!("{name}(b[..],{table},{ca}b[..],b[..],1800000000u64,0u8,{csp}b[..],b[..48],0u64)")
}

#[test]
fn private_snapshot() {
    let d = wasi::temp();
    d.grant("");
    for name in [VCEK, VLEK] {
        d.source(&format!("import std.tee {{{name}}} fn test(let dma:Slice[u8]@dma_shared){{let b=[0u8;64];let id={};}}",call(name,"dma[..]")));
        d.run(
            &["check", "m.sx", "--freestanding", "--no-cache"],
            X86,
            Some("E0414_DMA_DIRECT_ACCESS"),
        );
    }
}

const LIMIT: usize = 48_128;
const OBJ_LIMIT: usize = 65_536;
const BUDGET: &str = "E0606_STACK_BUDGET_EXCEEDED";

#[test]
fn hosted_stack() {
    let d = wasi::temp();
    d.grant("");
    for name in [CHAIN, VCEK, VLEK] {
        d.source(&format!("import std.tee {{{name}}} fn main(sink root:RootCap)->i32{{let b=[0u8;64];match {}{{Option::None=>0i32,Option::Some(id)=>1i32}}}}",call(name,"b[..]")));
        for mode in ["--dev", "--release"] {
            let build = |limit: usize, error| {
                d.run(
                    &[
                        "build",
                        "m.sx",
                        mode,
                        "--no-cache",
                        "--emit=exe",
                        &format!("--max-stack-bytes={limit}"),
                    ],
                    "",
                    error,
                )
            };
            let measure = |log: String| {
                assert!(
                    !log.contains("unbounded") && !log.contains("\"frame_bytes\":null"),
                    "{log}"
                );
                log.split_once("\"max_call_chain_bytes\":")
                    .unwrap()
                    .1
                    .split([',', '}'])
                    .next()
                    .unwrap()
                    .parse::<usize>()
                    .unwrap()
            };
            let size = measure(build(LIMIT, None));
            eprintln!("{name} {mode} {size} B");
            assert!((1..=LIMIT).contains(&size));
            assert_eq!(measure(build(size, None)), size);
            build(size - 1, Some(BUDGET));
        }
    }
}

// Export a live entry with runtime arguments. The JSON host_stack estimate
// precedes code generation. E0606 also accounts for the emitted ELF frames.
#[test]
fn freestanding_stack() {
    let d = wasi::temp();
    d.grant("");
    let mut sizes = vec![];
    for name in [CHAIN, VCEK, VLEK] {
        let args = if name == CHAIN {
            "report,t,ca,ark,crl,now,gen,data,m,minimum"
        } else if name == VLEK {
            "report,t,ark,crl,now,gen,ca,data,m,minimum"
        } else {
            "report,t,ark,crl,now,gen,data,m,minimum"
        };
        d.source(&format!("import std.tee {{{name}}} export \"C\" fn verify(let report:Slice[u8],let t:Slice[u8],let ca:Slice[u8],let ark:Slice[u8],let crl:Slice[u8],copy now:u64,copy gen:u8,let data:Slice[u8],let m:Slice[u8],copy minimum:u64)->bool{{match {name}({args}){{Option::None=>false,Option::Some(id)=>true}}}}"));
        let build = |budget: usize| {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&d.0)
                .env("SILEX_CACHE_DIR", "")
                .args([
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--target",
                    X86,
                    "--emit=obj",
                    "--diag=json",
                    "--no-cache",
                    &format!("--max-stack-bytes={budget}"),
                ])
                .output()
                .unwrap();
            if out.status.success() {
                return None;
            }
            let log = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
            assert!(log.contains(BUDGET), "{log}");
            let required = log
                .split_once(" requires ")
                .unwrap_or_else(|| panic!("{log}"))
                .1
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            assert!(required > budget, "{log}");
            Some(required)
        };
        // The first error can name an inner function. Follow each lower bound
        // until the complete entry fits, then prove the exact boundary.
        let at_limit = build(OBJ_LIMIT);
        let mut size = at_limit.unwrap_or(40_000);
        while let Some(required) = build(size) {
            size = required;
        }
        eprintln!("{name} {X86} obj {size} B");
        let obj = std::fs::read(d.0.join("m.o")).unwrap();
        let frames = stack_sizes(&obj);
        assert!(frames.contains_key("verify") && frames.values().all(|n| *n <= size as u64));
        assert_eq!(build(size - 1), Some(size));
        sizes.push((name, size, at_limit));
    }
    assert!(
        sizes
            .iter()
            .all(|(_, size, error)| *size <= OBJ_LIMIT && error.is_none()),
        "{sizes:?}"
    );
    // Also verify freestanding PVH executable `build --diag=json` ceiling (matching M151).
    for name in [CHAIN, VCEK, VLEK] {
        d.source(&format!(
            "import std.tee {{{name}}} fn main(sink root:RootCap){{let b=[0u8;64];let ok=match {}{{Option::None=>false,Option::Some(id)=>true}};if ok{{trap();}}}}",
            call(name, "b[..]")
        ));
        let build_pvh = |limit: usize, error| {
            d.run(
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--boot-format=pvh",
                    "--no-cache",
                    "--emit=exe",
                    &format!("--max-stack-bytes={limit}"),
                ],
                X86,
                error,
            )
        };
        let log = build_pvh(OBJ_LIMIT, None);
        assert!(
            !log.contains("unbounded") && !log.contains("\"frame_bytes\":null"),
            "{log}"
        );
        let size = log
            .split_once("\"max_call_chain_bytes\":")
            .unwrap()
            .1
            .split([',', '}'])
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        eprintln!("{name} {X86} pvh ir={size} B");
        assert!((1..=LIMIT).contains(&size));
        // Prove the exact freestanding PVH E0606 boundary (IR + Clang .stack_sizes <= OBJ_LIMIT).
        let mut exact = size;
        loop {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&d.0)
                .env("SILEX_CACHE_DIR", "")
                .args([
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--boot-format=pvh",
                    "--target",
                    X86,
                    "--emit=exe",
                    "--diag=json",
                    "--no-cache",
                    &format!("--max-stack-bytes={exact}"),
                ])
                .output()
                .unwrap();
            if out.status.success() {
                break;
            }
            let err = String::from_utf8([out.stdout, out.stderr].concat()).unwrap();
            assert!(err.contains(BUDGET), "{err}");
            let required = err
                .split_once(" requires ")
                .unwrap_or_else(|| panic!("{err}"))
                .1
                .split_whitespace()
                .next()
                .unwrap()
                .parse::<usize>()
                .unwrap();
            assert!(required > exact && required <= OBJ_LIMIT, "{err}");
            exact = required;
        }
        eprintln!("{name} {X86} pvh exact={exact} B");
        build_pvh(exact, None);
        build_pvh(exact - 1, Some(BUDGET));
    }
}

#[allow(dead_code)]
mod signed {
    use super::{
        X86,
        machine::snp::{Guest, Stop},
        tee_abi_ref, wasi,
    };
    include!("common/tdx_quote.rs");
    include!("common/snp_vlek.rs");

    use std::fmt::Write as _;
    const CHANNEL: &str = "import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_drop,snp_channel_seal_report_request_ex,snp_channel_open_report_response}";
    fn capture(f: &Fixture, select: u8, raw: &[u8], certs: &[u8]) -> Bytes {
        let d = wasi::temp();
        d.grant("\"Unsafe\",\"Declassify\"");
        let mut plain = message(1, None);
        plain[164] = select;
        let request = crypt(f, &plain, true);
        let source = format!(
            r"{CHANNEL}
 fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){{
 let u=cap_unsafe(root);
 let d=cap_declassify(root);
 var key:[u8;32]@enclave=[0u8;32];
 var ch:SnpGuestChannel@enclave=snp_channel();
 var buf=[0u8;16384];
 let data=[8u8;64];
 if !tee_snp_take_vmpck(2u8,inout key[..]) || !snp_channel_init(inout ch,inout key[..],2u8,1u32,d){{trap();}}
 if !snp_channel_seal_report_request_ex(inout ch,data[..],0u32,{select}u8,inout buf[..4096],d){{trap();}}
 snp_channel_drop(sink ch);
 copy_to_dma(buf[..],inout dma);
 var words=[0u64;3];
 if tee_snp_extended_guest_request(inout dma,0usize,4096usize,8192usize,2usize,inout words[..])!=0u64 || words[1]!=0u64{{trap();}}
 copy_from_dma(dma,inout buf[..]);
 if buf[4148]!=6u8 || buf[8192]==0u8{{trap();}}
 }}"
        );
        let build = |program: &str| {
            d.source(program);
            d.run(
                &[
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--no-cache",
                    "--emit=exe",
                    "--boot-format=igvm",
                    "--boot-tee=sev-snp",
                    "--boot-dma-shared=16384",
                    "--max-stack-bytes=48128",
                ],
                X86,
                None,
            );
        };
        build(&source);
        // Keep the channel code unchanged. Model only AES-GCM with the unique
        // OpenSSL answer for this exact key, nonce, AAD and plaintext.
        let tee = include_str!("../std/tee.sx");
        let channel = &tee[tee.find("pub const SNP_KEY_SEL_VCEK:").unwrap()
            ..tee
                .find("// Pass a private snapshot of the response.")
                .unwrap()];
        let mut oracle = String::from(
            "fn aes256_gcm_seal(let key:Slice[u8]@enclave,let nonce:Slice[u8],let aad:Slice[u8],let plain:Slice[u8],inout ct:MutSlice[u8],inout tag:MutSlice[u8],let d:cap Declassify)->bool{for i in 0..32{if declassify(key[i],d)!=7u8{return false;}}",
        );
        for (name, bytes) in [
            ("nonce", &[1u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0][..]),
            ("aad", &plain[48..96]),
        ] {
            let expected = bytes
                .iter()
                .map(|x| format!("{x}u8"))
                .collect::<Vec<_>>()
                .join(",");
            write!(oracle,"let {name}_expected=[{expected}];for i in 0..{}{{if {name}[i]!={name}_expected[i]{{return false;}}}}",bytes.len()).unwrap();
        }
        write!(oracle,"for i in 0..64{{if plain[i]!=8u8{{return false;}}}}for i in 64..96{{let expected=if i==68usize{{{select}u8}}else{{0u8}};if plain[i]!=expected{{return false;}}}}").unwrap();
        for (name, bytes) in [("tag", &request[..16]), ("ct", &request[96..192])] {
            for (i, b) in bytes.iter().enumerate() {
                write!(oracle, "{name}[{i}]={b}u8;").unwrap();
            }
        }
        oracle.push_str("true}");
        build(&source.replace(
            CHANNEL,
            &format!("import std.crypto.hash {{ct_is_zero_enclave}} {channel} {oracle}"),
        ));
        let mut secrets = [0; 4096];
        secrets[SNP_SECRETS_OFF_VERSION] = 5;
        secrets[SNP_SECRETS_OFF_VMPCK2..SNP_SECRETS_OFF_VMPCK2 + 32].fill(7);
        let mut m = Guest::with_secrets(&fs::read(d.0.join("m")).unwrap(), &secrets);
        assert_eq!(m.run(), Stop::Main);
        let sp = m.r[4];
        let response = crypt(f, &message(2, Some(raw)), true);
        let bytes = certs.to_vec();
        m.on_extended = Some(std::sync::Arc::new(move |page, pages| {
            assert_eq!(pages, 2);
            assert_eq!(page, &request);
            (response, bytes.clone(), 0, 0)
        }));
        // The boot interpreter lacks CMP AL,imm8 followed by JE/JNE rel32.
        let mut returned = false;
        for _ in 0..250_000 {
            let ins = m.load(m.ip, 8).to_le_bytes();
            if let [0x3c, imm, 0x0f, cc @ (0x84 | 0x85), a, b, c, d] = ins {
                let delta = i32::from_le_bytes([a, b, c, d]);
                m.ip += 8;
                if ((m.r[0] & 255) == u64::from(imm)) == (cc == 0x84) {
                    m.ip = m.ip.wrapping_add_signed(i64::from(delta));
                }
                continue;
            }
            if let Some(stop) = m.step() {
                assert_eq!(stop, Stop::Returned);
                returned = true;
                break;
            }
        }
        assert!(returned, "guest instruction limit");
        for i in 0..32 {
            assert_eq!(
                m.load(m.secrets.unwrap() + SNP_SECRETS_OFF_VMPCK2 as u64 + i, 1),
                0
            );
        }
        assert_eq!(m.calls.len(), 1);
        let addr = m
            .writes
            .iter()
            .map(|w| w.0)
            .find(|&a| {
                (sp - 48128..sp).contains(&a)
                    && m.load(a, 8) == u64::from_le_bytes(response[..8].try_into().unwrap())
            })
            .unwrap();
        let bytes: Bytes = (0..16384)
            .map(|i| u8::try_from(m.load(addr - 4096 + i, 1)).unwrap())
            .collect();
        assert_eq!(&bytes[..4096], &request);
        assert_eq!(&bytes[4096..8192], &response);
        assert_eq!(&bytes[8192..8192 + certs.len()], certs);
        bytes
    }
    fn program() -> String {
        format!(
            "module m {CHANNEL} {}",
            r#"
import std.tee {verify_sev_snp_report_with_cert_table,verified_snp_measurement,verified_snp_report_data,verified_snp_chip_id,verified_snp_version,verified_snp_guest_svn,verified_snp_policy,verified_snp_reported_tcb,verified_snp_launch_mit_vector,verified_snp_current_mit_vector,verify_sev_snp_report_with_vlek_cert_table,verified_snp_vlek_measurement,verified_snp_vlek_report_data,verified_snp_vlek_version,verified_snp_vlek_guest_svn,verified_snp_vlek_policy,verified_snp_vlek_reported_tcb,verified_snp_vlek_launch_mit_vector,verified_snp_vlek_current_mit_vector}
fn zero(let v:Option[u64])->bool{match v{Option::None=>false,Option::Some(x)=>x==0u64}}
fn verify(copy op:u32,let raw:Slice[u8],let certs:Slice[u8],let ark:Slice[u8],let crl:Slice[u8],let data:Slice[u8],let measurement:Slice[u8],let csp:Slice[u8])->u32{
 let gen=((op>>1u32)&1u32) as u8;
 let floor=if ((op>>2u32)&1u32)==1u32{2u64}else{1u64};
 if (op&1u32)==1u32{
 return match verify_sev_snp_report_with_vlek_cert_table(raw,certs,ark,crl,1800000000u64,gen,csp,data,measurement,floor){
 Option::None=>0u32,
 Option::Some(id)=>{
 let m=verified_snp_vlek_measurement(id);
 let r=verified_snp_vlek_report_data(id);
 
 if verified_snp_vlek_version(id)==5u32 && verified_snp_vlek_guest_svn(id)==5u32 && verified_snp_vlek_policy(id)==1u64 &&
 verified_snp_vlek_reported_tcb(id)==(if gen==1u8{0x8100000003020104u64}else{0x8103000000000201u64}) &&
 zero(verified_snp_vlek_launch_mit_vector(id)) && zero(verified_snp_vlek_current_mit_vector(id)) &&
  ct_eq_bytes(m[..],measurement)==1u8 && ct_eq_bytes(r[..],data)==1u8{1u32}else{2u32}
 }
};
 }
 match verify_sev_snp_report_with_cert_table(raw,certs,ark,crl,1800000000u64,gen,data,measurement,floor){
 Option::None=>0u32,
 Option::Some(id)=>{
 let m=verified_snp_measurement(id);
 let r=verified_snp_report_data(id);
 let chip=verified_snp_chip_id(id);
 if verified_snp_version(id)==5u32 && verified_snp_guest_svn(id)==5u32 && verified_snp_policy(id)==1u64 &&
 verified_snp_reported_tcb(id)==(if gen==1u8{0x8100000003020104u64}else{0x8103000000000201u64}) &&
 zero(verified_snp_launch_mit_vector(id)) && zero(verified_snp_current_mit_vector(id)) &&
 ct_eq_bytes(chip[..],raw[416..480])==1u8 && ct_eq_bytes(m[..],measurement)==1u8 && ct_eq_bytes(r[..],data)==1u8{1u32}else{2u32}
 }
}
}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let certs:Slice[u8],let ark:Slice[u8],let crl:Slice[u8],let data:Slice[u8],let measurement:Slice[u8],let csp:Slice[u8],let pages:Slice[u8])->u32{
 if pages.len==0usize{return verify(op,raw,certs,ark,crl,data,measurement,csp);}
 var ch:SnpGuestChannel@enclave=snp_channel();
 var key:[u8;32]@enclave=[7u8;32];
 var request=[0u8;4096];
 var report=[0u8;1184];
 let select=if op==1u32{2u8}else{1u8};
 let ok=snp_channel_init(inout ch,inout key[..],2u8,1u32,d)
 && snp_channel_seal_report_request_ex(inout ch,data,0u32,select,inout request[..],d)
 && ct_eq_bytes(request[..],pages[..4096])==1u8
 && snp_channel_open_report_response(inout ch,pages[4096..],inout report[..],d);
 snp_channel_drop(sink ch);
 if !ok || ct_eq_bytes(report[..],raw)!=1u8{return 3u32;}
 verify(op,report[..],certs,ark,crl,data,measurement,csp)
}
"#
        )
    }
    fn report(f: &Fixture, vlek: bool, family: u8, model: u8, vmpl: u8) -> Bytes {
        let key = if vlek { "vlek" } else { "vcek" };
        let mut raw = signed_report_custom(
            f,
            key,
            if vlek {
                SNP_SIGNING_KEY_VLEK
            } else {
                SNP_SIGNING_KEY_VCEK
            },
            family,
            0,
        );
        raw[393] = model;
        raw[48] = vmpl;
        if family == 26 {
            raw[384..392].copy_from_slice(&[4, 1, 2, 3, 0, 0, 0, 129]);
            raw[424..480].fill(0);
        }
        raw[672..].fill(0);
        let sig = f.openssl(&["dgst", "-sha384", "-sign", key], &raw[..672]);
        let mut p = 2;
        for base in [672, 744] {
            assert_eq!(sig[p], 2);
            let n = usize::from(sig[p + 1]);
            p += 2;
            for i in 0..n.min(48) {
                raw[base + i] = sig[p + n - 1 - i];
            }
            p += n;
        }
        assert_eq!(p, sig.len());
        raw
    }

    fn fields(vlek: bool, turin: bool) -> Vec<Bytes> {
        let field = |suffix: &[u8], value: Bytes| {
            ext(
                &[&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat(),
                false,
                &value,
            )
        };
        let mut fields = vec![
            field(&[1], int(u8::from(turin))),
            if vlek {
                field(&[5], der(22, b"Acme"))
            } else {
                field(&[4], vec![6; if turin { 8 } else { 64 }])
            },
        ];
        for (id, n) in [(1, 1), (2, 2), (3, 3), (8, 129)] {
            fields.push(field(&[3, id], int(n)));
        }
        if turin {
            fields.push(field(&[3, 9], int(4)));
        }
        fields
    }

    #[test]
    fn matrix() {
        let f = fixture();

        fs::write(
            f.0.join("silex.toml"),
            "[policy]\ncapabilities=[\"Declassify\"]\n",
        )
        .unwrap();
        probes(&f, &program());
        let ark = certificate(&f, "ark", "ark", 1, &ca_ext(1));
        let good = crl(&f, 9);
        let revoked = crl(&f, 2);
        let stale = crl_until(&f, 9, b"260101000000Z");
        let rogue = certificate(&f, "rogue", "rogue", 1, &ca_ext(1));
        let this_update = der(23, b"250101000000Z");
        let wrong = signed(
            &f,
            "rogue",
            seq(&[
                int(1),
                pss(),
                dn("rogue"),
                this_update.clone(),
                der(23, b"320101000000Z"),
                seq(&[seq(&[int(9), this_update])]),
                der(160, &seq(&[ext(&[85, 29, 20], false, &int(5))])),
            ]),
        );
        let data = [8; 64];
        let measure = [9; 48];
        for vlek in [false, true] {
            let (key, issuer, guid, other) = if vlek {
                ("vlek", "asvk", SNP_GUID_VLEK, SNP_GUID_VCEK)
            } else {
                ("vcek", "ask", SNP_GUID_VCEK, SNP_GUID_VLEK)
            };
            let ca = certificate(&f, "ark", issuer, 2, &ca_ext(0));
            let issue = |exts: &[Bytes]| certificate(&f, issuer, key, 0, exts);
            let leaf = issue(&fields(vlek, false));
            let pack = |l: &[u8], a: &[u8]| table(&[(guid, l), (SNP_GUID_ASK, a)]);
            let bare = pack(&leaf, &ca);
            let full = table(&[
                (guid, &leaf),
                (SNP_GUID_ASK, &ca),
                (SNP_GUID_CRL, &good),
                (SNP_GUID_ARK, &ark),
                ([33; 16], b"vendor"),
            ]);
            let op = u8::from(vlek);
            let raw = report(&f, vlek, 25, 1, 0);
            let bytes = capture(&f, op + 1, &raw, &full);
            f.check(
                "replay",
                op,
                [
                    &raw,
                    &bytes[8192..],
                    &ark,
                    &good,
                    &data,
                    &measure,
                    b"Acme",
                    &bytes[..8192],
                ],
                true,
            );
            let check = |label: &str, r: &[u8], t: &[u8], list: &[u8], ok| {
                f.check(
                    label,
                    op,
                    [r, t, &ark, list, &data, &measure, b"Acme", &[]],
                    ok,
                );
            };
            for model in [1, 17, 160] {
                let r = report(&f, vlek, 25, model, 0);
                check("minimal", &r, &bare, &good, true);
                check("extended", &r, &full, &good, true);
            }
            let turin = report(&f, vlek, 26, 1, 0);
            let turin_leaf = if vlek {
                leaf.clone()
            } else {
                issue(&fields(false, true))
            };
            for t in [
                pack(&turin_leaf, &ca),
                table(&[
                    (guid, &turin_leaf),
                    (SNP_GUID_ASK, &ca),
                    (SNP_GUID_ARK, &ark),
                    (SNP_GUID_CRL, &good),
                    ([33; 16], b"vendor"),
                ]),
            ] {
                f.check(
                    "Turin",
                    op + 2,
                    [&turin, &t, &ark, &good, &data, &measure, b"Acme", &[]],
                    !vlek,
                );
            }
            if vlek {
                f.check(
                    "wrong CSP",
                    op,
                    [&raw, &full, &ark, &good, &data, &measure, b"Acne", &[]],
                    false,
                );
                f.check(
                    "Turin policy",
                    3,
                    [&raw, &full, &ark, &good, &data, &measure, b"Acme", &[]],
                    false,
                );
            }
            f.check(
                "other challenge",
                op,
                [&raw, &full, &ark, &good, &[7; 64], &measure, b"Acme", &[]],
                false,
            );
            f.check(
                "wrong measurement",
                op,
                [&raw, &full, &ark, &good, &data, &[7; 48], b"Acme", &[]],
                false,
            );
            f.check(
                "tcb floor",
                op + 4,
                [&raw, &full, &ark, &good, &data, &measure, b"Acme", &[]],
                false,
            );
            check("VMPL 1", &report(&f, vlek, 25, 1, 1), &full, &good, false);
            check("stripped", &raw, &bare, &[], false);
            for (label, list) in [
                ("empty", &[][..]),
                ("revoked", &revoked),
                ("expired", &stale),
                ("wrong issuer", &wrong),
            ] {
                check(label, &raw, &full, list, false);
            }
            let reject = |label: &str, t: &[u8]| check(label, &raw, t, &good, false);
            let host = |l: &[u8], a: &[u8]| {
                table(&[
                    (guid, l),
                    (SNP_GUID_ASK, a),
                    (SNP_GUID_ARK, &rogue),
                    (SNP_GUID_CRL, &revoked),
                ])
            };
            check(
                "ignore rogue host pins",
                &raw,
                &host(&leaf, &ca),
                &good,
                true,
            );
            let evil_ca = certificate(&f, "rogue", "evil", 2, &ca_ext(0));
            let evil_leaf = certificate(&f, "evil", key, 0, &fields(vlek, false));
            let rogue_table = host(&evil_leaf, &evil_ca);
            reject("rogue chain", &rogue_table);
            for (anchor, ok) in [(&rogue, true), (&ark, false)] {
                f.check(
                    "only the policy ARK selects the root",
                    op,
                    [
                        &raw,
                        &rogue_table,
                        anchor,
                        &wrong,
                        &data,
                        &measure,
                        b"Acme",
                        &[],
                    ],
                    ok,
                );
            }
            let mut entries = vec![(guid, leaf.as_slice()), (SNP_GUID_ASK, ca.as_slice())];
            entries.extend((1..=13).map(|id| ([id; 16], b"vendor".as_slice())));
            check("15 entries", &raw, &table(&entries), &good, true);
            reject("empty leaf", &pack(&[], &ca));
            reject("empty issuer", &pack(&leaf, &[]));
            reject("no leaf", &table(&[(SNP_GUID_ASK, &ca)]));
            reject("no issuer", &table(&[(guid, &leaf)]));
            for extra in [guid, other] {
                reject(
                    "duplicate or conflicting leaf",
                    &table(&[(guid, &leaf), (SNP_GUID_ASK, &ca), (extra, &leaf)]),
                );
            }
            let mut overlap = full.clone();
            overlap.copy_within(16..20, 64);
            reject("overlapping CRL", &overlap);
            reject("truncated", &full[..full.len() - 1]);
            reject("trailing", &pack(&[leaf.as_slice(), &[0]].concat(), &ca));
            let pem = f.openssl(&["x509", "-inform", "DER", "-outform", "PEM"], &leaf);
            reject("PEM", &pack(&pem, &ca));
            for n in [8192, 8193] {
                for issuer_cert in [false, true] {
                    let mut exts = if issuer_cert {
                        ca_ext(0)
                    } else {
                        fields(vlek, false)
                    };
                    let sign = |exts: &[Bytes]| {
                        if issuer_cert {
                            certificate(&f, "ark", issuer, 2, exts)
                        } else {
                            issue(exts)
                        }
                    };
                    let pad = |size| ext(&[42, 3, 4, 5], false, &vec![42; size]);
                    exts.push(pad(4096));
                    let initial_len = sign(&exts).len();
                    *exts.last_mut().unwrap() = pad(n + 4096 - initial_len);
                    let padded = sign(&exts);
                    assert_eq!(padded.len(), n);
                    check(
                        "signed length boundary",
                        &raw,
                        &if issuer_cert {
                            pack(&leaf, &padded)
                        } else {
                            pack(&padded, &ca)
                        },
                        &good,
                        n == 8192,
                    );
                }
            }
        }
    }
}
use std::collections::BTreeMap;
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
