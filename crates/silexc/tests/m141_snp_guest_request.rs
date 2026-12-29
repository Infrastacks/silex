#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
#[allow(dead_code)]
mod fixtures {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");
    const REQUEST: &str = "fn request(inout dma:MutSlice[u8]@dma_shared,copy a:usize,copy b:usize,inout dst:MutSlice[u64],let u:cap Unsafe)->u64{tee_snp_guest_request(inout dma,a,b,inout dst)}";

    fn object(src: &str) -> Vec<u8> {
        use silex_codegen_mlir::native_verify::*;
        let (p, mut ir) = lower(src);
        ir.functions[0].linkage = silex_ir::Linkage::ExportC;
        ir.functions[0].name = "silex_main".into();
        let ll = silex_codegen_mlir::emit_llvm_ir_with_mode(&ir, Some(X86), true).unwrap();
        let ml = silex_codegen_mlir::emit_mlir_with_mode(&ir, true);
        for (text, anchor, guard, gs, bitmap) in [
            (
                &ll,
                "asm sideeffect \"\", \"r\"(ptr @__silex_snp_guest_req)",
                "br i1",
                "addrspace(256)",
                "store volatile i8 28",
            ),
            (
                &ml,
                "llvm.inline_asm has_side_effects \"\", \"r\"",
                "scf.if",
                "!llvm.ptr<256>",
                "arith.constant 28 : i8",
            ),
        ] {
            let (_, body) = text.split_once(anchor).unwrap();
            let (before, after) = body.split_once(guard).unwrap();
            assert!(
                before.contains("short")
                    && before.contains("large")
                    && !before.contains(gs)
                    && !before.contains("load")
                    && !before.contains("store")
            );
            let (before, after) = after.split_once(".byte 0xf3, 0x0f, 0x01, 0xd9").unwrap();
            assert!(
                before.contains(gs) && before.contains(bitmap) && before.contains("2147483665")
            );
            assert!(after.contains("r,r,~{memory}"));
            for off in [2048, 1008, 1016, 912, 920, 928, 936] {
                assert!(
                    after
                        .lines()
                        .any(|l| l.contains("store volatile") && l.contains(&format!("p{off}")))
                );
            }
        }
        let d = wasi::temp();
        fs::write(d.0.join("m.ll"), ll).unwrap();
        assert!(
            std::process::Command::new("clang")
                .current_dir(&d.0)
                .args([
                    "-target",
                    X86,
                    "-O2",
                    "-ffreestanding",
                    "-c",
                    "m.ll",
                    "-o",
                    "m.o"
                ])
                .status()
                .unwrap()
                .success()
        );
        let obj = fs::read(d.0.join("m.o")).unwrap();
        let expected = checked_expected(&p, &ir, &mut silex_diag::DiagBag::new()).unwrap();
        verify_native_object(&obj, X86, &expected).unwrap();
        let mut bare = expected_from_ir(&ir);
        bare.externs.insert("__silex_snp_guest_req".into());
        assert!(
            verify_native_object(&obj, X86, &bare)
                .unwrap_err()
                .contains("reserved")
        );
        obj
    }

    #[test]
    fn guards_and_status() {
        use silex_codegen_mlir::boot_image::*;
        let mut w = Windows::default();
        w.set_dma(8192).unwrap();
        let bytes = build_with_windows(
            &[("probe".into(), object(REQUEST))],
            Format::IgvmSevSnp,
            16384,
            w,
        )
        .unwrap();
        let mut entry = Guest::new(&bytes);
        let g = boot(&mut entry, true);
        let dma = entry.r[7];
        let out = entry.r[4] - 512;
        let invoke = |args: [u64; 6], info: u64| {
            let mut m = entry.clone();
            m.store(out, 8, 111);
            m.store(out + 8, 8, 222);
            m.writes.clear();
            for (r, v) in [7, 6, 2, 1, 8, 9].into_iter().zip(args) {
                m.r[r] = v;
            }
            m.response = [0x1234, info, 0];
            assert_eq!(m.run(), Stop::Returned);
            m
        };
        for len in [0, 1, 1 << 61] {
            let m = invoke([dma, 8192, 0, 4096, out, len], 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            let protected = |a: u64, n: usize| {
                [(m.gs, 16), (out, 16), (dma, 8192), (g - P, 3 * P)]
                    .iter()
                    .any(|&(p, size)| a < p + size && a + n as u64 > p)
            };
            assert!(!m.reads.iter().any(|&(a, n)| protected(a, n)));
            assert!(!m.writes.iter().any(|&(a, n, _)| protected(a, n)));
        }
        for (p, size, a, b) in [
            (dma, 8192, 1, 4096),
            (dma, 8192, 0, 4097),
            (dma, 8192, 0, 0),
            (dma, 4095, 0, 0),
            (dma, 4095, 0, 4096), // enough
            (dma, 8192, 8192, 0), // reqfits
            (dma, 8192, 0, 8192), // respfits
            (dma, 8192, 0, 1),    // respaligned
            (g, 4 * P, 3 * P, 0), // respapart
            (out + 8, 0, 0, 0),
            (dma, 8192, u64::MAX, 0),
            (g - P, 3 * P, 0, P),
            (g, 4 * P, 0, 3 * P),
            (1 << 51, 8192, 0, 4096),
        ] {
            let m = invoke([p, size, a, b, out, 2], 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            assert_eq!((m.load(out, 8), m.load(out + 8, 8)), (0, 0));
            assert!(m.reads.contains(&(m.gs, 8)) && m.reads.contains(&(m.gs + 8, 8)));
        }
        for (p, dst) in [
            (dma, g),
            (dma, g - P),
            (dma, dma),
            (dma, u64::MAX - 7),
            (u64::MAX - 4095, out),
        ] {
            let m = invoke([p, 8192, 0, 4096, dst, 2], 0);
            assert_eq!(m.r[0], u64::MAX);
            assert!(m.requests.is_empty());
            assert_eq!((m.load(out, 8), m.load(out + 8, 8)), (111, 222));
            assert!(
                !m.writes
                    .iter()
                    .any(|&(a, _, _)| a >= g - P && a < dma + 8192)
            );
        }
        for status in [0, 1 << 32, 2 << 32] {
            let m = invoke([dma, 8192, 0, 4096, out, 2], status);
            assert_eq!(
                (m.r[0], m.load(out, 8), m.load(out + 8, 8)),
                (0, 0x1234, status)
            );
            assert_eq!(m.calls, [[0x8000_0011, dma, dma + P, 0, 0]]);
            for off in [2048, 1008, 1016, 912, 920, 928, 936] {
                assert_eq!(m.load(g + off, 8), 0);
            }
        }
    }

    const MAIN: &str = "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){let u=cap_unsafe(root);var words=[0u64;2];let status=tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..]);if status!=0u64{trap();}}";

    #[test]
    fn link_matrix() {
        use silex_codegen_mlir::boot_image::*;
        let request = object(REQUEST);
        for len in [0, 1] {
            let short = object(
                &REQUEST
                    .replace("{tee_snp", "{var words=[0u64;2];tee_snp")
                    .replace("inout dst)", "inout words[..LEN])")
                    .replace("LEN", &len.to_string()),
            );
            let msg = build_with_windows(
                &[("short".into(), short)],
                Format::IgvmSevSnp,
                16384,
                Windows::default(),
            )
            .unwrap_err();
            assert!(
                msg.contains("__silex_snp_guest_req: undefined external symbol"),
                "{msg}"
            );
        }
        let both=object(&REQUEST.replace("{tee_snp", "{let r=mmio_region(0xfeb00000u64,4096u64,ReadWrite,u32);tee_snp_mmio_read_u32(r,0usize,inout dst);tee_snp"));
        for n in [1, 2, 64] {
            for dma in [false, true] {
                for mmio in [false, true] {
                    for (obj, needs_mmio) in [(&request, false), (&both, true)] {
                        let mut w = Windows::default();
                        w.set_vcpus(n).unwrap();
                        if dma {
                            w.set_dma(8192).unwrap();
                        }
                        if mmio {
                            w.push(DEVICE, P).unwrap();
                        }
                        let result = build_with_windows(
                            &[("probe".into(), obj.clone())],
                            Format::IgvmSevSnp,
                            16384,
                            w,
                        );
                        if dma && (!needs_mmio || mmio) {
                            let bytes = result.unwrap();
                            let mut m = Guest::vp(
                                &bytes,
                                machine::snp::VpInfo {
                                    count: n.into(),
                                    index: 0,
                                    status: 0,
                                    rcx: 48,
                                    rdx: 1 << 28,
                                },
                            );
                            assert_eq!(m.run(), Stop::Main);
                            assert_eq!(m.load(m.gs + 8, 8), (2 * u64::from(n) - 1) * P);
                            assert_eq!(m.r[7], m.registered.unwrap() + (2 * u64::from(n) + 1) * P);
                            if n == 2 && needs_mmio {
                                let g = m.registered.unwrap();
                                let dma = m.r[7];
                                m.r[2] = 0;
                                m.r[1] = P;
                                m.r[8] = m.r[4] - 512;
                                m.r[9] = 2;
                                assert_eq!(m.run(), Stop::Returned);
                                assert_eq!(m.r[0], 0);
                                assert_eq!(
                                    m.calls,
                                    [
                                        [
                                            SVM_VMGEXIT_MMIO_READ,
                                            DEVICE,
                                            4,
                                            g + GHCB_OFF_SHARED_BUFFER as u64,
                                            0
                                        ],
                                        [0x8000_0011, dma, dma + P, 0, 0],
                                    ]
                                );
                            }
                        } else {
                            let msg = result.unwrap_err();
                            assert!(msg.contains("undefined external symbol"), "{msg}");
                            if dma {
                                assert!(msg.contains("__silex_snp_ghcb"));
                            }
                            if mmio || !needs_mmio {
                                assert!(msg.contains("__silex_snp_guest_req"));
                            }
                        }
                    }
                }
            }
        }
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        for len in [0, 1, 2] {
            d.source(&MAIN.replace("words[..]", &format!("words[..{len}]")));
            for format in ["pvh", "multiboot2", "igvm"] {
                let flag = format!("--boot-format={format}");
                let mut args = vec![
                    "build",
                    "m.sx",
                    "--release",
                    "--freestanding",
                    "--emit=exe",
                    "--no-cache",
                    "--boot-dma-shared=8192",
                    &flag,
                ];
                if format == "igvm" {
                    args.push("--boot-tee=tdx");
                }
                let msg = d.run(&args, X86, Some("E0609_BOOT_IMAGE_LINK_FAILED"));
                assert!(
                    msg.contains("__silex_snp_guest_req: undefined external symbol"),
                    "{msg}"
                );
            }
        }
    }

    #[test]
    fn embedded_firewall() {
        use silex_diag::{DiagBag, ErrorCode, FileId};
        let mut d = DiagBag::new();
        let core = silex_parser::parse_module(
            FileId(0),
            "module core.extra fn f(){tee_snp_guest_request();}",
            &mut d,
        )
        .unwrap();
        let user = silex_parser::parse_module(FileId(1), "module user fn f(){}", &mut d).unwrap();
        silex_typeck::check_package_with_core(
            &[("user.sx".into(), user)],
            &[core],
            silex_typeck::BuildPolicy::default(),
            false,
            silex_ast::TargetLayout::from_triple(Some(X86)).unwrap(),
            &mut d,
        );
        assert!(
            d.items()
                .iter()
                .any(|e| e.code == ErrorCode::E0503_MANIFEST_CAP_DENIED)
        );
    }

    #[test]
    fn targets_and_spaces() {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        for (src,err) in [(REQUEST.replace(",let u:cap Unsafe",""),"E0502"),(REQUEST.replace("@dma_shared","@host"),"E0401"),(REQUEST.replace("MutSlice[u64]","MutSlice[u64]@enclave"),"E0401"),("kernel fn k(inout dma:MutSlice[u8]@gpu,inout dst:MutSlice[u64]@gpu){tee_snp_guest_request(inout dma,0usize,4096usize,inout dst);}".into(),"E0604")]{
            d.source(&src);
            d.run(&["check","m.sx","--freestanding","--no-cache"],X86,Some(err));
        }
        d.source(REQUEST);
        for (mode, target) in [
            ("--dev", X86),
            ("--release", "x86_64-unknown-linux-gnu"),
            ("--release", "aarch64-unknown-none-elf"),
            ("--release", "wasm32-wasip1"),
        ] {
            let mut args = vec!["build", "m.sx", mode, "--no-cache", "--emit=obj"];
            if target.ends_with("none-elf") {
                args.push("--freestanding");
            }
            d.run(&args, target, Some("E0604"));
        }
    }

    #[test]
    fn worker_effect() {
        // Workers cannot obtain DMA descriptors in source. Inject the effect into
        // an otherwise valid worker graph to exercise the public IR gate.
        let src=format!("{REQUEST} fn helper(let u:cap Unsafe){{tee_vmgexit(2u64);}}
        fn worker(let u:cap Unsafe,copy id:u32,copy n:u32,let input:Slice[u8]@host,inout chunk:MutSlice[u8]@host){{helper(u);}}
        fn dispatch(let u:cap Unsafe,let input:Slice[u8],inout chunk:MutSlice[u8]){{tee_smp_run(u,input,inout chunk,worker);}}");
        let (_, ir) = lower(&src);
        silex_ir::verify_ir(&ir).unwrap();
        let request = ir
            .functions
            .iter()
            .flat_map(|f| &f.blocks)
            .flat_map(|b| &b.insts)
            .find(|i| matches!(i.kind, silex_ir::IrInst::TeeSnpGuestRequest(..)))
            .unwrap();
        for name in ["worker", "helper"] {
            let mut bad = ir.clone();
            bad.functions
                .iter_mut()
                .find(|f| f.source_name == name)
                .unwrap()
                .blocks[0]
                .insts
                .push(request.clone());
            let msg = silex_ir::verify_ir(&bad).unwrap_err().join(" ");
            assert!(
                msg.contains("E0604") && msg.contains("worker effect"),
                "{msg}"
            );
        }
    }
}
const IMPORTS: &str = "import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_retire,snp_channel_drop,snp_channel_has_pending,snp_channel_is_retired,snp_channel_seal_report_request,snp_channel_open_report_response};";
const MODES: [&str; 2] = ["--dev", "--release"];
#[test]
fn stack() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (name, call) in [
        (
            "seal",
            "snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..],d)",
        ),
        (
            "open",
            "snp_channel_open_report_response(inout ch,page[..],inout report[..],d)",
        ),
    ] {
        d.source(&format!("{IMPORTS} fn main(sink root:RootCap)->i32{{let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();var page=[0u8;4096];let data=[0u8;64];var report=[0u8;1184];let ok={call};snp_channel_drop(sink ch);if ok{{1i32}}else{{0i32}}}}"));
        for mode in MODES {
            let log = d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--no-cache",
                    "--emit=exe",
                    "--max-stack-bytes=16384",
                ],
                "",
                None,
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
            eprintln!("{name} {mode} {size}");
            assert!((1..=16_384).contains(&size));
        }
    }
}

#[test]
fn linear_channel() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (ty, body, error) in [
        ("@enclave", "", "E0301"),
        (
            "@enclave",
            "let copy_ch=ch;snp_channel_drop(sink ch);snp_channel_drop(sink copy_ch);",
            "E0302",
        ),
        (
            "",
            "snp_channel_retire(inout ch);snp_channel_drop(sink ch);",
            "E04",
        ),
        (
            "@enclave",
            "let k=ch.key[0];snp_channel_drop(sink ch);",
            "E0308",
        ),
    ] {
        d.source(&format!("{IMPORTS} fn main(sink root:RootCap){{var ch:SnpGuestChannel{ty}=snp_channel();{body}}}"));
        let msg = d.run(&["check", "m.sx", "--no-cache"], "", Some(error));
        if ty.is_empty() {
            assert!(msg.contains("E0401") || msg.contains("E0412"), "{msg}");
        }
    }
}

#[allow(dead_code)]
mod hosted {
    use super::{IMPORTS, tee_abi_ref, wasi};
    // Reuse the DER primitives and subprocess harness, with separate SNP keys.
    include!("common/tdx_quote.rs");

    // OpenSSL is linked only into this independent fixture process.
    const GCM: &str = r"
#include <openssl/evp.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
int main(int argc, char **argv) {
    unsigned char key[32], iv[12]={0}, page[4096], buf[1216];
    int enc=argc==2, n=0, end=0;
    memset(key,7,sizeof key);
    assert(fread(page,1,sizeof page,stdin)==sizeof page);
    memcpy(iv,page+32,8);
    int len=page[54]+256*page[55];
    assert(len==96 || len==1216);
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    assert(ctx && EVP_CipherInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,iv,enc));
    assert(EVP_CipherUpdate(ctx,NULL,&n,page+48,48));
    assert(EVP_CipherUpdate(ctx,buf,&n,page+96,len) && n==len);
    if(!enc) assert(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,16,page));
    assert(EVP_CipherFinal_ex(ctx,buf+n,&end) && end==0);
    if(enc) assert(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,16,page));
    EVP_CIPHER_CTX_free(ctx);
    memcpy(page+96,buf,len);
    assert(fwrite(page,1,sizeof page,stdout)==sizeof page);
}";
    fn fixture() -> Fixture {
        let f = Fixture::new();
        fs::write(f.0.join("gcm.c"), GCM).unwrap();
        let mut cmd = Command::new("cc");
        cmd.current_dir(&f.0);
        if cfg!(target_os = "macos") {
            cmd.args([
                "-I/opt/homebrew/opt/openssl@3/include",
                "-L/opt/homebrew/opt/openssl@3/lib",
            ]);
        }
        assert!(
            cmd.args(["gcm.c", "-lcrypto", "-o", "gcm"])
                .status()
                .unwrap()
                .success()
        );
        f
    }
    fn crypt(f: &Fixture, page: &[u8], seal: bool) -> [u8; 4096] {
        let mut cmd = Command::new(f.0.join("gcm"));
        if seal {
            cmd.arg("seal");
        }
        let out = run(cmd, page);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        out.stdout.try_into().unwrap()
    }
    fn message(seq: u64, report: Option<&[u8]>) -> [u8; 4096] {
        let mut page = [0; 4096];
        page[32..40].copy_from_slice(&seq.to_le_bytes());
        page[48..56].copy_from_slice(&[1, 1, 96, 0, 5, 1, 96, 0]);
        page[60] = 2;
        if let Some(raw) = report {
            page[52] = 6;
            page[54..56].copy_from_slice(&1216u16.to_le_bytes());
            page[100..104].copy_from_slice(&1184u32.to_le_bytes());
            page[128..1312].copy_from_slice(raw);
        } else {
            page[96..160].fill(8);

            page[164] = 1;
        }
        page
    }

    // The RSA-PSS certificate profile follows the M117 synthetic AMD chain.
    fn certificate(
        f: &Fixture,
        issuer: &str,
        subject: &str,
        serial: u8,
        extensions: &[Bytes],
    ) -> Bytes {
        let (alg, option) = if subject == "vcek" {
            ("EC", "ec_paramgen_curve:secp384r1")
        } else {
            ("RSA", "rsa_keygen_bits:4096")
        };
        f.openssl(
            &[
                "genpkey",
                "-algorithm",
                alg,
                "-pkeyopt",
                option,
                "-out",
                subject,
            ],
            &[],
        );
        let key = f.openssl(&["pkey", "-in", subject, "-pubout", "-outform", "DER"], &[]);
        let hash = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(5, &[])]);
        let mgf = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 8]), hash.clone()]);
        let params = seq(&[
            der(160, &hash),
            der(161, &mgf),
            der(162, &int(48)),
            der(163, &int(1)),
        ]);
        let pss = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 10]), params]);
        let tbs = seq(&[
            der(160, &int(2)),
            int(serial),
            pss.clone(),
            dn(issuer),
            seq(&[der(23, b"240101000000Z"), der(23, b"340101000000Z")]),
            dn(subject),
            key,
            der(163, &seq(extensions)),
        ]);
        let mut signature = vec![0];
        signature.extend(f.openssl(
            &[
                "dgst",
                "-sha384",
                "-sign",
                issuer,
                "-sigopt",
                "rsa_padding_mode:pss",
                "-sigopt",
                "rsa_pss_saltlen:48",
            ],
            &tbs,
        ));
        seq(&[tbs, pss, der(3, &signature)])
    }
    fn certificate_chain(f: &Fixture) -> [Bytes; 3] {
        let root = certificate(f, "ark", "ark", 1, &ca_ext(1));
        let ca = certificate(f, "ark", "ask", 2, &ca_ext(0));
        let field = |suffix: &[u8], value: Bytes| {
            ext(
                &[&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat(),
                false,
                &value,
            )
        };
        let mut fields = vec![field(&[1], int(0)), field(&[4], vec![6; 64])];
        for (id, n) in [(1, 1), (2, 2), (3, 3), (8, 129)] {
            fields.push(field(&[3, id], int(n)));
        }
        let leaf = certificate(f, "ask", "vcek", 0, &fields);
        [leaf, ca, root]
    }
    fn signed_report(f: &Fixture, vmpl: u32) -> Bytes {
        let mut raw = vec![0; 1184];
        raw[0] = 5;
        raw[4] = 5;
        raw[8] = 1;
        raw[48..52].copy_from_slice(&vmpl.to_le_bytes());
        raw[52] = 1;
        raw[80..144].fill(8);
        raw[144..192].fill(9);
        raw[384..392].copy_from_slice(&[1, 2, 0, 0, 0, 0, 3, 129]);
        raw[392] = 25;
        raw[393] = 1;
        raw[416..480].fill(6);
        let sig = f.openssl(&["dgst", "-sha384", "-sign", "vcek"], &raw[..672]);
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
    const PROGRAM: &str = r"
import core.tee {parse_sev_snp_report};
import std.tee {verify_sev_snp_report_with_chain_ex};
import std.crypto.hash {ct_is_zero_enclave};

fn main(sink root:RootCap)->i32{
    let d=cap_declassify(root);
    let c=cap_stdio(root);
    let pair=stdio_take(sink c);
    let handles=match sink pair{Ok(x)=>sink x,Err(e)=>return e};
    let StdioPair{stdin,stdout}=sink handles;
    var input:Stdin=sink stdin;
    var output:Stdout=sink stdout;
    var buf=[0u8;TOTAL];
    var p=0usize;
    while p<buf.len{
        let n=match stdin_read(inout input,inout buf[p..]){Ok(x)=>x,Err(_)=>trap()};
        if n==0usize{trap();}
        p=p+n;
    }
    let _=stdin_close(sink input);
    var ch:SnpGuestChannel@enclave=snp_channel();
    let result=exercise(inout ch,buf[..],inout output,d);
    snp_channel_drop(sink ch);
    let _=stdout_close(sink output);
    result
}

fn exercise(inout ch:SnpGuestChannel@enclave,let buf:Slice[u8],inout output:Stdout,let d:cap Declassify)->i32{
    var op=buf[0];
    var vmpl=0u32;
    if op==10u8{op=0u8;vmpl=2u32;}
    let data=[8u8;64];
    let measurement=[9u8;48];
    var key:[u8;32]@enclave=[7u8;32];
    var page=[99u8;4096];
    var report=[88u8;1184];
    let zeros=[0u8;4096];
    if op>=6u8{
        var id=2u8;var len=32usize;var count=2u32;
        if op==6u8{id=4u8;}
        if op==7u8{len=31usize;}
        if op==8u8{count=0u32;}
        if op==9u8{count=8388609u32;}
        if snp_channel_init(inout ch,inout key[..len],id,count,d) || !ct_is_zero_enclave(key[..len],d) || !snp_channel_is_retired(ch,d){return 10i32;}
        return 0i32;
    }
    if !snp_channel_init(inout ch,inout key[..],2u8,2u32,d) || !ct_is_zero_enclave(key[..],d){return 11i32;}
    key[0]=5u8;
    if snp_channel_init(inout ch,inout key[..],1u8,1u32,d) || !ct_is_zero_enclave(key[..],d){return 12i32;}
    if snp_channel_seal_report_request(inout ch,data[..63],2u32,inout page[..],d) || ct_eq_bytes(page[..],zeros[..])!=1u8{return 13i32;}
    if snp_channel_seal_report_request(inout ch,data[..],4u32,inout page[..],d){return 14i32;}
    page[0]=99u8;
    if snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..4095],d) || page[0]!=99u8{return 15i32;}
    if !snp_channel_seal_report_request(inout ch,data[..],vmpl,inout page[..],d){return 16i32;}
    let original=page;
    if snp_channel_seal_report_request(inout ch,data[..],1u32,inout page[..],d) || !snp_channel_has_pending(ch,d) || ct_eq_bytes(page[..],original[..])!=1u8{return 17i32;}
    if op==0u8{
        match stdout_write(inout output,page[..]){Ok(n)=>{if n!=4096usize{return 18i32;}},Err(_)=>return 19i32}
    }
    let resp=buf[1..4097];
    if op==4u8{
        // INVALID_LEN is a transport error. The caller must retire explicitly.
        let info2=1u64<<32u64;
        if info2!=0u64 && info2!=(2u64<<32u64){snp_channel_retire(inout ch);}
    }else if op==3u8{
        if snp_channel_open_report_response(inout ch,resp,inout report[..1183],d){return 20i32;}
        for i in 0..1184{if report[i]!=88u8{return 21i32;}}
    }else{
        var end=4096usize;
        if op==5u8{end=4095usize;}
        let ok=snp_channel_open_report_response(inout ch,resp[..end],inout report[..],d);
        if op==0u8 || op==2u8{
            if !ok || snp_channel_has_pending(ch,d) || snp_channel_is_retired(ch,d){return 22i32;}
            if op==0u8{
                if vmpl==0u32{
                    match parse_sev_snp_report(report[..]){Option::None=>return 23i32,Option::Some(r)=>{if r.version!=5u32{return 24i32;}}}
                    match verify_sev_snp_report_with_chain_ex(report[..],buf[8193..CA],buf[CA..ROOT],buf[ROOT..],buf[..0],1800000000u64,0u8,data[..],measurement[..],0u64){
                        Option::None=>return 25i32,Option::Some(id)=>{}
                    }
                }else{
                    if report[48]!=2u8 || report[49]!=0u8 || report[50]!=0u8 || report[51]!=0u8{return 23i32;}
                    match parse_sev_snp_report(report[..]){Option::None=>{},Option::Some(_)=>return 24i32}
                }
                if snp_channel_open_report_response(inout ch,resp,inout report[..],d){return 26i32;}
            }else{
                if !snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..],d) || page[32]!=3u8{return 27i32;}
                if !snp_channel_open_report_response(inout ch,buf[4097..8193],inout report[..],d){return 28i32;}
                if snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..],d) || ct_eq_bytes(page[..],zeros[..])!=1u8{return 29i32;}
            }
        }else if ok{return 30i32;}
        if op!=2u8 && ct_eq_bytes(report[..],zeros[..1184])!=1u8{return 31i32;}
    }
    if !snp_channel_is_retired(ch,d) || snp_channel_has_pending(ch,d){return 32i32;}
    key[0]=1u8;
    if snp_channel_init(inout ch,inout key[..],2u8,1u32,d) || !ct_is_zero_enclave(key[..],d){return 33i32;}
    if snp_channel_seal_report_request(inout ch,data[..],0u32,inout page[..],d) || ct_eq_bytes(page[..],zeros[..])!=1u8{return 34i32;}
    0i32
}";
    #[test]
    fn authenticated_channel() {
        let f = fixture();
        let [leaf, ca, root] = certificate_chain(&f);
        let raw = signed_report(&f, 0);
        let vmpl2 = crypt(&f, &message(2, Some(&signed_report(&f, 2))), true);
        let plain = message(2, Some(&raw));
        let valid = crypt(&f, &plain, true);
        let second = crypt(&f, &message(4, Some(&raw)), true);
        let chain = [leaf.as_slice(), &ca, &root].concat();
        let program = PROGRAM
            .replace("TOTAL", &(8193 + chain.len()).to_string())
            .replace("CA", &(8193 + leaf.len()).to_string())
            .replace("ROOT", &(8193 + leaf.len() + ca.len()).to_string());
        let d = wasi::temp();
        d.grant("\"Declassify\",\"Stdio\",\"Sandbox\"");
        d.source(&format!("{IMPORTS} {program}"));
        for mode in MODES {
            d.run(
                &["build", "m.sx", mode, "--emit=exe", "--no-cache"],
                "",
                None,
            );
            let check = |op: u8, page: &[u8], case: usize| {
                let input = [&[op][..], page, &second, &chain].concat();
                let result = run(Command::new(d.0.join("m")), &input);
                assert!(
                    result.status.success(),
                    "{mode} op={op} case={case} {:?} {}",
                    result.status,
                    String::from_utf8_lossy(&result.stderr)
                );
                if op == 0 || op == 10 {
                    let vmpl = if op == 10 { 2u32 } else { 0u32 };
                    let mut expected = message(1, None);
                    expected[160..164].copy_from_slice(&vmpl.to_le_bytes());
                    assert_eq!(result.stdout, crypt(&f, &expected, true));
                    let mut request = crypt(&f, &result.stdout, false);
                    request[..16].fill(0);
                    let plaintext = &request[96..192];
                    assert_eq!(plaintext[64..68], vmpl.to_le_bytes());
                    assert_eq!(request, expected);
                }
            };
            for op in [0, 2, 3, 4, 5, 6, 7, 8, 9] {
                check(op, &valid, 0);
            }
            check(10, &vmpl2, 0);
            for offset in [
                0, 16, 31, 32, 39, 40, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 60, 61, 95, 96, 1311,
            ] {
                let mut bad = valid;
                bad[offset] ^= 1;
                check(1, &bad, offset);
            }
            // Reauthenticate malformed payloads and headers to isolate semantic checks.
            for offset in [48, 52, 56, 60, 95, 96, 100, 104, 127, 176, 208] {
                let mut bad = plain;
                bad[offset] ^= 1;
                check(1, &crypt(&f, &bad, true), offset);
            }
            check(1, &second, 4);
        }
    }

    #[test]
    fn boot_round_trip() {
        use super::machine::snp::{Guest, Stop};
        use std::fmt::Write as _;
        let f = fixture();
        let request = crypt(&f, &message(1, None), true);
        let response = crypt(&f, &message(2, Some(&[5; 1184])), true);
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        let mut init = String::new();
        for (i, b) in request[..192].iter().enumerate() {
            if *b != 0 {
                write!(init, "buf[{i}]={b}u8;").unwrap();
            }
        }
        let expected = response[..1312]
            .iter()
            .map(|b| format!("{b}u8"))
            .collect::<Vec<_>>()
            .join(",");
        d.source(&format!(
            "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){{
            let u=cap_unsafe(root);
            var buf=[0u8;8192];{init}
            copy_to_dma(buf[..],inout dma);
            var words=[99u64;2];
            var status:u64@host=tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..]);
            if status==0u64 && words[0]==0u64 && words[1]==8589934592u64{{
                status=tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..]);
            }}
            if status!=0u64 || words[0]!=0u64 || words[1]!=0u64{{trap();}}
            copy_from_dma(dma,inout buf[..]);
            let expected=[{expected}];
            for i in 0..1312{{if buf[4096+i]!=expected[i]{{trap();}}}}
            for i in 5408..8192{{if buf[i]!=0u8{{trap();}}}}
        }}"
        ));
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
                "--boot-dma-shared=8192",
            ],
            "x86_64-unknown-none-elf",
            None,
        );
        let mut m = Guest::new(&fs::read(d.0.join("m")).unwrap());
        assert_eq!(m.run(), Stop::Main);
        for busy in [false, true] {
            let mut guest = m.clone();
            let retry = std::sync::atomic::AtomicBool::new(busy);
            guest.on_request = Some(std::sync::Arc::new(move |page| {
                assert_eq!(page, &request);
                if retry.swap(false, std::sync::atomic::Ordering::Relaxed) {
                    ([0; 4096], 0, 2 << 32)
                } else {
                    (response, 0, 0)
                }
            }));
            assert_eq!(guest.run(), Stop::Returned);
            assert_eq!(guest.calls.len(), 1 + usize::from(busy));
        }
    }
}
