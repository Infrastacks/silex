#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;

#[allow(dead_code)]
mod fixtures {
    use super::tee_abi_ref;
    include!("common/tdx_quote.rs");
    include!("common/snp_vlek.rs");

    fn spdm(versions: &[&[u8]]) -> Bytes {
        let mut opaque = [&[20, 0, 48, 0][..], &[9; 48]].concat();
        for v in versions {
            opaque.extend(NVIDIA_OPAQUE_FIELD_ID_VERSION.to_le_bytes());
            opaque.extend(u16::try_from(v.len()).unwrap().to_le_bytes());
            opaque.extend_from_slice(v);
        }
        let mut raw = vec![17, 224, 1, 255];
        raw.extend([7; 32]);
        raw.extend([3, 17, 96, 0, 3, 1, 9, 0, 0, 1, 1, 5, 0, 1, 2, 0, 11, 12]);
        raw.extend([8; 32]);
        raw.extend(u16::try_from(opaque.len()).unwrap().to_le_bytes());
        raw.extend(opaque);
        raw
    }

    #[test]
    fn opaque_version() {
        let f = Fixture::new();
        fs::write(f.0.join("silex.toml"), "[policy]\ncapabilities=[]\n").unwrap();
        probes(
            &f,
            r#"module m
import core.tee {parse_spdm_measurement_report_v1}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],let d:Slice[u8],let e:Slice[u8],let g:Slice[u8],let h:Slice[u8])->u32{
 match parse_spdm_measurement_report_v1(raw){Option::None=>0u32,Option::Some(id)=>1u32}
}"#,
        );
        let check = |versions: &[&[u8]], ok| {
            let mut raw = spdm(versions);
            raw.extend([0; 96]);
            f.check(
                &format!("{versions:?}"),
                0,
                [&raw, &[], &[], &[], &[], &[], &[], &[]],
                ok,
            );
        };
        check(&[], true);
        for v in [0u16, 1, 2, 3, 4, 65535] {
            check(&[&v.to_le_bytes()], v <= NVIDIA_OPAQUE_LEGACY_MAX_VERSION);
        }
        for n in (0..=4).filter(|&n| n != NVIDIA_OPAQUE_VERSION_LEN) {
            check(&[&[0; 4][..n]], false);
        }
        check(&[&[1, 0], &[1, 0]], false);
    }

    // Decode OpenSSL's DER ECDSA signature into two fixed-width P-384 scalars.
    fn signature(f: &Fixture, key: &str, msg: &[u8]) -> Bytes {
        let sig = f.openssl(&["dgst", "-sha384", "-sign", key], msg);
        let mut out = vec![0; 96];
        let mut p = 2;
        for scalar in out.chunks_exact_mut(48) {
            assert_eq!(sig[p], 2);
            let n = usize::from(sig[p + 1]);
            p += 2;
            let len = n.min(48);
            scalar[48 - len..].copy_from_slice(&sig[p + n - len..p + n]);
            p += n;
        }
        assert_eq!(p, sig.len());
        out
    }

    const SNP: &str = r#"module m
import std.tee {verify_sev_snp_report_with_chain,verify_sev_snp_report_with_chain_ex,verify_sev_snp_report_with_vlek_chain}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let leaf:Slice[u8],let ca:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let data:Slice[u8],let measurement:Slice[u8],let csp:Slice[u8])->u32{
 let now=1800000000u64;
 if op==0u32 {
   return match verify_sev_snp_report_with_chain(raw,leaf,ca,root,crl,now,data,measurement,0u64){Option::None=>0u32,Option::Some(id)=>1u32};
 }
 if op==3u32 {
   return match verify_sev_snp_report_with_vlek_chain(raw,leaf,ca,root,crl,now,0u8,csp,data,measurement,0u64){Option::None=>0u32,Option::Some(id)=>1u32};
 }
 let generation=if op==2u32{1u8}else{0u8};
 match verify_sev_snp_report_with_chain_ex(raw,leaf,ca,root,crl,now,generation,data,measurement,0u64){Option::None=>0u32,Option::Some(id)=>1u32}
}"#;

    #[test]
    fn signed_snp() {
        let f = Fixture::new();
        probes(&f, SNP);
        let root = certificate(&f, "ark", "ark", 1, &ca_ext(1));
        let revocations = crl(&f, 9);
        let field = |suffix: &[u8], value: &[u8]| {
            ext(
                &[&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat(),
                false,
                value,
            )
        };
        for (key, turin, ops) in [
            ("vcek", false, &[0, 1][..]),
            ("vcek", true, &[2][..]),
            ("vlek", false, &[3][..]),
        ] {
            let vlek = key == "vlek";
            let issuer = if vlek { "asvk" } else { "ask" };
            let ca = certificate(&f, "ark", issuer, 2, &ca_ext(0));
            let signing = if vlek {
                SNP_SIGNING_KEY_VLEK
            } else {
                SNP_SIGNING_KEY_VCEK
            };
            let chip_len = if turin { 8 } else { SNP_REPORT_CHIP_ID_LEN };
            // Bind both sides of the HWID comparison, even in the all-zero case.
            let issue = |chip: u8, spl: Bytes| {
                let id = if vlek {
                    field(&[5], &der(22, b"Acme"))
                } else {
                    field(&[4], &[chip; SNP_REPORT_CHIP_ID_LEN][..chip_len])
                };
                let mut fields = vec![field(&[1], &int(u8::from(turin))), id, field(&[3, 1], &spl)];
                for (id, n) in [(2, 2), (3, 3), (8, 129)] {
                    fields.push(field(&[3, id], &int(n)));
                }
                if turin {
                    fields.push(field(&[3, 9], &int(4)));
                }
                certificate(&f, issuer, key, 0, &fields)
            };
            let check =
                |leaf: &[u8], version: u8, flags: u32, chip: u8, spl: u8, ok: bool, label: &str| {
                    let mut raw = vec![0; SNP_ATTESTATION_REPORT_SIZE];
                    raw[0] = version;
                    raw[4] = 5;
                    raw[8] = 1;
                    raw[52] = 1;
                    raw[SNP_REPORT_OFF_FLAGS..SNP_REPORT_OFF_FLAGS + 4]
                        .copy_from_slice(&(flags | u32::from(signing)).to_le_bytes());
                    raw[SNP_REPORT_OFF_REPORT_DATA..144].fill(8);
                    raw[144..192].fill(9);
                    raw[384..392].copy_from_slice(&if turin {
                        [4, spl, 2, 3, 0, 0, 0, 129]
                    } else {
                        [spl, 2, 0, 0, 0, 0, 3, 129]
                    });
                    raw[392] = if turin { 26 } else { 25 };
                    raw[393] = 1;
                    raw[SNP_REPORT_OFF_CHIP_ID..SNP_REPORT_OFF_CHIP_ID + chip_len].fill(chip);
                    let sig = signature(&f, key, &raw[..672]);
                    for (base, scalar) in [672, 744].into_iter().zip(sig.chunks_exact(48)) {
                        raw[base..base + 48].copy_from_slice(scalar);
                        raw[base..base + 48].reverse();
                    }
                    for &op in ops {
                        f.check(
                            &format!(
                                "{label} {key} v{version} flags={flags:#x} chip={chip} spl={spl}"
                            ),
                            op,
                            [
                                &raw,
                                leaf,
                                &ca,
                                &root,
                                &revocations,
                                &[8; 64],
                                &[9; 48],
                                b"Acme",
                            ],
                            ok,
                        );
                    }
                };
            let leaf = issue(6, int(1));
            let author = SNP_REPORT_FLAGS_AUTHOR_KEY_EN;
            let mask = SNP_REPORT_FLAGS_MASK_CHIP_KEY;
            for flags in [
                0,
                author,
                mask,
                author | mask,
                1 << 5,
                1 << 8,
                1 << 16,
                1 << 31,
            ] {
                check(
                    &leaf,
                    5,
                    flags,
                    6,
                    1,
                    flags & SNP_REPORT_FLAGS_RESERVED_MASK == 0 && (vlek || flags & mask == 0),
                    "FLAGS",
                );
            }
            if !vlek {
                check(&issue(0, int(1)), 5, 0, 0, 1, false, "zero HWID");
            }
            for version in [2, 3, 4, 5] {
                check(
                    &leaf,
                    version,
                    0,
                    6,
                    1,
                    version != 4 && !(turin && version == 2),
                    "version",
                );
            }
            for spl in [0, 1, 127, 128, 255] {
                check(&issue(6, int(spl)), 5, 0, 6, spl, true, "canonical");
            }
            // Match the unsigned value a permissive decoder could obtain.
            for (bad, spl) in [
                (&[128][..], 128),
                (&[255], 255),
                (&[0, 0], 0),
                (&[0, 5], 5),
                (&[0, 127], 127),
                (&[], 0),
                (&[0, 0, 255], 255),
            ] {
                check(
                    &issue(6, der(2, bad)),
                    5,
                    0,
                    6,
                    spl,
                    false,
                    &format!("invalid INTEGER {bad:?}"),
                );
            }
        }
    }

    const GPU: &str = r#"module m
import std.tee {verify_blackwell_gpu_evidence_v1}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let a:Slice[u8],let b:Slice[u8],let nonce:Slice[u8],let fw:Slice[u8],let digest:Slice[u8],let spare:Slice[u8])->u32{
 match verify_blackwell_gpu_evidence_v1(raw,root,a,b,1800000000u64,nonce,fw,digest){Option::None=>0u32,Option::Some(id)=>1u32}
}"#;

    fn dice(flags: bool, mask: Option<&[u8]>) -> Bytes {
        let hash = oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]);
        let list = [
            seq(&[hash.clone(), der(4, &[9; 48])]),
            seq(&[hash, der(4, &[0; 48])]),
        ]
        .concat();
        let mut fields = vec![der(166, &list)];
        if flags {
            fields.push(der(135, &[0, 128]));
        }
        if let Some(m) = mask {
            fields.push(der(138, m));
        }
        ext(&[103, 129, 5, 5, 4, 1, 1], true, &seq(&fields))
    }

    const NAMES: [&str; 5] = ["leaf", "brom", "device", "intermediate", "root"];
    fn gpu_cert(f: &Fixture, i: usize, key: &[u8], identity: &[u8], extra: Option<Bytes>) -> Bytes {
        let parent = NAMES[(i + 1).min(4)];
        let mut fields = if i == 0 {
            vec![
                ext(&[85, 29, 19], true, &seq(&[])),
                ext(&[85, 29, 15], true, &der(3, &[7, 128])),
                identity.to_vec(),
            ]
        } else {
            let mut ca = ca_ext(u8::try_from(i - 1).unwrap());
            if i < 3 {
                ca[1] = ext(&[85, 29, 15], true, &der(3, &[2, 4]));
            }
            ca
        };
        fields.extend(extra);
        let alg = seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 3])]);
        let tbs = seq(&[
            der(160, &int(2)),
            int(u8::try_from(5 - i).unwrap()),
            alg.clone(),
            dn(parent),
            seq(&[der(23, b"240101000000Z"), der(23, b"350101000000Z")]),
            dn(NAMES[i]),
            key.to_vec(),
            der(163, &seq(&fields)),
        ]);
        let mut sig = vec![0];
        sig.extend(f.openssl(&["dgst", "-sha384", "-sign", parent], &tbs));
        seq(&[tbs, alg, der(3, &sig)])
    }

    #[test]
    fn blackwell() {
        let f = Fixture::new();
        probes(&f, GPU);
        let keys = NAMES.map(|name| {
            f.openssl(
                &[
                    "genpkey",
                    "-algorithm",
                    "EC",
                    "-pkeyopt",
                    "ec_paramgen_curve:secp384r1",
                    "-out",
                    name,
                ],
                &[],
            );
            f.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
        });
        let baseline = dice(false, None);
        let certs = [0, 1, 2, 3, 4].map(|i| gpu_cert(&f, i, &keys[i], &baseline, None));
        let a = f.crl("root", int(99));
        let b = f.crl("intermediate", int(99));
        let mut report = spdm(&[]);
        let digest = f.openssl(&["dgst", "-sha384", "-binary"], &report[45..54]);
        report.extend(signature(&f, "leaf", &report));
        let check = |i: usize, identity: &[u8], extra: Option<Bytes>, ok, label: &str| {
            let mut chain = certs.clone();
            chain[i] = gpu_cert(&f, i, &keys[i], identity, extra);
            let pem = chain.each_ref().map(|c| f.pem(c)).concat();
            let mut raw = b"SXGA".to_vec();
            raw.extend(1u32.to_le_bytes());
            raw.extend(3u32.to_le_bytes());
            raw.extend([7; 32]);
            for part in [&report, &pem] {
                raw.extend(u32::try_from(part.len()).unwrap().to_le_bytes());
            }
            raw.extend(&report);
            raw.extend(pem);
            // A changed root must also be the trust anchor.
            f.check(
                label,
                0,
                [&raw, &chain[4], &a, &b, &[7; 32], &[9; 48], &digest, &[]],
                ok,
            );
        };
        check(0, &baseline, None, true, "absent");
        check(0, &dice(true, None), None, true, "flags only");
        check(0, &dice(false, Some(&[0, 112])), None, false, "mask only");
        for m in [0x70, 0xf0, 0x7f, 0x30, 0x50, 0x60] {
            check(
                0,
                &dice(true, Some(&[0, m])),
                None,
                m & TCG_DICE_FLAGS_MASK_OPMODE_BITS == TCG_DICE_FLAGS_MASK_OPMODE_BITS,
                &format!("mask {m:#x}"),
            );
        }
        for bad in [&[][..], &[0], &[8, 112], &[1, 113]] {
            check(
                0,
                &dice(true, Some(bad)),
                None,
                false,
                &format!("invalid BIT STRING {bad:?}"),
            );
        }
        for i in 0..5 {
            for critical in [false, true] {
                let extra = ext(
                    &TCG_DICE_OID_MULTI_TCB_INFO_COMP_DER[2..],
                    critical,
                    &seq(&[]),
                );
                check(
                    i,
                    &baseline,
                    Some(extra),
                    false,
                    &format!("MultiTcbInfoComp {i} critical={critical}"),
                );
            }
        }
    }

    #[test]
    fn stack() {
        let f = Fixture::new();
        for (name, args, limit) in [
            (
                "verify_sev_snp_report_with_vlek_chain",
                "b[..],b[..],b[..],b[..],b[..],1800000000u64,0u8,b[..],b[..],b[..48],0u64",
                48_128,
            ),
            (
                "verify_blackwell_gpu_evidence_v1",
                "b[..],b[..],b[..],b[..],1800000000u64,b[..32],b[..48],b[..48]",
                73_728,
            ),
            (
                "verify_tdx_quote_v5_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0]",
                98_304,
            ),
            (
                "verify_tdx_quote_v5_with_pcs_ex",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0],true",
                98_304,
            ),
        ] {
            let src = format!("module m
import std.tee {{{name}}}
fn main(sink root:RootCap)->i32{{let b=[0u8;64]; match {name}({args}){{Option::None=>0i32,Option::Some(id)=>1i32}}}}");
            for mode in MODES {
                // A numeric bound requires a resolved frame for every reachable call.
                eprintln!("{name}");
                f.build(mode, &src, limit);
            }
        }
    }
}
