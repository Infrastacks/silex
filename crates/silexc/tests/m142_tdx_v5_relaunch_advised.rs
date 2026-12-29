#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;

#[allow(dead_code)]
mod fixtures {
    use super::tee_abi_ref;
    include!("common/tdx_quote.rs");

    #[test]
    fn stack() {
        let f = Fixture::new();
        let args = "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48]";
        for mode in MODES {
            for (name, extra, limit) in [
                (
                    "verify_tdx_quote_v5_with_pcs_ex",
                    ",false,b[..0],true",
                    98_304,
                ),
                ("verify_tdx_quote_v5_with_pcs", ",false,b[..0]", 98_304),
                ("verify_tdx_quote_v4_with_pcs", "", 81_472),
            ] {
                let src = format!(
                    "module m\nimport std.tee {{{name}}}\nfn main(sink root:RootCap)->i32{{let b=[0u8;64]; match {name}({args}{extra}){{Option::None=>0i32,Option::Some(id)=>1i32}}}}"
                );
                eprint!("{name} ");
                f.build(mode, &src, limit);
            }
        }
    }

    #[test]
    fn relaunch_identity_is_sealed() {
        let f = Fixture::new();
        let forge = "module m
import std.tee {VerifiedTdxPcsRelaunchIdentityV5}
fn forge()->VerifiedTdxPcsRelaunchIdentityV5{VerifiedTdxPcsRelaunchIdentityV5{seal:0u8}}";
        for mode in MODES {
            let (ok, msg) = f.compile(mode, forge, 0);
            assert!(!ok && msg.contains("E0308_PRIVATE_FIELD"), "{mode} {msg}");
        }
    }

    #[test]
    fn strict_consumer() {
        let f = Fixture::new();
        let src = "module m
import std.tee {VerifiedTdxPcsIdentityV5,VerifiedTdxPcsRelaunchIdentityV5}
fn strict(let id:VerifiedTdxPcsIdentityV5){}
fn pass(let r:VerifiedTdxPcsRelaunchIdentityV5){strict(r);}";
        for mode in MODES {
            f.build(
                mode,
                &src.replace(
                    "r:VerifiedTdxPcsRelaunchIdentityV5",
                    "r:VerifiedTdxPcsIdentityV5",
                ),
                0,
            );
            let (ok, msg) = f.compile(mode, src, 0);
            assert!(
                !ok && msg.contains("VerifiedTdxPcsIdentityV5")
                    && msg.contains("VerifiedTdxPcsRelaunchIdentityV5"),
                "{mode} {msg}"
            );
        }
    }

    // 0 = strict, 1 = opt-out, 2 = opt-in (current), 3 = opt-in (relaunch).
    // A wrong variant or measurement returns 2, which fails both verdicts.
    const APPRAISE: &str = r#"module m
import std.tee {verify_tdx_quote_v5_with_pcs,verify_tdx_quote_v5_with_pcs_ex,TdxPcsAppraisalV5,
 verified_tdx_v5_relaunch_tee_tcb_svn,verified_tdx_v5_relaunch_tee_tcb_svn_2,
 verified_tdx_v5_relaunch_mrtd,verified_tdx_v5_relaunch_report_data,verified_tdx_v5_relaunch_mrservicetd,
 verified_tdx_v5_relaunch_rtmr0,verified_tdx_v5_relaunch_rtmr1,verified_tdx_v5_relaunch_rtmr2,verified_tdx_v5_relaunch_rtmr3,
 verified_tdx_v5_relaunch_qe_mrsigner,verified_tdx_v5_relaunch_qe_isvsvn,
 verified_tdx_v5_relaunch_tcb_eval_data_number,verified_tdx_v5_relaunch_qe_eval_data_number}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let crl:Slice[u8],let leaf:Slice[u8],
 let ca:Slice[u8],let tcb:Slice[u8],let qe:Slice[u8],let pin:Slice[u8])->u32 {
 let data=[8u8;64];
 let measurement=[9u8;48];
 if op==0u32 {
  return match verify_tdx_quote_v5_with_pcs(raw,root,crl,ca,leaf,tcb,qe,1800000000u64,10u32,data[..],measurement[..],false,pin){
   Option::None=>0u32,Option::Some(id)=>1u32
  };
 }
 match verify_tdx_quote_v5_with_pcs_ex(raw,root,crl,ca,leaf,tcb,qe,1800000000u64,10u32,data[..],measurement[..],false,pin,op>=2u32){
  Option::None=>0u32,
  Option::Some(a)=>match a {
   TdxPcsAppraisalV5::UpToDate(id)=>if op!=3u32 && id.launch_tdx_module_version()==raw[55] {1u32}else{2u32},
   TdxPcsAppraisalV5::RelaunchAdvised(r)=>{
    if op!=3u32 {return 2u32;}
    let launch=verified_tdx_v5_relaunch_tee_tcb_svn(r);
    let current=match verified_tdx_v5_relaunch_tee_tcb_svn_2(r){Option::None=>return 2u32,Option::Some(v)=>v};
    let service=match verified_tdx_v5_relaunch_mrservicetd(r){Option::None=>return 2u32,Option::Some(v)=>v};
    let mr=verified_tdx_v5_relaunch_mrtd(r);
    let report=verified_tdx_v5_relaunch_report_data(r);
    let a0=verified_tdx_v5_relaunch_rtmr0(r);
    let a1=verified_tdx_v5_relaunch_rtmr1(r);
    let a2=verified_tdx_v5_relaunch_rtmr2(r);
    let a3=verified_tdx_v5_relaunch_rtmr3(r);
    let signer=verified_tdx_v5_relaunch_qe_mrsigner(r);
    let expected=[7u8;32];
    if r.launch_tdx_module_version()==raw[55] && r.current_tdx_module_version()==raw[639] &&
       r.tdx_module_updated()==(raw[54]!=raw[638] || raw[55]!=raw[639]) &&
       ct_eq_bytes(launch[..],raw[54..70])==1u8 && ct_eq_bytes(current[..],raw[638..654])==1u8 &&
       ct_eq_bytes(service[..],pin)==1u8 && ct_eq_bytes(mr[..],measurement[..])==1u8 &&
       ct_eq_bytes(report[..],data[..])==1u8 && ct_eq_bytes(signer[..],expected[..])==1u8 &&
       ct_eq_bytes(a0[..],raw[382..430])==1u8 && ct_eq_bytes(a1[..],raw[430..478])==1u8 &&
       ct_eq_bytes(a2[..],raw[478..526])==1u8 && ct_eq_bytes(a3[..],raw[526..574])==1u8 &&
       verified_tdx_v5_relaunch_qe_isvsvn(r)==6u16 && verified_tdx_v5_relaunch_tcb_eval_data_number(r)==12u32 &&
       verified_tdx_v5_relaunch_qe_eval_data_number(r)==11u32 {1u32}else{2u32}
   }
  }
 }
}"#;

    #[test]
    fn signed_appraisals() {
        use Verdict::*;
        let f = Fixture::new();
        fs::write(f.0.join("driver.c"), DRIVER).unwrap();
        for mode in MODES {
            f.build(mode, APPRAISE, 0);
            assert!(
                Command::new("cc")
                    .current_dir(&f.0)
                    .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                    .status()
                    .unwrap()
                    .success()
            );
        }
        let e = evidence(&f);
        let qe = f.envelope("enclaveIdentity", &e.qe_body);
        let td15 = f.quote(&e.key, &e.certs, true, 23);
        let td10 = f.quote(&e.key, &e.certs, false, 0);
        let check = |label: &str, q: &[u8], body: &str, identity: &str, verdict: Verdict| {
            let tcb = f.envelope("tcbInfo", body);
            let pin: &[u8] = if q[48] == 3 { &[23; 48] } else { &[] };
            let parts = [
                q,
                &e.root,
                &e.pck_crl,
                &e.signing,
                &e.crl,
                tcb.as_bytes(),
                identity.as_bytes(),
                pin,
            ];
            for op in [0, 1] {
                f.check(label, op, parts, matches!(verdict, Verdict::Current));
            }
            let op = if matches!(verdict, Verdict::Relaunch) {
                3
            } else {
                2
            };
            f.check(label, op, parts, !matches!(verdict, Verdict::Reject));
        };
        let one = module_identity(1, &levels(2));
        let two = module_identity(2, &levels(0));
        let info = tcb_body(1, &format!("{one},{two}"));
        let same = f.update(&td15, (1, 1), (1, 2));
        let cross = f.update(&td15, (1, 1), (2, 0));
        check("same module", &same, &info, &qe, Relaunch);
        check("cross module", &cross, &info, &qe, Relaunch);
        check("current", &td15, &info, &qe, Current);
        check("TD10 current", &td10, &info, &qe, Current);
        check(
            "TD10 stale",
            &td10,
            &tcb_body(1, &module_identity(1, &levels(4))),
            &qe,
            Reject,
        );

        // Only component 2 changes. The second platform level covers the launch.
        let mut component = td15.clone();
        component[638..654].copy_from_slice(&td15[54..70]);
        component[640] = 4;
        f.resign(&mut component, TDX_QUOTE_V5_TD15_SIGNED_LEN);
        let (high, low) = info.split_once("UpToDate").unwrap();
        let high = high.replacen(r#""svn":3"#, r#""svn":4"#, 1);
        let low = low.replacen("UpToDate", "OutOfDate", 1);
        let component_info = format!("{high}UpToDate{low}");
        check(
            "component update",
            &component,
            &component_info,
            &qe,
            Relaunch,
        );
        for status in ["Revoked", "OutOfDateConfigurationNeeded", "Unknown"] {
            check(
                status,
                &cross,
                &info.replace("OutOfDate", status),
                &qe,
                Reject,
            );
            check(
                status,
                &component,
                &component_info.replace("OutOfDate", status),
                &qe,
                Reject,
            );
        }
        // Both levels fit the current quote. The lower UpToDate level must not win.
        for status in ["Revoked", "OutOfDate"] {
            let first_bad = levels(2)
                .replace("OutOfDate", "UpToDate")
                .replacen("UpToDate", status, 1);
            check(
                "module precedence",
                &td15,
                &tcb_body(1, &module_identity(1, &first_bad)),
                &qe,
                Reject,
            );
            check(
                "platform precedence",
                &td15,
                &info.replacen("UpToDate", status, 1),
                &qe,
                Reject,
            );
        }
        let current_stale = tcb_body(
            1,
            &format!("{one},{}", two.replace("UpToDate", "OutOfDate")),
        );
        check(
            "current stale",
            &f.update(&td15, (1, 3), (2, 0)),
            &current_stale,
            &qe,
            Reject,
        );
        let stale_qe = f.envelope(
            "enclaveIdentity",
            &e.qe_body.replace("UpToDate", "OutOfDate"),
        );
        check("QE stale", &same, &info, &stale_qe, Reject);
        for (label, field, higher) in [
            ("host SGX", r#""svn":5"#, r#""svn":6"#),
            ("host PCE", r#""pcesvn":7"#, r#""pcesvn":8"#),
        ] {
            let stale = component_info.replacen(field, higher, 1);
            check(label, &component, &stale, &qe, Reject);
        }
        let mut equal = same.clone();
        equal[638..654].copy_from_slice(&same[54..70]);
        f.resign(&mut equal, TDX_QUOTE_V5_TD15_SIGNED_LEN);
        check("equal stale", &equal, &info, &qe, Reject);

        // Both SVNs independently qualify as UpToDate for every downgrade.
        check(
            "module SVN downgrade",
            &f.update(&td15, (1, 3), (1, 2)),
            &info,
            &qe,
            Reject,
        );
        check(
            "version downgrade",
            &f.update(&td15, (2, 0), (1, 3)),
            &info,
            &qe,
            Reject,
        );
        for j in 2..16 {
            let mut down = td15.clone();
            down[54 + j] = 5;
            f.resign(&mut down, TDX_QUOTE_V5_TD15_SIGNED_LEN);
            check(
                &format!("component {j} downgrade"),
                &down,
                &info,
                &qe,
                Reject,
            );
        }
    }

    enum Verdict {
        Current,
        Relaunch,
        Reject,
    }
}
