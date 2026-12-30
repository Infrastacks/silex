// Shared TDX Quote v5 relaunch probe for the M142 and M143 suites.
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
