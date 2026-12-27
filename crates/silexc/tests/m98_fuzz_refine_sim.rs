#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
const WARNING: &str = "W0701_VACUOUS_REQUIRES";

#[test]
fn vacuity_json() {
    let d = wasi::temp();
    d.grant("");
    for (src, count) in [
        ("fn f(let a:usize) requires a<5usize && a>=5usize {}", 1),
        ("fn f() requires false {}", 1),
        ("fn f(let a:usize) requires a==0usize {}", 0),
        (
            "fn f[const N:usize]() requires N>0usize {} fn g(){if false {f[0]();} f[4]();}",
            0,
        ),
        (
            "fn f[const N:usize]() requires N>4usize {} fn g(){if false {f[0](); f[4]();}}",
            1,
        ),
    ] {
        d.source(&format!("{src} fn main(sink root:RootCap)->i32{{0i32}}"));
        for args in [
            &["check", "m.sx"][..],
            &["build", "m.sx", "--emit=exe", "--no-cache"],
        ] {
            let json = d.run(args, "", None);
            assert!(
                json.contains(&format!("\"warning_count\":{count}"))
                    && json.contains("\"diagnostics\":[")
                    && json.matches(WARNING).count() == count,
                "{src} {json}"
            );
        }
    }
}

use silex_diag::{DiagBag, FileId};
use std::{
    env, fs,
    io::{Read, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

struct SplitMix(u64);
impl SplitMix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn pick(&mut self, n: usize) -> usize {
        usize::try_from(self.next() % u64::try_from(n).unwrap()).unwrap()
    }
}
fn seed(key: &str) -> Option<u64> {
    env::var(key).ok().map(|v| {
        let s = v.replace('_', "");
        s.strip_prefix("0x")
            .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
            .unwrap()
    })
}

fn build(d: &wasi::Temp, mode: &str) {
    let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("SILEX_CACHE_DIR", "")
        .env("TMPDIR", &d.0)
        .args([
            "build",
            "m.sx",
            mode,
            "--no-cache",
            "--emit=exe",
            "--out",
            "out",
        ])
        .output()
        .unwrap();
    assert!(o.status.success(), "{mode} {o:?}");
}
fn differential(src: &str, expected: i32) {
    let run = |mode| {
        let d = wasi::temp();
        d.grant("");
        d.source(src);
        build(&d, mode);
        let o = Command::new(d.0.join("out/m"))
            .current_dir(&d.0)
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(expected), "{src} {o:?}");
        o.stdout
    };
    std::thread::scope(|scope| {
        let dev = scope.spawn(|| run("--dev"));
        let release = run("--release");
        assert_eq!(dev.join().unwrap(), release, "{src}");
    });
}
fn valid(r: &mut SplitMix) -> (String, i32) {
    let b = i32::try_from(r.pick(7) + 1).unwrap();
    let n = r.pick(3) + 1;
    let sign = if r.pick(2) == 0 { 1 } else { -1 };
    let mode = if sign == 1 { "Add" } else { "Sub" };
    let packed = r.next().to_le_bytes();
    let samples: [i32; 48] = std::array::from_fn(|_| i32::try_from(r.pick(31)).unwrap() - 15);
    let mut scalar = 0;
    for (k, block) in samples.chunks_exact(16).take(n).enumerate() {
        for (lane, &x) in block.iter().enumerate() {
            let nibble = (packed[lane / 2] >> (4 * (lane % 2))) & 15;
            scalar += x * x + x * (i32::from(nibble) - 8);
        }
        scalar += sign * i32::try_from(k).unwrap() * b;
    }
    let weights = packed.map(|x| format!("{x}u8")).join(",");
    let input = samples.map(|x| format!("{x}i8")).join(",");
    let term = if r.pick(2) == 0 {
        format!("(k as i32)*{b}i32")
    } else {
        format!("{b}i32*(k as i32)")
    };
    let src = format!(
        r"
 enum Mode {{Add,Sub}}
 fn dot(let x:Slice[i8],let n:usize,let mode:Mode)->i32
 requires n<=1152921504606846975usize && n*16<=x.len {{
 let w=[{weights}];var s=0i32;
 for k in 0..n {{
 let v=simd_load_i8x16(x,k*16);
 let acc=simd_dot_acc_i8x16(v,v,simd_splat_i32x4(0i32));
 let sum=simd_hadd_i32x4(simd_dot_acc_q4x16(w[..],0usize,v,acc));
 let t={term};
 s=s+sum+match mode{{Mode::Add=>t,Mode::Sub=> -t}};
 }} s
 }}
 fn main(sink root:RootCap)->i32{{
 let x=[{input}];let y=[f32_to_bf16(i32_to_f32({b}i32));8];
 let v=simd_bf16x8_to_f32x8(simd_load_bf16x8(y[..],0usize));
 if bf16_to_bits(f32_to_bf16(simd_hadd_f32x8(v)))!={bits}u16{{return 201i32;}}
 let result_value=dot(x[..],{n}usize,Mode::{mode});
 if result_value!={scalar}i32{{return 202i32;}}
 result_value&127i32
 }}",
        bits = (f32::from(u8::try_from(b).unwrap()) * 8.0).to_bits() >> 16
    );
    (src, scalar & 127)
}
fn fuzz_case(i: usize, r: &mut SplitMix, counts: &mut [usize; 4]) {
    let depth = [8, 24, 47, 48, 64, 120, 127, 130][r.pick(8)];
    let edge = ["0", "1", "9223372036854775807", "18446744073709551615"][r.pick(4)];
    let src = match i % 12 {
        0 | 1 => valid(r).0,
        2 => format!("fn f()->bool{{{}true}}", "!".repeat(depth)),
        3 => format!(
            "fn f()->i32{{{}1i32{}}}",
            "{".repeat(depth),
            "}".repeat(depth)
        ),
        4 => format!(
            "fn f(let x:{}u8{}){{}}",
            "[".repeat(depth),
            ";1]".repeat(depth)
        ),
        5 => format!(
            "fn f()->i32{{{}1i32{}}}",
            "match true {true=>".repeat(depth),
            ",_=>0i32}".repeat(depth)
        ),
        6 => "linear struct Token{x:u8} fn f(sink x:Token,let b:bool){if b{return;}let _=x.x;}"
            .into(),
        7 => "fn leak(let x:u64@enclave)->u64@host{x}".into(),
        8 => format!(
            "fn f(let x:Slice[i8],let n:usize,let base:usize) requires n<={edge}usize {{for k in 0..n{{let _=simd_load_i8x16(x,base+k*{edge}usize+{edge}usize);}}}}"
        ),
        9 => format!(
            "fn f(let x:i64)->i64 requires x>= -9223372036854775808i64 {{x+({edge}u64 as i64)}}"
        ),
        10 => {
            let d = wasi::temp();
            let mut bytes = b"module m fn f(){}".to_vec();
            bytes.extend(r.next().to_le_bytes());
            bytes.push(255);
            fs::write(d.0.join("m.sx"), bytes).unwrap();
            let o = Command::new(env!("CARGO_BIN_EXE_silexc"))
                .current_dir(&d.0)
                .args(["check", "m.sx", "--diag=json"])
                .output()
                .unwrap();
            assert!(matches!(o.status.code(), Some(1 | 2)), "{o:?}");
            return;
        }
        _ => {
            let mut bytes = valid(r).0.into_bytes();
            for _ in 0..8 {
                let j = r.pick(bytes.len());
                bytes[j] = r.next().to_le_bytes()[0];
            }
            String::from_utf8_lossy(&bytes).into_owned()
        }
    };
    let mut d = DiagBag::new();
    let Some(module) = silex_parser::parse_module(FileId(0), &format!("module m {src}"), &mut d)
    else {
        return;
    };
    counts[0] += 1;
    let Some(program) = silex_typeck::check_module(&module, &mut d) else {
        assert!(d.has_errors());
        return;
    };
    assert!(
        !matches!(i % 12, 6 | 7),
        "unsound linear/enclave test case {} must be rejected by typeck",
        i % 12
    );
    counts[1] += 1;
    let Some(proofs) = silex_refine::verify_program(&program, &mut d) else {
        assert!(d.has_errors());
        return;
    };
    counts[2] += 1;
    let ir = silex_ir::lower_program_with_proofs(&program, Some(&proofs)).unwrap();
    silex_ir::verify_ir(&ir).unwrap();
    counts[3] += 1;
}
#[test]
#[ignore = "child process only"]
fn rattle_worker() {
    let Ok(lane) = env::var("M98_LANE") else {
        return;
    };
    let n = usize::try_from(seed("SILEX_FUZZ_ITERS").unwrap_or(if lane == "A" { 400 } else { 25 }))
        .unwrap();
    assert!(n > 0);
    let mut r = SplitMix(seed("SILEX_FUZZ_SEED").unwrap());
    let mut counts = [0; 4];
    for i in 0..n {
        fs::write(env::var_os("M98_PROGRESS").unwrap(), i.to_string()).unwrap();
        if lane == "A" {
            fuzz_case(i, &mut r, &mut counts);
        } else {
            let (s, x) = valid(&mut r);
            differential(&s, x);
        }
    }
    if lane == "A" {
        let [parse_ok, typeck_ok, refine_ok, ir_verify_ok] = counts;
        eprintln!(
            "Lane A {n} parse_ok={parse_ok} typeck_ok={typeck_ok} refine_ok={refine_ok} ir_verify_ok={ir_verify_ok}"
        );
        assert!(counts.iter().all(|&c| c >= n.div_ceil(8)));
    } else {
        eprintln!("Lane B {n} passed");
    }
    if let Some(done) = env::var_os("M98_DONE") {
        fs::write(done, "ok").unwrap();
    }
}
fn batch(lane: &str) {
    let d = wasi::temp();
    let progress = d.0.join("case");
    let done = d.0.join("done");
    let s = seed("SILEX_FUZZ_SEED").unwrap_or(0x511e_0270_0000_0001);
    eprintln!("SILEX_FUZZ_SEED={s} lane {lane} start");
    let start = Instant::now();
    let mut child = Command::new(env::current_exe().unwrap())
        .args(["--ignored", "--exact", "rattle_worker", "--nocapture"])
        .env("SILEX_FUZZ_SEED", s.to_string())
        .env("M98_LANE", lane)
        .env("M98_PROGRESS", &progress)
        .env("M98_DONE", &done)
        .env("SILEX_CACHE_DIR", "")
        .spawn()
        .unwrap();
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            if status.success() && done.exists() {
                return;
            }
            break;
        }
        if start.elapsed() > Duration::from_secs(45) {
            let _ = child.kill();
            let _ = child.wait();
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!(
        "SILEX_FUZZ_SEED={s} lane {lane} case {} failed or timed out",
        fs::read_to_string(progress).unwrap_or_default()
    );
}
#[test]
fn rattle_a() {
    batch("A");
}
#[test]
fn rattle_b() {
    batch("B");
}

// Fixed Ed25519 test certificates (2024..2030) and signed CRLs (2025..2026).
// Test seeds are repeated bytes 5 (CA) and 7 (server). No host clock or external PKI.
const CA: &str = "3081ee3081a1a00302010202012a300506032b6570300d310b300906035504030c026361301e170d3234303130313030303030305a170d3330303130313030303030305a300d310b300906035504030c026361302a300506032b65700321006e7a1cdd29b0b78fd13af4c5598feff4ef2a97166e3ca6f2e4fbfccd80505bf1a326302430120603551d130101ff040830060101ff020102300e0603551d0f0101ff040403020106300506032b6570034100adef4e64275c90922a4a9e60f0541159649b1f78f414cd630853db29026e8d571b5b25ffd4c61f90dd6dba9e96c31feb0ff8fc33c844e9aa35a01608fe0c780b";
const SERVER: &str = "308201133081c6a00302010202012a300506032b6570300d310b300906035504030c026361301e170d3234303130313030303030305a170d3330303130313030303030305a3011310f300d06035504030c06736572766572302a300506032b6570032100ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22ca347304530090603551d1304023000300b0603551d0f04040302078030130603551d25040c300a06082b0601050507030130160603551d11040f300d820b6578616d706c652e6f7267300506032b6570034100e10f19d72fc7fdd146ef9ed510bdf5374b4892a9dde609da4e7522e654f97d796e5c5f92127d707d7bc936f54c483fe16e8143af58044c3af4fcc0bbc614800e";
const FIRST: &str = "3081933047020101300506032b6570300d310b300906035504030c026361170d3235303130313030303030305a170d3236303130313030303030305aa00e300c300a0603551d140403020107300506032b65700341002c4ff7bcf2d8f4c787c4f3075ca325431907f38fded45aa2c58d7d6102719553c7576f0774b0bbd924662b310dccec82e39f5de5e7ed7b8cd87b6a0f44ed6b0c";
const SECOND: &str = "3081933047020101300506032b6570300d310b300906035504030c026361170d3235303130313030303030305a170d3236303130313030303030305aa00e300c300a0603551d140403020108300506032b65700341001efeeba9cd88476fc836ec5f17e39f5703c52903c0308763fff0f9d340b1f098df52a993c39b513c940f61b5a55e8c5af412b3619df6284d9f36d3093b28c70a";

fn typed(src: &str) -> silex_typeck::TypedProgram {
    let mut d = DiagBag::new();
    let m = silex_parser::parse_module(FileId(0), &format!("module m {src}"), &mut d)
        .unwrap_or_else(|| panic!("{:?}", d.items()));
    silex_typeck::check_module(&m, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()))
}
#[test]
fn proof_budgets() {
    let p = typed(
        "fn f(let b:Slice[u8],let n:usize)->u8 requires b.len>0usize decreases(n){if n==0{return b[0];}return f(b,n-1);}",
    );
    let mut d = DiagBag::new();
    let q = silex_refine::verify_program(&p, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    assert!(q.recursion_descent_proven(silex_typeck::types::MonoFnId(0)));
    assert!(q.count() > 0);
    let p = typed("fn f(let a:usize) requires a*3usize==2usize {}");
    let mut d = DiagBag::new();
    assert!(silex_refine::verify_program_with_budget(&p, &mut d, 12).is_some());
    assert_eq!(d.warning_count(), 0);
}
fn guard(src: &str, name: &str) -> bool {
    let p = typed(src);
    let mut d = DiagBag::new();
    let proofs =
        silex_refine::verify_program(&p, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    let ir = silex_ir::lower_program_with_proofs(&p, Some(&proofs)).unwrap();
    let f = ir.functions.iter().find(|f| f.source_name == name).unwrap();
    let ll = silex_codegen_mlir::emit_llvm_ir(&ir, None).unwrap();
    let body = ll
        .split_once(&format!("@{}(", f.name))
        .unwrap()
        .1
        .split_once("\n}")
        .unwrap()
        .0;
    let body = if name == "next_frame" {
        body.split_once(" = load i8,").unwrap().0
    } else {
        body
    };
    body.contains("label %trap,")
}
#[test]
fn bend() {
    let frame = [1u8, 0, 3, 65, 66, 67];
    let end = 3 + usize::from(u16::from_be_bytes([frame[1], frame[2]]));
    let q8 = (0..32).map(|_| 2 * 3).sum::<i32>();
    let bf = (0..16).map(|_| 2.0f32 * 3.0).sum::<f32>().to_bits() >> 16;
    for (src, name, key, driver) in [
        (
            include_str!("../../../benchmarks/systems/verified_slice_parser.sx"),
            "next_frame",
            " && HEADER <= buf.len - off",
            format!(
                "let x=[1u8,0u8,3u8,65u8,66u8,67u8];if verified_slice_parser(x[..],0usize)!={end}usize{{return 1i32;}}"
            ),
        ),
        (
            include_str!("../../../benchmarks/systems/q8_matmul.sx"),
            "dot_row",
            " && blocks * 16 <= b_row.len",
            format!(
                "let x=[2i8;32];let y=[3i8;32];var z=[0i32;1];q8_matmul(x[..],y[..],inout z[..],1usize,1usize,2usize);if z[0]!={q8}i32{{return 2i32;}}"
            ),
        ),
        (
            include_str!("../../../benchmarks/systems/bf16_matmul.sx"),
            "dot_bf16_1col",
            " && blocks * 8 <= b_col.len",
            format!(
                "let x=[bf16_from_bits(16384u16);16];let y=[bf16_from_bits(16448u16);16];var z=[bf16_from_bits(0u16);1];bf16_matmul(x[..],y[..],inout z[..],1usize,1usize,2usize);if bf16_to_bits(z[0])!={bf}u16{{return 3i32;}}"
            ),
        ),
    ] {
        let src = src.split_once('\n').unwrap().1;
        assert!(!guard(src, name), "{name}");
        assert!(guard(&src.replacen(key, "", 1), name), "{name}");
        differential(
            &format!("{src}\nfn main(sink root:RootCap)->i32{{{driver}0i32}}"),
            0,
        );
    }
}

// Trace bytes: 200 HTTP (split lengths), 201 CRL (140..143 endpoints,
// then bit-flip offsets), 210..215 TLS sessions. TLS 128/129 are polls,
// 130..132 mark update/data/close, 0 means would-block, 1..64 byte counts.
const SIM: &str = r#"
import std.http {ChunkStatus,chunk_decoder_new_with_trailers,chunk_decode_step,SseStatus,sse_parser_new,sse_parse_step};

fn parse_stream(inout output:Stdout,let bytes:Slice[u8],let plan:Slice[u8],copy sse:bool,inout out:MutSlice[u8])->i32{
 var dec=chunk_decoder_new_with_trailers(64usize,true);
 var parser=sse_parser_new(16usize);
 var pos=0usize;var n=0usize;
 for i in 0..256{
 if pos==bytes.len{return -1i32;}
 var end=bytes.len;
 if plan.len>0usize{let next=pos+1usize+((plan[i%plan.len] as usize)%64usize);if next<end{end=next;}}
 log_event(inout output,(end-pos) as u8);
 if sse{
 let step=sse_parse_step(inout parser,bytes[pos..end],inout out,inout n);
 pos=pos+step.consumed;
 match step.status{SseStatus::NeedMore=>{},SseStatus::Event(k)=>return k as i32,SseStatus::Invalid=>return -2i32,SseStatus::TooLong=>return -3i32}
 }else{
 let step=chunk_decode_step(inout dec,bytes[pos..end],inout out[n..]);
 n=n+step.written;pos=pos+step.consumed;
 match step.status{ChunkStatus::NeedMore=>{},ChunkStatus::Done=>return n as i32,ChunkStatus::Invalid=>return -2i32,_=>return -4i32}
 }
 } return -5i32;
}
fn http_cases(inout output:Stdout,let plan:Slice[u8])->i32{
 let chunk=b"3\r\nabc\r\n3\r\ndef\r\n0\r\nX-Test: ok\r\n\r\n";
 let event=b"data: abc\r\ndata: def\r\n\r\n";
 let bad=b"X\r\n";let trailer=b"0\r\nContent-Length: 1\r\n\r\n";
 let long=b"data: abcdefghijklmnopq\n\n";let invalid=[255u8,10u8,10u8];
 var a=[0u8;64];var b=[0u8;64];
 for i in 0..2{
 let sse=i==1usize;
 let stream=if sse{event[..]}else{chunk[..]};
 let n=parse_stream(inout output,stream,plan[..0],sse,inout a[..]);
 let m=parse_stream(inout output,stream,plan,sse,inout b[..]);
 let want_chunk=b"abcdef";let want_sse=b"abc\ndef";
 let expected=if sse{7i32}else{6i32};
 let want_bytes=if sse{want_sse[..]}else{want_chunk[..]};
 if n!=expected||n!=m||!ct_eq(a[..],b[..])||!ct_eq(a[..want_bytes.len],want_bytes){return 61i32;}
 if parse_stream(inout output,stream[..stream.len-2],plan,sse,inout b[..])!= -1i32{return 62i32;}
 }
 if parse_stream(inout output,bad[..],plan,false,inout b[..])!= -2i32||parse_stream(inout output,trailer[..],plan,false,inout b[..])!= -2i32{return 63i32;}
 if parse_stream(inout output,long[..],plan,true,inout b[..])!= -3i32||parse_stream(inout output,invalid[..],plan,true,inout b[..])!= -2i32{return 64i32;}
 0i32
}
fn crl_check(let ca:Slice[u8],let leaf:Slice[u8],let crl:Slice[u8],copy utc:u64,copy expected:u8)->bool{
 let ok=expected!=0u8;
 match x509_verify_crl_issuer(ca,crl,utc){
 Ok(m)=>{if !ok||!m.has_crl_number||m.crl_number[19]!=expected||m.this_update_utc!=1735689600i64||m.next_update_utc!=1767225600i64{return false;}},
 Err(_)=>{if ok{return false;}}
 }
 match x509_verify_crl_with_meta(leaf,ca,crl,utc){
 Ok(c)=>{let good=match c.status{X509RevocationStatus::Good=>true,_=>false};ok && good && c.meta.has_crl_number && c.meta.crl_number[19]==expected},Err(_)=>!ok
 }
}
fn crls(inout output:Stdout,let ca:Slice[u8],let leaf:Slice[u8],let plan:Slice[u8])->i32{
 let first=FIRST_DER;let second=SECOND_DER;
 let times=[1735689599u64,1735689600u64,1767225600u64,1767225601u64];
 let want=[0u8,7u8,7u8,0u8];
 for i in 0..4{let j=(i+(plan[2] as usize))%4usize;
 log_event(inout output,140u8+(j as u8));
 if !crl_check(ca,leaf,first[..],times[j],want[j]){return 70i32+(j as i32);}}
 let now=times[1];
 let a=match x509_verify_crl_issuer(ca,first[..],now){Ok(m)=>m,_=>return 74i32};
 let b=match x509_verify_crl_issuer(ca,second[..],now){Ok(m)=>m,_=>return 75i32};
 if !crl_check(ca,leaf,second[..],now,8u8)||x509_crl_number_cmp(b.crl_number,a.crl_number)!=1i32||x509_crl_number_cmp(a.crl_number,b.crl_number)!= -1i32{return 76i32;}
 let offsets=[0usize,75usize,first.len-1usize-((plan[3] as usize)%64usize)];
 for i in 0..3{var bad=first;let j=offsets[i];log_event(inout output,j as u8);bad[j]=bad[j]^(1u8<<(plan[4]%8u8));
 if !crl_check(ca,leaf,bad[..],now,0u8){return 77i32+(i as i32);}}
 0i32
}
fn log_event(inout output:Stdout,copy event:u8){
 let data=[event];let _=stdout_write(inout output,data[..]);
}
fn send_record(inout a:TlsWireBuf,inout b:TlsWireBuf,let plan:Slice[u8],inout tick:usize,inout output:Stdout)->bool{
 if a.tx_end==0usize{return false;}
 while a.tx_end>0usize{
 if tick>=8192usize{return false;}
 let r=plan[tick%plan.len];tick=tick+1;
 if tick==2usize||r%11u8==0u8{log_event(inout output,0u8);if !tls_sent(inout a,0usize){return false;}continue;}
 var n=1usize;if tick%3usize!=1usize{n=1usize+((r as usize)%64usize);}
 if n>a.tx_end-a.tx_start{n=a.tx_end-a.tx_start;}
 log_event(inout output,n as u8);
 if tls_feed(inout b,a.tx_record[a.tx_start..a.tx_start+n])!=n||!tls_sent(inout a,n){return false;}
 }true
}
fn state_error(let step:TlsStep)->bool{match step{TlsStep::Failed(TlsError::State)=>true,_=>false}}
fn session(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify,
 let ca:Slice[u8],let leaf:Slice[u8],let plan:Slice[u8],copy mode:usize,inout output:Stdout)->i32{
 var a=tls_wire();var b=tls_wire();let pins=[ca.len];let lens=[leaf.len];let host=b"example.org";
 var key:[u8;32]@enclave=[7u8;32];var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 var tick=0usize;
 let times=[1735689600u64,1735689600u64,1735689600u64,1735689600u64,1704067199u64,1893456001u64,1704067200u64,1893456000u64,1735689600u64];
 let now=times[mode];
 if mode==8usize{
 let _=tls_client_init_mtls(inout a,inout x,inout e,TlsSignKeyKind::Ed25519,ca,pins[..],host[..],false,now,d);
 let _=tls_server_init_mtls(inout b,inout y,inout f,TlsSignKeyKind::Ed25519,ca,pins[..],now,d);
 if !state_error(tls_client_step_mtls(inout a,inout x,ca,pins[..],host[..],false,now+1u64,leaf,lens[..],key[..],d)){return 32i32;}
 if !state_error(tls_server_step_mtls(inout b,inout y,leaf,lens[..],key[..],ca,pins[..],now+1u64,d)){return 33i32;}
 return 0i32;
 }
 let _=tls_client_init_pinned(inout a,inout x,inout e,ca,pins[..],host[..],false,now,d);
 let _=tls_server_init(inout b,inout y,inout f,d);
 for i in 0..128{
 log_event(inout output,128u8);
 if mode==3usize && i==1usize{
 if !state_error(tls_client_step(inout a,inout x,ca,pins[..],host[..],false,now+1u64,d)){return 3i32;}return 0i32;}
 match tls_client_step(inout a,inout x,ca,pins[..],host[..],false,now,d){
 TlsStep::Failed(TlsError::Authentication)=>{if (mode==4usize||mode==5usize) && a.phase==FAILED{return 0i32;}return 4i32;},
 TlsStep::Failed(_)=>return 5i32,
 TlsStep::NeedOutput=>{if !send_record(inout a,inout b,plan,inout tick,inout output){return 6i32;}},_=>{}}
 log_event(inout output,129u8);
 match tls_server_step(inout b,inout y,leaf,lens[..],key,d){
 TlsStep::Failed(_)=>return 7i32,TlsStep::Connected=>{break;},
 TlsStep::NeedOutput=>{if !send_record(inout b,inout a,plan,inout tick,inout output){return 8i32;}},_=>{}}
 }
 if mode==3usize||mode==4usize||mode==5usize||a.phase!=OPEN||b.phase!=OPEN{return 9i32;}
 if mode==6usize||mode==7usize{return 0i32;}
 log_event(inout output,130u8);
 var out=[170u8;32];let msg=b"queued";
 match tls_key_update(inout a,inout x,false,d){TlsStep::NeedOutput=>{},_=>return 10i32}
 if !send_record(inout a,inout b,plan,inout tick,inout output){return 11i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Continue=>{},_=>return 12i32}
 log_event(inout output,131u8);
 match tls_write(inout a,inout x,msg[..],d){TlsStep::Data(_)=>{},_=>return 13i32}
 if mode==1usize{
 let j=5usize+((plan[0] as usize)%(a.tx_end-5usize));log_event(inout output,j as u8);a.tx_record[j]=a.tx_record[j]^(1u8<<(plan[1]%8u8));
 }
 if mode==2usize{
 let n=1usize+((plan[5] as usize)%(a.tx_end-1usize));
 log_event(inout output,n as u8);
 if tls_feed(inout b,a.tx_record[..n])!=n{return 14i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::NeedInput=>{},_=>return 15i32}
 match tls_eof(inout b,inout y,d){TlsStep::Failed(TlsError::UnexpectedEof)=>{},_=>return 16i32}
 }else{
 if !send_record(inout a,inout b,plan,inout tick,inout output){return 17i32;}
 match tls_read(inout b,inout y,inout out[..],d){
 TlsStep::Data(n)=>{if mode!=0usize||!ct_eq(out[..n],msg[..]){return 18i32;}},
 TlsStep::Failed(TlsError::Protocol)=>{if mode!=1usize{return 19i32;}},_=>return 20i32}
 }
 if mode!=0usize{
 for j in 0..32{if out[j]!=170u8{return 21i32;}}
 if b.phase!=FAILED||!state_error(tls_write(inout b,inout y,msg[..],d)){return 22i32;}return 0i32;}
 log_event(inout output,132u8);
 match tls_write(inout b,inout y,msg[..],d){TlsStep::Data(_)=>{},_=>return 23i32}
 match tls_close(inout b,inout y,d){TlsStep::NeedOutput=>{},_=>return 24i32}
 if !state_error(tls_write(inout b,inout y,msg[..],d))||!send_record(inout b,inout a,plan,inout tick,inout output){return 25i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::Data(n)=>{if !ct_eq(out[..n],msg[..]){return 26i32;}},_=>return 27i32}
 let _=tls_close(inout b,inout y,d);
 if !send_record(inout b,inout a,plan,inout tick,inout output){return 28i32;}
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::PeerClosed=>{},_=>return 29i32}
 let _=tls_close(inout a,inout x,d);
 if !send_record(inout a,inout b,plan,inout tick,inout output){return 30i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::Closed=>{},_=>return 31i32}
 0i32
}
fn simulate(inout input:Stdin,inout output:Stdout,let d:cap Declassify)->i32{
 var plan=[0u8;64];
 match stdin_read(inout input,inout plan[..]){Ok(n)=>{if n!=64usize{return 90i32;}},_=>return 91i32}
 let ca=CA_DER;let leaf=SERVER_DER;
 log_event(inout output,200u8);
 let h=http_cases(inout output,plan[..]);if h!=0i32{return h;}
 log_event(inout output,201u8);
 let c=crls(inout output,ca[..],leaf[..],plan[..]);if c!=0i32{return c;}
 for i in 0..9{
 let mode=(i+(plan[6] as usize))%9usize;
 log_event(inout output,210u8+(mode as u8));
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=session(inout x,inout y,d,ca[..],leaf[..],plan[..],mode,inout output);
 tls_secrets_drop(sink x);tls_secrets_drop(sink y);if rc!=0i32{return rc;}
 }0i32
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);let c=cap_stdio(root);let first=stdio_take(sink c);
 let pair=match sink first{Ok(x)=>sink x,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;
 var input:Stdin=sink stdin;var output:Stdout=sink stdout;
 let rc=simulate(inout input,inout output,d);
 let _=stdin_close(sink input);let _=stdout_close(sink output);rc
}
"#;
fn fixture(hex: &str) -> String {
    let values = (0..hex.len())
        .step_by(2)
        .map(|i| format!("{}u8", u8::from_str_radix(&hex[i..i + 2], 16).unwrap()))
        .collect::<Vec<_>>();
    format!("[{}]", values.join(","))
}
#[test]
fn simulation() {
    let start = Instant::now();
    let d = wasi::temp();
    d.grant("\"Sandbox\",\"Stdio\",\"Declassify\"");
    let tls=include_str!("../std/tls.sx").strip_prefix("module std.tls").unwrap().replacen("X509ChainVerifier,","X509ChainVerifier,X509RevocationStatus,x509_verify_crl_issuer,x509_verify_crl_with_meta,x509_crl_number_cmp,",1);
    let harness = SIM
        .replace("CA_DER", &fixture(CA))
        .replace("SERVER_DER", &fixture(SERVER))
        .replace("FIRST_DER", &fixture(FIRST))
        .replace("SECOND_DER", &fixture(SECOND));
    let (imports, body) = harness.split_once("fn parse_stream").unwrap();
    d.source(&format!("{imports}{tls}\nfn parse_stream{body}"));
    build(&d, "--release");
    let seeds = seed("SILEX_SIM_SEED").map_or_else(|| (0..32).collect::<Vec<_>>(), |s| vec![s]);
    for &s in &seeds {
        let mut r = SplitMix(s);
        let plan: [u8; 64] = std::array::from_fn(|_| r.next().to_le_bytes()[0]);
        let mut child = Command::new(d.0.join("out/m"))
            .current_dir(&d.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(&plan).unwrap();
        let mut pipe = child.stdout.take().unwrap();
        let trace = std::thread::spawn(move || {
            let mut events = vec![];
            pipe.read_to_end(&mut events).unwrap();
            events
        });
        let clock = Instant::now();
        let result = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status.code();
            }
            if clock.elapsed() > Duration::from_secs(5) {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(2));
        };
        let events = trace.join().unwrap();
        assert_eq!(
            result,
            Some(0),
            "SILEX_SIM_SEED={s} cargo test --offline --locked --test m98_fuzz_refine_sim simulation -- --exact\nplan={plan:?} events={events:?}"
        );
    }
    eprintln!("simulation {} seeds {:?}", seeds.len(), start.elapsed());
}

#[test]
fn shared_generic_span() {
    let instance = |n| {
        typed(&format!(
            "fn f[const N:usize]() requires N>0usize {{}} fn g(){{if false {{f[{n}]();}}}}"
        ))
    };
    let zero = instance(0);
    let four = instance(4);
    for order in [[&zero, &four], [&four, &zero]] {
        let mut d = DiagBag::new();
        for p in order {
            silex_refine::verify_program(p, &mut d).unwrap();
        }
        assert_eq!(d.warning_count(), 0);
    }
}
#[test]
fn depth_diagnostic() {
    use silex_diag::ErrorCode::E0113_NESTING_LIMIT_EXCEEDED as LIMIT;
    use silex_typeck::hir::{HirExpr, HirExprKind};
    // Depth <= 128 accepted by parser must also pass typeck, refine, and IR without overflow.
    let mut d = DiagBag::new();
    let ok_src = format!("module m fn f()->bool{{{}true}}", "!".repeat(120));
    let m_ok = silex_parser::parse_module(FileId(0), &ok_src, &mut d).unwrap();
    let p_ok = silex_typeck::check_module(&m_ok, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    let q_ok = silex_refine::verify_program(&p_ok, &mut d).unwrap_or_else(|| panic!("{:?}", d.items()));
    assert!(silex_ir::lower_checked(&p_ok, Some(&q_ok), &mut d).is_some());
    // Depth > 128 must fail cleanly with E0113 in typeck, refine, and IR.
    let mut p = typed("fn f()->bool{true}");
    let body = &mut p.mono_fns[0].body;
    for _ in 0..130 {
        let operand = body.tail.take().unwrap();
        body.tail = Some(Box::new(HirExpr {
            ty: operand.ty.clone(),
            span: operand.span,
            kind: HirExprKind::Unary {
                op: silex_ast::UnOp::Not,
                operand,
            },
        }));
    }
    let mut d = DiagBag::new();
    assert!(silex_refine::verify_program(&p, &mut d).is_none());
    assert_eq!(d.items()[0].code, LIMIT);
    let mut d = DiagBag::new();
    assert!(silex_ir::lower_checked(&p, None, &mut d).is_none());
    assert_eq!(d.items()[0].code, LIMIT);
}
