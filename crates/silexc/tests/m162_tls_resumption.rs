#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::process::Command;

fn build(d: &wasi::Temp, mode: &str) {
    let result = Command::new(env!("CARGO_BIN_EXE_silexc"))
        .current_dir(&d.0)
        .env("TMPDIR", &d.0)
        .env("SILEX_CACHE_DIR", "")
        .args(["build", "m.sx", mode, "--emit=exe", "--out", "out"])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{mode} {}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

fn copyable_sink(declarations: &str, body: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(&format!(
        r"
fn eat(sink k: [u8; 32]@enclave) {{}}
fn unchanged(let bytes: Slice[u8]@enclave, let d: cap Declassify) -> i32 {{
    if declassify(bytes.len, d) != 32usize {{ return 1i32; }}
    for i in 0..32 {{
        if declassify(bytes[i], d) != (i as u8) + 1u8 {{ return 2i32; }}
    }}
    0i32
}}
{declarations}
fn main(sink root: RootCap) -> i32 {{
    let d = cap_declassify(root);
    var k: [u8; 32]@enclave = [0u8; 32];
    for i in 0..32 {{ k[i] = (i as u8) + 1u8; }}
    {body}
}}"
    ));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

#[test]
fn copyable_sink_local() {
    copyable_sink("", "eat(k); unchanged(k[..], d)");
}

#[test]
fn copyable_sink_let_parameter() {
    copyable_sink(
        "fn pass(let k: [u8; 32]@enclave) { eat(k); }",
        "pass(k); unchanged(k[..], d)",
    );
}

#[test]
fn copyable_sink_inout_field() {
    copyable_sink(
        "struct Keys { key: [u8; 32]@enclave }
         fn pass(inout s: Keys@enclave) { eat(s.key); }",
        "var s: Keys@enclave = Keys { key: k }; pass(inout s); unchanged(s.key[..], d)",
    );
}

#[test]
fn copyable_sink_slice() {
    copyable_sink(
        "fn eat_slice(sink sl: Slice[u8]@enclave) {}",
        "let sl: Slice[u8]@enclave = k[..]; eat_slice(sl); unchanged(sl, d)",
    );
}

#[test]
fn copyable_sink_generic() {
    copyable_sink(
        "fn eat_gen[T](sink x: T) {}",
        "eat_gen(k); unchanged(k[..], d)",
    );
}

#[test]
fn copyable_sink_explicit_inout() {
    copyable_sink(
        "fn pass_inout(inout k: [u8; 32]@enclave) { eat(sink k); }",
        "pass_inout(inout k); unchanged(k[..], d)",
    );
}

#[test]
fn moved_ticket_wiped_after_call() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"import std.tls {TlsWireBuf,TlsSecrets,TlsResumptionTicket,tls_ticket_empty,tls_client_init_resumed_strict}
fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,inout e:[u8;64]@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify){
 var ticket:TlsResumptionTicket@enclave=tls_ticket_empty();
 let _=tls_client_init_resumed_strict(inout w,inout s,inout e,sink ticket,a,l,a,false,1u64,d);
}");
    for mode in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", mode, "--emit=ir,obj", "--no-cache"],
            "",
            None,
        );
        let ir = std::fs::read_to_string(d.0.join("m.sx.ir")).unwrap();
        let probe = ir.split("InternalFast fn ").nth(1).unwrap();
        let slot = probe
            .lines()
            .find_map(|line| line.trim().strip_suffix(" = alloca 1216 align 8 @enclave"))
            .unwrap();
        let ptr = format!("{slot}:i64@enclave");
        // The result pointer precedes w, s, entropy and the moved ticket.
        let mut lines = probe.lines();
        lines
            .find(|line| line.contains("Call(") && line.split(", ").nth(5) == Some(ptr.as_str()))
            .expect("resumed init with caller ticket");
        assert_eq!(
            lines.next().unwrap().trim(),
            format!("VolatileZeroize {{ ptr: {ptr}, len: 1216 }}"),
            "{mode}"
        );
    }
}

#[test]
fn stack_and_sizes() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"import std.tls {TlsSignKeyKind,TlsResumptionTicket,tls_ticket_empty,tls_ticket_wipe,tls_ticket_drop,tls_ticket_valid,tls_read_with_ticket,tls_client_init_resumed_strict,tls_client_init_resumed_spiffe_strict,tls_server_issue_ticket,tls_server_step_resumable,tls_server_step_mtls_resumable,tls_is_resumed,tls_resumed_peer_leaf_sha256,tls_resumed_peer_anchor_index,tls_server_step_with_ocsp,tls_server_step_mtls_with_ocsp,TlsWireBuf,TlsSecrets,TlsStep,tls_set_alpn,tls_alpn_protocol,tls_client_step,tls_client_step_mtls,tls_client_step_spiffe,tls_client_step_mtls_spiffe,tls_server_step,tls_server_step_with_key,tls_server_step_mtls}
fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let seed:[u8;32]@enclave,inout out:MutSlice[u8],let d:cap Declassify){
 var t:TlsResumptionTicket@enclave=tls_ticket_empty();var e:[u8;64]@enclave=[1u8;64];var r:[u8;16]@enclave=[1u8;16];var h=[0u8;32];
 let _=tls_ticket_valid(t,d);tls_ticket_wipe(inout t);
 let _=tls_read_with_ticket(inout w,inout s,inout out,inout t,1u64,d);
 let _=tls_client_init_resumed_strict(inout w,inout s,inout e,sink t,a,l,a,false,1u64,d);
 var u:TlsResumptionTicket@enclave=tls_ticket_empty();
 let _=tls_client_init_resumed_spiffe_strict(inout w,inout s,inout e,sink u,a,l,a,a,1u8,1u64,d);
 var v:TlsResumptionTicket@enclave=tls_ticket_empty();tls_ticket_drop(sink v);
 let _=tls_server_issue_ticket(inout w,inout s,k,inout r,1u32,1u64,d);
 let _=tls_server_step_resumable(inout w,inout s,a,l,k,a,k,1u64,d);
 let _=tls_server_step_mtls_resumable(inout w,inout s,a,l,k,a,a,l,k,1u64,d);
 let _=tls_server_step_with_ocsp(inout w,inout s,a,l,k,a,d);
 let _=tls_server_step_mtls_with_ocsp(inout w,inout s,a,l,k,a,a,l,1u64,d);
 let _=tls_is_resumed(w);let _=tls_resumed_peer_leaf_sha256(w,inout h);let _=tls_resumed_peer_anchor_index(w);
 var n=0usize;
 let _=tls_set_alpn(inout w,inout s,a,true,d);
 let _=tls_alpn_protocol(w,inout out,inout n);
 let _=tls_client_step(inout w,inout s,a,l,a,false,1u64,d);
 let _=tls_client_step_mtls(inout w,inout s,a,l,a,false,1u64,a,l,k,d);
 let _=tls_client_step_spiffe(inout w,inout s,a,l,a,a,1u8,1u64,d);
 let _=tls_client_step_mtls_spiffe(inout w,inout s,a,l,a,a,1u8,1u64,a,l,k,d);
 let _=tls_server_step(inout w,inout s,a,l,seed,d);
 let _=tls_server_step_with_key(inout w,inout s,a,l,k,d);
 let _=tls_server_step_mtls(inout w,inout s,a,l,k,a,l,1u64,d);
}");
    let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
    for mode in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", mode, "--emit=obj", "--no-cache"],
            "",
            None,
        );
    }
    for name in [
        "TlsSignKeyKind",
        "TlsResumptionTicket",
        "tls_ticket_empty",
        "tls_ticket_wipe",
        "tls_ticket_drop",
        "tls_ticket_valid",
        "tls_read_with_ticket",
        "tls_client_init_resumed_strict",
        "tls_client_init_resumed_spiffe_strict",
        "tls_server_issue_ticket",
        "tls_server_step_resumable",
        "tls_server_step_mtls_resumable",
        "tls_is_resumed",
        "tls_resumed_peer_leaf_sha256",
        "tls_resumed_peer_anchor_index",
        "tls_server_step_with_ocsp",
        "tls_server_step_mtls_with_ocsp",
        "TlsWireBuf",
        "TlsSecrets",
        "tls_set_alpn",
        "tls_alpn_protocol",
        "tls_client_step",
        "tls_client_step_mtls",
        "tls_client_step_spiffe",
        "tls_client_step_mtls_spiffe",
        "tls_server_step",
        "tls_server_step_with_key",
        "tls_server_step_mtls",
    ] {
        let ty = name.starts_with('T');
        let key = if ty {
            "\"layout\":{\"size\":"
        } else {
            "\"max_call_chain_bytes\":"
        };
        let value = report
            .split_once(&format!("\"name\":\"{name}\",\"module\":"))
            .unwrap()
            .1
            .split_once(key)
            .unwrap()
            .1
            .split([',', '}'])
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        eprintln!("{name} {value} bytes");
        if name == "TlsSecrets" {
            assert_eq!(value, 280);
        }
        if name == "TlsWireBuf" {
            assert!(value <= 109_056);
        }
        if name == "TlsSignKeyKind" {
            assert_eq!(value, 1);
        }
        if !ty {
            assert!((1..65536).contains(&value), "{name} {value}");
        }
    }
}

include!("common/resumption_cases.rs");
fn internal(body: &str) {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let source = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    let body = if body.contains("FIXTURE") {
        body.replace("FIXTURE", &fixture(&d))
    } else {
        body.to_owned()
    };
    d.source(&format!("{source}\n{PEERS}\n{body}"));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}
#[test]
fn rfc8448_and_loopback() {
    internal(&loopback_case());
}

#[test]
fn linear_ticket() {
    check_linear_ticket();
}

#[test]
fn live_interop() {
    run_interop(47);
}

#[test]
fn hello_and_extension_alerts() {
    internal(HELLO_AND_EXTENSION_ALERTS);
}

#[test]
fn ticket_policy_and_finished() {
    internal(TICKET_POLICY_AND_FINISHED);
}

#[test]
fn master_lifetime_and_peer_close() {
    internal(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 var a=tls_wire();var b=tls_wire();
 for i in 0..3{
 tls_wire_wipe(inout a);wipe(inout x);
 a.suite=4865usize;a.require_client_auth=i==0usize;a.ocsp_required=i==1usize;a.resumed_pending=i==2usize;
 x.master[0]=42u8;
 if !application(inout a,inout x,d)||a.phase!=OPEN||!ct_is_zero_enclave(x.master[..],d){return 1i32+(i as i32);}
 }
 b.suite=a.suite;b.server=true;b.require_client_auth=true;b.resumed_pending=true;
 b.verified_anchor=2u8;b.resumed_leaf_sha256[0]=7u8;y.master[0]=42u8;
 if !application(inout b,inout y,d)||!ct_is_zero_enclave(y.master[..],d){return 4i32;}
 var out=[0u8;32];
 if !tls_is_resumed(b)||!tls_resumed_peer_leaf_sha256(b,inout out)||out[0]!=7u8||tls_resumed_peer_anchor_index(b)!=2u8{return 5i32;}
 // Make the close wipe observable independently of the OPEN wipe.
 y.master[47]=1u8;
 let _=tls_close(inout a,inout x,d);
 if !transfer(inout a,inout b){return 6i32;}
 match tls_read(inout b,inout y,inout out[..],d){TlsStep::PeerClosed=>{},_=>return 7i32}
 if !ct_is_zero_enclave(y.master[..],d)||tls_is_resumed(b)||tls_resumed_peer_leaf_sha256(b,inout out)||tls_resumed_peer_anchor_index(b)!=0u8{return 8i32;}
 0i32
}
",
    );
}

#[test]
fn capture_guards_and_spiffe() {
    internal(CAPTURE_GUARDS_AND_SPIFFE);
}

#[test]
fn all_exported_tls_stack_bounds() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let source = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    d.source(source);
    let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
    for name in source
        .lines()
        .filter_map(|line| line.strip_prefix("pub fn "))
        .filter_map(|sig| sig.split_once('(').map(|(name, _)| name))
        .filter(|name| name.starts_with("tls_"))
    {
        let bytes = report
            .split_once(&format!("\"name\":\"{name}\",\"module\":"))
            .unwrap()
            .1
            .split_once("\"max_call_chain_bytes\":")
            .unwrap()
            .1
            .split([',', '}'])
            .next()
            .unwrap()
            .parse::<usize>()
            .unwrap();
        assert!((1..65_536).contains(&bytes), "{name} {bytes}");
    }
}
