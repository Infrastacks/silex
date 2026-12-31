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

fn openssl_bin() -> &'static str {
    [
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        "/opt/homebrew/opt/openssl@3/bin/openssl",
    ]
    .into_iter()
    .find(|p| std::path::Path::new(p).is_file())
    .unwrap_or("openssl")
}

fn vector(data: &[u8]) -> String {
    format!(
        "[{}]",
        data.iter()
            .map(|b| format!("{b}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn fixture(d: &wasi::Temp) -> String {
    let run = |args: &str| {
        let output = Command::new(openssl_bin())
            .current_dir(&d.0)
            .args(args.split_whitespace())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        output.stdout
    };
    assert!(run("version").starts_with(b"OpenSSL 3.5."));
    run(
        "req -x509 -newkey ed25519 -nodes -subj /CN=root -days 30 -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign -keyout root.key -out root.pem",
    );
    for (name, usage) in [
        ("client", "clientAuth"),
        ("leaf", "serverAuth\nsubjectAltName=DNS:example.org"),
    ] {
        run(&format!(
            "req -new -newkey ed25519 -nodes -subj /CN={name} -keyout {name}.key -out req"
        ));
        std::fs::write(
            d.0.join("ext"),
            format!(
                "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage={usage}"
            ),
        )
        .unwrap();
        run(&format!(
            "x509 -req -in req -CA root.pem -CAkey root.key -days 2 -extfile ext -out {name}.pem"
        ));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let cert = |name: &str| vector(&run(&format!("x509 -in {name}.pem -outform DER")));
    let key = run("pkey -in leaf.key -outform DER");
    format!(
        r#"let client={};let anchor={};let pins=[anchor.len];let chain={};let lens=[chain.len];var seed:[u8;32]@enclave={};let host=b"example.org";let now={now}u64;"#,
        cert("client"),
        cert("root"),
        cert("leaf"),
        vector(&key[key.len() - 32..])
    )
}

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
const PEERS: &str = r"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
}
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;
 tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}
";

#[test]
fn rfc8448_and_loopback() {
    // RFC 8448 section 3, ticket used by the section 4 resumed handshake.
    let mut body = String::from(
        r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let master=MASTER;let ctx=CONTEXT;let expected=EXPECTED;let psk=PSK;let nonce=[0u8;2];
 for i in 0..32{x.master[i]=master[i];}
 if !res_master(4865usize,inout x.master,ctx[..],d)||!ct_eq_enclave(x.master[..32],expected[..],d){return 1i32;}
 if !derive_psk(4865usize,x.master,nonce[..],inout y.master[..],d)||!ct_eq_enclave(y.master[..32],psk[..],d){return 2i32;}
 for attempt in 0..2{
 var ticket:TlsResumptionTicket@enclave=tls_ticket_empty();
 let result=first(inout x,inout y,inout ticket,d);
 if result!=0i32{tls_ticket_drop(sink ticket);return result;}
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[8u8;64];var f:[u8;64]@enclave=[9u8;64];
 match tls_client_init_resumed_strict(inout a,inout x,inout e,sink ticket,anchor[..],pins[..],host[..],false,now+1u64+(attempt as u64),d){TlsStep::Continue=>{},_=>return 3i32}
 match tls_client_request_ocsp_staple(inout a,inout x,true,d){TlsStep::Failed(TlsError::State)=>{},_=>return 4i32}
 let _=tls_server_init(inout b,inout y,inout f,d);
 if !connect(inout a,inout b,inout x,inout y,now+1u64+(attempt as u64),d){return 5i32;}
 if attempt==1usize{
 if tls_is_resumed(a)||tls_is_resumed(b)||!open_peer(a)||a.psk_offered{return 9i32;}
 continue;
 }
 if !ct_is_zero_enclave(x.master[..],d)||!ct_is_zero_enclave(y.master[..],d){return 10i32;}
 if !tls_is_resumed(a)||!tls_is_resumed(b)||open_peer(a)||open_peer(b)||a.psk_ticket_len!=0usize{return 6i32;}
 var r:[u8;16]@enclave=[7u8;16];
 match tls_server_issue_ticket(inout b,inout y,seed[..],inout r,60u32,now,d){TlsStep::Failed(TlsError::State)=>{},_=>return 7i32}
 let _=tls_close(inout a,inout x,d);
 if tls_is_resumed(a)||!ct_is_zero_enclave(x.master[..],d){return 8i32;}
 }
 0i32
}
fn connect(inout a:TlsWireBuf,inout b:TlsWireBuf,inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,copy time:u64,let d:cap Declassify)->bool{
 FIXTURE
 var tek=[9u8;32];if time==now+2u64{tek[0]=10u8;}
 for i in 0..100{
 match tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,time,d){
 TlsStep::Failed(_)=>return false,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return false;}},_=>{}
 }
 match tls_server_step_resumable(inout b,inout y,chain[..],lens[..],seed[..],chain[..0],tek[..],time,d){
 TlsStep::Failed(_)=>return false,TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return false;}},TlsStep::Connected=>return true,_=>{}
 }
 }
 false
}
fn first(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,inout t:TlsResumptionTicket@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 let _=tls_client_init_pinned_strict(inout a,inout x,inout e,anchor[..],pins[..],host[..],false,now,d);
 let _=tls_server_init(inout b,inout y,inout f,d);
 let expiry=match x509_parse_cert(chain[..]){Result::Ok(c)=>c.not_after_utc as u64,_=>return 19i32};
 if !connect(inout a,inout b,inout x,inout y,now,d)||tls_is_resumed(a)||a.auth_deadline!=expiry||b.auth_deadline!=now+604800u64||!ct_eq_enclave(x.master[..],y.master[..],d){return 10i32;}
 let tek=[9u8;32];var out=[0u8;32];var previous:[u8;192]@enclave=[0u8;192];
 for i in 0..5{
 var r:[u8;16]@enclave=[3u8;16];r[0]=i as u8;
 let step=tls_server_issue_ticket(inout b,inout y,tek[..],inout r,604800u32,now,d);
 if !ct_is_zero_enclave(r[..],d){return 11i32;}
 if i==4usize{match step{TlsStep::Failed(TlsError::State)=>{},_=>return 12i32}break;}
 match step{TlsStep::NeedOutput=>{},_=>return 13i32}
 if !transfer(inout b,inout a){return 14i32;}
 match tls_read_with_ticket(inout a,inout x,inout out[..],inout t,now+1u64,d){TlsStep::Continue=>{},_=>return 15i32}
 if !tls_ticket_valid(t,d)||a.msg[13]!=i as u8||declassify(t.ticket_len,d)!=206usize||declassify(t.auth_deadline,d)!=expiry{return 16i32;}
 for j in 0..i{if ct_eq_enclave(previous[j*48..j*48+48],t.psk[..],d){return 17i32;}}
 for j in 0..48{previous[i*48+j]=t.psk[j];}
 }
 secure_zero(inout previous[..]);
 if !ct_is_zero_enclave(x.master[..],d)||!ct_is_zero_enclave(y.master[..],d){return 18i32;}
 0i32
}
",
    );
    for (name, hex) in [
        (
            "MASTER",
            "18df06843d13a08bf2a449844c5f8a478001bc4d4c627984d5a41da8d0402919",
        ),
        (
            "CONTEXT",
            "209145a96ee8e2a122ff810047cc952684658d6049e86429426db87c54ad143d",
        ),
        (
            "EXPECTED",
            "7df235f2031d2a051287d02b0241b0bfdaf86cc856231f2d5aba46c434ec196c",
        ),
        (
            "PSK",
            "4ecd0eb6ec3b4d87f5d6028f922ca4c5851a277fd41311c9e62d2c9492e1c4f3",
        ),
    ] {
        let bytes = (0..64)
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect::<Vec<_>>();
        body = body.replace(name, &vector(&bytes));
    }
    assert!(
        Command::new(openssl_bin())
            .arg("version")
            .output()
            .unwrap()
            .stdout
            .starts_with(b"OpenSSL 3.5.")
    );
    internal(&body);
}

#[test]
fn linear_ticket() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    d.source(r"import std.tls {TlsWireBuf,TlsSecrets,TlsResumptionTicket,tls_client_init_resumed_strict,tls_ticket_valid}
 fn reuse(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,inout e:[u8;64]@enclave,sink t:TlsResumptionTicket@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify)->bool{
 let _=tls_client_init_resumed_strict(inout w,inout s,inout e,sink t,a,l,a,false,1u64,d);
 tls_ticket_valid(t,d)
 }");
    for mode in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", mode, "--emit=obj"],
            "",
            Some("E0302_LINEAR_USE_AFTER_MOVE"),
        );
    }
}
const LIVE: &str = r#"
fn send(inout output:Stdout,let data:Slice[u8])->bool{
 var p=0usize;while p<data.len{let n=match stdout_write(inout output,data[p..]){Ok(x)=>x,Err(_)=>return false};if n==0usize{return false;}p=p+n;}true
}
fn worker(inout input:Stdin,inout output:Stdout,let r:cap Rng,let d:cap Declassify,inout s:TlsSecrets@enclave)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];
 let role=match stdin_read(inout input,inout buf[..1]){Ok(x)=>x,Err(_)=>return 1i32};
 if role!=1usize{return 2i32;}
 let role_id=buf[0];
 var w=tls_wire();
 var t:TlsResumptionTicket@enclave=tls_ticket_empty();
 var e:[u8;64]@enclave=[0u8;64];
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>{tls_ticket_drop(sink t);return 10i32;}}
 if role_id==0u8{let _=tls_client_init_pinned_strict(inout w,inout s,inout e,anchor[..],pins[..],host[..],false,now,d);}
 else if role_id==1u8{let _=tls_server_init(inout w,inout s,inout e,d);}
 else{let _=tls_server_init_mtls_strict(inout w,inout s,inout e,TlsSignKeyKind::Ed25519,anchor[..],pins[..],now,d);}
 let rc=run(inout w,inout s,inout t,inout input,inout output,role_id,false,r,d);
 if rc!=0i32{tls_ticket_drop(sink t);return rc;}
 let next=[2u8];
 if !send(inout output,next[..]){tls_ticket_drop(sink t);return 70i32;}
 match rng_fill_enclave(r,inout e[..]){Ok(_)=>{},Err(_)=>{tls_ticket_drop(sink t);return 71i32;}}
 if role_id==0u8{
 match tls_client_init_resumed_strict(inout w,inout s,inout e,sink t,anchor[..],pins[..],host[..],false,now,d){TlsStep::Continue=>{},_=>return 72i32}
 }else{
 tls_ticket_drop(sink t);
 if role_id==1u8{let _=tls_server_init(inout w,inout s,inout e,d);}
 else{let _=tls_server_init_mtls_strict(inout w,inout s,inout e,TlsSignKeyKind::Ed25519,anchor[..],pins[..],now,d);}
 }
 var discard:TlsResumptionTicket@enclave=tls_ticket_empty();
 let result=run(inout w,inout s,inout discard,inout input,inout output,role_id,true,r,d);
 tls_ticket_drop(sink discard);
 result
}
fn run(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,inout t:TlsResumptionTicket@enclave,inout input:Stdin,inout output:Stdout,copy role:u8,copy reused:bool,let r:cap Rng,let d:cap Declassify)->i32{
 FIXTURE
 var buf=[0u8;16645];var out=[0u8;16384];let ask=[1u8];let server=role!=0u8;let tek=[47u8;32];var hash=[0u8;32];
 var connected=false;var done=false;var closing=false;
 for i in 0..100{
 if w.tx_end!=0usize{
 let n=w.tx_end;if !send(inout output,w.tx_record[..n])||!tls_sent(inout w,n){return 3i32;}continue;
 }
 if closing{secure_zero(inout seed[..]);return 0i32;}
 if done{let _=tls_close(inout w,inout s,d);
 if tls_is_resumed(w)||tls_resumed_peer_anchor_index(w)!=0u8||tls_resumed_peer_leaf_sha256(w,inout hash){return 73i32;}closing=true;continue;}
 var step=TlsStep::Continue;
 if !connected && w.phase!=OPEN && (tls_is_resumed(w)||tls_resumed_peer_leaf_sha256(w,inout hash)||tls_resumed_peer_anchor_index(w)!=0u8){return 74i32;}
 if connected{step=tls_read_with_ticket(inout w,inout s,inout out[..],inout t,now,d);}
 else if role==2u8{step=tls_server_step_mtls_resumable(inout w,inout s,chain[..],lens[..],seed[..],chain[..0],anchor[..],pins[..],tek[..],now,d);}
 else if server{step=tls_server_step_resumable(inout w,inout s,chain[..],lens[..],seed[..],chain[..0],tek[..],now,d);}
 else{step=tls_client_step(inout w,inout s,anchor[..],pins[..],host[..],false,now,d);}
 match step{
 TlsStep::NeedInput=>{
 if !send(inout output,ask[..]){return 4i32;}
 var p=0usize;var size=5usize;
 while p<size{
 let n=match stdin_read(inout input,inout buf[p..size]){Ok(x)=>x,Err(_)=>return 5i32};
 if n==0usize{return 6i32;}p=p+n;
 if p==5usize{size=5usize+(buf[3] as usize)*256+(buf[4] as usize);if size>16645usize{return 7i32;}}
 }
 if tls_feed(inout w,buf[..p])!=p{return 8i32;}
 },
 TlsStep::Failed(_)=>return 12i32,
 TlsStep::Connected=>{
 if tls_is_resumed(w)!=reused{return 13i32;}
 if reused && (open_peer(w)||tls_peer_leaf_sha256(w,inout hash)||tls_server_peer_leaf_sha256(w,inout hash)){return 14i32;}
 if role==2u8&&reused{
 let expected=sha256(client[..]);
 if !tls_resumed_peer_leaf_sha256(w,inout hash)||!ct_eq(hash[..],expected[..])||tls_resumed_peer_anchor_index(w)!=1u8{return 15i32;}
 }
 if server&&!reused{
 var random:[u8;16]@enclave=[0u8;16];
 match rng_fill_enclave(r,inout random[..]){Ok(_)=>{},Err(_)=>return 16i32}
 match tls_server_issue_ticket(inout w,inout s,tek[..],inout random,300u32,now,d){TlsStep::NeedOutput=>{},_=>return 17i32}
 }
 connected=true;if !server{let req=b"GET / HTTP/1.0\r\n\r\n";let _=tls_write(inout w,inout s,req[..],d);}},
 TlsStep::Data(n)=>{if n==0usize||out[0]!=72u8{return 9i32;}if !server{
 if tls_ticket_valid(t,d)==reused{return 18i32;}
 if reused{let marker=b"Reused, TLSv1.3";var found=false;
 for j in 0..n{if j+marker.len<=n&&ct_eq(out[j..j+marker.len],marker[..]){found=true;}}
 if !found{return 19i32;}}
 }
 if server{let reply=b"OK\n";let _=tls_write(inout w,inout s,reply[..],d);}done=true;},
 TlsStep::Continue=>{},TlsStep::NeedOutput=>{},_=>return 20i32+(i as i32)
 }
 }121i32
}
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);let c=cap_stdio(root);let first=stdio_take(sink c);
 let pair=match sink first{Ok(x)=>sink x,Err(e)=>return e};
 let StdioPair{stdin,stdout}=sink pair;
 var input:Stdin=sink stdin;var output:Stdout=sink stdout;
 let r=cap_rng(root);var s:TlsSecrets@enclave=tls_secrets();let rc=worker(inout input,inout output,r,d,inout s);tls_secrets_drop(sink s);let _=stdin_close(sink input);let _=stdout_close(sink output);rc
}
"#;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Stdio},
    time::{Duration, Instant},
};
struct Peer(Child);
impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn relay(worker: &mut Peer, mut socket: TcpStream, second: bool) {
    socket.set_nonblocking(false).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    let tx = worker.0.stdin.as_mut().unwrap();
    let rx = worker.0.stdout.as_mut().unwrap();
    let mut buf = vec![0; 16645];
    while rx.read_exact(&mut buf[..1]).is_ok() {
        match buf[0] {
            2 => {
                assert!(!second);
                return;
            }
            1 => {
                socket.read_exact(&mut buf[..5]).unwrap();
                let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                socket.read_exact(&mut buf[5..end]).unwrap();
                tx.write_all(&buf[..end]).unwrap();
            }
            _ => {
                rx.read_exact(&mut buf[1..5]).unwrap();
                let end = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                rx.read_exact(&mut buf[5..end]).unwrap();
                socket.write_all(&buf[..end]).unwrap();
            }
        }
    }
    let status = worker.0.wait().unwrap();
    assert!(
        status.success() && second,
        "worker {status}, second={second}"
    );
}

fn openssl(d: &wasi::Temp, args: &str, suite: &str) -> Peer {
    Peer(
        Command::new(openssl_bin())
            .current_dir(&d.0)
            .args(args.split_whitespace())
            .args(["-tls1_3", "-groups", "X25519", "-ciphersuites", suite])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

#[test]
fn live_interop() {
    let d = wasi::temp();
    assert!(
        Command::new(openssl_bin())
            .arg("version")
            .output()
            .unwrap()
            .stdout
            .starts_with(b"OpenSSL 3.5.")
    );
    d.grant("\"Sandbox\",\"Stdio\",\"Rng\",\"Declassify\"");
    let source = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    d.source(&format!(
        "{source}\n{}",
        LIVE.replace("FIXTURE", &fixture(&d))
    ));
    for mode in ["--dev", "--release"] {
        build(&d, mode);
        for suite in [
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ] {
            for role in 0..3 {
                eprintln!("{mode} {suite} role {role}");
                let mut worker = Peer(
                    Command::new(d.0.join("out/m"))
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .spawn()
                        .unwrap(),
                );
                worker.0.stdin.as_mut().unwrap().write_all(&[role]).unwrap();
                let listener = TcpListener::bind("127.0.0.1:0").unwrap();
                let addr = listener.local_addr().unwrap();
                if role == 0 {
                    drop(listener);
                    let _peer = openssl(
                        &d,
                        &format!(
                            "s_server -accept {addr} -cert leaf.pem -key leaf.key -www -quiet -num_tickets 1"
                        ),
                        suite,
                    );
                    for second in [false, true] {
                        let start = Instant::now();
                        let socket = loop {
                            if let Ok(s) = TcpStream::connect(addr) {
                                break s;
                            }
                            assert!(start.elapsed() < Duration::from_secs(5));
                            std::thread::sleep(Duration::from_millis(10));
                        };
                        relay(&mut worker, socket, second);
                    }
                } else {
                    listener.set_nonblocking(true).unwrap();
                    let cert = if role == 2 {
                        "-cert client.pem -key client.key"
                    } else {
                        ""
                    };
                    for second in [false, true] {
                        let session = if second { "-sess_in" } else { "-sess_out" };
                        let mut peer = openssl(
                            &d,
                            &format!(
                                "s_client -connect {addr} -CAfile root.pem -verify_return_error -servername example.org -allow_no_dhe_kex {cert} {session} session.pem"
                            ),
                            suite,
                        );
                        peer.0
                            .stdin
                            .as_mut()
                            .unwrap()
                            .write_all(b"Hello\n")
                            .unwrap();
                        let start = Instant::now();
                        let socket = loop {
                            if let Ok((s, _)) = listener.accept() {
                                break s;
                            }
                            assert!(start.elapsed() < Duration::from_secs(5));
                            std::thread::sleep(Duration::from_millis(10));
                        };
                        relay(&mut worker, socket, second);
                        let mut response = String::new();
                        peer.0
                            .stdout
                            .as_mut()
                            .unwrap()
                            .read_to_string(&mut response)
                            .unwrap();
                        assert!(
                            peer.0.wait().unwrap().success()
                                && response.contains("OK\n")
                                && response.contains(if second {
                                    "Reused, TLSv1.3"
                                } else {
                                    "New, TLSv1.3"
                                }),
                            "{response}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn hello_and_extension_alerts() {
    internal(
        r#"
fn alert(let w:TlsWireBuf,copy code:u8)->bool{
 let expected=[21u8,3u8,3u8,0u8,2u8,2u8,code];
 w.phase==FAILED&&w.tx_end==7usize&&ct_eq(w.tx_record[..7],expected[..])
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let host=b"a";var a=tls_wire();var b=tls_wire();
 let codes=[0u8,0u8,0u8,0u8,47u8,50u8,109u8,47u8,47u8,47u8,50u8,50u8,50u8,47u8,50u8];
 for i in 0..codes.len{
 tls_wire_wipe(inout a);tls_wire_wipe(inout b);
 var e:[u8;64]@enclave=[1u8;64];var f:[u8;64]@enclave=[2u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);let _=tls_server_init(inout b,inout y,inout f,d);
 if !hello(inout a,x,host[..],true,d){return 1i32;}
 // Replace the first modes extension with a private extension and append the test modes.
 var buf=a.tx_record;let pos=a.tx_end;
 buf[57]=99u8;
 var p=pos;
 if i!=6usize{
 let modes=[0u8,45u8,0u8,2u8,1u8,1u8];
 move_bytes(inout buf[p..],modes[..]);
 if i==1usize||i==2usize{buf[p+3]=3u8;buf[p+4]=2u8;buf[p+6]=0u8;
 if i==2usize{buf[p+5]=0u8;buf[p+6]=1u8;}p=p+1;}
 if i==3usize{buf[p+5]=0u8;}
 if i==4usize{buf[57]=45u8;}
 if i==5usize{buf[p+4]=2u8;}
 if i==13usize{buf[p+1]=42u8;}
 p=p+6;
 }
 let ids=if i==10usize{5usize}else{1usize};
 let count=if i==9usize{2usize}else{ids};
 put(inout buf[..],p,41usize);
 put(inout buf[..],p+2,4+7*ids+33*count);
 put(inout buf[..],p+4,7*ids);
 p=p+6;
 for j in 0..ids{put(inout buf[..],p,1usize);if i==11usize{buf[p+1]=0u8;}p=p+7;}
 put(inout buf[..],p,33*count);p=p+2;
 for j in 0..count{buf[p]=32u8;if i==12usize{buf[p]=31u8;}p=p+33;}
 if i==7usize||i==8usize{if i==8usize{put(inout buf[..],p,41usize);}p=p+4;}
 if i==14usize{buf[p-34]=32u8;}
 put(inout buf[..],54usize,p-56);put(inout buf[..],7usize,p-9);put(inout buf[..],3usize,p-5);
 if tls_feed(inout b,buf[..p])!=p{return 2i32;}
 let seed=[4u8;32];let lens=[1usize];
 let _=tls_server_step_resumable(inout b,inout y,host[..],lens[..],seed[..],host[..0],seed[..],1u64,d);
 if codes[i]!=0u8{if !alert(b,codes[i]){return 10i32+(i as i32);}}
 else if b.phase!=SERVER_HELLO||b.peer_psk_dhe!=(i!=3usize)||b.resumed_pending{return 30i32+(i as i32);}
 }
 for i in 0..7{
 tls_wire_wipe(inout a);tls_wire_wipe(inout b);
 var e:[u8;64]@enclave=[1u8;64];var f:[u8;64]@enclave=[2u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);let _=tls_server_init(inout b,inout y,inout f,d);
 a.phase=HELLO;a.psk_offered=i!=0usize;a.psk_suite=4865usize;b.suite=4865usize;b.resumed_pending=true;
 if i==6usize{
 b.random=[207u8,33u8,173u8,116u8,229u8,154u8,97u8,17u8,190u8,29u8,140u8,2u8,30u8,101u8,184u8,145u8,194u8,162u8,17u8,22u8,122u8,187u8,140u8,94u8,7u8,158u8,9u8,226u8,200u8,168u8,51u8,156u8];
 x.master[0]=9u8;a.resumed_expected_alpn_len=1u8;
 }
 if i==1usize{b.psk_selected_id=1u16;}
 if i==2usize{b.suite=4866usize;}
 if !hello(inout b,y,host[..],true,d){return 40i32;}
 var n=b.tx_end;
 if i==3usize{move_bytes(inout b.tx_record[55..],b.msg[90..96]);n=n-40;}
 if i==4usize{move_bytes(inout b.tx_record[n..],b.msg[90..96]);n=n+6;}
 if i==5usize{b.tx_record[n-3]=1u8;n=n-1;}
 put(inout b.tx_record[..],47usize,n-49);put(inout b.tx_record[..],7usize,n-9);put(inout b.tx_record[..],3usize,n-5);
 if tls_feed(inout a,b.tx_record[..n])!=n{return 41i32;}
 let _=receive(inout a,inout x,false,d);
 if i==6usize{
 if a.phase!=FAILED||a.psk_offered||a.resumed_pending||a.resumed_expected_alpn_len!=0u8||!ct_is_zero_enclave(x.master[..],d){return 48i32;}
 continue;
 }
 let code=if i==0usize{110u8}else{47u8};
 if !alert(a,code){return 42i32+(i as i32);}
 }
 for i in 0..4{
 tls_wire_wipe(inout a);tls_wire_wipe(inout b);wipe(inout x);wipe(inout y);
 let h2=[2u8,104u8,50u8];a.phase=START;
 // Case 0 offers h2 but the ticket expects h3. Case 3 never offers ALPN.
 if i!=3usize{let _=tls_set_alpn(inout a,inout x,h2[..],false,d);}
 if i==0usize{a.resumed_expected_alpn_len=2u8;a.resumed_expected_alpn[0]=104u8;a.resumed_expected_alpn[1]=51u8;}
 a.phase=EXTENSIONS;b.phase=EXTENSIONS;a.suite=4865usize;b.suite=a.suite;a.resumed_pending=true;
 x.send[48]=71u8;y.recv[48]=71u8;x.recv[48]=93u8;y.send[48]=93u8;
 var msg=[8u8,0u8,0u8,11u8,0u8,9u8,0u8,16u8,0u8,5u8,0u8,3u8,2u8,104u8,50u8];
 var len=15usize;
 if i==1usize{a.resumed_expected_alpn_len=2u8;move_bytes(inout a.resumed_expected_alpn[..],h2[1..]);msg[3]=2u8;msg[5]=0u8;len=6usize;}
 if i==2usize{msg[3]=6u8;msg[5]=4u8;msg[7]=42u8;msg[9]=0u8;len=10usize;}
 if !seal(inout b,inout y,msg[..len],22u8,d)||!transfer(inout b,inout a){return 50i32;}
 let _=receive(inout a,inout x,false,d);
 let code=if i>=2usize{110u8}else{47u8};
 if a.phase!=FAILED||!transfer(inout a,inout b)||record(inout b,inout y,d)!=21u8||b.end!=2usize||b.plain[0]!=2u8||b.plain[1]!=code{return 51i32+(i as i32);}
 }
 0i32
}
"#,
    );
}

#[test]
fn ticket_policy_and_finished() {
    internal(
        r#"
fn format_check(let b:TlsWireBuf,let msg:[u8;224],let d:cap Declassify)->bool{
 let magic=b"SXT1";let prefix=b"SILEX-TLS13-TICKET1";var aad=[0u8;51];
 move_bytes(inout aad[..],prefix[..]);move_bytes(inout aad[19..],b.id_pin[..]);
 let key=[5u8;32];var pt:[u8;174]@enclave=[0u8;174];
 if !ct_eq(msg[16..20],magic[..])||!aes256_gcm_open_enclave(key[..],msg[20..32],aad[..],msg[32..206],msg[206..222],inout pt[..],d){return false;}
 var ok=ticket_number(pt[..2],d)==4865u64&&ticket_number(pt[2..10],d)==100u64&&ticket_number(pt[10..18],d)==160u64&&ticket_number(pt[18..22],d)==60u64&&ct_eq_enclave(pt[22..26],msg[8..12],d)&&ct_is_zero_enclave(pt[26..126],d)&&ct_is_zero_enclave(pt[158..],d);
 let invalid=[9usize,17usize,18usize,26usize,27usize,28usize,29usize,93usize,94usize,173usize];
 for i in 0..invalid.len{
 let p=invalid[i];let old=pt[p];pt[p]=255u8;
 if eligible(b,pt,4865usize,100u64,d){ok=false;}
 pt[p]=old;
 }
 secure_zero(inout pt[..]);
 ok
}
fn state(let step:TlsStep)->bool{
 match step{TlsStep::Failed(TlsError::State)=>true,_=>false}
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let tek=[5u8;32];let anchors=[1u8,2u8];let swapped=[2u8,1u8];let lens=[1usize,1usize];
 let h2=[2u8,104u8,50u8];let zero=[0u8;32];let empty=anchors[..0];
 var a=tls_wire();var b=tls_wire();
 // 0 and 12 accept with matching ALPN absence and presence. 1 corrupts the binder.
 // 2 rotates the TEK. 3 and 4 check time. 5 and 6 change ALPN. 7 removes DHE.
 // 8 changes auth mode. 9 reorders anchors. 10 changes Finished. 11 lacks the PSK.
 // 13 selects the second identity. 14 tries a read before authentication.
 // 15 omits the suite. 16 sends a SHA-384 binder. 17 and 18 seal invalid mTLS anchors.
 for i in 0..19{
 tls_wire_wipe(inout a);tls_wire_wipe(inout b);
 let mtls=i==9usize||i==10usize||i==14usize||i>=17usize;
 var e:[u8;64]@enclave=[1u8;64];var f:[u8;64]@enclave=[2u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);
 if mtls{let _=tls_server_init_mtls_strict(inout b,inout y,inout f,TlsSignKeyKind::Ed25519,anchors[..],lens[..],100u64,d);b.verified_anchor=1u8;b.lengths[0]=1usize;b.chain[0]=1u8;}
 else{let _=tls_server_init(inout b,inout y,inout f,d);}
 b.suite=4865usize;b.auth_deadline=200u64;b.phase=OPEN;b.peer_psk_dhe=true;
 if i==5usize||i==12usize{b.alpn_sel_len=2u8;move_bytes(inout b.alpn_sel[..],h2[1..]);}
 if i==17usize{b.verified_anchor=0u8;}
 if i==18usize{b.verified_anchor=5u8;}
 y.master[0]=4u8;
 var msg=[0u8;224];var random=[7u8;16];random[0]=i as u8;
 if !seal_ticket(b,y,tek[..],random,60u32,100u64,inout msg,d){return 1i32;}
 if i==0usize&&!format_check(b,msg,d){return 38i32;}
 if !derive_psk(b.suite,y.master,msg[13..14],inout x.master[..],d){return 2i32;}
 a.psk_ticket_len=206usize;move_bytes(inout a.chain[..],msg[16..222]);a.psk_suite=4865usize;a.psk_offered=true;
 if i==16usize{a.psk_suite=4866usize;}
 var g:[u8;64]@enclave=[3u8;64];
 let policy=if i==9usize{swapped}else{anchors};
 if mtls||i==8usize{let _=tls_server_init_mtls_strict(inout b,inout y,inout g,TlsSignKeyKind::Ed25519,policy[..],lens[..],100u64,d);}
 else{let _=tls_server_init(inout b,inout y,inout g,d);}
 if i==6usize||i==12usize{let _=tls_set_alpn(inout a,inout x,h2[..],true,d);let _=tls_set_alpn(inout b,inout y,h2[..],true,d);}
 if !hello(inout a,x,empty,true,d)||a.psk_ticket_len!=0usize||!ct_is_zero_enclave(a.chain[..206],d){return 3i32;}
 a.phase=HELLO;
 if i==1usize{a.tx_record[a.tx_end-1]=a.tx_record[a.tx_end-1]^1u8;}
 if i==7usize{a.tx_record[61]=0u8;}
 if i==15usize{
 if word(a.tx_record[..],46usize)!=4865usize{return 40i32;}
 put(inout a.tx_record[..],46usize,4868usize);
 }
 if i==16usize&&a.tx_record[a.tx_end-49]!=48u8{return 41i32;}
 if i==13usize{
 // Insert a foreign identity and its binder before the valid one.
 let p=a.tx_end-5-253;
 let end=p+8+7+206+4;
 put(inout a.tx_record[..],5+p+2,289usize);put(inout a.tx_record[..],5+p+4,219usize);
 put(inout a.tx_record[..],5+p+6,1usize);
 for j in 0..212{a.tx_record[5+p+13+j]=a.msg[p+6+j];}
 put(inout a.tx_record[..],5+end,66usize);a.tx_record[5+end+2]=32u8;a.tx_record[5+end+35]=32u8;
 a.tx_end=a.tx_end+40;
 put(inout a.tx_record[..],3usize,a.tx_end-5);put(inout a.tx_record[..],7usize,a.tx_end-9);put(inout a.tx_record[..],54usize,a.tx_end-56);
 var early:[u8;48]@enclave=[0u8;48];var mac:[u8;32]@enclave=[0u8;32];
 if !early_secret(4865usize,x.master[..],inout early,d)||!binder(4865usize,early,a.tx_record[5..5+end],inout mac[..],d){return 4i32;}
 for k in 0..32{a.tx_record[5+end+36+k]=declassify(mac[k],d);}
 }
 if !transfer(inout a,inout b){return 5i32;}
 var key=tek;if i==2usize||i==11usize{key[0]=6u8;}
 var now=100u64;if i==3usize{now=161u64;}if i==4usize{now=99u64;}
 if mtls||i==8usize{
 let _=tls_server_step_mtls_resumable(inout b,inout y,empty,lens[..0],tek[..],empty,policy[..],lens[..],key[..],now,d);
 }else{
 let _=tls_server_step_resumable(inout b,inout y,empty,lens[..0],tek[..],empty,key[..],now,d);
 }
 if i==1usize{
 let fatal=[21u8,3u8,3u8,0u8,2u8,2u8,51u8];
 if b.phase!=FAILED||b.tx_end!=7usize||!ct_eq(b.tx_record[..7],fatal[..])||!ct_is_zero_enclave(y.master[..],d){return 6i32;}
 continue;
 }
 if i==15usize&&b.suite!=4866usize&&b.suite!=4867usize{return 42i32;}
 let accept=i==0usize||i==10usize||i==12usize||i==13usize||i==14usize;
 if b.phase!=SERVER_HELLO||b.resumed_pending!=accept||tls_is_resumed(b)||b.client_verified{return 10i32+(i as i32);}
 if i==14usize{
 var out=[7u8;32];
 if !state(tls_read(inout b,inout y,inout out[..],d))||out[0]!=7u8||b.phase!=FAILED||b.resumed_pending||!ct_is_zero_enclave(y.master[..],d){return 37i32;}
 continue;
 }
 if i==13usize{if b.psk_selected_id!=1u16{return 24i32;}continue;}
 if i==7usize{
 b.phase=OPEN;b.auth_deadline=200u64;var r:[u8;16]@enclave=[1u8;16];
 if !state(tls_server_issue_ticket(inout b,inout y,key[..],inout r,1u32,now,d)){return 25i32;}
 continue;
 }
 if i==11usize{b.resumed_pending=true;}
 if !hello(inout b,y,empty,true,d)||!transfer(inout b,inout a){return 26i32;}
 let _=receive(inout a,inout x,true,d);
 if a.phase!=EXCHANGE{return 27i32;}
 if !accept&&i!=11usize{
 if a.psk_offered||a.resumed_pending||!ct_is_zero_enclave(x.master[..],d){return 28i32;}
 continue;
 }
 if i==10usize||i==11usize{
 var out=[3u8;32];var r:[u8;16]@enclave=[8u8;16];
 if tls_resumed_peer_leaf_sha256(b,inout out)||!ct_eq(out[..],zero[..])||tls_resumed_peer_anchor_index(b)!=0u8||!state(tls_server_issue_ticket(inout b,inout y,key[..],inout r,1u32,now,d)){return 29i32;}
 if i==11usize{b.resumed_pending=false;}
 if !exchange(inout a,inout x,d)||!exchange(inout b,inout y,d){return 30i32;}
 a.phase=EXTENSIONS;b.phase=EXTENSIONS;
 if !flight(inout b,inout y,empty,lens[..0],tek[..],empty,d)||!transfer(inout b,inout a){return 31i32;}
 let _=receive(inout a,inout x,true,d);
 if i==11usize{if a.phase!=FAILED||tls_is_resumed(a){return 32i32;}continue;}
 if !flight(inout b,inout y,empty,lens[..0],tek[..],empty,d)||!transfer(inout b,inout a){return 33i32;}
 let _=receive(inout a,inout x,true,d);
 if a.phase!=CLIENT_FINISH||b.phase!=CLIENT_FINISH||!b.resumed_pending||b.client_verified||!make_finished(inout a,x,d){return 34i32;}
 var bad=a.msg;bad[4]=bad[4]^1u8;
 if !seal(inout a,inout x,bad[..36],22u8,d)||!transfer(inout a,inout b){return 35i32;}
 let _=receive(inout b,inout y,false,d);
 if b.phase!=FAILED||b.resumed_pending||b.client_verified||tls_is_resumed(b)||tls_resumed_peer_leaf_sha256(b,inout out)||tls_resumed_peer_anchor_index(b)!=0u8{return 36i32;}
 }
 }
 0i32
}
"#,
    );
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
    internal(
        r#"
fn state(let step:TlsStep)->bool{
 match step{TlsStep::Failed(TlsError::State)=>true,_=>false}
}
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let seed=[9u8;32];let zero=[0u8;32];let pins=[1usize,1usize];let domain=b"test.org";let path=b"/api";
 let a=[1u8,2u8];var w=tls_wire();var b=tls_wire();
 var z:[u8;64]@enclave=[0u8;64];
 var dns_ticket:TlsResumptionTicket@enclave=tls_ticket_empty();
 match tls_client_init_resumed_strict(inout w,inout x,inout z,sink dns_ticket,a[..],pins[..],domain[..],false,100u64,d){TlsStep::Failed(TlsError::Entropy)=>{},_=>return 30i32}
 var uri_ticket:TlsResumptionTicket@enclave=tls_ticket_empty();
 match tls_client_init_resumed_spiffe_strict(inout w,inout x,inout z,sink uri_ticket,a[..],pins[..],domain[..],path[..],3u8,100u64,d){TlsStep::Failed(TlsError::Entropy)=>{},_=>return 31i32}
 for i in 0..7{
 var t:TlsResumptionTicket@enclave=tls_ticket_empty();
 var e:[u8;64]@enclave=[5u8;64];
 let _=tls_client_init_spiffe_strict(inout w,inout x,inout e,a[..],pins[..],domain[..],path[..],3u8,100u64,d);
 t.valid=1u8;t.spiffe_server=true;t.require_client_eku=true;t.verified_anchor=2u8;t.ticket_len=1usize;t.suite=4866usize;t.lifetime=60u32;t.issued_utc=100u64;t.auth_deadline=130u64;t.id_pin=w.id_pin;
 t.alpn_len=2u8;t.alpn[0]=104u8;t.alpn[1]=50u8;t.age_add=4294967295u32;
 var mask=3u8;var host=domain;var workload=path;var now=101u64;
 if i==1usize{mask=1u8;}
 if i==2usize{host[0]=97u8;}
 if i==3usize{workload[1]=98u8;}
 if i==4usize{t.id_pin[0]=t.id_pin[0]^1u8;}
 if i==5usize{now=131u64;}
 if i==6usize{
 mask=1u8;
 t.id_pin=policy_identity_digest(w,a[..],pins[..],domain[..],false,path[..],mask);
 }
 var f:[u8;64]@enclave=[6u8;64];
 let step=tls_client_init_resumed_spiffe_strict(inout w,inout x,inout f,sink t,a[..],pins[..],host[..],workload[..],mask,now,d);
 if i==0usize{
 if !w.psk_offered||w.psk_obf_age!=999u32||w.resumed_expected_alpn_len!=2u8||w.resumed_expected_alpn[1]!=50u8{return 1i32;}
 w.ocsp_required=true;
 let _=tls_client_step_spiffe(inout w,inout x,a[..],pins[..],host[..],workload[..],mask,now,d);
 if w.psk_offered||w.psk_ticket_len!=0usize||w.resumed_expected_alpn_len!=0u8||!ct_is_zero_enclave(x.master[..],d)||w.tx_end==0usize{return 2i32;}
 }else if !state(step)||w.psk_offered||!ct_is_zero_enclave(f[..],d){return 3i32+(i as i32);}
 }
 for i in 0..3{
 var e:[u8;64]@enclave=[5u8;64];let _=tls_server_init(inout b,inout y,inout e,d);
 let key=if i==0usize{zero}else{seed};
 let n=if i==1usize{31usize}else{32usize};
 if i!=2usize{
 let phases=[START,HELLO,CLIENT_FINISH];
 var mutual_entropy:[u8;64]@enclave=[6u8;64];
 let _=tls_server_init_mtls_strict(inout w,inout x,inout mutual_entropy,TlsSignKeyKind::Ed25519,a[..],pins[..],100u64,d);
 for j in 0..phases.len{
 b.phase=phases[j];w.phase=phases[j];
 if !state(tls_server_step_resumable(inout b,inout y,a[..],pins[..],seed[..],a[..0],key[..n],100u64,d))||b.phase!=phases[j]{return 10i32;}
 if !state(tls_server_step_mtls_resumable(inout w,inout x,a[..],pins[..],seed[..],a[..0],a[..],pins[..],key[..n],100u64,d))||w.phase!=phases[j]{return 11i32;}
 }
 }
 b.phase=OPEN;b.suite=4865usize;b.auth_deadline=200u64;b.peer_psk_dhe=true;
 var r:[u8;16]@enclave=[0u8;16];if i!=2usize{r[0]=1u8;}
 if !state(tls_server_issue_ticket(inout b,inout y,key[..n],inout r,10u32,100u64,d))||!ct_is_zero_enclave(r[..],d)||b.tickets!=0usize||b.tx_end!=0usize{return 12i32;}
 }
 for i in 0..15{
 var e:[u8;64]@enclave=[5u8;64];let _=tls_server_init(inout b,inout y,inout e,d);
 b.phase=OPEN;b.suite=4865usize;b.auth_deadline=200u64;b.peer_psk_dhe=true;
 var life=60u32;var now=100u64;
 if i==0usize{life=0u32;}
 if i==1usize{life=604801u32;}
 if i==2usize{now=0u64;}
 if i==3usize{now=201u64;}
 if i==4usize{b.tx_end=1usize;b.tx_record[0]=99u8;}
 if i==5usize{b.pending_key_update_reply=true;}
 if i==6usize{b.closing=true;}
 if i==7usize{b.got_close=true;}
 if i==8usize{b.server=false;}
 if i==9usize{b.sent_close=true;}
 if i==10usize{b.phase=CLIENT_FINISH;}
 if i==11usize{b.resumed=true;}
 if i==12usize{b.peer_psk_dhe=false;}
 if i==13usize{b.tickets=4usize;}
 if i==14usize{y.send_seq[0]=16777152u64;}
 let before=b.tx_end;let count=b.tickets;
 var r:[u8;16]@enclave=[7u8;16];
 if !state(tls_server_issue_ticket(inout b,inout y,seed[..],inout r,life,now,d))||!ct_is_zero_enclave(r[..],d)||b.tickets!=count||b.tx_end!=before||(before!=0usize&&b.tx_record[0]!=99u8){return 40i32+(i as i32);}
 }
 var t:TlsResumptionTicket@enclave=tls_ticket_empty();
 let result=discard(inout w,inout b,inout x,inout y,inout t,d);
 tls_ticket_drop(sink t);
 result
}
fn discard(inout w:TlsWireBuf,inout b:TlsWireBuf,inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,inout t:TlsResumptionTicket@enclave,let d:cap Declassify)->i32{
 tls_wire_wipe(inout w);tls_wire_wipe(inout b);wipe(inout x);wipe(inout y);
 w.phase=OPEN;b.phase=OPEN;w.suite=4865usize;b.suite=w.suite;w.auth_deadline=110u64;
 x.recv[48]=1u8;y.send[48]=1u8;
 var out=[0u8;32];
 var msg=[4u8,0u8,0u8,23u8,0u8,0u8,0u8,60u8,0u8,0u8,0u8,0u8,1u8,0u8,0u8,1u8,4u8,0u8,8u8,0u8,42u8,0u8,4u8,0u8,0u8,1u8,0u8];
 for i in 0..4{
 w.ocsp_required=i==1usize;w.resumed=i==2usize;w.require_client_auth=i==3usize;
 msg[13]=i as u8;
 if !seal(inout b,inout y,msg[..],22u8,d)||!transfer(inout b,inout w){return 20i32;}
 match tls_read_with_ticket(inout w,inout x,inout out[..],inout t,105u64+(i as u64),d){TlsStep::Continue=>{},_=>return 21i32}
 if !tls_ticket_valid(t,d)||declassify(t.auth_deadline,d)!=110u64||declassify(t.issued_utc,d)!=105u64{return 22i32;}
 }
 w.tickets=0usize;w.require_client_auth=false;
 var saved:[u8;48]@enclave=t.psk;
 for i in 0..3{
 var nst=[0u8;1043];move_bytes(inout nst[..],msg[..16]);
 let size=if i==1usize{1025usize}else{1usize};
 put(inout nst[..],2usize,size+14);put(inout nst[..],14usize,size);
 nst[13]=4u8+(i as u8);
 if i==0usize{nst[7]=0u8;}
 let now=if i==2usize{111u64}else{109u64};
 if !seal(inout b,inout y,nst[..size+18],22u8,d)||!transfer(inout b,inout w){return 24i32;}
 match tls_read_with_ticket(inout w,inout x,inout out[..],inout t,now,d){TlsStep::Continue=>{},_=>return 25i32}
 if !tls_ticket_valid(t,d)||declassify(t.issued_utc,d)!=105u64||!ct_eq_enclave(t.psk[..],saved[..],d){return 26i32;}
 }
 secure_zero(inout saved[..]);
 tls_ticket_wipe(inout t);
 if tls_ticket_valid(t,d)||!ct_is_zero_enclave(t.psk[..],d)||!ct_is_zero_enclave(t.ticket[..],d){return 23i32;}
 0i32
}
"#,
    );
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
