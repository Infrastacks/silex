#![forbid(unsafe_code)]
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

fn stack(log: &str) -> usize {
    log.split_once("\"max_call_chain_bytes\":")
        .unwrap_or_else(|| panic!("{}", &log[..log.len().min(800)]))
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .parse()
        .unwrap()
}

#[test]
fn hosted_stack() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (name, args) in [
        ("tls_server_step_with_key", "a,l,k"),
        ("tls_server_step_mtls", "a,l,k,a,l,1u64"),
        ("tls_client_step_mtls", "a,l,a,false,1u64,a,l,k"),
        ("tls_client_step_mtls_spiffe", "a,l,a,a,1u8,1u64,a,l,k"),
    ] {
        d.source(&format!("import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,{name}}};
 fn probe(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let k:Slice[u8]@enclave,let d:cap Declassify)->TlsStep{{
 {name}(inout w,inout s,{args},d)
 }}"));
        // inspect reports one backend-independent IR estimate per function.
        let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
        let root = stack(
            report
                .split_once(&format!("\"name\":\"{name}\",\"module\":"))
                .unwrap()
                .1,
        );
        assert!((1..=262_144).contains(&root));
        for mode in ["--dev", "--release"] {
            d.run(
                &[
                    "build",
                    "m.sx",
                    mode,
                    "--no-cache",
                    "--emit=obj",
                    "--out",
                    "out",
                    "--max-stack-bytes=262144",
                ],
                "",
                None,
            );
            eprintln!("{mode} {name} IR {root} B");
        }
    }
}

include!("common/p384_interop.rs");
#[test]
fn openssl_interop() {
    run_openssl_interop();
}
#[test]
fn loopback_and_guards() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let root = cert(&d, "root", CURVE, CA);
    let mismatch = cert(&d, "p256", "prime256v1", SERVER);
    let (setup, uri) = fixture_with_root(&d, &root);
    let setup = format!(
        "{setup} let uri={};let uk:[u8;48]@enclave={};let mismatch={};",
        bytes(&uri),
        key(&d, "uri"),
        bytes(&mismatch)
    );
    let tls = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap();
    d.source(&format!("{tls}\n{}", LOOPBACK.replace("FIXTURE", &setup)));
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
                "--max-stack-bytes=1572864",
            ],
            "",
            None,
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
        eprintln!("{mode} TlsSignKeyKind 1 B, TlsWireBuf 108808 B");
    }
}
const LOOPBACK: &str = r#"
fn main(sink root:RootCap)->i32{
    if size_of[TlsSignKeyKind]()!=1usize||size_of[TlsWireBuf]()!=108808usize{return 1i32;}
    let d=cap_declassify(root);
    var x:TlsSecrets@enclave=tls_secrets();
    var y:TlsSecrets@enclave=tls_secrets();
    let rc=matrix(inout x,inout y,d);
    tls_secrets_drop(sink x);
    tls_secrets_drop(sink y);
    rc
}

fn state_error(copy step:TlsStep)->bool{
    match step{TlsStep::Failed(TlsError::State)=>true,_=>false}
}

fn wiped(let s:TlsSecrets@enclave,let d:cap Declassify)->bool{
    declassify(s.send_seq[0]==0u64&&s.recv_seq[0]==0u64,d)&&
    ct_is_zero_enclave(s.scalar[..],d)&&ct_is_zero_enclave(s.master[..],d)&&
    ct_is_zero_enclave(s.send[..],d)&&ct_is_zero_enclave(s.recv[..],d)
}

fn guards(inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify)->i32{
    let kind=TlsSignKeyKind::EcdsaP384;
    let k:[u8;49]@enclave=[8u8;49];
    let old:[u8;32]@enclave=[7u8;32];
    let h=b"example.org";let path=b"/ns/a/sa/svc1";
    var w=tls_wire();
    // Fresh, client, mutual server, closed, failed, legacy fixed-width API.
    for i in 0..6{
        var e:[u8;64]@enclave=[9u8;64];
        if i==1usize{let _=tls_client_init(inout w,inout s,inout e,d);}
        else if i==2usize{let _=tls_server_init_mtls(inout w,inout s,inout e,kind,a,l,1u64,d);}
        else if i>=3usize{let _=tls_server_init_with_kind(inout w,inout s,inout e,kind,d);}
        if i!=0usize&&w.phase!=START{return 2i32;}
        if i==3usize{w.phase=CLOSED;}
        if i==4usize{w.phase=FAILED;}
        s.scalar[0]=1u8;s.master[47]=1u8;s.send[91]=1u8;s.recv[91]=1u8;
        s.send_seq[0]=3u64;s.recv_seq[0]=4u64;
        let width=if i<=1usize{32usize}else{48usize};
        let step=if i==5usize{tls_server_step(inout w,inout s,a,l,old,d)}
        else{tls_server_step_with_key(inout w,inout s,a,l,k[..width],d)};
        if !state_error(step)||w.phase!=FAILED||w.tx_end!=0usize||!wiped(s,d){return 3i32+(i as i32);}
    }
    for i in 0..3{
        let sign=if i==0usize{kind}else if i==1usize{TlsSignKeyKind::EcdsaP256}else{TlsSignKeyKind::Ed25519};
        let widths=if i==0usize{[32usize,47usize,49usize]}else{[48usize,31usize,33usize]};
        for role in 0..4{
            for j in 0..3{
                var e:[u8;64]@enclave=[7u8;64];
                let start=if role==0usize{tls_server_init_with_kind(inout w,inout s,inout e,sign,d)}
                else if role==1usize{tls_server_init_mtls(inout w,inout s,inout e,sign,a,l,1u64,d)}
                else if role==2usize{tls_client_init_mtls(inout w,inout s,inout e,sign,a,l,h[..],false,1u64,d)}
                else{tls_client_init_mtls_spiffe_strict(inout w,inout s,inout e,sign,a,l,h[..],path[..],1u8,1u64,d)};
                match start{TlsStep::Continue=>{},_=>return 10i32}
                if w.phase!=START||wiped(s,d){return 11i32;}
                let n=widths[j];
                let step=if role==0usize{tls_server_step_with_key(inout w,inout s,a,l,k[..n],d)}
                else if role==1usize{tls_server_step_mtls(inout w,inout s,a,l,k[..n],a,l,1u64,d)}
                else if role==2usize{tls_client_step_mtls(inout w,inout s,a,l,h[..],false,1u64,a,l,k[..n],d)}
                else{tls_client_step_mtls_spiffe(inout w,inout s,a,l,h[..],path[..],1u8,1u64,a,l,k[..n],d)};
                if !state_error(step)||w.phase!=FAILED||w.tx_end!=0usize||!wiped(s,d){return 12i32+(role as i32);}
            }
        }
    }
    0i32
}

fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
    let n=a.tx_end;
    tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}

// Check the decoded handshake after the receiving peer authenticated the record.
fn cv(let w:TlsWireBuf)->bool{
    let n=word(w.msg[..],6usize);
    w.msg[0]==15u8&&triple(w.msg[..],1usize)==4usize+n&&word(w.msg[..],4usize)==1283usize&&
    n>=8usize&&n<=104usize&&w.msg[8]==48u8&&(w.msg[9] as usize)+2usize==n
}

// Replace only the P-384 offer in extension 13. Keep extension 50 intact.
fn omit(inout b:MutSlice[u8])->bool{
    var i=0usize;
    while i+16usize<=b.len{
        if b[i]==0u8&&b[i+1]==13u8&&b[i+3]==12u8&&b[i+5]==10u8&&b[i+10]==5u8&&b[i+11]==3u8{
            b[i+10]=6u8;return true;
        }
        i=i+1usize;
    }
    false
}

fn matrix(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
    FIXTURE
    let rc=guards(inout x,anchor[..],pins[..],d);
    if rc!=0i32{return rc;}
    let path=b"/ns/a/sa/svc1";
    let wrong_key:[u8;32]@enclave=[8u8;32];
    // DNS, URI-only SPIFFE, missing offer, missing request scheme, mismatched leaf.
    for i in 0..5{
        let spiffe=i==1usize;
        let leaf=if spiffe{uri[..]}else if i==4usize{mismatch[..]}else{server_chain[..]};
        let lengths=[leaf.len];
        let key:[u8;48]@enclave=if spiffe{uk}else{sk};
        var a=tls_wire();var b=tls_wire();
        var e:[u8;64]@enclave=[3u8;64];
        let start=if spiffe{tls_client_init_mtls_spiffe_strict(inout a,inout x,inout e,kind,anchor[..],pins[..],host[..],path[..],1u8,now,d)}
        else{tls_client_init_mtls(inout a,inout x,inout e,kind,anchor[..],pins[..],host[..],false,now,d)};
        match start{TlsStep::Continue=>{},_=>return 20i32}
        e=[7u8;64];
        match tls_server_init_mtls(inout b,inout y,inout e,kind,anchor[..],pins[..],now,d){
            TlsStep::Continue=>{},_=>return 21i32}
        var server_cv=false;var client_cv=false;var empty=false;var done=false;
        for j in 0..100{
            let before=a.phase;
            let cs=if spiffe{tls_client_step_mtls_spiffe(inout a,inout x,anchor[..],pins[..],host[..],path[..],1u8,now,client_chain[..],cl[..],ck[..],d)}
            else{tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],ck[..],d)};
            match cs{
                TlsStep::Failed(TlsError::Authentication)=>{
                    if i!=4usize||before!=SIGNATURE||a.phase!=FAILED||!server_cv{return 22i32;}
                    done=true;break;
                },
                TlsStep::Failed(_)=>return 23i32,
                TlsStep::NeedOutput=>{
                    if i==2usize&&!omit(inout a.tx_record[..a.tx_end]){return 24i32;}
                    if !transfer(inout a,inout b){return 25i32;}
                },_=>{}}
            if before==SIGNATURE&&a.phase==FINISH&&!cv(a){return 26i32;}
            if before==CLIENT_CERT&&a.phase==CLIENT_FINISH{
                empty=a.msg[0]==11u8&&triple(a.msg[..],1usize)==4usize&&a.msg[4]==0u8&&triple(a.msg[..],5usize)==0usize;
            }
            let prior=b.phase;
            // Seal the modified request with matching transcript and traffic keys.
            if i==3usize&&prior==REQUEST&&b.tx_end==0usize{
                let n=signature_extensions(inout b.msg[7..]);
                header(inout b,13u8,7usize+n);b.msg[4]=0u8;put(inout b.msg[..],5usize,n);
                if !omit(inout b.msg[7..7+n]){return 27i32;}
                remember(inout b);
                if !send_fragment(inout b,inout y,d){return 28i32;}
                continue;
            }
            let ss=tls_server_step_mtls(inout b,inout y,leaf,lengths[..],key[..],anchor[..],pins[..],now,d);
            match ss{
                TlsStep::Failed(TlsError::Authentication)=>{
                    if i!=2usize||b.phase!=FAILED||b.tx_end!=0usize||server_cv{return 29i32;}
                    done=true;break;
                },
                TlsStep::Failed(TlsError::CertificateRequired)=>{
                    if i!=3usize||!empty||client_cv||b.phase!=FAILED{return 30i32;}
                    done=true;break;
                },
                TlsStep::Failed(_)=>return 31i32,
                TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 32i32;}},_=>{}}
            if prior==SIGNATURE&&b.phase==FINISH{server_cv=cv(b);}
            if prior==CLIENT_SIGNATURE&&b.phase==CLIENT_FINISH{client_cv=cv(b);}
            if a.phase==OPEN&&b.phase==OPEN{
                if i>1usize||!server_cv||!client_cv||!b.client_verified{return 33i32;}
                match tls_close(inout b,inout y,d){TlsStep::NeedOutput=>{},_=>return 34i32}
                let saved=b.tx_record;
                let poll=tls_server_step_with_key(inout b,inout y,leaf,lengths[..],wrong_key[..],d);
                if !state_error(poll)||b.phase!=OPEN||b.tx_end!=24usize||!ct_eq(saved[..24],b.tx_record[..24])||wiped(y,d){return 35i32;}
                let poll_mtls=tls_server_step_mtls(inout b,inout y,leaf,lengths[..],wrong_key[..],anchor[..],pins[..],now,d);
                if !state_error(poll_mtls)||b.phase!=OPEN||b.tx_end!=24usize||!ct_eq(saved[..24],b.tx_record[..24])||wiped(y,d){return 39i32;}
                match tls_close(inout a,inout x,d){TlsStep::NeedOutput=>{},_=>return 40i32}
                let csaved=a.tx_record;
                let cp1=tls_client_step_mtls(inout a,inout x,anchor[..],pins[..],host[..],false,now,client_chain[..],cl[..],wrong_key[..],d);
                if !state_error(cp1)||a.phase!=OPEN||a.tx_end!=24usize||!ct_eq(csaved[..24],a.tx_record[..24])||wiped(x,d){return 41i32;}
                let cp2=tls_client_step_mtls_spiffe(inout a,inout x,anchor[..],pins[..],host[..],path[..],1u8,now,client_chain[..],cl[..],wrong_key[..],d);
                if !state_error(cp2)||a.phase!=OPEN||a.tx_end!=24usize||!ct_eq(csaved[..24],a.tx_record[..24])||wiped(x,d){return 42i32;}
                if !transfer(inout b,inout a){return 36i32;}
                var buf=[0u8;32];
                match tls_read(inout a,inout x,inout buf[..],d){TlsStep::Closed=>{},_=>return 37i32}
                if !transfer(inout a,inout b){return 43i32;}
                match tls_read(inout b,inout y,inout buf[..],d){TlsStep::Closed=>{},_=>return 44i32}
                done=true;break;
            }
        }
        if !done{return 38i32;}
    }
    0i32
}
"#;
