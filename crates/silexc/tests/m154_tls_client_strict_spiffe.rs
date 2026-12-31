#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;
use std::{fmt::Write as _, process::Command};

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
    let init = "inout w:TlsWireBuf,inout s:TlsSecrets@enclave,inout e:[u8;64]@enclave,let a:Slice[u8],let l:Slice[usize],let h:Slice[u8],let d:cap Declassify";
    for (name, params, ret, args) in [
        (
            "tls_client_init_pinned_strict",
            init,
            "TlsStep",
            "inout w,inout s,inout e,a,l,h,false,1u64,d",
        ),
        (
            "tls_client_init_mtls_strict",
            init,
            "TlsStep",
            "inout w,inout s,inout e,TlsSignKeyKind::Ed25519,a,l,h,false,1u64,d",
        ),
        (
            "tls_server_peer_leaf_sha256",
            "let w:TlsWireBuf,inout b:[u8;32]",
            "bool",
            "w,inout b",
        ),
        (
            "tls_server_peer_leaf_der",
            "let w:TlsWireBuf,inout b:MutSlice[u8],inout n:usize",
            "bool",
            "w,inout b,inout n",
        ),
        (
            "tls_server_peer_spiffe_id",
            "let w:TlsWireBuf,let h:Slice[u8],inout b:MutSlice[u8],inout n:usize",
            "Result[bool,X509Error]",
            "w,h,1u8,inout b,inout n",
        ),
        ("tls_client_step_mtls", "sink root:RootCap", "i32", ""),
    ] {
        let step = name == "tls_client_step_mtls";
        let limit = if step { 1_572_864 } else { 65_536 };
        let body = if step {
            r"let d=cap_declassify(root);var w=tls_wire();var s:TlsSecrets@enclave=tls_secrets();
            let a=[1u8;1];let l=[1usize];let k:[u8;32]@enclave=[1u8;32];
            let result=tls_client_step_mtls(inout w,inout s,a[..],l[..],a[..],false,1u64,a[..],l[..],k[..],d);
            tls_secrets_drop(sink s);match result{TlsStep::Continue=>0i32,_=>1i32}".to_string()
        } else {
            format!("{name}({args})")
        };
        let entry = if step { "main" } else { "probe" };
        d.source(&format!("import std.tls {{TlsWireBuf,TlsSecrets,TlsStep,TlsSignKeyKind,tls_wire,tls_secrets,tls_secrets_drop,{name}}}; import std.crypto.x509 {{X509Error}}; fn {entry}({params})->{ret}{{{body}}}"));
        for mode in ["--dev", "--release"] {
            let build = |n: usize, error| {
                d.run(
                    &[
                        "build",
                        "m.sx",
                        mode,
                        "--no-cache",
                        if step { "--emit=exe" } else { "--emit=obj" },
                        "--out",
                        "out",
                        &format!("--max-stack-bytes={n}"),
                    ],
                    "",
                    error,
                )
            };
            let log = build(limit, None);
            let measured = if step {
                stack(&log)
            } else {
                // inspect reports backend-independent IR. Each backend enforces its own object budget.
                let report = d.run(&["inspect", "m.sx", "--json", "--no-cache"], "", None);
                let root = stack(
                    report
                        .split_once(&format!("\"name\":\"{name}\",\"module\":"))
                        .expect("TLS root")
                        .1,
                );
                eprintln!("{name} IR {root} B");
                assert!((1..=limit).contains(&root));
                stack(
                    report
                        .split_once("\"name\":\"probe\",\"module\":")
                        .expect("probe")
                        .1,
                )
            };
            eprintln!("{name} {mode} {measured} B");
            assert!((1..=limit).contains(&measured));
            build(measured, None);
            build(measured - 1, Some("E0606_STACK_BUDGET_EXCEEDED"));
        }
    }
}

fn bytes(b: &[u8]) -> String {
    format!(
        "[{}]",
        b.iter()
            .map(|x| format!("{x}u8"))
            .collect::<Vec<_>>()
            .join(",")
    )
}
fn openssl_bin() -> &'static str {
    for path in [
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
    ] {
        if std::path::Path::new(path).is_file() {
            return path;
        }
    }
    "openssl"
}
fn openssl(d: &wasi::Temp, args: &str) -> Vec<u8> {
    let o = Command::new(openssl_bin())
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&o.stderr)
    );
    o.stdout
}
const CA: &str =
    "basicConstraints=critical,CA:true,pathlen:2\nkeyUsage=critical,keyCertSign,cRLSign";
const CLIENT: &str =
    "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth";
fn cert(d: &wasi::Temp, name: &str, issuer: &str, ext: &str) -> Vec<u8> {
    openssl(
        d,
        &format!("req -new -newkey ed25519 -nodes -subj /CN={name} -keyout {name}.key -out req"),
    );
    std::fs::write(d.0.join("ext"), ext).unwrap();
    let ca = if name == issuer {
        format!("-signkey {name}.key")
    } else {
        format!("-CA {issuer}.pem -CAkey {issuer}.key")
    };
    openssl(
        d,
        &format!("x509 -req -in req {ca} -set_serial 42 -days 30 -extfile ext -out {name}.pem"),
    );
    openssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
fn der(tag: u8, body: impl AsRef<[u8]>) -> Vec<u8> {
    let b = body.as_ref();
    let mut out = vec![tag];
    match b.len() {
        0..=127 => out.push(u8::try_from(b.len()).unwrap()),
        128..=255 => out.extend([129, u8::try_from(b.len()).unwrap()]),
        n => {
            out.push(130);
            out.extend(u16::try_from(n).unwrap().to_be_bytes());
        }
    }
    out.extend(b);
    out
}
fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    der(48, parts.concat())
}
fn key(d: &wasi::Temp, name: &str) -> String {
    let der = openssl(d, &format!("pkey -in {name}.key -outform DER"));
    bytes(&der[der.len() - 32..])
}

// A direct Ed25519 CRL with the same issuer name encoding as the fixture CA.
fn crl(d: &wasi::Temp, issuer: &str, revoked: bool, stale: bool) -> String {
    let alg = der(48, der(6, [43, 101, 112]));
    let name = der(48, der(49, seq(&[der(6, [85, 4, 3]), der(12, issuer)])));
    let past = der(23, b"200101000000Z");
    let end = if stale {
        b"210101000000Z"
    } else {
        b"490101000000Z"
    };
    let entries = if revoked {
        der(48, seq(&[der(2, [42]), past.clone()]))
    } else {
        vec![]
    };
    let tbs = seq(&[der(2, [1]), alg.clone(), name, past, der(23, end), entries]);
    std::fs::write(d.0.join("tbs"), &tbs).unwrap();
    let sig = openssl(
        d,
        &format!("pkeyutl -sign -rawin -inkey {issuer}.key -in tbs"),
    );
    bytes(&seq(&[tbs, alg, der(3, [vec![0], sig].concat())]))
}

#[test]
fn server_authentication() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    assert!(openssl(&d, "version").starts_with(b"OpenSSL 3."));
    let ca = cert(&d, "ca", "ca", CA);
    let other = cert(&d, "other", "other", CA);
    let intermediate = cert(&d, "intermediate", "ca", CA);
    let client = cert(&d, "client", "ca", CLIENT);
    let uri = "URI:spiffe://example.org/service";
    let san = format!("DNS:example.org,IP:127.0.0.1,{uri}");
    let valid = format!(
        "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName={san}"
    );
    let mut cases = String::new();
    for (i, (profile, expect)) in [
        (valid.clone(), "VALID"),
        (
            valid.replace("extendedKeyUsage=serverAuth\n", ""),
            "DEFAULT_ONLY",
        ),
        (
            valid.replace("serverAuth", "serverAuth,anyExtendedKeyUsage"),
            "DEFAULT_ONLY",
        ),
        (valid.replace("serverAuth", "clientAuth"), "AUTH_ERROR"),
        (
            valid.replace("DNS:example.org", "DNS:other.org"),
            "AUTH_ERROR",
        ),
        (valid.replace("127.0.0.1", "127.0.0.2"), "WRONG_IP"),
        (valid.replace(&san, uri), "AUTH_ERROR"),
        (
            valid.replace(uri, &format!("{uri},URI:spiffe://example.org/second")),
            "MULTIPLE",
        ),
        (valid.replace(&format!(",{uri}"), ""), "NO_URI"),
        (valid.replace("CA:false", "critical,CA:true"), "AUTH_ERROR"),
        (
            valid.replace("digitalSignature", "digitalSignature,keyCertSign"),
            "AUTH_ERROR",
        ),
        (
            valid.replace("digitalSignature", "digitalSignature,cRLSign"),
            "BAD_USAGE",
        ),
        (
            valid.replace("keyUsage=digitalSignature\n", ""),
            "BAD_USAGE",
        ),
        (valid, "INDIRECT"),
    ]
    .into_iter()
    .enumerate()
    {
        let indirect = expect == "INDIRECT";
        let mut chain = cert(
            &d,
            "server",
            if indirect { "intermediate" } else { "ca" },
            &profile,
        );
        let leaf_len = chain.len();
        if indirect {
            chain.extend(&intermediate);
        }
        writeln!(
            cases,
            "let chain{i}={};let key{i}:[u8;32]@enclave={};
            let rc{i}=exercise(inout x,inout y,chain{i}[..],{leaf_len}usize,key{i},{expect},d);
            if rc{i}!=0i32{{return rc{i};}}",
            bytes(&chain),
            key(&d, "server")
        )
        .unwrap();
    }
    let fixture = format!(
        "let roots={};let pins=[{}usize,{}usize];let now={}u64;
        let client={};let ck:[u8;32]@enclave={};",
        bytes(&[other.clone(), ca.clone()].concat()),
        other.len(),
        ca.len(),
        now(),
        bytes(&client),
        key(&d, "client")
    );
    let lists = format!(
        "let good={};let revoked={};let stale={};let wrong={};",
        crl(&d, "ca", false, false),
        crl(&d, "ca", true, false),
        crl(&d, "ca", false, true),
        crl(&d, "other", false, false)
    );
    let module = include_str!("../std/tls.sx")
        .strip_prefix("module std.tls")
        .unwrap()
        .replacen(
            "X509ChainVerifier,",
            "X509ChainVerifier, x509_verify_crl_with_meta, X509CrlCheck, X509RevocationStatus,",
            1,
        );
    d.source(&format!(
        "{module}\n{}",
        HARNESS
            .replace("CASES", &cases)
            .replace("FIXTURE", &fixture)
            .replace("LISTS", &lists)
    ));
    for mode in ["--dev", "--release"] {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--emit=exe",
                "--no-cache",
                "--out",
                "out",
                "--max-stack-bytes=1572864",
            ],
            "",
            None,
        );
        let status = Command::new(d.0.join("out/m")).status().unwrap();
        assert!(status.success(), "{mode} {status}");
    }
}

const HARNESS: &str = r#"
const VALID:usize=0usize;
const DEFAULT_ONLY:usize=1usize;
const AUTH_ERROR:usize=2usize;
const WRONG_IP:usize=3usize;
const MULTIPLE:usize=4usize;
const NO_URI:usize=5usize;
const BAD_USAGE:usize=6usize;
const INDIRECT:usize=7usize;

fn main(sink root:RootCap)->i32{
    if size_of[TlsWireBuf]()!=108416usize{return 1i32;}
    let d=cap_declassify(root);
    var x:TlsSecrets@enclave=tls_secrets();
    var y:TlsSecrets@enclave=tls_secrets();
    let rc=matrix(inout x,inout y,d);
    tls_secrets_drop(sink x);
    tls_secrets_drop(sink y);
    rc
}

fn matrix(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
    if !commitments(inout x,d){return 2i32;}
    CASES
    0i32
}

fn blocked(let w:TlsWireBuf)->bool{
    let domain=b"example.org";
    var hash=[91u8;32];let zero=[0u8;32];
    if tls_server_peer_leaf_sha256(w,inout hash)||!ct_eq(hash[..],zero[..]){return false;}
    let sentinel=[91u8;8192];var out=sentinel;var n=91usize;
    let zeros=[0u8;8192];if tls_server_peer_leaf_der(w,inout out[..],inout n)||n!=0usize||!ct_eq(out[..],zeros[..]){return false;}out=sentinel;
    n=91usize;
    match tls_server_peer_spiffe_id(w,domain[..],255u8,inout out[..],inout n){
        Err(X509Error::Path)=>n==0usize && ct_eq(out[..],zeros[..]),_=>false
    }
}

fn begin(inout w:TlsWireBuf,inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],
         let h:Slice[u8],copy ip:bool,copy now:u64,copy mutual:bool,copy strict:bool,let d:cap Declassify)->bool{
    var e:[u8;64]@enclave=[5u8;64];
    let k=TlsSignKeyKind::Ed25519;
    let step=if mutual && strict{tls_client_init_mtls_strict(inout w,inout s,inout e,k,a,l,h,ip,now,d)}
        else if mutual{tls_client_init_mtls(inout w,inout s,inout e,k,a,l,h,ip,now,d)}
        else if strict{tls_client_init_pinned_strict(inout w,inout s,inout e,a,l,h,ip,now,d)}
        else{tls_client_init_pinned(inout w,inout s,inout e,a,l,h,ip,now,d)};
    match step{TlsStep::Continue=>w.phase==START && w.require_client_eku==strict && w.require_client_auth==mutual,_=>false}
}

fn commitments(inout s:TlsSecrets@enclave,let d:cap Declassify)->bool{
    var w=tls_wire();let a=[7u8;1];let l=[1usize];let h=b"example.org";
    let key:[u8;32]@enclave=[1u8;32];
    // Independent encoding of the fixed pin inputs. Only the mode byte varies.
    var hashes=[0u8;128];
    for i in 0..4{
        let mutual=i==1usize||i==3usize;
        let strict=i>=2usize;
        for j in 0..5{
            if !begin(inout w,inout s,a[..],l[..],h[..],false,1u64,mutual,strict,d){return false;}
            let digest_bytes=verification_digest(w,a[..],l[..],h[..],false,1u64);
            let mode=[0u8,i as u8];
            var state=sha256_init();
            sha256_update(inout state,mode[..]);
            commit_number(inout state,2055u64);
            commit_number(inout state,1u64);
            sha256_update(inout state,a[..]);
            commit_number(inout state,1u64);
            commit_number(inout state,1u64);
            commit_number(inout state,11u64);
            sha256_update(inout state,h[..]);
            commit_number(inout state,0u64);
            commit_number(inout state,1u64);
            let expected=sha256_finalize(state);
            sha256_wipe(inout state);
            if !ct_eq(w.pin[..],digest_bytes[..])||!ct_eq(expected[..],digest_bytes[..]){return false;}
            for k in 0..i{
                if ct_eq(hashes[k*32..k*32+32],digest_bytes[..]){return false;}
            }
            move_bytes(inout hashes[i*32..i*32+32],digest_bytes[..]);
            var anchors=a;var host=h;var now=1u64;var use_mtls=mutual;
            if j==0usize{use_mtls=!mutual;}
            if j==1usize{anchors[0]=8u8;}
            if j==2usize{host[0]=97u8;}
            if j==3usize{now=2u64;}
            if j==4usize{w.require_client_eku=!strict;}
            let step=if use_mtls{tls_client_step_mtls(inout w,inout s,anchors[..],l[..],host[..],false,now,a[..],l[..],key[..],d)}
                else{tls_client_step(inout w,inout s,anchors[..],l[..],host[..],false,now,d)};
            match step{TlsStep::Failed(TlsError::State)=>{},_=>return false}
            if !blocked(w){return false;}
        }
    }
    true
}

fn relay(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
    let n=a.tx_end;
    n>0usize && tls_feed(inout b,a.tx_record[..n])==n && tls_sent(inout a,n)
}

fn identity_check(let w:TlsWireBuf,copy profile:usize,copy strict:bool)->bool{
    let domain=b"example.org";let wrong=b"other.org";let id=b"spiffe://example.org/service";
    var n=91usize;var out=[91u8;128];
    let result=tls_server_peer_spiffe_id(w,domain[..],2u8,inout out[..],inout n);
    if !strict{return match result{Err(X509Error::Path)=>n==0usize,_=>false};}
    if profile==MULTIPLE{return match result{Err(X509Error::Identity)=>n==0usize,_=>false};}
    if profile==NO_URI{return match result{Ok(false)=>n==0usize,_=>false};}
    if profile==BAD_USAGE{return match result{Err(X509Error::Usage)=>n==0usize,_=>false};}
    match result{Ok(true)=>{if !ct_eq(out[..n],id[..]){return false;}},_=>return false}
    for i in 0..2{
        n=91usize;
        match tls_server_peer_spiffe_id(w,domain[..],i as u8,inout out[..],inout n){
            Err(X509Error::Untrusted)=>{if n!=0usize{return false;}},_=>return false
        }
    }
    n=91usize;
    match tls_server_peer_spiffe_id(w,wrong[..],2u8,inout out[..],inout n){
        Err(X509Error::Identity)=>{if n!=0usize{return false;}},_=>return false
    }
    n=91usize;
    match tls_server_peer_spiffe_id(w,domain[..],2u8,inout out[..1],inout n){
        Err(X509Error::Bounds)=>n==0usize,_=>false
    }
}

fn check_lists(inout a:TlsWireBuf,inout x:TlsSecrets@enclave,inout b:TlsWireBuf,inout y:TlsSecrets@enclave,
               let leaf:Slice[u8],let ca:Slice[u8],copy now:u64,copy indirect:bool,let d:cap Declassify)->bool{
    LISTS
    let msg=b"request";var buf=[0u8;32];
    for i in 0..4{
        let list=if i==0usize{revoked[..]}else if i==1usize{stale[..]}else if i==2usize{wrong[..]}else{good[..]};
        let send=match x509_verify_crl_with_meta(leaf,ca,list,now){
            Ok(check)=>{
                match check.status{
                    X509RevocationStatus::Good=>{if i!=3usize||indirect{return false;}true},
                    X509RevocationStatus::Revoked=>{if i!=0usize||indirect{return false;}false}
                }
            },
            Err(X509Error::Time)=>{if indirect||i!=1usize{return false;}false},
            Err(X509Error::Issuer)=>{if !indirect&&i!=2usize{return false;}false},
            Err(_)=>return false
        };
        if send{
            match tls_write(inout a,inout x,msg[..],d){TlsStep::Data(_)=>{},_=>return false}
            if !relay(inout a,inout b){return false;}
            match tls_read(inout b,inout y,inout buf[..],d){
                TlsStep::Data(k)=>{if !ct_eq(buf[..k],msg[..]){return false;}},_=>return false
            }
        }else if a.tx_end!=0usize{return false;}
    }
    true
}

fn exercise(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let chain:Slice[u8],copy leaf_len:usize,
            let sk:[u8;32]@enclave,copy profile:usize,let d:cap Declassify)->i32{
    FIXTURE
    let cl=[client.len];let sl=[leaf_len,chain.len-leaf_len];
    let count=if profile==INDIRECT{2usize}else{1usize};
    let dns=b"example.org";let addr=[127u8,0u8,0u8,1u8];
    var a=tls_wire();var b=tls_wire();var out=[91u8;8192];
    // Each pair runs pinned TLS then mutual TLS. Repeat the valid profile for each exit path.
    let runs=if profile==VALID{12usize}else{4usize};
    for j in 0..runs{
        let mutual=j%2usize==1usize;let strict=j>=2usize;
        let ip=profile==WRONG_IP||j==4usize||j==5usize;
        let host=if ip{addr[..]}else{dns[..]};
        let bad_finish=j==6usize||j==7usize;
        let reject=profile==AUTH_ERROR||profile==WRONG_IP||(profile==DEFAULT_ONLY && strict);
        tls_wire_wipe(inout a);tls_wire_wipe(inout b);
        if !begin(inout a,inout x,roots[..],pins[..],host,ip,now,mutual,strict,d){return 3i32;}
        var e:[u8;64]@enclave=[7u8;64];
        let start=if mutual{tls_server_init_mtls_strict(inout b,inout y,inout e,TlsSignKeyKind::Ed25519,roots[..],pins[..],now,d)}
            else{tls_server_init(inout b,inout y,inout e,d)};
        match start{TlsStep::Continue=>{},_=>return 4i32}
        let phases=[START,HELLO,VERIFY_CHAIN,SIGNATURE,FINISH];
        var seen=0usize;var failed=false;
        for i in 0..100{
            if a.phase!=OPEN{
                if !blocked(a){return 5i32;}
                if seen<phases.len && a.phase==phases[seen]{seen=seen+1;}
            }
            let cs=if mutual{tls_client_step_mtls(inout a,inout x,roots[..],pins[..],host,ip,now,client[..],cl[..],ck[..],d)}
                else{tls_client_step(inout a,inout x,roots[..],pins[..],host,ip,now,d)};
            match cs{
                TlsStep::Failed(TlsError::Authentication)=>{
                    if !blocked(a)||a.phase!=FAILED{return 6i32;}
                    failed=true;break;
                },
                TlsStep::Failed(_)=>return 7i32,
                TlsStep::NeedOutput=>{if !relay(inout a,inout b){return 8i32;}},_=>{}
            }
            // Alter only the server transcript after signing. The record tag stays valid.
            if bad_finish && b.phase==FINISH{
                sha256_update(inout b.h,dns[..]);sha384_update(inout b.g,dns[..]);
            }
            let ss=if mutual{tls_server_step_mtls(inout b,inout y,chain,sl[..count],sk[..],roots[..],pins[..],now,d)}
                else{tls_server_step(inout b,inout y,chain,sl[..count],sk,d)};
            match ss{
                TlsStep::Failed(_)=>return 9i32,
                TlsStep::NeedOutput=>{if !relay(inout b,inout a){return 10i32;}},
                TlsStep::Connected=>{break;},_=>{}
            }
        }
        if failed!=(reject||bad_finish){return 11i32;}
        if !reject && seen!=phases.len{return 12i32;}
        if !failed{
            if a.phase!=OPEN||b.phase!=OPEN||!b.server||!blocked(b)||tls_peer_anchor_index(a)!=2u8{return 13i32;}
            var n=91usize;var hash=[91u8;32];let expected=sha256(chain[..leaf_len]);
            if !tls_server_peer_leaf_sha256(a,inout hash)||!ct_eq(hash[..],expected[..]){return 14i32;}
            if tls_server_peer_leaf_der(a,inout out[..1],inout n)||n!=0usize{return 15i32;}
            if !tls_server_peer_leaf_der(a,inout out[..],inout n)||!ct_eq(out[..n],chain[..leaf_len]){return 16i32;}
            if !identity_check(a,profile,strict){return 17i32;}
            if strict && profile==VALID{
                let invalid=[0u8,5u8];
                for k in 0..2{
                    a.verified_anchor=invalid[k];
                    var len=91usize;var id=[91u8;128];
                    match tls_server_peer_spiffe_id(a,dns[..],255u8,inout id[..],inout len){
                        Err(X509Error::Untrusted)=>{if len!=0usize{return 32i32;}},_=>return 33i32
                    }
                }
                a.verified_anchor=2u8;
            }
            if strict && (profile==VALID||profile==INDIRECT){
                if !check_lists(inout a,inout x,inout b,inout y,out[..n],roots[pins[0]..],now,profile==INDIRECT,d){return 18i32;}
            }
            if j==4usize||j==5usize{
                let _=tls_close(inout b,inout y,d);
                if !relay(inout b,inout a){return 19i32;}
                match tls_read(inout a,inout x,inout out[..],d){TlsStep::PeerClosed=>{},_=>return 20i32}
                if !a.got_close||!blocked(a){return 21i32;}
                match tls_eof(inout a,inout x,d){TlsStep::PeerClosed=>{},_=>return 22i32}
                if !a.got_close||!blocked(a){return 23i32;}
                let _=tls_close(inout a,inout x,d);
                if a.phase!=CLOSED||!blocked(a){return 24i32;}
            }else if j==8usize||j==9usize{
                match tls_eof(inout a,inout x,d){TlsStep::Failed(TlsError::UnexpectedEof)=>{},_=>return 25i32}
                if !blocked(a){return 26i32;}
            }else{
                if j>=10usize{
                    match tls_write(inout a,inout x,dns[..],d){TlsStep::Data(_)=>{},_=>return 27i32}
                    if a.tx_end==0usize{return 28i32;}
                }
                match tls_close(inout a,inout x,d){TlsStep::NeedOutput=>{},_=>return 29i32}
                if !blocked(a)||!a.closing||a.sent_close==(j>=10usize){return 30i32;}
            }
            tls_wire_wipe(inout a);
            if !blocked(a){return 31i32;}
        }
    }
    0i32
}
"#;
