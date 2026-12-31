use std::{fmt::Write as _, fs};
type Bytes = Vec<u8>;

fn openssl_bin() -> &'static str {
    static OPENSSL: std::sync::OnceLock<&str> = std::sync::OnceLock::new();
    OPENSSL.get_or_init(|| {
        let path = [
            "/opt/homebrew/opt/openssl@3.5/bin/openssl",
            "/opt/homebrew/opt/openssl@3/bin/openssl",
        ]
        .into_iter()
        .find(|path| std::path::Path::new(path).is_file())
        .unwrap_or("openssl");
        let version = Command::new(path).arg("version").output().unwrap();
        assert!(
            version.status.success() && version.stdout.starts_with(b"OpenSSL 3.5."),
            "{path}: {version:?}"
        );
        path
    })
}

fn ssl(d: &wasi::Temp, args: &str) -> Bytes {
    let bin = openssl_bin();
    let out = Command::new(bin)
        .current_dir(&d.0)
        .args(args.split_whitespace())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}
fn literal(bytes: &[u8]) -> String {
    let mut s = String::from("b\"");
    for byte in bytes {
        write!(s, "\\x{byte:02x}").unwrap();
    }
    s.push('"');
    s
}

const CA: &str =
    "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,digitalSignature,keyCertSign,cRLSign";
const LEAF: &str = "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nsubjectAltName=DNS:example.org\ncrlDistributionPoints=URI:http://example.org/crl";
const RESP: &str = "basicConstraints=critical,CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=OCSPSigning\nnoCheck=ignored";

fn issue(d: &wasi::Temp, name: &str, issuer: &str, extensions: &str, options: &str) -> Bytes {
    let serial = match name {
        "leaf" => "0x12",
        "res" => "0x13",
        "short" => "0x15",
        _ => "0x14",
    };
    fs::write(d.0.join("ext"), extensions).unwrap();
    ssl(
        d,
        &format!(
            "x509 -req -in {name}.csr -CA {issuer}.pem -CAkey {issuer}.key -set_serial {serial} -extfile ext {options} -out {name}.pem"
        ),
    );
    ssl(d, &format!("x509 -in {name}.pem -outform DER"))
}

fn fixture(d: &wasi::Temp, matrix: bool) -> String {
    ssl(
        d,
        "req -new -x509 -newkey ed25519 -nodes -subj /CN=root -keyout root.key -out root.pem -days 3650 -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign,digitalSignature",
    );
    for name in ["ca", "leaf", "res"] {
        ssl(
            d,
            &format!(
                "req -new -newkey ed25519 -nodes -subj /CN={name} -keyout {name}.key -out {name}.csr"
            ),
        );
    }
    let root = ssl(d, "x509 -in root.pem -outform DER");
    // Use a self-signed trust anchor for the short path and the same CA key
    // certified by root for the path with an intermediate.
    let intermediate = issue(d, "ca", "root", CA, "-days 3650");
    let ca = if matrix {
        intermediate
    } else {
        ssl(
            d,
            "x509 -req -in ca.csr -signkey ca.key -extfile ext -days 3650 -outform DER",
        )
    };
    let mut extensions = LEAF.to_owned();
    if matrix {
        extensions = extensions.replace(
            "DNS:example.org",
            "DNS:example.org,URI:spiffe://example.org/service",
        );
        extensions.push_str("\nextendedKeyUsage=serverAuth,clientAuth");
    }
    let leaf = issue(d, "leaf", "ca", &extensions, "-days 3650");
    if matrix {
        issue(d, "res", "ca", RESP, "-days 3650");
    }
    let key = ssl(d, "pkey -in leaf.key -outform DER");
    let seed = key[key.len() - 32..]
        .iter()
        .map(|b| format!("{b}u8"))
        .collect::<Vec<_>>()
        .join(",");
    let response = |issuer: &str, signer: &str, revoked: bool| {
        let row = if revoked {
            "R\t490101000000Z\t240101000000Z\t12\tunknown\t/CN=leaf\n"
        } else {
            "V\t490101000000Z\t\t12\tunknown\t/CN=leaf\n"
        };
        fs::write(d.0.join("index"), row).unwrap();
        let opts = if signer == issuer {
            "-resp_no_certs"
        } else {
            ""
        };
        ssl(
            d,
            &format!(
                "ocsp -no_nonce -issuer {issuer}.pem -sha256 -cert leaf.pem -index index -CA {issuer}.pem -rsigner {signer}.pem -rkey {signer}.key -ndays 1 {opts} -respout reply"
            ),
        );
        fs::read(d.0.join("reply")).unwrap()
    };
    let good = response("ca", "ca", false);
    fs::write(d.0.join("good.der"), &good).unwrap();
    let mut src = format!(
        r#"let anchor={};let pins=[anchor.len];let chain={};let lens=[chain.len];var seed:[u8;32]@enclave=[{seed}];let host=b"example.org";let good={};let root_ca={};let roots=[root_ca.len];"#,
        literal(&ca),
        literal(&leaf),
        literal(&good),
        literal(&root)
    );
    if matrix {
        // Reuse the leaf key on both sides, with a distinct certificate serial.
        fs::copy(d.0.join("leaf.csr"), d.0.join("short.csr")).unwrap();
        let short = issue(d, "short", "ca", LEAF, "-days 2");
        let end = String::from_utf8(ssl(
            d,
            "x509 -in short.pem -noout -enddate -dateopt iso_8601",
        ))
        .unwrap();
        let epoch = Command::new("python3")
            .args(["-c", "import datetime, sys; print(int(datetime.datetime.fromisoformat(sys.argv[1].replace('Z', '+00:00')).timestamp()))", end.trim().strip_prefix("notAfter=").unwrap()])
            .output().unwrap();
        assert!(epoch.status.success(), "{epoch:?}");
        let not_after = String::from_utf8(epoch.stdout)
            .unwrap()
            .trim()
            .parse::<u64>()
            .unwrap();
        writeln!(
            src,
            "let short={};let short_lens=[short.len];let not_after={not_after}u64;",
            literal(&short)
        )
        .unwrap();
        writeln!(
            src,
            r#"let full={};let full_lens=[chain.len,anchor.len];let path=b"/service";"#,
            literal(&[leaf.as_slice(), ca.as_slice()].concat())
        )
        .unwrap();
        let mut bad = good.clone();
        *bad.last_mut().unwrap() ^= 1;
        writeln!(
            src,
            "let delegated={};let revoked={};let wrong={};let tampered={};let bundle={};let sizes=[root_ca.len,anchor.len];",
            literal(&response("ca", "res", false)),
            literal(&response("ca", "ca", true)),
            literal(&response("root", "root", false)),
            literal(&bad),
            literal(&[root, ca].concat())
        ).unwrap();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    writeln!(src, "let now={now}u64;").unwrap();
    src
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
fn fatal(inout a:TlsWireBuf,inout b:TlsWireBuf,inout y:TlsSecrets@enclave,copy code:u8,let d:cap Declassify)->bool{
 a.phase==FAILED&&a.tx_end==24usize&&a.tx_record[0]==23u8&&!a.ocsp_verified&&a.auth_deadline==0u64&&
 transfer(inout a,inout b)&&record(inout b,inout y,d)==21u8&&b.end==2usize&&b.plain[0]==2u8&&b.plain[1]==code
}
";

const MUTUAL_HANDSHAKE_AND_REUSE: &str = r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 // Direct, optional absent, delegated, omitted, revoked, invalid DER, expired,
 // tampered, wrong issuer, direct leaf pin, unrequested, optional good, required revoked.
 let codes=[0u8,0u8,0u8,113u8,44u8,113u8,113u8,113u8,113u8,113u8,0u8,0u8,44u8,0u8,
 // Root only, with intermediate: good, revoked, wrong issuer.
 0u8,44u8,113u8,
 // SPIFFE mTLS: good, revoked, required but absent.
 0u8,44u8,113u8];
 for j in 0..codes.len{
 // Case 13 uses a two-day leaf for both peers and an optional omitted staple.
 let early=j==13usize;
 let client=if early{short[..]}else{chain[..]};
 let client_lens=if early{short_lens[..]}else{lens[..]};
 let intermediate=j>=14usize&&j<=16usize;
 let spiffe=j>=17usize;
 let server=if intermediate{full[..]}else{client};
 let server_lens=if intermediate{full_lens[..]}else{client_lens};
 let time=if j==6usize{now+172800u64}else{now};
 let trust=if intermediate{root_ca[..]}else if j==9usize{chain[..]}else{bundle[..]};
 let lengths=if intermediate{roots[..]}else if j==9usize{lens[..]}else{sizes[..]};
 let staple=if early||j==19usize||j==1usize||j==3usize{good[..0]}else if j==2usize{delegated[..]}
 else if j==4usize||j==12usize||j==15usize||j==18usize{revoked[..]}else if j==5usize{good[..1]}
 else if j==7usize{tampered[..]}else if j==8usize||j==16usize{wrong[..]}else{good[..]};
 let required=!early&&j!=1usize&&j!=4usize&&j!=5usize&&j!=11usize&&j!=15usize&&j!=18usize;
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 e[0]=j as u8;f[0]=j as u8;
 let _=if spiffe{tls_client_init_mtls_spiffe_strict(inout a,inout x,inout e,TlsSignKeyKind::Ed25519,trust,lengths,host[..],path[..],2u8,time,d)}
 else{tls_client_init_mtls(inout a,inout x,inout e,TlsSignKeyKind::Ed25519,trust,lengths,host[..],false,time,d)};
 let _=tls_server_init_mtls(inout b,inout y,inout f,TlsSignKeyKind::Ed25519,anchor[..],pins[..],time,d);
 if a.ocsp_verified||a.ocsp_requested||a.ocsp_required||a.ocsp_len!=0usize||a.ocsp_off!=0usize||b.peer_ocsp_requested||a.auth_deadline!=0u64{return 1i32;}
 if j!=10usize{
 match tls_client_request_ocsp_staple(inout a,inout x,required,d){TlsStep::Continue=>{},_=>return 2i32}
 }
 var done=false;var checked=false;
 for i in 0..120{
 if a.phase!=OPEN&&tls_server_ocsp_verified(a){return 3i32;}
 let before=a.phase;
 if before==VERIFY_OCSP{
 if intermediate&&x509_verified_chain_depth(a.verifier)==0usize{return 14i32;}
 if checked||a.auth_deadline!=time+604800u64||!a.requested{return 4i32;}
 checked=true;
 }
 let step=if spiffe{tls_client_step_mtls_spiffe(inout a,inout x,trust,lengths,host[..],path[..],2u8,time,client,client_lens,seed[..],d)}
 else{tls_client_step_mtls(inout a,inout x,trust,lengths,host[..],false,time,client,client_lens,seed[..],d)};
 match step{
 TlsStep::Failed(_)=>{
 if codes[j]==0u8||before!=VERIFY_OCSP||!fatal(inout a,inout b,inout y,codes[j],d){return 20i32+(j as i32);}
 done=true;break;
 },
 TlsStep::NeedOutput=>{
 // The only permitted client flight before successful verification is ClientHello.
 if codes[j]!=0u8&&a.tx_record[0]!=22u8{return 5i32;}
 if b.used==0usize&&!transfer(inout a,inout b){return 6i32;}
 },_=>{}
 }
 if before==VERIFY_OCSP&&(a.phase!=SIGNATURE||a.ocsp_off!=0usize||a.ocsp_len!=0usize||!a.ocsp_verified){return 7i32;}
 if codes[j]!=0u8&&b.phase==SIGNATURE&&b.tx_end==0usize{continue;}
 match tls_server_step_mtls_with_ocsp(inout b,inout y,server,server_lens,seed[..],staple,anchor[..],pins[..],time,d){
 TlsStep::Failed(_)=>return 40i32+(j as i32),
 TlsStep::NeedOutput=>{if a.used==0usize&&!transfer(inout b,inout a){return 8i32;}},
 TlsStep::Connected=>{
 let expected=!early&&j!=1usize&&j!=10usize;
 if codes[j]!=0u8||checked!=expected||tls_server_ocsp_verified(a)!=expected||tls_server_ocsp_verified(b){return 60i32+(j as i32);}
 if early{
 if !(a.auth_deadline==not_after&&b.auth_deadline==not_after&&not_after<time+604800u64){return 13i32;}
 }else if a.auth_deadline!=time+604800u64||b.auth_deadline!=a.auth_deadline{return 9i32;}
 if j==2usize{
 let _=tls_close(inout b,inout y,d);
 if !transfer(inout b,inout a){return 10i32;}
 var out=[0u8;16384];
 match tls_read(inout a,inout x,inout out[..],d){TlsStep::PeerClosed=>{},_=>return 11i32}
 if tls_server_ocsp_verified(a)||a.ocsp_verified{return 12i32;}
 }
 done=true;break;
 },_=>{}
 }
 }
 if !done{return 80i32+(j as i32);}
 }
 secure_zero(inout seed[..]);0i32
}
";
const ENCRYPTED_WIRE_ALERTS: &str = r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 // Unsolicited, non-leaf, client, duplicate, unknown, wrong type, bad length,
 // oversized, empty, trailing byte, short header, truncated body, high length byte.
 let cert_codes=[110u8,110u8,110u8,47u8,110u8,50u8,50u8,50u8,50u8,50u8,50u8,50u8,50u8];
 let types=[5usize,5usize,51usize,13usize,43usize,45usize,50usize,42usize,16usize,123usize,0usize];
 let ee_codes=[110u8,47u8,47u8,47u8,47u8,47u8,47u8,110u8,110u8,110u8,110u8];
 for i in 0..cert_codes.len+types.len{
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[5u8;64];let _=tls_client_init(inout a,inout x,inout e,d);
 wipe(inout y);a.suite=4865usize;b.suite=a.suite;b.phase=EXTENSIONS;
 x.send[48]=71u8;y.recv[48]=71u8;x.recv[48]=93u8;y.send[48]=93u8;
 var msg=[0u8;4200];var end=10usize;var code=0u8;
 if i<cert_codes.len{
 code=cert_codes[i];a.phase=CERT;a.ocsp_requested=i!=0usize;
 if i==2usize{a.phase=CLIENT_CERT;a.server=true;}
 msg[0]=11u8;
 // Each synthetic certificate contains one byte. The parser must reject its
 // extensions before starting X.509 verification.
 msg[10]=1u8;
 var p=14usize;
 if i==1usize{msg[16]=1u8;p=20usize;}
 let n=if i==7usize{4097usize}else if i==8usize{0usize}else{1usize};
 let copies=if i==3usize{2usize}else{1usize};
 end=p+copies*(8+n);
 for k in 0..copies{
 let q=p+k*(8+n);
 put(inout msg[..],q,5usize);put(inout msg[..],q+2,4+n);
 msg[q+4]=1u8;put(inout msg[..],q+6,n);
 }
 if i==4usize{msg[p+1]=16u8;}
 if i==5usize{msg[p+4]=2u8;}
 if i==6usize{msg[p+7]=2u8;}
 if i==9usize{end=end+1;}
 if i==10usize{end=p+3;}
 if i==11usize{end=end-1;}
 if i==12usize{msg[p+5]=1u8;}
 put(inout msg[..],p-2,end-p);put(inout msg[..],6usize,end-8);
 }else{
 let j=i-cert_codes.len;code=ee_codes[j];a.phase=EXTENSIONS;a.ocsp_requested=j!=0usize;
 msg[0]=8u8;msg[5]=4u8;put(inout msg[..],6usize,types[j]);
 }
 put(inout msg[..],2usize,end-4);
 if !seal(inout b,inout y,msg[..end],22u8,d)||!transfer(inout b,inout a){return 1i32;}
 let ip=i>=cert_codes.len&&types[i-cert_codes.len]==0usize;
 match receive(inout a,inout x,ip,d){TlsStep::Failed(_)=>{},_=>return 10i32+(i as i32)}
 if !fatal(inout a,inout b,inout y,code,d){return 50i32+(i as i32);}
 }
 0i32
}
";
