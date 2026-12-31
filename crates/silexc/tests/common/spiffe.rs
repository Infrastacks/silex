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
    let subject = if name == "impostor" { "inter" } else { name };
    openssl(
        d,
        &format!("req -new -newkey ed25519 -nodes -subj /CN={subject} -keyout {name}.key -out req"),
    );
    std::fs::write(d.0.join("ext"), ext).unwrap();
    let ca = if name == issuer {
        format!("-signkey {name}.key")
    } else {
        format!("-CA {issuer}.pem -CAkey {issuer}.key")
    };
    let dates = match name {
        "expired" => "-not_before 20200101000000Z -not_after 20231231235959Z",
        "future" => "-not_before 20240101000001Z -not_after 20350101000000Z",
        _ => "-not_before 20200101000000Z -not_after 20350101000000Z",
    };
    if name == "v1" {
        openssl(
            d,
            &format!(
                "req -config /dev/null -new -key v1.key -subj /CN=v1 -x509v1 {dates} -out v1.pem"
            ),
        );
        assert!(
            String::from_utf8(openssl(d, "x509 -in v1.pem -text"))
                .unwrap()
                .contains("Version: 1")
        );
    } else {
        openssl(
            d,
            &format!("x509 -req -in req {ca} -set_serial 42 {dates} -extfile ext -out {name}.pem"),
        );
    }
    openssl(d, &format!("x509 -in {name}.pem -outform DER"))
}
fn key(d: &wasi::Temp, name: &str) -> String {
    let der = openssl(d, &format!("pkey -in {name}.key -outform DER"));
    bytes(&der[der.len() - 32..])
}

use std::fmt::Write as _;
const LEAF: &str = "basicConstraints=CA:false\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=URI:spiffe://example.org/ns/a/sa/svc1";
fn handshake_fixture() -> String {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    let roots = ["root", "two", "three", "four"].map(|name| cert(&d, name, name, CA));
    let client = cert(&d, "client", "root", CLIENT);
    let mut setup = format!(
        "let client={};let ck:[u8;32]@enclave={};let ca={};let cl=[client.len];let ca_len=[ca.len];",
        bytes(&client),
        key(&d, "client"),
        bytes(&roots[0])
    );
    for (i, ext) in [
        LEAF.to_string(),
        LEAF.replace("svc1", "svc2"),
        format!("{LEAF},DNS:example.org"),
    ]
    .iter()
    .enumerate()
    {
        let name = format!("svc{i}");
        let leaf = cert(&d, &name, "root", ext);
        writeln!(
            setup,
            "let leaf{i}={};let sk{i}:[u8;32]@enclave={};",
            bytes(&leaf),
            key(&d, &name)
        )
        .unwrap();
    }
    let inter = cert(&d, "inter", "root", CA);
    let indirect = cert(&d, "via", "inter", LEAF);
    writeln!(
        setup,
        "let indirect={};let split={}usize;let via:[u8;32]@enclave={};",
        bytes(&[indirect.clone(), inter].concat()),
        indirect.len(),
        key(&d, "via")
    )
    .unwrap();
    for (i, order) in [
        [0, 1, 2, 3],
        [1, 0, 2, 3],
        [1, 2, 0, 3],
        [1, 2, 3, 0],
        [1, 0, 0, 2],
    ]
    .iter()
    .enumerate()
    {
        let bundle = order.map(|n| roots[n].clone());
        writeln!(
            setup,
            "let a{i}={};let l{i}=[{}];",
            bytes(&bundle.concat()),
            bundle
                .iter()
                .map(|b| format!("{}usize", b.len()))
                .collect::<Vec<_>>()
                .join(",")
        )
        .unwrap();
    }
    HANDSHAKE.replace("SETUP", &setup)
}
const HANDSHAKE: &str = r#"
const NOW: u64=1704067200u64;
fn main(sink root:RootCap)->i32{
 if size_of[TlsWireBuf]()!=108680usize{return 1i32;}
 let d=cap_declassify(root);var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let code=matrix(inout x,inout y,d);
 tls_secrets_drop(sink x);tls_secrets_drop(sink y);code
}
fn blocked(let w:TlsWireBuf)->bool{
 let h=b"example.org";let zero=[0u8;8192];var hash=[170u8;32];var out=[170u8;8192];var n=9usize;
 if tls_server_peer_leaf_sha256(w,inout hash)||!ct_eq(hash[..],zero[..32]){return false;}
 if tls_server_peer_leaf_der(w,inout out[..],inout n)||n!=0usize||!ct_eq(out[..],zero[..]){return false;}
 out=[170u8;8192];n=9usize;
 match tls_server_peer_spiffe_id(w,h[..],15u8,inout out[..],inout n){
 Err(X509Error::Path)=>n==0usize&&ct_eq(out[..],zero[..]),_=>false
 }
}
fn relay(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;n>0usize&&tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}
// Parse the serialized TLSPlaintext and the variable-length ClientHello vectors.
fn check_sni(let b:Slice[u8],copy dns:bool)->bool{
 if b[0]!=22u8||b[5]!=1u8||word(b,3usize)+5!=b.len||triple(b,6usize)+9!=b.len{return false;}
 var p=44usize+(b[43] as usize);
 p=p+2+word(b,p);p=p+1+(b[p] as usize);
 if p+2+word(b,p)!=b.len{return false;}
 p=p+2;var count=0usize;
 while p<b.len{
 if word(b,p)==0usize{count=count+1;}
 p=p+4+word(b,p+2);
 }
 p==b.len&&((dns&&count==1usize)||(!dns&&count==0usize))
}
fn matrix(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 SETUP
 let h=b"example.org";let exact=b"/ns/a/sa/svc1";
 if !inputs(inout x,a0[..],l0[..],d){return 2i32;}
 for j in 0..26{
 let i=j/2usize;let mutual=j%2usize==1usize;
 let dns=i==11usize;let injected=dns||i==10usize;
 let second=i==5usize||i==6usize;
 let wide=i==4usize||i==6usize;
 let path=if wide{exact[..0]}else{exact[..]};
 let leaf=if i==12usize{indirect[..]}else if dns{leaf2[..]}else if second{leaf1[..]}else{leaf0[..]};
 let sk:[u8;32]@enclave=if i==12usize{via}else if dns{sk2}else if second{sk1}else{sk0};
 let first=if i==12usize{split}else{leaf.len};let sl=[first,leaf.len-first];
 let count=if i==12usize{2usize}else{1usize};
 let bundle=if i==1usize{a1[..]}else if i==2usize{a2[..]}else if i==3usize||i==7usize{a3[..]}else if i==8usize||i==9usize{a4[..]}else{a0[..]};
 let lengths=if i==1usize{l1}else if i==2usize{l2}else if i==3usize||i==7usize{l3}else if i==8usize||i==9usize{l4}else{l0};
 let masks=[1u8,2u8,4u8,8u8,15u8,15u8,15u8,1u8,2u8,4u8,15u8,15u8,15u8];
 let mask=masks[i];let denied=i==7usize||i==9usize;
 let reject=denied||i==5usize||i==10usize;
 var a=tls_wire();var b=tls_wire();
 if a.spiffe_server||!blocked(a){return 3i32;}
 var e:[u8;64]@enclave=[9u8;64];let kind=TlsSignKeyKind::Ed25519;
 let start=if dns&&mutual{tls_client_init_mtls_strict(inout a,inout x,inout e,kind,bundle,lengths[..],h[..],false,NOW,d)}
 else if dns{tls_client_init_pinned_strict(inout a,inout x,inout e,bundle,lengths[..],h[..],false,NOW,d)}
 else if mutual{tls_client_init_mtls_spiffe_strict(inout a,inout x,inout e,kind,bundle,lengths[..],h[..],path,mask,NOW,d)}
 else{tls_client_init_spiffe_strict(inout a,inout x,inout e,bundle,lengths[..],h[..],path,mask,NOW,d)};
 match start{TlsStep::Continue=>{},_=>return 4i32}
 if a.spiffe_server==dns||!blocked(a){return 5i32;}
 e=[7u8;64];
 let init_server=if mutual{tls_server_init_mtls_strict(inout b,inout y,inout e,kind,ca[..],ca_len[..],NOW,d)}
 else{tls_server_init(inout b,inout y,inout e,d)};
 match init_server{TlsStep::Continue=>{},_=>return 6i32}
 var sent=false;var failed=false;var added=false;
 for k in 0..100{
 let before=a.phase;
 let cs=if dns&&mutual{tls_client_step_mtls(inout a,inout x,bundle,lengths[..],h[..],false,NOW,client[..],cl[..],ck[..],d)}
 else if dns{tls_client_step(inout a,inout x,bundle,lengths[..],h[..],false,NOW,d)}
 else if mutual{tls_client_step_mtls_spiffe(inout a,inout x,bundle,lengths[..],h[..],path,mask,NOW,client[..],cl[..],ck[..],d)}
 else{tls_client_step_spiffe(inout a,inout x,bundle,lengths[..],h[..],path,mask,NOW,d)};
 match cs{
 TlsStep::Failed(TlsError::Authentication)=>{
 if !reject||a.phase!=FAILED||a.spiffe_server||!blocked(a){return 7i32;}
 if before!=(if injected{EXTENSIONS}else{VERIFY_CHAIN}){return 8i32;}
 if !relay(inout a,inout b)||record(inout b,inout y,d)!=21u8||b.end!=2usize||b.plain[0]!=2u8{return 9i32;}
 if denied&&b.plain[1]!=48u8{return 10i32;}
 failed=true;break;
 },
 TlsStep::Failed(_)=>return 11i32,
 TlsStep::NeedOutput=>{
 if !sent{if !check_sni(a.tx_record[..a.tx_end],dns){return 12i32;}sent=true;}
 else if reject{return 13i32;}
 if !relay(inout a,inout b){return 14i32;}
 },_=>{}
 }
 if reject&&(a.phase==SIGNATURE||a.phase==CLIENT_CERT||a.phase==CLIENT_SIGNATURE||a.phase==OPEN){return 15i32;}
 // Include an empty server_name in the transcript before sealing the server flight.
 if injected&&b.phase==EXTENSIONS&&b.tx_end==0usize{
 header(inout b,8u8,10usize);put(inout b.msg[..],4usize,4usize);
 put(inout b.msg[..],6usize,0usize);put(inout b.msg[..],8usize,0usize);
 remember(inout b);if !send_fragment(inout b,inout y,d){return 16i32;}added=true;
 }
 let ss=if mutual{tls_server_step_mtls(inout b,inout y,leaf,sl[..count],sk[..],ca[..],ca_len[..],NOW,d)}
 else{tls_server_step(inout b,inout y,leaf,sl[..count],sk,d)};
 match ss{
 TlsStep::Failed(_)=>return 17i32,
 TlsStep::NeedOutput=>{if !relay(inout b,inout a){return 18i32;}},
 TlsStep::Connected=>{break;},_=>{}
 }
 }
 if !sent||failed!=reject||added!=injected{return 19i32;}
 if failed{continue;}
 let index=if i<4usize{(i+1) as u8}else if i==8usize{2u8}else{1u8};
 if a.phase!=OPEN||b.phase!=OPEN||tls_peer_anchor_index(a)!=index{return 20i32;}
 if !access(a,leaf[..first],h[..]){return 21i32;}
 if i==0usize{
 match tls_write(inout a,inout x,h[..],d){TlsStep::Data(_)=>{},_=>return 22i32}
 match tls_close(inout a,inout x,d){TlsStep::NeedOutput=>{},_=>return 23i32}
 if !a.closing||a.sent_close||a.tx_end==0usize{return 24i32;}
 }else if i==1usize{
 let _=tls_close(inout b,inout y,d);if !relay(inout b,inout a){return 25i32;}
 var buf=[0u8;32];
 match tls_read(inout a,inout x,inout buf[..],d){TlsStep::PeerClosed=>{},_=>return 26i32}
 if !a.got_close{return 27i32;}
 }else if i==2usize{
 match tls_eof(inout a,inout x,d){TlsStep::Failed(TlsError::UnexpectedEof)=>{},_=>return 28i32}
 }else if i==3usize{
 e=[8u8;64];let _=tls_client_init(inout a,inout x,inout e,d);
 if a.spiffe_server||a.phase!=START{return 29i32;}
 }else{tls_wire_wipe(inout a);}
 if !blocked(a){return 30i32;}
 tls_wire_wipe(inout a);
 if a.spiffe_server||!blocked(a){return 31i32;}
 }
 0i32
}
fn access(let w:TlsWireBuf,let leaf:Slice[u8],let h:Slice[u8])->bool{
 var out=[170u8;8192];var hash=[170u8;32];let digest=sha256(leaf);var n=4usize;
 if !tls_server_peer_leaf_sha256(w,inout hash)||!ct_eq(hash[..],digest[..]){return false;}
 if !tls_server_peer_leaf_der(w,inout out[..],inout n)||!ct_eq(out[..n],leaf){return false;}
 match tls_server_peer_spiffe_id(w,h,15u8,inout out[..],inout n){Ok(true)=>{},_=>return false}
 let zero=[0u8;8192];let bad=b"BAD";
 for j in 0..3{
 out=[170u8;8192];n=9usize;
 let room=if j==2usize{2usize}else{out.len};
 let domain=if j==1usize{bad[..]}else{h};
 let mask=if j==0usize{0u8}else{15u8};
 match tls_server_peer_spiffe_id(w,domain,mask,inout out[..room],inout n){Err(_)=>{},_=>return false}
 if n!=0usize||!ct_eq(out[..room],zero[..room]){return false;}
 }
 out=[170u8;8192];n=9usize;
 !tls_server_peer_leaf_der(w,inout out[..2],inout n)&&n==0usize&&ct_eq(out[..2],zero[..2])
}
fn inputs(inout s:TlsSecrets@enclave,let a:Slice[u8],let l:Slice[usize],let d:cap Declassify)->bool{
 var w=tls_wire();let h=b"example.org";let path=b"/ns/a/sa/svc1";let bad=b"/../x";
 let huge=[97u8;256];var long=[97u8;2029];long[0]=47u8;
 let over=[1usize,1usize,1usize,1usize,1usize];let big=[8193usize];let large=[8192usize,8192usize,8192usize,1usize];
 let data=[1u8;24577];let zero=[0usize];let single=[1usize];
 for i in 0..12{
 var e:[u8;64]@enclave=[3u8;64];
 let anchors=if i==9usize{data[..1]}else if i==6usize{data[..8193]}else if i==7usize{data[..]}else if i==8usize{data[..5]}else{a};
 let lengths=if i==4usize{l[..0]}else if i==5usize{zero[..]}else if i==6usize{big[..]}else if i==7usize{large[..]}else if i==8usize{over[..]}else if i==9usize{single[..]}else{l};
 let domain=if i==2usize{huge[..]}else if i==11usize{h[..0]}else{h[..]};
 let p=if i==3usize{long[..]}else if i==10usize{bad[..]}else{path[..]};
 let mask=if i==0usize{0u8}else if i==1usize{16u8}else if i==9usize{2u8}else{1u8};
 let step=tls_client_init_spiffe_strict(inout w,inout s,inout e,anchors,lengths,domain,p,mask,NOW,d);
 match step{TlsStep::Failed(TlsError::State)=>{},_=>return false}
 if !ct_is_zero_enclave(e[..],d)||!blocked(w)||w.spiffe_server{return false;}
 }
 // SHA-256 vectors for modes 6 and 7. Lengths, scheme 2055, mask and time are big-endian u64.
 let abc=b"abc";let sizes=[1usize,2usize];
 let plain=[142u8,28u8,38u8,175u8,40u8,183u8,182u8,1u8,41u8,97u8,185u8,99u8,103u8,27u8,95u8,111u8,178u8,21u8,40u8,196u8,216u8,52u8,213u8,112u8,140u8,247u8,22u8,57u8,50u8,177u8,21u8,97u8];
 let mutual=[78u8,55u8,106u8,75u8,39u8,45u8,85u8,116u8,185u8,231u8,11u8,92u8,72u8,34u8,55u8,16u8,124u8,82u8,230u8,66u8,241u8,84u8,192u8,111u8,86u8,15u8,124u8,14u8,139u8,148u8,171u8,44u8];
 for j in 0..2{
 var entropy:[u8;64]@enclave=[9u8;64];
 let start=if j==0usize{tls_client_init_spiffe_strict(inout w,inout s,inout entropy,abc[..],sizes[..],h[..],path[..],1u8,NOW,d)}
 else{tls_client_init_mtls_spiffe_strict(inout w,inout s,inout entropy,TlsSignKeyKind::Ed25519,abc[..],sizes[..],h[..],path[..],1u8,NOW,d)};
 match start{TlsStep::Continue=>{},_=>return false}
 let expected=if j==0usize{plain[..]}else{mutual[..]};
 if !ct_eq(w.pin[..],expected){return false;}
 }
 var changed=[0u8;8192];move_bytes(inout changed[..],a);changed[0]=0u8;
 let k:[u8;32]@enclave=[7u8;32];let kind=TlsSignKeyKind::Ed25519;
 for i in 0..12{
 var e:[u8;64]@enclave=[3u8;64];
 let start=if i==6usize{tls_client_init_pinned_strict(inout w,inout s,inout e,a,l,h[..],false,NOW,d)}
 else if i==7usize||i==8usize{tls_client_init_mtls_spiffe_strict(inout w,inout s,inout e,kind,a,l,h[..],path[..],1u8,NOW,d)}
 else if i==9usize{tls_client_init_mtls_strict(inout w,inout s,inout e,kind,a,l,h[..],false,NOW,d)}
 else{tls_client_init_spiffe_strict(inout w,inout s,inout e,a,l,h[..],path[..],1u8,NOW,d)};
 match start{TlsStep::Continue=>{},_=>return false}
 if i<5usize||i>=10usize{
 match tls_client_step_spiffe(inout w,inout s,a,l,h[..],path[..],1u8,NOW,d){TlsStep::Continue=>{},_=>return false}
 if w.tx_end==0usize{return false;}
 }
 let anchors=if i==0usize{changed[..a.len]}else{a};
 let domain=if i==1usize{h[1..]}else{h[..]};
 let p=if i==2usize{path[..0]}else{path[..]};
 let mask=if i==3usize{2u8}else{1u8};
 let time=if i==4usize{NOW+1u64}else{NOW};
 if i==10usize{w.require_client_eku=false;}
 let parts=[l[0]-1,l[1]+1,l[2],l[3]];let lengths=if i==11usize{parts[..]}else{l};
 let next=if i==5usize{tls_client_step(inout w,inout s,a,l,h[..],false,NOW,d)}
 else if i==7usize{tls_client_step_mtls(inout w,inout s,a,l,h[..],false,NOW,a,l,k[..],d)}
 else if i==9usize{tls_client_step_mtls_spiffe(inout w,inout s,a,l,h[..],path[..],1u8,NOW,a,l,k[..],d)}
 else{tls_client_step_spiffe(inout w,inout s,anchors,lengths,domain,p,mask,time,d)};
 match next{TlsStep::Failed(TlsError::State)=>{},_=>return false}
 if w.phase!=FAILED||w.spiffe_server||!blocked(w){return false;}
 }
 true
}
"#;
