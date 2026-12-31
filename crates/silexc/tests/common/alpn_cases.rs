const PEERS: &str = r#"
fn main(sink root:RootCap)->i32{
 let d=cap_declassify(root);
 var x:TlsSecrets@enclave=tls_secrets();var y:TlsSecrets@enclave=tls_secrets();
 let rc=test(inout x,inout y,d);tls_secrets_drop(sink x);tls_secrets_drop(sink y);rc
}
fn transfer(inout a:TlsWireBuf,inout b:TlsWireBuf)->bool{
 let n=a.tx_end;
 tls_feed(inout b,a.tx_record[..n])==n&&tls_sent(inout a,n)
}
fn absent(let w:TlsWireBuf)->bool{
 var buf=[255u8;64];var len=9usize;let zeros=[0u8;64];
 !tls_alpn_protocol(w,inout buf[..],inout len)&&len==0usize&&ct_eq(buf[..],zeros[..])
}
fn selected(let w:TlsWireBuf)->bool{
 var buf=[255u8;64];var len=9usize;let h2=b"h2";
 tls_alpn_protocol(w,inout buf[..],inout len)&&len==2usize&&ct_eq(buf[..len],h2[..])&&buf[2]==0u8
}
fn wiped(let w:TlsWireBuf)->bool{
 let zeros=[0u8;128];w.alpn_offer_len==0u8&&ct_eq(w.alpn_offer[..],zeros[..])
}
"#;

const LOOPBACK_REUSE_AND_CLOSE: &str = r#"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 let client=[8u8,104u8,116u8,116u8,112u8,47u8,49u8,46u8,49u8,2u8,104u8,50u8];
 let server=[2u8,104u8,50u8,8u8,104u8,116u8,116u8,112u8,47u8,49u8,46u8,49u8];
 for j in 0..3{
 var e:[u8;64]@enclave=[5u8;64];var f:[u8;64]@enclave=[7u8;64];
 e[0]=j as u8;f[0]=j as u8;
 let _=tls_client_init(inout a,inout x,inout e,d);let _=tls_server_init(inout b,inout y,inout f,d);
 if !absent(a)||!absent(b)||a.alpn_configured||b.alpn_configured{return 1i32;}
 if j!=1usize{match tls_set_alpn(inout a,inout x,client[..],j==0usize,d){TlsStep::Continue=>{},_=>return 2i32}}
 if j==0usize{
 match tls_set_alpn(inout a,inout x,server[..3],false,d){TlsStep::Failed(TlsError::State)=>{},_=>return 25i32}
 if !a.alpn_required||a.alpn_offer_len!=12u8||!ct_eq(a.alpn_offer[..12],client[..]){return 26i32;}
 }
 if j!=2usize{match tls_set_alpn(inout b,inout y,server[..],j==0usize,d){TlsStep::Continue=>{},_=>return 3i32}}
 var ready=false;
 for i in 0..100{
 if (a.phase!=OPEN&&!absent(a))||(b.phase!=OPEN&&!absent(b)){return 4i32;}
 match tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d){
 TlsStep::Failed(_)=>return 5i32,TlsStep::NeedOutput=>{if !transfer(inout a,inout b){return 6i32;}},_=>{}
 }
 match tls_server_step(inout b,inout y,chain[..],lens[..],seed,d){
 TlsStep::Failed(_)=>return 7i32,TlsStep::NeedOutput=>{if !transfer(inout b,inout a){return 8i32;}},TlsStep::Connected=>{ready=true;break;},_=>{}
 }
 }
 if !ready||!wiped(a)||!wiped(b){return 9i32;}
 let zero=[0u8;32];
 if a.phase!=OPEN||b.phase!=OPEN||ct_eq(a.id_pin[..],zero[..])||ct_eq(b.id_pin[..],zero[..]){return 28i32;}
 if j==0usize{
 if !selected(a)||!selected(b){return 10i32;}
 var small=[255u8];var len=1usize;
 if tls_alpn_protocol(a,inout small[..],inout len)||small[0]!=0u8||len!=0usize{return 11i32;}
 }else if !absent(a)||!absent(b){return 12i32;}
 let data=b"hello";var buf=[0u8;16];
 let _=tls_write(inout a,inout x,data[..],d);
 if !transfer(inout a,inout b){return 13i32;}
 match tls_read(inout b,inout y,inout buf[..],d){TlsStep::Data(n)=>{if !ct_eq(buf[..n],data[..]){return 14i32;}},_=>return 15i32}
 let _=tls_write(inout b,inout y,buf[..5],d);secure_zero(inout buf[..]);
 if !transfer(inout b,inout a){return 16i32;}
 match tls_read(inout a,inout x,inout buf[..],d){TlsStep::Data(n)=>{if !ct_eq(buf[..n],data[..]){return 17i32;}},_=>return 18i32}
 if j==0usize&&(!selected(a)||!selected(b)){return 19i32;}
 let _=tls_close(inout a,inout x,d);
 if !absent(a)||!transfer(inout a,inout b){return 20i32;}
 match tls_read(inout b,inout y,inout buf[..],d){TlsStep::PeerClosed=>{},_=>return 21i32}
 if !absent(b){return 22i32;}
 let zeros=[0u8;64];
 if !ct_eq(a.alpn_sel[..],zeros[..])||!ct_eq(b.alpn_sel[..],zeros[..])||!ct_eq(a.id_pin[..],zeros[..32])||!ct_eq(b.id_pin[..],zeros[..32]){return 27i32;}
 let _=tls_close(inout b,inout y,d);
 if !transfer(inout b,inout a){return 23i32;}
 match tls_read(inout a,inout x,inout buf[..],d){TlsStep::Closed=>{},_=>return 24i32}
 }
 secure_zero(inout seed[..]);0i32
}
"#;
const CLIENT_HELLO_ALERTS: &str = r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 FIXTURE
 var a=tls_wire();var b=tls_wire();
 let h2=[2u8,104u8,50u8];
 let codes=[120u8,120u8,47u8,50u8,50u8,50u8,50u8,50u8,0u8,50u8,10u8,0u8,0u8];
 for i in 0..codes.len{
 var e:[u8;64]@enclave=[4u8;64];var f:[u8;64]@enclave=[9u8;64];
 let _=tls_client_init(inout a,inout x,inout e,d);
 let _=tls_server_init(inout b,inout y,inout f,d);
 if i<2usize||codes[i]==0u8{let _=tls_set_alpn(inout b,inout y,h2[..],i==1usize,d);}
 let _=tls_client_step(inout a,inout x,anchor[..],pins[..],host[..],false,now,d);
 // Append to a real ClientHello (empty session ID and three cipher suites).
 let start=a.tx_end;
 var n=3usize;
 var list=[1u8;1025];move_bytes(inout list[..],h2[..]);
 if i==0usize{list[1]=120u8;}
 if i==3usize{list[0]=0u8;}
 if i==4usize{list[0]=3u8;}
 if i==5usize{n=4usize;}
 if i==6usize{n=1025usize;for j in 0..3{list[j*256]=255u8;}list[768]=254u8;list[1023]=1u8;}
 if i==7usize{n=130usize;list[0]=1u8;}
 if i==8usize{n=74usize;list[0]=70u8;move_bytes(inout list[71..],h2[..]);}
 // Three 255-byte names, one 252-byte name, then h2.
 if i==11usize{
 n=1024usize;
 for j in 0..3{list[j*256]=255u8;list[j*256+1]=j as u8;}
 list[768]=252u8;move_bytes(inout list[1021..],h2[..]);
 }
 if i==12usize{
 n=129usize;
 for j in 0..63{list[j*2]=1u8;list[j*2+1]=j as u8;}
 move_bytes(inout list[126..],h2[..]);
 }
 if i==10usize{a.tx_record[5]=2u8;}
 if i!=1usize&&i!=10usize{
 let copies=if i==2usize{2usize}else{1usize};
 for k in 0..copies{
 let p=start+k*(n+6);
 put(inout a.tx_record[..],p,16usize);put(inout a.tx_record[..],p+2,n+2);
 put(inout a.tx_record[..],p+4,n);move_bytes(inout a.tx_record[p+6..],list[..n]);
 if i==9usize{a.tx_record[p+5]=1u8;}
 }
 let end=start+copies*(n+6);
 put(inout a.tx_record[..],54usize,end-56);
 put(inout a.tx_record[..],7usize,end-9);
 put(inout a.tx_record[..],3usize,end-5);a.tx_end=end;
 }
 if !transfer(inout a,inout b){return 1i32;}
 let step=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 if codes[i]==0u8{
 if b.phase!=SERVER_HELLO||!wiped(b)||b.alpn_sel_len!=2u8||!ct_eq(b.alpn_sel[..2],h2[1..]){return 2i32;}
 continue;
 }
 match step{TlsStep::Failed(_)=>{},_=>return 10i32+(i as i32)}
 if b.phase!=FAILED||!wiped(b)||!absent(b){return 3i32;}
 if codes[i]==10u8{if b.tx_end!=0usize{return 4i32;}continue;}
 let alert=[21u8,3u8,3u8,0u8,2u8,2u8,codes[i]];
 if b.tx_end!=7usize||b.tx_start!=0usize||!ct_eq(b.tx_record[..7],alert[..]){return 30i32+(i as i32);}
 if !tls_sent(inout b,3usize){return 5i32;}
 let _=tls_server_step(inout b,inout y,chain[..],lens[..],seed,d);
 if b.tx_start!=3usize||!ct_eq(b.tx_record[3..7],alert[3..])||!tls_sent(inout b,4usize){return 6i32;}
 let zeros=[0u8;7];if b.tx_end!=0usize||!ct_eq(b.tx_record[..7],zeros[..]){return 7i32;}
 }
 secure_zero(inout seed[..]);0i32
}
";
const ENCRYPTED_EXTENSION_ALERTS: &str = r"
fn test(inout x:TlsSecrets@enclave,inout y:TlsSecrets@enclave,let d:cap Declassify)->i32{
 let codes=[110u8,47u8,50u8,50u8,50u8,50u8,47u8,120u8,50u8,50u8,110u8];
 let h2=[2u8,104u8,50u8];
 for i in 0..codes.len{
 var a=tls_wire();var b=tls_wire();
 var e:[u8;64]@enclave=[5u8;64];let _=tls_client_init(inout a,inout x,inout e,d);
 if i!=0usize&&i!=10usize{let _=tls_set_alpn(inout a,inout x,h2[..],true,d);}
 wipe(inout y);a.phase=EXTENSIONS;b.phase=EXTENSIONS;a.suite=4865usize;b.suite=a.suite;
 x.send[48]=71u8;y.recv[48]=71u8;x.recv[48]=93u8;y.send[48]=93u8;
 var msg=[0u8;96];msg[0]=8u8;
 var n=3usize;
 if i==2usize{n=1usize;}
 if i==3usize{n=66usize;}
 if i==4usize{n=6usize;}
 if i==8usize{n=4usize;}
 let copies=if i==1usize{2usize}else{1usize};
 var size=copies*(n+6);
 if i==7usize{size=0usize;}
 if i==10usize{size=4usize;}
 for j in 0..copies{
 let p=6usize+j*(n+6);
 put(inout msg[..],p,16usize);put(inout msg[..],p+2,n+2);put(inout msg[..],p+4,n);
 move_bytes(inout msg[p+6..],h2[..]);
 if i==2usize||i==9usize{msg[p+6]=0u8;}
 if i==3usize{msg[p+6]=65u8;}
 if i==4usize{move_bytes(inout msg[p+9..],h2[..]);}
 if i==5usize{msg[p+5]=2u8;}
 if i==6usize{msg[p+7]=120u8;}
 }
 if i==10usize{put(inout msg[..],8usize,0usize);}
 put(inout msg[..],2usize,size+2);put(inout msg[..],4usize,size);
 if !seal(inout b,inout y,msg[..6+size],22u8,d)||!transfer(inout b,inout a){return 1i32;}
 match receive(inout a,inout x,false,d){TlsStep::Failed(_)=>{},_=>return 10i32+(i as i32)}
 if a.tx_end!=24usize||a.tx_record[0]!=23u8||!absent(a)||!wiped(a)||!transfer(inout a,inout b){return 30i32+(i as i32);}
 if record(inout b,inout y,d)!=21u8||b.end!=2usize||b.plain[0]!=2u8||b.plain[1]!=codes[i]{return 50i32+(i as i32);}
 }
 0i32
}
";
