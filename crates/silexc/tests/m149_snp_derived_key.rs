#![forbid(unsafe_code)]
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

use std::{
    fmt::Write as _,
    io::{Read, Write},
    process::{Command, Stdio},
};

use machine::snp::{Guest, Stop};
use std::fs;
use tee_abi_ref::*;
type Page = [u8; SNP_GUEST_MSG_PAGE_SIZE];

const X86: &str = "x86_64-unknown-none-elf";
const IMPORTS: &str = r"
import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_drop,
snp_channel_has_pending,snp_channel_is_retired,snp_channel_seal_key_request,
snp_channel_open_key_response,snp_channel_seal_report_request,snp_channel_open_report_response,
SNP_KEY_ROOT_VMRK,SNP_KEY_ROOT_VCEK,SNP_KEY_ROOT_VLEK,SNP_GUEST_FIELD_POLICY,
SNP_GUEST_FIELD_IMAGE_ID,SNP_GUEST_FIELD_FAMILY_ID,SNP_GUEST_FIELD_MEASUREMENT,
SNP_GUEST_FIELD_GUEST_SVN,SNP_GUEST_FIELD_TCB_VERSION};
import std.crypto.hash {ct_is_zero_enclave,ct_eq_enclave,ct_eq};
";
const SEAL: &str =
    "snp_channel_seal_key_request(inout ch,SNP_KEY_ROOT_VMRK,9u64,0u32,0u32,0u64,inout page[..],d)";
const OPEN: &str = "snp_channel_open_key_response(inout ch,page[..],inout key[..],d)";
fn build(d: &wasi::Temp, mode: &str, bare: bool) -> String {
    let mut args = vec![
        "build",
        "m.sx",
        mode,
        "--no-cache",
        "--emit=exe",
        "--max-stack-bytes=16384",
    ];
    if bare {
        args.extend([
            "--freestanding",
            "--boot-format=igvm",
            "--boot-tee=sev-snp",
            "--boot-dma-shared=8192",
        ]);
    }
    d.run(&args, if bare { X86 } else { "" }, None)
}

fn measure(label: &str, log: &str) {
    assert!(!log.contains("\"unbounded\""), "{log}");
    let size = log
        .split_once("\"max_call_chain_bytes\":")
        .unwrap_or_else(|| panic!("{log}"))
        .1
        .split([',', '}'])
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap();
    eprintln!("{label} {size} bytes");
    assert!((1..=16384).contains(&size));
    assert!(size > SNP_GUEST_MSG_PAGE_SIZE, "missing page or call chain");
}
const BOOT: &str = "fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64)";
#[test]
fn stack() {
    let d = wasi::temp();
    d.grant("\"Declassify\",\"Unsafe\"");
    for (name, call) in [("seal", SEAL), ("open", OPEN)] {
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            let (entry, finish) = if bare {
                (BOOT, "if !ok{trap();}")
            } else {
                ("fn main(sink root:RootCap)->i32", "if ok{1i32}else{0i32}")
            };
            d.source(&format!("{IMPORTS} {entry}{{let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();var page=[0u8;4096];var key:[u8;32]@enclave=[0u8;32];let ok={call};snp_channel_drop(sink ch);{finish}}}"));
            measure(
                &format!("{name} {mode} bare={bare}"),
                &build(&d, mode, bare),
            );
        }
    }
}

#[test]
fn output_spaces() {
    let d = wasi::temp();
    d.grant("\"Declassify\"");
    for (space, error) in [
        ("enclave", None),
        ("host", Some("E0401_SPACE_MISMATCH")),
        ("dma_shared", Some("E0414_DMA_DIRECT_ACCESS")),
    ] {
        d.source(&format!("{IMPORTS} fn probe(inout ch:SnpGuestChannel@enclave,let page:Slice[u8],inout key:MutSlice[u8]@{space},let d:cap Declassify)->bool{{snp_channel_open_key_response(inout ch,page,inout key,d)}}"));
        d.run(&["check", "m.sx", "--no-cache"], "", error);
    }
}

const DATA: &str = r"
import std.crypto.hkdf {hkdf_extract_sha256,hkdf_expand_sha256};
import std.crypto.aead {aes256_gcm_seal_enclave,aes256_gcm_open_enclave};
fn protect(let key:Slice[u8]@enclave,inout result:MutSlice[u8],let d:cap Declassify)->bool{
    let salt:[u8;16]@enclave=[21u8;16];
    let info=[22u8;8];
    let nonce=[23u8;12];
    let aad=[24u8;48];
    let data:[u8;32]@enclave=[25u8;32];
    var prk:[u8;32]@enclave=[0u8;32];
    var okm:[u8;32]@enclave=[0u8;32];
    var recovered:[u8;32]@enclave=[0u8;32];
    var tag=[0u8;16];
    let ok=hkdf_extract_sha256(salt[..],key,inout prk[..],d)
        && hkdf_expand_sha256(prk[..],info[..],inout okm[..],d)
        && aes256_gcm_seal_enclave(okm[..],nonce[..],aad[..],data[..],inout result[..32],inout tag[..],d)
        && aes256_gcm_open_enclave(okm[..],nonce[..],aad[..],result[..32],tag[..],inout recovered[..],d)
        && ct_eq_enclave(data[..],recovered[..],d);
    for i in 0..16{result[32+i]=tag[i];}
    secure_zero(inout prk[..]);
    secure_zero(inout okm[..]);
    secure_zero(inout recovered[..]);
    ok
}
";
#[test]
fn full_image() {
    let d = wasi::temp();
    d.grant("\"Unsafe\",\"Declassify\"");
    d.source(&format!(r"{IMPORTS} {DATA}
 fn transfer(inout dma:MutSlice[u8]@dma_shared,inout page:MutSlice[u8],let u:cap Unsafe)->bool{{
    var buf=[0u8;8192];
    var words=[0u64;2];
    for i in 0..4096{{buf[i]=page[i];}}
    copy_to_dma(buf[..],inout dma);
    if tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..])!=0u64 || words[0]!=0u64{{trap();}}
    if words[1]==8589934592u64{{return false;}}
    if words[1]!=0u64{{trap();}}
    copy_from_dma(dma,inout buf[..]);
    for i in 0..4096{{page[i]=buf[4096+i];}}
    true
 }}
 {BOOT}{{
    let u=cap_unsafe(root);
    let d=cap_declassify(root);
    var key:[u8;32]@enclave=[0u8;32];
    var result=[0u8;48];
    var ch:SnpGuestChannel@enclave=snp_channel();
    var page=[0u8;4096];
    if !tee_snp_take_vmpck(2u8,inout key[..]) || !snp_channel_init(inout ch,inout key[..],2u8,1u32,d){{trap();}}
    if !{SEAL}{{trap();}}
    if !transfer(inout dma,inout page[..],u) && !transfer(inout dma,inout page[..],u){{trap();}}
    let ok={OPEN} && protect(key[..],inout result[..],d);
    snp_channel_drop(sink ch);
    secure_zero(inout key[..]);
    if !ok{{trap();}}
 }}"));
    measure("full IGVM", &build(&d, "--release", true));
}

fn boot(body: &str) -> Vec<u8> {
    let d = wasi::temp();
    d.grant("\"Unsafe\"");
    d.source(&format!("{BOOT}{{let u=cap_unsafe(root);{body}}}"));
    build(&d, "--release", true);
    fs::read(d.0.join("m")).unwrap()
}

fn capture<const N: usize>(m: &Guest, addr: u64) -> [u8; N] {
    std::array::from_fn(|i| u8::try_from(m.load(addr + i as u64, 1)).unwrap())
}

fn take() -> [u8; 32] {
    let image = boot(
        r"
    var key:[u8;32]@enclave=[0u8;32];
    var again:[u8;32]@enclave=[0u8;32];
    if !tee_snp_take_vmpck(2u8,inout key[..]){trap();}
    if tee_snp_take_vmpck(2u8,inout again[..]){trap();}
 ",
    );
    let mut secrets = [0; 4096];
    secrets[SNP_SECRETS_OFF_VERSION] = 5;
    let expected: [u8; 32] = std::array::from_fn(|i| u8::try_from(i + 101).unwrap());
    secrets[SNP_SECRETS_OFF_VMPCK2..SNP_SECRETS_OFF_VMPCK2 + 32].copy_from_slice(&expected);
    let mut m = Guest::with_secrets(&image, &secrets);
    assert_eq!(m.run(), Stop::Main);
    let sp = m.r[4];
    m.writes.clear();
    assert_eq!(m.run(), Stop::Returned);
    assert_eq!(
        capture::<32>(&m, m.secrets.unwrap() + SNP_SECRETS_OFF_VMPCK2 as u64),
        [0; 32]
    );
    // Recover the synthetic private writes before the epilogue scrubs the stack.
    let mut stack = [0u8; 16384];
    for (addr, n, v) in m.writes {
        if (sp - 16384..sp).contains(&addr) {
            let offset = usize::try_from(addr - (sp - 16384)).unwrap();
            stack[offset..offset + n].copy_from_slice(&v.to_le_bytes()[..n]);
            if let Some(found) = stack.windows(32).find(|w| *w == expected) {
                return found.try_into().unwrap();
            }
        }
    }
    panic!("missing private VMPCK writes")
}

fn transport(request: &Page, response: &Page) -> Page {
    let (request, response) = (*request, *response);
    let image = boot(
        r"
    var words=[0u64;2];
    if tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..])!=0u64 || words[0]!=0u64 || words[1]!=0u64{trap();}
 ",
    );
    let mut m = Guest::new(&image);
    assert_eq!(m.run(), Stop::Main);
    let dma = m.r[7];
    for (i, b) in request.iter().enumerate() {
        m.store(dma + i as u64, 1, u64::from(*b));
    }
    m.on_request = Some(std::sync::Arc::new(move |page| {
        assert_eq!(page, &request);
        (response, 0, 0)
    }));
    assert_eq!(m.run(), Stop::Returned);
    assert_eq!(m.calls.len(), 1);
    assert_eq!(m.calls[0][0], GHCB_SW_EXITCODE_SNP_GUEST_REQUEST);
    capture(&m, m.calls[0][2])
}

#[test]
fn split_boot() {
    let key = take();
    assert_ne!(key, [0; 32]);
    assert_eq!(transport(&[7; 4096], &[9; 4096]), [9; 4096]);
}

// Standalone OpenSSL 3 oracle. For the data case HKDF has exactly one expand block.
const ORACLE: &str = r"
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
int main(int argc,char **argv){
    unsigned char key[32], iv[12]={0}, page[4096], prk[32], salt[16], info[9];
    assert(fread(key,1,32,stdin)==32);
    assert(fread(page,1,4096,stdin)==4096);
    int size=page[54]+256*page[55], n=0;
    assert(size==32 || size==64 || size==1216);
    memcpy(iv,page+32,8);
    if(argc==2){
        memset(salt,21,16); memset(info,22,8); info[8]=1;
        assert(HMAC(EVP_sha256(),salt,16,key,32,prk,NULL));
        assert(HMAC(EVP_sha256(),prk,32,info,9,key,NULL));
        memset(iv,23,12); memset(page+48,24,48); memset(page+96,25,32);
    }
    EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
    assert(c && EVP_EncryptInit_ex(c,EVP_aes_256_gcm(),NULL,key,iv));
    assert(EVP_EncryptUpdate(c,NULL,&n,page+48,48));
    assert(EVP_EncryptUpdate(c,page+96,&n,page+96,size) && n==size);
    assert(EVP_EncryptFinal_ex(c,page+96+n,&n) && n==0);
    assert(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_GCM_GET_TAG,16,page));
    EVP_CIPHER_CTX_free(c);
    assert(fwrite(page,1,4096,stdout)==4096);
}";
fn fixture() -> wasi::Temp {
    let d = wasi::temp();
    fs::write(d.0.join("oracle.c"), ORACLE).unwrap();
    let mut cc = Command::new("cc");
    if cfg!(target_os = "macos") {
        cc.args([
            "-I/opt/homebrew/opt/openssl@3/include",
            "-L/opt/homebrew/opt/openssl@3/lib",
        ]);
    }
    assert!(
        cc.current_dir(&d.0)
            .args(["oracle.c", "-lcrypto", "-o", "oracle"])
            .status()
            .unwrap()
            .success()
    );
    d
}

fn encrypt(d: &wasi::Temp, key: &[u8; 32], page: &Page, data: bool) -> Page {
    let mut cmd = Command::new(d.0.join("oracle"));
    if data {
        cmd.arg("data");
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(key).unwrap();
    input.write_all(page).unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    out.stdout.try_into().unwrap()
}

fn message(seq: u64, kind: u8, size: usize) -> Page {
    let mut p = [0; SNP_GUEST_MSG_PAGE_SIZE];
    let off = SNP_GUEST_MSG_OFF_SEQNO;
    p[off..off + 8].copy_from_slice(&seq.to_le_bytes());
    let a = SNP_GUEST_MSG_OFF_ALGO;
    p[a..a + 6].copy_from_slice(&[
        1,
        SNP_MSG_HDR_VER,
        u8::try_from(SNP_GUEST_MSG_HDR_SIZE).unwrap(),
        0,
        kind,
        SNP_MSG_KEY_VERSION_1,
    ]);
    p[a + 6..a + 8].copy_from_slice(&u16::try_from(size).unwrap().to_le_bytes());
    p[a + 12] = 2;
    p
}

fn request(op: u8) -> Page {
    let mut p = message(1, SNP_MSG_TYPE_KEY_REQ, SNP_MSG_KEY_REQ_V1_LEN);
    let body = &mut p[SNP_GUEST_MSG_HDR_SIZE..];
    let required = SNP_GUEST_FIELD_POLICY | SNP_GUEST_FIELD_MEASUREMENT;
    let (root, fields, vmpl, svn, tcb): (u32, u64, u32, u32, u64) = match op {
        1 => (
            SNP_KEY_ROOT_VCEK,
            SNP_GUEST_FIELD_VALID_MASK,
            3,
            0x1234_5678,
            0x0807_0605_0403_0201,
        ),
        2 => (
            SNP_KEY_ROOT_VLEK,
            required | SNP_GUEST_FIELD_GUEST_SVN,
            1,
            0,
            0,
        ),
        _ => (SNP_KEY_ROOT_VMRK, required, 0, 0, 0),
    };
    for (offset, bytes) in [
        (SNP_MSG_KEY_REQ_OFF_ROOT_SELECT, &root.to_le_bytes()[..]),
        (
            SNP_MSG_KEY_REQ_OFF_GUEST_FIELD_SELECT,
            &fields.to_le_bytes(),
        ),
        (SNP_MSG_KEY_REQ_OFF_VMPL, &vmpl.to_le_bytes()),
        (SNP_MSG_KEY_REQ_OFF_GUEST_SVN, &svn.to_le_bytes()),
        (SNP_MSG_KEY_REQ_OFF_TCB_VERSION, &tcb.to_le_bytes()),
    ] {
        body[offset..offset + bytes.len()].copy_from_slice(bytes);
    }
    p
}
const DERIVED: [u8; 32] = [0x3c; 32];
fn response() -> Page {
    let mut p = message(2, SNP_MSG_TYPE_KEY_RSP, SNP_MSG_KEY_RSP_V1_LEN);
    p[SNP_GUEST_MSG_HDR_SIZE + SNP_MSG_KEY_RSP_OFF_DERIVED_KEY..SNP_MSG_KEY_RSP_SNAPSHOT_LEN]
        .copy_from_slice(&DERIVED);
    p
}

// Wire operations 0..3 check VMRK, VCEK, VLEK and validation before VMRK.
// 4 rejects a response, 5/12 use long/short outputs, 6/7 cross message types,
// 8 replays, 9 truncates, 10 uses a zero VMPCK and 11 opens without sealing.
// 13 accepts a second authenticated response on the same channel.
const HOST: &str = r"
fn receive(inout input:Stdin,inout buf:MutSlice[u8]){
    var p=0usize;
    while p<buf.len{
        let n=match stdin_read(inout input,inout buf[p..]){Ok(x)=>x,Err(_)=>trap()};
        if n==0usize{trap();}
        p=p+n;
    }
}

fn send(inout output:Stdout,let buf:Slice[u8]){
    match stdout_write(inout output,buf){Ok(n)=>{if n!=buf.len{trap();}},Err(_)=>trap()}
}

fn main(sink root:RootCap)->i32{
    let d=cap_declassify(root);
    let c=cap_stdio(root);
    let pair=stdio_take(sink c);
    let handles=match sink pair{Ok(x)=>sink x,Err(e)=>return e};
    let StdioPair{stdin,stdout}=sink handles;
    var input:Stdin=sink stdin;
    var output:Stdout=sink stdout;
    var ch:SnpGuestChannel@enclave=snp_channel();
    let status=exercise(inout ch,inout input,inout output,d);
    snp_channel_drop(sink ch);
    let _=stdin_close(sink input);
    let _=stdout_close(sink output);
    status
}

fn invalid(inout ch:SnpGuestChannel@enclave,copy root:u32,copy fields:u64,copy level:u32,copy svn:u32,copy tcb:u64,let d:cap Declassify)->bool{
    var page=[165u8;4096];
    let zeros=[0u8;4096];
    let sealed=snp_channel_seal_key_request(inout ch,root,fields,level,svn,tcb,inout page[..],d);
    !sealed && ct_eq(page[..],zeros[..]) && !snp_channel_has_pending(ch,d) && !snp_channel_is_retired(ch,d)
}

fn exercise(inout ch:SnpGuestChannel@enclave,inout input:Stdin,inout output:Stdout,let d:cap Declassify)->i32{
    var config=[0u8;33];
    receive(inout input,inout config[..]);
    let op=config[0];
    var vmpck:[u8;32]@enclave=[0u8;32];
    for i in 0..32{vmpck[i]=config[i+1];}
    var count=1u32;
    if op==8u8 || op==13u8{count=2u32;}
    let initialized=snp_channel_init(inout ch,inout vmpck[..],2u8,count,d);
    if !ct_is_zero_enclave(vmpck[..],d){return 1i32;}
    if op==10u8{
        if initialized || !snp_channel_is_retired(ch,d){return 2i32;}
        return 0i32;
    }
    if !initialized{return 3i32;}
    var page=[165u8;4096];
    let zeros=[0u8;4096];
    var key:[u8;33]@enclave=[165u8;33];
    if op==3u8{
        INVALID_CASES
        if snp_channel_seal_key_request(inout ch,1u32,9u64,0u32,0u32,0u64,inout page[..4095],d){return 5i32;}
    }
    var root=SNP_KEY_ROOT_VMRK;
    var fields=SNP_GUEST_FIELD_POLICY | SNP_GUEST_FIELD_MEASUREMENT;
    var vmpl=0u32;
    var svn=0u32;
    var tcb=0u64;
    if op==1u8{
        root=SNP_KEY_ROOT_VCEK;
        fields=fields | SNP_GUEST_FIELD_IMAGE_ID | SNP_GUEST_FIELD_FAMILY_ID | SNP_GUEST_FIELD_GUEST_SVN | SNP_GUEST_FIELD_TCB_VERSION;
        vmpl=3u32;svn=0x12345678u32;tcb=0x0807060504030201u64;
    }
    if op==2u8{root=SNP_KEY_ROOT_VLEK;fields=fields | SNP_GUEST_FIELD_GUEST_SVN;vmpl=1u32;}
    if op==7u8{
        if !snp_channel_seal_report_request(inout ch,zeros[..64],0u32,inout page[..],d){return 6i32;}
    }else if op!=11u8{
        if !snp_channel_seal_key_request(inout ch,root,fields,vmpl,svn,tcb,inout page[..],d){return 7i32;}
        if !snp_channel_has_pending(ch,d){return 8i32;}
        if snp_channel_seal_key_request(inout ch,root,fields,vmpl,svn,tcb,inout page[..],d){return 9i32;}
    }
    send(inout output,page[..]);
    receive(inout input,inout page[..]);
    if op==6u8{
        var report=[165u8;1184];
        if snp_channel_open_report_response(inout ch,page[..],inout report[..],d) || !ct_eq(report[..],zeros[..1184]) || !snp_channel_is_retired(ch,d){return 10i32;}
        return 0i32;
    }
    if op==8u8 || op==13u8{
        if !snp_channel_open_key_response(inout ch,page[..],inout key[..32],d){return 11i32;}
        var next=[0u8;4096];
        if !snp_channel_seal_key_request(inout ch,root,fields,vmpl,svn,tcb,inout next[..],d) || next[32]!=3u8 || !snp_channel_has_pending(ch,d){return 12i32;}
        if op==13u8{receive(inout input,inout page[..]);}
    }
    var n=32usize;
    var size=4096usize;
    if op==5u8{n=33usize;}
    if op==9u8{size=4095usize;}
    if op==12u8{n=31usize;}
    let ok=snp_channel_open_key_response(inout ch,page[..size],inout key[..n],d);
    if op>=4u8 && op!=13u8{
        if ok || !snp_channel_is_retired(ch,d) || !ct_is_zero_enclave(key[..n],d){return 13i32;}
        return 0i32;
    }
    if !ok || snp_channel_is_retired(ch,d) || snp_channel_has_pending(ch,d){return 14i32;}
    var result=[0u8;48];
    if !protect(key[..32],inout result[..],d){return 15i32;}
    send(inout output,result[..]);
    if snp_channel_seal_key_request(inout ch,root,fields,vmpl,svn,tcb,inout page[..],d) || !snp_channel_is_retired(ch,d) || !ct_eq(page[..],zeros[..]){return 16i32;}
    0i32
}
";
fn invalid_cases() -> String {
    let mut cases = String::new();
    let mut reject = |root: u32, fields: u64, level: u32, svn: u32, tcb: u64| {
        writeln!(cases,"if !invalid(inout ch,{root}u32,{fields}u64,{level}u32,{svn}u32,{tcb}u64,d){{return 4i32;}}").unwrap();
    };
    for root in [0, 3, 5, 6, 7, 8, u32::MAX] {
        reject(root, 9, 0, 0, 0);
    }
    for root in [1, 2, 4] {
        for fields in [1, 8] {
            reject(root, fields, 0, 0, 0);
        }
    }
    for fields in [9 | 64, 9 | (1 << 63), 9 | 32] {
        reject(1, fields, 0, 0, 0);
    }
    reject(1, 9, 0, 0, 1);
    reject(1, 9, 0, 1, 0);
    reject(1, 9, 4, 0, 0);
    cases
}

// Pause the same process at the transport boundary, keeping its pending channel live.
fn exercise(d: &wasi::Temp, op: u8, key: &[u8; 32], reply: impl FnOnce(Page) -> Page) -> Vec<u8> {
    let mut child = Command::new(d.0.join("m"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input.write_all(&[op]).unwrap();
    input.write_all(key).unwrap();
    if op != 10 {
        let mut page = [0; 4096];
        if let Err(err) = child.stdout.as_mut().unwrap().read_exact(&mut page) {
            panic!("op={op} {err} {:?}", child.wait());
        }
        let response = reply(page);
        input.write_all(&response).unwrap();
        if op == 13 {
            let mut next = self::response();
            next[SNP_GUEST_MSG_OFF_SEQNO] = 4;
            input.write_all(&encrypt(d, key, &next, false)).unwrap();
        }
    }
    drop(input);
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "op={op} {}", out.status);
    out.stdout
}

#[test]
fn channel_and_split_sealing_pipeline() {
    let d = fixture();

    d.grant("\"Declassify\",\"Stdio\",\"Sandbox\"");
    d.source(&format!("{IMPORTS} {DATA} {HOST}").replace("INVALID_CASES", &invalid_cases()));
    let data = encrypt(&d, &DERIVED, &request(0), true);
    let expected = [&data[96..128], &data[..16]].concat();
    for mode in ["--dev", "--release"] {
        d.run(
            &["build", "m.sx", mode, "--no-cache", "--emit=exe"],
            "",
            None,
        );
        let key = take();
        let result = exercise(&d, 0, &key, |sealed| {
            assert_eq!(sealed, encrypt(&d, &key, &request(0), false));
            let response = encrypt(&d, &key, &response(), false);
            let captured = transport(&sealed, &response);
            assert_eq!(captured, response);
            captured
        });
        assert_eq!(result, expected);
        exercise(&d, 10, &[0; 32], |_| unreachable!());
        let mut key = [0; 32];
        key[31] = 1;
        let valid = encrypt(&d, &key, &response(), false);
        for op in 1..=3 {
            assert_eq!(
                exercise(&d, op, &key, |sealed| {
                    assert_eq!(sealed, encrypt(&d, &key, &request(op), false));
                    valid
                }),
                expected
            );
        }
        assert_eq!(exercise(&d, 13, &key, |_| valid), expected);
        for op in [5, 7, 8, 9, 11, 12] {
            exercise(&d, op, &key, |_| valid);
        }
        let mut report = message(2, SNP_MSG_REPORT_RSP, SNP_MSG_REPORT_RSP_SIZE);
        report[100..104].copy_from_slice(&1184u32.to_le_bytes());
        let report = encrypt(&d, &key, &report, false);
        exercise(&d, 6, &key, |_| report);
        let reject = |page: Page| {
            exercise(&d, 4, &key, |_| page);
        };
        for offset in [0, 15, 16, 31, 32, 39, 40, 47, 48, 60, 95, 96, 159] {
            let mut bad = valid;
            bad[offset] ^= 1;
            reject(bad);
        }
        for (offset, value) in [
            (52, SNP_MSG_REPORT_RSP),
            (53, 2),
            (60, 3),
            (95, 1),
            (96, 0x16),
            (96, 0x27),
            (100, 1),
            (127, 1),
        ] {
            let mut bad = response();
            bad[offset] = value;
            reject(encrypt(&d, &key, &bad, false));
        }
        reject(encrypt(
            &d,
            &key,
            &message(2, SNP_MSG_TYPE_KEY_RSP, SNP_MSG_KEY_RSP_V1_LEN),
            false,
        ));
    }
}
