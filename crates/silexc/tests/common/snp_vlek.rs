// Shared SEV-SNP message, certificate and VLEK fixtures for the M145 and M147
// suites. The module that includes this file also includes `tdx_quote.rs`.
fn probes(f: &Fixture, src: &str) {
    fs::write(f.0.join("driver.c"), DRIVER).unwrap();
    for mode in MODES {
        f.build(mode, src, 0);
        assert!(
            Command::new("cc")
                .current_dir(&f.0)
                .args(["driver.c", "m.o", "-o", &format!("probe{mode}")])
                .status()
                .unwrap()
                .success()
        );
    }
}
fn table(entries: &[([u8; 16], &[u8])]) -> Bytes {
    let mut raw = vec![0; (entries.len() + 1) * SNP_CERT_TABLE_ENTRY_SIZE];
    for (i, (id, data)) in entries.iter().enumerate() {
        let pos = i * SNP_CERT_TABLE_ENTRY_SIZE;
        let offset = u32::try_from(raw.len()).unwrap();
        raw[pos..pos + 16].copy_from_slice(id);
        raw[pos + 16..pos + 20].copy_from_slice(&offset.to_le_bytes());
        raw[pos + 20..pos + 24]
            .copy_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        raw.extend_from_slice(data);
    }
    raw
}
// OpenSSL is linked only into this independent fixture process.
const GCM: &str = r"
#include <openssl/evp.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
int main(int argc, char **argv) {
    unsigned char key[32], iv[12]={0}, page[4096], buf[1216];
    int enc=argc==2, n=0, end=0;
    memset(key,7,sizeof key);
    assert(fread(page,1,sizeof page,stdin)==sizeof page);
    memcpy(iv,page+32,8);
    int len=page[54]+256*page[55];
    assert(len==96 || len==1216);
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new();
    assert(ctx && EVP_CipherInit_ex(ctx,EVP_aes_256_gcm(),NULL,key,iv,enc));
    assert(EVP_CipherUpdate(ctx,NULL,&n,page+48,48));
    assert(EVP_CipherUpdate(ctx,buf,&n,page+96,len) && n==len);
    if(!enc) assert(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,16,page));
    assert(EVP_CipherFinal_ex(ctx,buf+n,&end) && end==0);
    if(enc) assert(EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,16,page));
    EVP_CIPHER_CTX_free(ctx);
    memcpy(page+96,buf,len);
    assert(fwrite(page,1,sizeof page,stdout)==sizeof page);
}";
fn fixture() -> Fixture {
    let f = Fixture::new();
    fs::write(f.0.join("gcm.c"), GCM).unwrap();
    let mut cmd = Command::new("cc");
    cmd.current_dir(&f.0);
    if cfg!(target_os = "macos") {
        cmd.args([
            "-I/opt/homebrew/opt/openssl@3/include",
            "-L/opt/homebrew/opt/openssl@3/lib",
        ]);
    }
    assert!(
        cmd.args(["gcm.c", "-lcrypto", "-o", "gcm"])
            .status()
            .unwrap()
            .success()
    );
    f
}
fn crypt(f: &Fixture, page: &[u8], seal: bool) -> [u8; 4096] {
    let mut cmd = Command::new(f.0.join("gcm"));
    if seal {
        cmd.arg("seal");
    }
    let out = run(cmd, page);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout.try_into().unwrap()
}
fn message(seq: u64, report: Option<&[u8]>) -> [u8; 4096] {
    let mut page = [0; 4096];
    page[32..40].copy_from_slice(&seq.to_le_bytes());
    page[48..56].copy_from_slice(&[1, 1, 96, 0, 5, 1, 96, 0]);
    page[60] = 2;
    if let Some(raw) = report {
        page[52] = 6;
        page[54..56].copy_from_slice(&1216u16.to_le_bytes());
        page[100..104].copy_from_slice(&1184u32.to_le_bytes());
        page[128..1312].copy_from_slice(raw);
    } else {
        page[96..160].fill(8);

        page[164] = 1;
    }
    page
}

fn certificate(
    f: &Fixture,
    issuer: &str,
    subject: &str,
    serial: u8,
    extensions: &[Bytes],
) -> Bytes {
    let (alg, option) = if matches!(subject, "vcek" | "vlek") {
        ("EC", "ec_paramgen_curve:secp384r1")
    } else {
        ("RSA", "rsa_keygen_bits:4096")
    };
    if !f.0.join(subject).exists() {
        f.openssl(
            &[
                "genpkey",
                "-algorithm",
                alg,
                "-pkeyopt",
                option,
                "-out",
                subject,
            ],
            &[],
        );
    }
    let key = f.openssl(&["pkey", "-in", subject, "-pubout", "-outform", "DER"], &[]);
    let pss = pss();
    let tbs = seq(&[
        der(160, &int(2)),
        int(serial),
        pss.clone(),
        dn(issuer),
        seq(&[der(23, b"240101000000Z"), der(23, b"340101000000Z")]),
        dn(subject),
        key,
        der(163, &seq(extensions)),
    ]);
    signed(f, issuer, tbs)
}
fn pss() -> Bytes {
    let hash = seq(&[oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]), der(5, &[])]);
    let mgf = seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 8]), hash.clone()]);
    let params = seq(&[
        der(160, &hash),
        der(161, &mgf),
        der(162, &int(48)),
        der(163, &int(1)),
    ]);
    seq(&[oid(&[42, 134, 72, 134, 247, 13, 1, 1, 10]), params])
}
fn signed(f: &Fixture, issuer: &str, tbs: Bytes) -> Bytes {
    let pss = pss();
    let mut signature = vec![0];
    signature.extend(f.openssl(
        &[
            "dgst",
            "-sha384",
            "-sign",
            issuer,
            "-sigopt",
            "rsa_padding_mode:pss",
            "-sigopt",
            "rsa_pss_saltlen:48",
        ],
        &tbs,
    ));
    seq(&[tbs, pss, der(3, &signature)])
}
fn signed_report(f: &Fixture, key: &str, flags: u8) -> Bytes {
    signed_report_custom(f, key, flags, 25, 0)
}
fn signed_report_custom(
    f: &Fixture,
    key: &str,
    flags: u8,
    family: u8,
    reserved_tcb: u8,
) -> Bytes {
    let mut raw = vec![0; 1184];
    raw[0] = 5;
    raw[4] = 5;
    raw[8] = 1;
    raw[SNP_REPORT_OFF_FLAGS] = flags;
    raw[52] = 1;
    raw[80..144].fill(8);
    raw[144..192].fill(9);
    raw[384..392].copy_from_slice(&[1, 2, reserved_tcb, 0, 0, 0, 3, 129]);
    raw[392] = family;
    raw[393] = 1;
    raw[416..480].fill(6);
    let sig = f.openssl(&["dgst", "-sha384", "-sign", key], &raw[..672]);
    let mut p = 2;
    for base in [672, 744] {
        assert_eq!(sig[p], 2);
        let n = usize::from(sig[p + 1]);
        p += 2;
        for i in 0..n.min(48) {
            raw[base + i] = sig[p + n - 1 - i];
        }
        p += n;
    }
    assert_eq!(p, sig.len());
    raw
}
fn crl(f: &Fixture, serial: u8) -> Bytes {
    crl_until(f, serial, b"320101000000Z")
}
fn crl_until(f: &Fixture, serial: u8, next_update: &[u8]) -> Bytes {
    let date = der(23, b"250101000000Z");
    let tbs = seq(&[
        int(1),
        pss(),
        dn("ark"),
        date.clone(),
        der(23, next_update),
        seq(&[seq(&[int(serial), date])]),
        der(160, &seq(&[ext(&[85, 29, 20], false, &int(5))])),
    ]);
    signed(f, "ark", tbs)
}
const VERIFY: &str = r#"module m
import core.tee {parse_snp_cert_table};
import std.tee {verify_sev_snp_report_with_vlek_chain,verify_sev_snp_report_with_chain,verify_sev_snp_report_with_chain_ex,verified_snp_vlek_version,verified_snp_vlek_report_data,verified_snp_vlek_measurement};
export "C" fn probe(copy op:u32,let raw:Slice[u8],let root:Slice[u8],let certs:Slice[u8],let csp:Slice[u8],let data:Slice[u8],let measurement:Slice[u8],let unused:Slice[u8],let spare:Slice[u8])->u32{
 let t=match parse_snp_cert_table(certs){Option::None=>return 3u32,Option::Some(x)=>x};
 let v=match t.vlek{Option::None=>return 3u32,Option::Some(x)=>x};
 let a=match t.ask{Option::None=>return 3u32,Option::Some(x)=>x};
 let c=match t.crl{Option::None=>return 3u32,Option::Some(x)=>x};
 let leaf=certs[v.offset..v.offset+v.len];
 let ca=certs[a.offset..a.offset+a.len];
 let n=if op==2u32{0usize}else{c.len};
 let crl=certs[c.offset..c.offset+n];
 let now=1800000000u64;
 if op==4u32{return match verify_sev_snp_report_with_chain(raw,leaf,ca,root,crl,now,data,measurement,0u64){Option::None=>0u32,Option::Some(x)=>1u32};}
 if op==5u32{return match verify_sev_snp_report_with_chain_ex(raw,leaf,ca,root,crl,now,0u8,data,measurement,0u64){Option::None=>0u32,Option::Some(x)=>1u32};}
 let generation=if op==1u32{1u8}else{if op==6u32{255u8}else{0u8}};
 let floor=if op==3u32{2u64}else{if op==7u32{65536u64}else{1u64}};
 match verify_sev_snp_report_with_vlek_chain(raw,leaf,ca,root,crl,now,generation,csp,data,measurement,floor){
 Option::None=>0u32,Option::Some(id)=>{
 let r=verified_snp_vlek_report_data(id);
 let m=verified_snp_vlek_measurement(id);
 if verified_snp_vlek_version(id)==5u32 && ct_eq_bytes(r[..],data)==1u8 && ct_eq_bytes(m[..],measurement)==1u8{1u32}else{2u32}
 }}
}"#;
