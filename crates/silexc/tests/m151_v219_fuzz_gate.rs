#![forbid(unsafe_code)]
// This gate uses only a part of the shared gate, seed and evidence helpers.
#![allow(dead_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
//! Lane 1 covers the `@enclave` AEAD of M148, lane 2 the SEV-SNP derived keys of
//! M149, and lane 3 the attestation checks of M150. Each lane compares seeded
//! input with a separate model, and must kill every named source mutant with one
//! typed failure. The other modules calibrate the stack budget, hold the stack
//! ceilings and pin the release. The tests are independent and run in no fixed
//! order.
//!
//! OpenSSL 3 makes the synthetic messages and evidence, and guest code runs on
//! the x86-64 interpreter in `boot_image/igvm/machine.rs`. No test uses AMD
//! SEV-SNP, Intel TDX or NVIDIA GPU hardware.
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[path = "common/wasi.rs"]
mod wasi;

use std::{
    fs,
    io::{Read, Write},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

const X86: &str = "x86_64-unknown-none-elf";
const MODES: [&str; 2] = ["--dev", "--release"];
const DEFAULT_SEED: u64 = 0x511e_7219;
const GATE: &str = "m151_v219_fuzz_gate";
include!("common/fuzz_gate.rs");
const CORE_TEE: &str = include_str!("../core/tee.sx");
const STD_AEAD: &str = include_str!("../std/crypto/aead.sx");
const STD_X509: &str = include_str!("../std/crypto/x509.sx");

/// One variant for each assertion that can kill a mutant.
#[derive(Debug, PartialEq, Eq)]
enum MutantFail {
    /// The call returned another verdict than the model.
    Verdict { mode: &'static str, case: String },
    /// The verdict is correct, but an output buffer has other bytes.
    Output { mode: &'static str, case: String },
    /// The call read a buffer whose length it must refuse.
    Overread { mode: &'static str, case: String },
    /// A path to the return keeps this local secret of `size` bytes.
    LocalWipe {
        function: &'static str,
        local: &'static str,
        size: u64,
    },
    /// A path reaches `call` without a branch on a successful check.
    Unchecked { call: &'static str },
}

const RUNTIME_LANES: &[&str] = &["--dev", "--release"];
const IR_LANES: &[&str] = &["the host", "x86_64-unknown-none-elf"];
type InventoryEntry = (&'static str, &'static [&'static str]);
/// The group, its exact lanes, and every pinned `(mutant, cases)` entry.
/// Replacing a case, dropping a mutant, or altering a lane fails the gate.
const INVENTORY: [(&str, &[&str], &[InventoryEntry]); 8] = [
    (
        "M151-01",
        RUNTIME_LANES,
        &[
            ("ChaCha text limit off by one", &["ChaCha limit + 1"]),
            ("GCM text limit off by one", &["GCM limit + 1"]),
            ("GCM text limit too small", &["GCM limit"]),
            ("aes256_gcm open: key length not checked", &["aes256_gcm open key of 33"]),
            ("aes256_gcm open: last tag byte not checked", &["aes256_gcm open last tag bit"]),
            ("aes256_gcm open: no bounds predicate", &["aes256_gcm open refused with 2305843009213693952 bytes of AAD"]),
            ("aes256_gcm open: no wipe after a bad length", &["aes256_gcm open key of 33"]),
            ("aes256_gcm open: no wipe after a bad tag", &["aes256_gcm open ciphertext flip"]),
            ("aes256_gcm open: nonce length not checked", &["aes256_gcm open nonce of 13"]),
            ("aes256_gcm open: plaintext released before the tag check", &["aes256_gcm open first tag bit"]),
            ("aes256_gcm open: text length not checked", &["aes256_gcm open text of 66 for 65"]),
            ("aes256_gcm seal: ciphertext not wiped", &["aes256_gcm seal nonce of 13"]),
            ("aes256_gcm seal: key length not checked", &["aes256_gcm seal key of 33"]),
            ("aes256_gcm seal: no bounds predicate", &["aes256_gcm seal refused with 2305843009213693952 bytes of AAD"]),
            ("aes256_gcm seal: nonce length not checked", &["aes256_gcm seal nonce of 13"]),
            ("aes256_gcm seal: tag length not checked", &["aes256_gcm seal tag of 17"]),
            ("aes256_gcm seal: tag not wiped", &["aes256_gcm seal nonce of 13"]),
            ("aes256_gcm seal: text length not checked", &["aes256_gcm seal text of 64 for 65"]),
            ("block margin off by one", &["block limit + 1"]),
            ("chacha20_poly1305 open: key length not checked", &["chacha20_poly1305 open key of 33"]),
            ("chacha20_poly1305 open: last tag byte not checked", &["chacha20_poly1305 open last tag bit"]),
            ("chacha20_poly1305 open: no bounds predicate", &["chacha20_poly1305 open refused with 2305843009213693952 bytes of AAD"]),
            ("chacha20_poly1305 open: no wipe after a bad length", &["chacha20_poly1305 open key of 33"]),
            ("chacha20_poly1305 open: no wipe after a bad tag", &["chacha20_poly1305 open ciphertext flip"]),
            ("chacha20_poly1305 open: nonce length not checked", &["chacha20_poly1305 open nonce of 13"]),
            ("chacha20_poly1305 open: plaintext released before the tag check", &["chacha20_poly1305 open first tag bit"]),
            ("chacha20_poly1305 open: text length not checked", &["chacha20_poly1305 open text of 66 for 65"]),
            ("chacha20_poly1305 seal: ciphertext not wiped", &["chacha20_poly1305 seal nonce of 13"]),
            ("chacha20_poly1305 seal: key length not checked", &["chacha20_poly1305 seal key of 33"]),
            ("chacha20_poly1305 seal: no bounds predicate", &["chacha20_poly1305 seal refused with 2305843009213693952 bytes of AAD"]),
            ("chacha20_poly1305 seal: nonce length not checked", &["chacha20_poly1305 seal nonce of 13"]),
            ("chacha20_poly1305 seal: tag length not checked", &["chacha20_poly1305 seal tag of 17"]),
            ("chacha20_poly1305 seal: tag not wiped", &["chacha20_poly1305 seal nonce of 13"]),
            ("chacha20_poly1305 seal: text length not checked", &["chacha20_poly1305 seal text of 64 for 65"]),
            ("no ChaCha AAD limit", &["AAD limit + 1"]),
            ("no GCM AAD limit", &["AAD limit + 1"]),
        ],
    ),
    (
        "M151-02",
        IR_LANES,
        &[
            ("aes256_gcm decrypts before the tag check", &["LLVM IR"]),
            ("aes256_gcm_open_enclave keeps `expected`", &["LLVM IR"]),
            ("aes256_gcm_open_enclave keeps `keys`", &["LLVM IR"]),
            ("aes256_gcm_seal_enclave keeps `expected`", &["LLVM IR"]),
            ("aes256_gcm_seal_enclave keeps `keys`", &["LLVM IR"]),
            ("ccrypt_from_enclave keeps `block`", &["LLVM IR"]),
            ("ccrypt_to_enclave keeps `block`", &["LLVM IR"]),
            ("chacha20_poly1305 decrypts before the tag check", &["LLVM IR"]),
            ("chacha20_poly1305_open_enclave keeps `expected`", &["LLVM IR"]),
            ("chacha20_poly1305_seal_enclave keeps `expected`", &["LLVM IR"]),
            ("gcrypt_from_enclave keeps `b`", &["LLVM IR"]),
            ("gcrypt_to_enclave keeps `b`", &["LLVM IR"]),
        ],
    ),
    (
        "M151-03",
        RUNTIME_LANES,
        &[
            ("VMPCK not wiped", &["genuine"]),
            ("VMPL 4 accepted", &["VMPL 4"]),
            ("channel stays in use after an error", &["response without a request"]),
            ("header sequence number not checked", &["header sequence number"]),
            ("last VMPCK byte not checked", &["VMPCK with one bit"]),
            ("last key byte not checked", &["last key byte only"]),
            ("last reserved byte not checked", &["last reserved byte"]),
            ("low status byte only", &["STATUS bit 31"]),
            ("measurement not required", &["policy only"]),
            ("message type not checked", &["report response type"]),
            ("no output wipe", &["response without a request"]),
            ("one required field is enough", &["policy only"]),
            ("page cleared while busy", &["request while pending"]),
            ("pending request type not checked", &["key response to a report request"]),
            ("policy not required", &["measurement only"]),
            ("request limit ignored", &["two rounds"]),
            ("request limit off by one", &["request limit + 1"]),
            ("reserved bytes not checked", &["first reserved byte"]),
            ("reserved fields accepted", &["reserved field"]),
            ("reserved header byte not checked", &["header reserved byte"]),
            ("root selector bits not exclusive", &["root 3"]),
            ("root selector not checked", &["root 0"]),
            ("sequence number from the response", &["replay"]),
            ("sequence number reused", &["two rounds"]),
            ("status not checked", &["STATUS 0x16"]),
            ("tag padding not checked", &["tag padding"]),
            ("unselected SVN accepted", &["SVN not selected"]),
            ("unselected TCB accepted", &["TCB not selected"]),
            ("zero TCB accepted", &["zero TCB"]),
            ("zero VMPCK accepted", &["zero VMPCK"]),
            ("zero derived key accepted", &["zero derived key"]),
        ],
    ),
    (
        "M151-04",
        IR_LANES,
        &[
            ("snp_channel_open_key_response keeps `iv`", &["LLVM IR"]),
            ("snp_channel_open_key_response keeps `plain`", &["LLVM IR"]),
            ("snp_channel_open_key_response keeps `snap`", &["LLVM IR"]),
            ("snp_channel_open_key_response without the message type guard", &["LLVM IR"]),
            ("snp_channel_open_report_response keeps `iv`", &["LLVM IR"]),
            ("snp_channel_open_report_response keeps `plain`", &["LLVM IR"]),
            ("snp_channel_open_report_response without the message type guard", &["LLVM IR"]),
            ("snp_channel_seal_key_request keeps `req_aad`", &["LLVM IR"]),
            ("snp_channel_seal_key_request keeps `req_ct`", &["LLVM IR"]),
            ("snp_channel_seal_key_request keeps `req_iv`", &["LLVM IR"]),
            ("snp_channel_seal_key_request keeps `req_plain`", &["LLVM IR"]),
            ("snp_channel_seal_key_request keeps `req_tag`", &["LLVM IR"]),
        ],
    ),
    (
        "M151-05",
        RUNTIME_LANES,
        &[
            ("Turin accepts version 2", &["version 2, chain_ex Turin"]),
            ("parser changes the rule for version 3", &["version 3, VLEK chain", "version 3, chain", "version 3, chain_ex Milan", "version 3, chain_ex Turin"]),
            ("parser changes the rule for version 4", &["version 4, VLEK chain", "version 4, chain", "version 4, chain_ex Milan", "version 4, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain accepts MASK_CHIP_KEY", &["MASK_CHIP_KEY, chain"]),
            ("verify_sev_snp_report_with_chain accepts a zero chip_id", &["zero chip_id, chain"]),
            ("verify_sev_snp_report_with_chain without FLAGS bit 5", &["FLAGS bit 5, chain"]),
            ("verify_sev_snp_report_with_chain without FLAGS bit 6", &["FLAGS bit 6, chain"]),
            ("verify_sev_snp_report_with_chain without FLAGS bit 7", &["FLAGS bit 7, chain"]),
            ("verify_sev_snp_report_with_chain without FLAGS byte 73", &["FLAGS bit 8, chain"]),
            ("verify_sev_snp_report_with_chain without FLAGS byte 74", &["FLAGS bit 23, chain"]),
            ("verify_sev_snp_report_with_chain without FLAGS byte 75", &["FLAGS bit 31, chain"]),
            ("verify_sev_snp_report_with_chain_ex accepts MASK_CHIP_KEY", &["MASK_CHIP_KEY, chain_ex Milan", "MASK_CHIP_KEY, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex accepts a zero chip_id", &["zero chip_id, chain_ex Milan", "zero chip_id, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex without FLAGS bit 5", &["FLAGS bit 5, chain_ex Milan", "FLAGS bit 5, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex without FLAGS bit 6", &["FLAGS bit 6, chain_ex Milan", "FLAGS bit 6, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex without FLAGS bit 7", &["FLAGS bit 7, chain_ex Milan", "FLAGS bit 7, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex without FLAGS byte 73", &["FLAGS bit 8, chain_ex Milan", "FLAGS bit 8, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex without FLAGS byte 74", &["FLAGS bit 23, chain_ex Milan", "FLAGS bit 23, chain_ex Turin"]),
            ("verify_sev_snp_report_with_chain_ex without FLAGS byte 75", &["FLAGS bit 31, chain_ex Milan", "FLAGS bit 31, chain_ex Turin"]),
            ("verify_sev_snp_report_with_vlek_chain refuses MASK_CHIP_KEY", &["MASK_CHIP_KEY, VLEK chain"]),
            ("verify_sev_snp_report_with_vlek_chain without FLAGS bit 5", &["FLAGS bit 5, VLEK chain"]),
            ("verify_sev_snp_report_with_vlek_chain without FLAGS bit 6", &["FLAGS bit 6, VLEK chain"]),
            ("verify_sev_snp_report_with_vlek_chain without FLAGS bit 7", &["FLAGS bit 7, VLEK chain"]),
            ("verify_sev_snp_report_with_vlek_chain without FLAGS byte 73", &["FLAGS bit 8, VLEK chain"]),
            ("verify_sev_snp_report_with_vlek_chain without FLAGS byte 74", &["FLAGS bit 23, VLEK chain"]),
            ("verify_sev_snp_report_with_vlek_chain without FLAGS byte 75", &["FLAGS bit 31, VLEK chain"]),
        ],
    ),
    (
        "M151-06",
        RUNTIME_LANES,
        &[
            ("INTEGER 00 00 accepted", &["INTEGER 00 00, VLEK chain", "INTEGER 00 00, chain", "INTEGER 00 00, chain_ex Milan", "INTEGER 00 00, chain_ex Turin"]),
            ("INTEGER 00 7F accepted", &["INTEGER 00 7F, VLEK chain", "INTEGER 00 7F, chain", "INTEGER 00 7F, chain_ex Milan", "INTEGER 00 7F, chain_ex Turin"]),
            ("INTEGER 80 accepted", &["INTEGER 80, VLEK chain", "INTEGER 80, chain", "INTEGER 80, chain_ex Milan", "INTEGER 80, chain_ex Turin"]),
            ("INTEGER with a leading zero accepted", &["INTEGER 00 00, VLEK chain", "INTEGER 00 00, chain", "INTEGER 00 00, chain_ex Milan", "INTEGER 00 00, chain_ex Turin", "INTEGER 00 05, VLEK chain", "INTEGER 00 05, chain", "INTEGER 00 05, chain_ex Milan", "INTEGER 00 05, chain_ex Turin", "INTEGER 00 7F, VLEK chain", "INTEGER 00 7F, chain", "INTEGER 00 7F, chain_ex Milan", "INTEGER 00 7F, chain_ex Turin"]),
            ("negative INTEGER accepted", &["INTEGER 80, VLEK chain", "INTEGER 80, chain", "INTEGER 80, chain_ex Milan", "INTEGER 80, chain_ex Turin", "INTEGER FF, VLEK chain", "INTEGER FF, chain", "INTEGER FF, chain_ex Milan", "INTEGER FF, chain_ex Turin"]),
            ("no INTEGER check", &["INTEGER 00 00, VLEK chain", "INTEGER 00 00, chain", "INTEGER 00 00, chain_ex Milan", "INTEGER 00 00, chain_ex Turin", "INTEGER 00 05, VLEK chain", "INTEGER 00 05, chain", "INTEGER 00 05, chain_ex Milan", "INTEGER 00 05, chain_ex Turin", "INTEGER 00 7F, VLEK chain", "INTEGER 00 7F, chain", "INTEGER 00 7F, chain_ex Milan", "INTEGER 00 7F, chain_ex Turin", "INTEGER 80, VLEK chain", "INTEGER 80, chain", "INTEGER 80, chain_ex Milan", "INTEGER 80, chain_ex Turin", "INTEGER FF, VLEK chain", "INTEGER FF, chain", "INTEGER FF, chain_ex Milan", "INTEGER FF, chain_ex Turin"]),
        ],
    ),
    (
        "M151-07",
        RUNTIME_LANES,
        &[
            ("duplicate accepted", &["two versions"]),
            ("later version accepted", &["version 3"]),
            ("long entry accepted", &["version of 3 bytes"]),
            ("short entry accepted", &["version of 1 bytes"]),
            ("version 2 refused", &["version 2"]),
            ("version not checked", &["version 65535"]),
        ],
    ),
    (
        "M151-08",
        RUNTIME_LANES,
        &[
            ("MultiTcbInfoComp accepted", &["MultiTcbInfoComp in brom", "MultiTcbInfoComp in device", "MultiTcbInfoComp in intermediate", "MultiTcbInfoComp in leaf", "MultiTcbInfoComp in root"]),
            ("[10] without [7] accepted", &["[10] without [7]"]),
            ("mask bit 1 not checked", &["mask without bit 1"]),
            ("mask bit 2 not checked", &["mask without bit 2"]),
            ("mask bit 3 not checked", &["mask without bit 3"]),
            ("minimal BIT STRING refused", &["minimal 04 70"]),
            ("order of [7] and [10] not checked", &["[10] before [7]"]),
            ("repeated field accepted", &["two [10]", "two [7]"]),
            ("unused bits not checked", &["unused bit set"]),
        ],
    ),
];
/// The mutants of one group that the gate killed, checked against exact pinned
/// `(mutant, lane, case)` triples.
struct Runs {
    group: &'static str,
    lanes: &'static [&'static str],
    entries: Vec<(&'static str, &'static [&'static str])>,
    /// The mutant, the backend or target, and the case.
    done: Mutex<Vec<[String; 3]>>,
}
impl Runs {
    fn new(group: &str) -> Self {
        let found = INVENTORY.iter().find(|g| g.0 == group);
        let &(group, lanes, entries) = found.unwrap_or_else(|| panic!("{group}"));
        Self {
            group,
            lanes,
            entries: entries.to_vec(),
            done: Mutex::new(vec![]),
        }
    }
    fn with(
        group: &'static str,
        lanes: &'static [&'static str],
        names: &'static [&'static str],
        cases: &'static [&'static str],
    ) -> Self {
        Self {
            group,
            lanes,
            entries: names.iter().map(|&n| (n, cases)).collect(),
            done: Mutex::new(vec![]),
        }
    }
    /// Call this only after the mutant failed as expected.
    fn record(&self, what: &str, lane: &str, case: &str) {
        let run = [what, lane, case].map(str::to_owned);
        self.done.lock().unwrap().push(run);
    }
    /// The killed `(mutant, lane, case)` triples must equal the pinned inventory.
    fn finish(&self) {
        assert_eq!(self.complete(), Ok(()), "{}", self.group);
    }
    fn complete(&self) -> Result<(), String> {
        let mut expected: Vec<[String; 3]> = Vec::new();
        for &(what, cases) in &self.entries {
            if cases.is_empty() {
                return Err(format!("empty case list for {what}"));
            }
            for &lane in self.lanes {
                for &case in cases {
                    expected.push([what.to_owned(), lane.to_owned(), case.to_owned()]);
                }
            }
        }
        expected.sort_unstable();
        let before = expected.len();
        expected.dedup();
        if expected.len() != before {
            return Err(format!("duplicate expected triples in {}", self.group));
        }
        let mut done = self.done.lock().unwrap().clone();
        let total = done.len();
        done.sort_unstable();
        done.dedup();
        if total != expected.len() || done != expected {
            return Err(format!(
                "{total} runs ({} unique), expected {} exact triples",
                done.len(),
                expected.len()
            ));
        }
        Ok(())
    }
}
#[test]
fn mutant_inventory() {
    let _seed = Seed::new();
    let sizes = INVENTORY.map(|(_, lanes, entries)| {
        assert_eq!(lanes.len(), 2);
        let set: std::collections::BTreeSet<_> = entries.iter().map(|(n, _)| *n).collect();
        assert_eq!(set.len(), entries.len());
        for &(name, cases) in entries {
            let cset: std::collections::BTreeSet<_> = cases.iter().copied().collect();
            assert!(!cases.is_empty() && cset.len() == cases.len(), "{name}");
        }
        entries.len()
    });
    assert_eq!(sizes, [36, 12, 31, 12, 26, 6, 6, 9]);
    assert_eq!(sizes.iter().sum::<usize>(), 138);
    let total_triples: usize = INVENTORY
        .iter()
        .map(|(_, lanes, entries)| {
            entries
                .iter()
                .map(|(_, cases)| cases.len() * lanes.len())
                .sum::<usize>()
        })
        .sum();
    assert_eq!(total_triples, 406);
    // An empty, incomplete, repeated, wrong-case, or wrong-lane run must fail.
    let finish = |list: &[(&str, &str, &str)]| {
        let runs = Runs::with("control", &["1", "2"], &["a", "b"], &["case"]);
        for (what, lane, case) in list {
            runs.record(what, lane, case);
        }
        runs.complete().is_ok()
    };
    let full = [
        ("a", "1", "case"),
        ("a", "2", "case"),
        ("b", "1", "case"),
        ("b", "2", "case"),
    ];
    assert!(finish(&full));
    assert!(!finish(&[]) && !finish(&full[..2]) && !finish(&full[..3]));
    assert!(!finish(&[full[0], full[1], full[2], full[2]]));
    assert!(!finish(&[full[0], full[1], ("c", "1", "case"), ("c", "2", "case")]));
    assert!(!finish(&[full[0], full[1], full[2], ("b", "2", "other")]));
    assert!(!finish(&[full[0], full[1], full[2], ("b", "3", "case")]));
}

/// Change text inside one function that shares it with other functions.
fn swap_in(text: &str, function: &str, from: &str, to: &str) -> String {
    let start = text.find(function).unwrap_or_else(|| panic!("{function}"));
    let len = text[start..].find("\n}\n").unwrap();
    let body = &text[start..start + len];
    swap(text, body, &swap(body, from, to))
}

/// A random 32-bit word.
fn word(seed: &mut Seed) -> u32 {
    u32::from_le_bytes(seed.bytes())
}

/// The OpenSSL 3 process that seals messages and derives keys. It answers each
/// request before it reads the next one.
struct Oracle {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    dir: wasi::Temp,
}
const GCM: u32 = 0;
const CHACHA: u32 = 1;
const HKDF: u32 = 2;
impl Oracle {
    const SOURCE: &str = r"
#include <assert.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#if OPENSSL_VERSION_MAJOR < 3
#error OpenSSL 3 required
#endif
static void all(void *p,size_t n){assert(fread(p,1,n,stdin)==n);}
int main(void){
 static unsigned char aad[8192],text[8192+32];
 uint32_t head[3];
 while(fread(head,1,sizeof head,stdin)==sizeof head){
  unsigned char key[32],nonce[12],prk[32],tag[16];
  int n=0,end=0;
  assert(head[1]<=sizeof aad && head[2]<=8192);
  all(key,32);all(nonce,12);all(aad,head[1]);all(text,head[2]);
  if(head[0]==2){
   // One block of HKDF-SHA256. The salt is `aad` and the info is `text`.
   assert(HMAC(EVP_sha256(),aad,(int)head[1],key,32,prk,NULL));
   text[head[2]]=1;
   assert(HMAC(EVP_sha256(),prk,32,text,head[2]+1,key,NULL));
   assert(fwrite(key,1,32,stdout)==32);
  }else{
   EVP_CIPHER_CTX *c=EVP_CIPHER_CTX_new();
   assert(c && EVP_EncryptInit_ex(c,head[0]?EVP_chacha20_poly1305():EVP_aes_256_gcm(),NULL,key,nonce));
   assert(EVP_EncryptUpdate(c,NULL,&n,aad,(int)head[1]));
   assert(EVP_EncryptUpdate(c,text,&n,text,(int)head[2]) && n==(int)head[2]);
   assert(EVP_EncryptFinal_ex(c,text+n,&end) && end==0);
   assert(EVP_CIPHER_CTX_ctrl(c,EVP_CTRL_AEAD_GET_TAG,16,tag));
   EVP_CIPHER_CTX_free(c);
   assert(fwrite(text,1,head[2],stdout)==head[2] && fwrite(tag,1,16,stdout)==16);
  }
  assert(fflush(stdout)==0);
 }
}";
    fn new() -> Self {
        let dir = wasi::temp();
        fs::write(dir.0.join("oracle.c"), Self::SOURCE).unwrap();
        let mut cc = Command::new("cc");
        let brew = std::path::Path::new("/opt/homebrew/opt/openssl@3");
        if cfg!(target_os = "macos") && brew.is_dir() {
            cc.arg(format!("-I{}/include", brew.display()))
                .arg(format!("-L{}/lib", brew.display()));
        }
        let cc = cc
            .current_dir(&dir.0)
            .args(["oracle.c", "-lcrypto", "-o", "oracle"]);
        assert!(cc.status().unwrap().success());
        let mut child = Command::new(dir.0.join("oracle"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            stdin: child.stdin.take(),
            stdout: child.stdout.take().unwrap(),
            child,
            dir,
        }
    }
    fn ask(&mut self, op: u32, key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], text: &[u8]) -> Bytes {
        let word = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
        let head = [op.to_le_bytes(), word(aad.len()), word(text.len())].concat();
        let input = self.stdin.as_mut().unwrap();
        input
            .write_all(&[&head[..], key, nonce, aad, text].concat())
            .unwrap();
        input.flush().unwrap();
        let mut out = vec![0; if op == HKDF { 32 } else { text.len() + 16 }];
        self.stdout.read_exact(&mut out).unwrap();
        out
    }
}
impl Drop for Oracle {
    fn drop(&mut self) {
        // The process ends at the end of its input.
        drop(self.stdin.take());
        let _ = self.child.wait();
    }
}

type Bytes = Vec<u8>;
/// The third argument of a probe. A forged length comes with a pointer to memory
/// that nothing may read.
#[derive(Clone)]
enum Extra {
    Bytes(Bytes),
    Forged(u64),
}
/// One call and the result that the model expects.
#[derive(Clone)]
struct Case {
    name: String,
    op: u32,
    raw: Bytes,
    extra: Extra,
    verdict: u32,
    output: Bytes,
}
/// The byte that the driver leaves in unused output.
const FILL: u8 = 99;
/// The byte that a probe leaves in unused enclave memory.
const SECRET_FILL: u8 = 165;
const DRIVER: &str = r"
#define _GNU_SOURCE
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
extern uint32_t probe(uint32_t,const uint8_t*,size_t,const uint8_t*,size_t,uint8_t*,size_t);
enum {GUARD=1<<20};
static uint8_t *guard;
static void fault(int s,siginfo_t *info,void *u){
 (void)s;(void)u;
 uintptr_t at=(uintptr_t)info->si_addr-(uintptr_t)guard;
 _exit(at<GUARD?77:78);
}
int main(int argc,char **argv){
 if(argc!=2)return 1;
 size_t room=strtoul(argv[1],0,10);
 uint8_t *heap=malloc(room);
 // An export traps when its output overlaps an input. A forged length covers all
 // higher addresses, so the other buffers of that call are below the guard.
 uint8_t *low=mmap(0,2*GUARD,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANON,-1,0);
 if(low==MAP_FAILED || room>GUARD/2)return 2;
 guard=low+GUARD;
 struct sigaction a;
 memset(&a,0,sizeof a);
 a.sa_sigaction=fault;
 a.sa_flags=SA_SIGINFO;
 if(!heap || mprotect(guard,GUARD,PROT_NONE) || sigaction(SIGSEGV,&a,0) || sigaction(SIGBUS,&a,0))return 2;
 uint64_t head[4];
 size_t n;
 while((n=fread(head,1,sizeof head,stdin))==sizeof head){
  // Exact allocations let a sanitizer find each read outside the input.
  uint8_t *raw=head[3]?low+GUARD/2:malloc(head[1]+1);
  uint8_t *extra=head[3]?guard:malloc(head[2]+1),*out=head[3]?low:heap;
  if(!raw || !extra || (head[3] && head[1]>GUARD/2))return 3;
  if(fread(raw,1,head[1],stdin)!=head[1])return 4;
  if(!head[3] && fread(extra,1,head[2],stdin)!=head[2])return 4;
  memset(out,99,room);
  uint32_t v=probe((uint32_t)head[0],raw,head[1],extra,head[2],out,room);
  if(!head[3]){free(raw);free(extra);}
  if(fwrite(&v,1,4,stdout)!=4 || fwrite(out,1,room,stdout)!=room)return 5;
 }
 return n!=0;
}";
/// Run all calls in one process. The error is its exit code.
fn drive(
    exe: &std::path::Path,
    room: usize,
    cases: &[&Case],
) -> Result<Vec<(u32, Bytes)>, Option<i32>> {
    let mut input = vec![];
    for c in cases {
        let (len, forged) = match &c.extra {
            Extra::Bytes(b) => (b.len() as u64, 0),
            Extra::Forged(n) => (*n, 1),
        };
        for word in [u64::from(c.op), c.raw.len() as u64, len, forged] {
            input.extend(word.to_le_bytes());
        }
        input.extend(&c.raw);
        if let Extra::Bytes(b) = &c.extra {
            input.extend(b);
        }
    }
    let mut child = Command::new(exe)
        .arg(room.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let out = std::thread::scope(|s| {
        // A probe that stops early closes the pipe. Its exit code reports it.
        s.spawn(move || drop(stdin.write_all(&input)));
        child.wait_with_output().unwrap()
    });
    if !out.status.success() {
        return Err(out.status.code());
    }
    let records = out.stdout.chunks_exact(4 + room);
    assert_eq!((records.len(), records.remainder().len()), (cases.len(), 0));
    Ok(records
        .map(|r| {
            (
                u32::from_le_bytes(r[..4].try_into().unwrap()),
                r[4..].to_vec(),
            )
        })
        .collect())
}
/// The exit code of the driver for a read of the guard region.
const GUARD_READ: Option<i32> = Some(77);
fn check(
    dir: &std::path::Path,
    probe: &str,
    mode: &'static str,
    cases: &[&Case],
) -> Result<(), MutantFail> {
    let exe = dir.join(probe);
    let forged = |c: &&Case| matches!(c.extra, Extra::Forged(_));
    let (single, batch): (Vec<_>, Vec<_>) = cases.iter().copied().partition(forged);
    let compare = |c: &Case, (verdict, output): (u32, Bytes)| {
        let case = c.name.clone();
        if verdict != c.verdict {
            return Err(MutantFail::Verdict { mode, case });
        }
        assert_eq!(output.len(), c.output.len(), "{case}");
        if output != c.output {
            return Err(MutantFail::Output { mode, case });
        }
        Ok(())
    };
    let results = drive(&exe, cases[0].output.len(), &batch)
        .unwrap_or_else(|code| panic!("{probe} stopped with {code:?}"));
    for (c, result) in batch.iter().zip(results) {
        compare(c, result)?;
    }
    for c in single {
        match drive(&exe, c.output.len(), &[c]) {
            Ok(mut result) => compare(c, result.remove(0))?,
            Err(GUARD_READ) => {
                let case = c.name.clone();
                return Err(MutantFail::Overread { mode, case });
            }
            Err(code) => panic!("{probe} {} stopped with {code:?}", c.name),
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    Verdict,
    Output,
    Overread,
}
/// A defect, the changed library text, and the assertion that must find it in
/// each of the cases.
struct Defect<'a> {
    what: String,
    text: String,
    cases: Vec<&'a Case>,
    kind: Kind,
}
/// The control passes `valid` and the case. Each mutant fails on its case.
fn kill(
    prefix: &str,
    module: &str,
    program: &str,
    valid: &[&Case],
    defects: &[Defect],
    done: &Runs,
) {
    assert!(!valid.is_empty() && !defects.is_empty(), "{prefix}");
    for d in defects {
        assert!(!d.cases.is_empty(), "{prefix} {} has no case", d.what);
    }
    let names: Vec<_> = (0..defects.len()).map(|i| format!("m{i}")).collect();
    let list: Vec<Mutant> = names
        .iter()
        .zip(defects)
        .map(|(name, d)| (name.as_str(), vec![(module, d.text.clone())]))
        .collect();
    let dir = wasi::temp();
    build_library_mutants(&dir.0, program, DRIVER, &list);
    let mut runs = vec![];
    for mode in MODES {
        for (name, d) in names.iter().zip(defects) {
            runs.extend(d.cases.iter().map(|bad| (mode, name, d, *bad)));
        }
    }
    // The probes are independent processes. One slow verifier must not hold up
    // the others.
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..6 {
            scope.spawn(|| {
                while let Some((mode, name, d, bad)) =
                    runs.get(next.fetch_add(1, Ordering::Relaxed))
                {
                    let (mode, case) = (*mode, bad.name.clone());
                    let expected = match d.kind {
                        Kind::Verdict => MutantFail::Verdict { mode, case },
                        Kind::Output => MutantFail::Output { mode, case },
                        Kind::Overread => MutantFail::Overread { mode, case },
                    };
                    let cases = [valid, &[*bad]].concat();
                    killed(
                        &format!("{prefix} {} ({}), {mode}", d.what, bad.name),
                        &format!("control{mode}"),
                        &format!("{name}{mode}"),
                        |probe| check(&dir.0, probe, mode, &cases),
                        &expected,
                    );
                    done.record(&d.what, mode, &bad.name);
                }
            });
        }
    });
}

/// Run `f` for each item on eight threads and keep the order. Most of the
/// time goes to child processes.
fn each<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let size = items.len().div_ceil(8);
    std::thread::scope(|scope| {
        let workers: Vec<_> = items
            .chunks(size)
            .map(|part| scope.spawn(|| part.iter().map(&f).collect::<Vec<_>>()))
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    })
}

/// Path queries on the LLVM IR of one release build. The IR is the input of
/// `clang`, so every volatile wipe in it reaches the machine code.
mod llvm {
    use super::{MutantFail, Runs, typed};
    use std::collections::{BTreeMap, BTreeSet};

    pub struct Program {
        text: String,
        /// The LLVM symbol of each source function.
        symbols: BTreeMap<String, String>,
    }
    /// Emit `user` for the host or for a freestanding target.
    pub fn emit(user: &str, replaced: &[(&str, &str)], target: Option<&str>) -> Program {
        let mut d = silex_diag::DiagBag::new();
        let programs = typed(user, replaced, target, &mut d);
        let [program] = &programs[..] else {
            panic!("{} programs", programs.len())
        };
        let ir = silex_ir::lower_program(program, &mut d).unwrap();
        let emit = silex_codegen_mlir::emit_llvm_ir_with_mode;
        let functions = ir.functions.iter();
        Program {
            text: emit(&ir, target, target.is_some()).unwrap(),
            symbols: functions
                .map(|f| (f.source_name.clone(), f.name.clone()))
                .collect(),
        }
    }
    /// An offset from a stack slot or a pointer argument, or a constant. An
    /// address in a known object can have an unknown offset.
    type Term<'a> = (Option<&'a str>, Option<i64>);
    /// One edge of a conditional branch: its line, and 0 for the true edge.
    type Edges = BTreeSet<(usize, usize)>;
    pub struct Function<'a> {
        program: &'a Program,
        lines: Vec<&'a str>,
        labels: BTreeMap<&'a str, usize>,
        /// The line that defines each SSA value.
        defs: BTreeMap<&'a str, usize>,
        /// The pointer arguments in order.
        params: Vec<&'a str>,
        terms: BTreeMap<&'a str, Term<'a>>,
        sizes: BTreeMap<&'a str, u64>,
        /// The stack slot, and the line after which a volatile write of
        /// `secure_zero` has cleared all of it. The wipe at the end of every
        /// function, which the compiler adds for enclave slots, has another form
        /// and is not here.
        wipes: Vec<(&'a str, usize)>,
        /// Each line that can write other data, and the object that it writes.
        /// `None` is an address that the scan cannot follow, so any object.
        writes: Vec<(usize, Option<&'a str>)>,
    }
    /// The word after `%` or `@`.
    fn names(text: &str, sigil: char) -> impl Iterator<Item = &str> {
        text.split(sigil).skip(1).map(|t| {
            let end = t.find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, '_' | '.'));
            &t[..end.unwrap_or(t.len())]
        })
    }
    /// The type and the value of each argument of a call.
    fn arguments(line: &str) -> Vec<(&str, &str)> {
        let (_, tail) = line.split_once('@').unwrap();
        let list = &tail[tail.find('(').unwrap() + 1..tail.rfind(')').unwrap()];
        let list = list.split(", ").filter(|a| !a.is_empty());
        list.map(|a| {
            let ty = a.split(' ').next().unwrap();
            (ty, a.rsplit(' ').next().unwrap())
        })
        .collect()
    }
    /// The compiler hides a declassified value behind this empty assembly, which
    /// returns its input.
    const IDENTITY: &str = "call i8 asm sideeffect \"\", \"=r,0,~{memory}\"(i8 %";

    impl Program {
        pub fn function(&self, name: &str) -> Function<'_> {
            let symbol = &self.symbols[name];
            let head = format!("@{symbol}(");
            let mut lines = self
                .text
                .lines()
                .skip_while(|l| !l.starts_with("define ") || !l.contains(&head))
                .peekable();
            let head = *lines.peek().unwrap_or_else(|| panic!("{name}"));
            assert!(lines.any(|l| l.ends_with('{')), "{name}");
            let lines: Vec<_> = lines.take_while(|l| *l != "}").map(str::trim).collect();
            let labels = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| Some((l.strip_suffix(':')?, i)))
                .collect();
            let defs = lines
                .iter()
                .enumerate()
                .filter_map(|(i, l)| Some((l.strip_prefix('%')?.split_once(" = ")?.0, i)))
                .collect();
            let pointers = arguments(head).into_iter().filter(|a| a.0 == "ptr");
            let mut f = Function {
                program: self,
                lines,
                labels,
                defs,
                params: pointers.map(|a| &a.1[1..]).collect(),
                terms: BTreeMap::new(),
                sizes: BTreeMap::new(),
                wipes: vec![],
                writes: vec![],
            };
            // A later line can change a cell that an earlier line reads, so
            // repeat until no more cells are unknown.
            let mut unknown = BTreeSet::new();
            loop {
                let before = unknown.len();
                f.scan(&mut unknown);
                if unknown.len() == before {
                    break;
                }
            }
            f.events();
            f
        }
    }
    impl<'a> Function<'a> {
        fn term(&self, word: &str) -> Option<Term<'a>> {
            match word.strip_prefix('%') {
                Some(name) => self.terms.get(name).copied(),
                None => word.parse().ok().map(|n| (None, Some(n))),
            }
        }
        fn constant(&self, word: &str) -> Option<i64> {
            self.term(word).filter(|t| t.0.is_none())?.1
        }
        /// The right side of the definition of `%name`.
        fn def(&self, name: &str) -> Option<&'a str> {
            let line = self.lines[*self.defs.get(name)?];
            Some(line.split_once(" = ")?.1)
        }
        /// Follow the addresses and lengths of slices through their stack slots.
        /// A cell in `unknown` has more than one value, and offset `None` stands
        /// for the complete object.
        fn scan(&mut self, unknown: &mut BTreeSet<Term<'a>>) {
            self.terms = self
                .params
                .iter()
                .map(|p| (*p, (Some(*p), Some(0))))
                .collect();
            let mut memory: BTreeMap<Term, Term> = BTreeMap::new();
            for i in 0..self.lines.len() {
                let line = self.lines[i];
                let words: Vec<&str> = line.split([' ', ',']).filter(|w| !w.is_empty()).collect();
                if let ["store", ty, value, "ptr", to, ..] = words[..] {
                    if let Some(to) = self.term(to) {
                        match self.term(value) {
                            _ if ty != "i64" => {
                                unknown.insert((to.0, None));
                            }
                            Some(value) if to.1.is_some() => {
                                if memory.insert(to, value).is_some_and(|old| old != value) {
                                    unknown.insert(to);
                                }
                            }
                            _ => {
                                unknown.insert(to);
                            }
                        }
                    }
                    continue;
                }
                // A slot is empty after a wipe, so no address comes from it.
                for object in self.written(line).into_iter().flatten() {
                    unknown.insert((Some(object), None));
                }
                let [result, "=", op, rest @ ..] = &words[..] else {
                    continue;
                };
                let Some(name) = result.strip_prefix('%') else {
                    continue;
                };
                let sum = |f: &Self, a: &str, b: &str, sign: i64| match (f.term(a)?, f.term(b)) {
                    // Only the left side of a sum can be an address.
                    ((base, a), Some((None, b))) => {
                        Some((base, a.zip(b).map(|(a, b)| a + sign * b)))
                    }
                    ((Some(base), _), None) => Some((Some(base), None)),
                    _ => None,
                };
                let value = match (*op, rest) {
                    ("alloca", ["i8", "i64", n, ..]) => {
                        let n = n.parse().unwrap();
                        self.sizes.insert(name, n);
                        Some((Some(name), Some(0)))
                    }
                    ("ptrtoint", ["ptr", a, ..]) | ("inttoptr", ["i64", a, ..]) => self.term(a),
                    ("add", [_, a, b, ..]) | ("getelementptr", ["i8", "ptr", a, "i64", b, ..]) => {
                        sum(self, a, b, 1)
                    }
                    ("sub", [_, a, b, ..]) => sum(self, a, b, -1),
                    ("mul", [_, a, b, ..]) => match (self.constant(a), self.constant(b)) {
                        (Some(a), Some(b)) => Some((None, Some(a * b))),
                        _ => None,
                    },
                    ("load", ["i64", "ptr", a, ..]) => self
                        .term(a)
                        .filter(|a| !unknown.contains(a) && !unknown.contains(&(a.0, None)))
                        .and_then(|a| memory.get(&a).copied()),
                    _ => None,
                };
                if let Some(value) = value {
                    self.terms.insert(name, value);
                }
            }
        }
        /// The objects that a line other than a `store` can write. A callee can
        /// write through each address that it gets.
        fn written(&self, line: &str) -> Vec<Option<&'a str>> {
            if line.contains("cmpxchg ") || line.contains("atomicrmw ") {
                return vec![None];
            }
            if !line.contains("call ") {
                return vec![];
            }
            if line.contains(" asm ") {
                let empty = line.contains(" asm sideeffect \"\", ");
                return if empty { vec![] } else { vec![None] };
            }
            let args = arguments(line);
            let base = |a: &str| self.term(a).and_then(|t| t.0);
            if line.contains("@llvm.memset.") {
                return if args[1].1 == "0" {
                    vec![]
                } else {
                    vec![base(args[0].1)]
                };
            }
            if line.contains("@llvm.memmove.") || line.contains("@llvm.memcpy.") {
                return vec![base(args[0].1)];
            }
            args.iter()
                .map(|(ty, a)| (*ty, base(a)))
                .filter(|(ty, base)| *ty == "ptr" || base.is_some())
                .map(|(_, base)| base)
                .collect()
        }
        /// Find the volatile writes that clear a complete slot, and all other
        /// writes.
        fn events(&mut self) {
            for i in 0..self.lines.len() {
                let line = self.lines[i];
                if let Some(store) = line.strip_prefix("store ") {
                    let (_, to) = store.split_once(", ptr ").unwrap();
                    let to = to.split(',').next().unwrap();
                    let object = self.term(to).and_then(|t| t.0);
                    self.writes.push((i, object));
                    continue;
                }
                let written = self.written(line);
                self.writes.extend(written.into_iter().map(|w| (i, w)));
                // The wipe of the compiler has `ptr align 1` here.
                if !line.starts_with("call void @llvm.memset.p0.i64(ptr %")
                    || !line.ends_with(", i1 true)")
                {
                    continue;
                }
                let args = arguments(line);
                assert_eq!(args[1].1, "0", "{line}");
                let (address, len, end) = if args[2].1 == "1" {
                    let found = self.byte_loop(i, args[0].1);
                    found.unwrap_or_else(|| panic!("{line}"))
                } else {
                    (args[0].1, args[2].1, i)
                };
                if let (Some((Some(slot), Some(0))), Some(len)) =
                    (self.term(address), self.constant(len))
                    && self.sizes.get(slot).copied() == u64::try_from(len).ok()
                {
                    self.wipes.push((slot, end));
                }
            }
        }
        /// The one-byte write at line `at` is in a loop over `0..len`. Return the
        /// address, `len` and the line of the branch that ends the loop.
        fn byte_loop(&self, at: usize, byte: &str) -> Option<(&'a str, &'a str, usize)> {
            let line = |i: usize| self.lines[i];
            let label = line(at - 3).strip_suffix(':')?;
            let index = line(at - 2).split_once(" = phi i64 [0, %")?.0;
            let address = line(at - 1).strip_prefix(&format!("{byte} = getelementptr i8, ptr "))?;
            let address = address.strip_suffix(&format!(", i64 {index}"))?;
            let next = line(at + 1).strip_suffix(&format!(" = add i64 {index}, 1"))?;
            let (end, len) = line(at + 2).split_once(&format!(" = icmp eq i64 {next}, "))?;
            let repeats = line(at - 2).matches('[').count() == 2
                && line(at - 2).ends_with(&format!(", [{next}, %{label}]"))
                && line(at + 3).starts_with(&format!("br i1 {end}, label %"))
                && line(at + 3).ends_with(&format!(", label %{label}"));
            repeats.then_some((address, len, at + 3))
        }
        /// Is there a path from `start` to a line in `to` that misses all of
        /// `avoid` and `cut`? The result of the last branch follows its value
        /// through the next `phi`, so a false part of `a && b` cannot enter the
        /// `if` body.
        fn reaches(&self, start: usize, avoid: &[usize], cut: &Edges, to: &[usize]) -> bool {
            type Known<'a> = Option<(&'a str, bool)>;
            let mut seen = BTreeSet::new();
            let mut todo: Vec<(usize, Known)> = vec![(start, None)];
            while let Some((i, known)) = todo.pop() {
                if !seen.insert((i, known)) {
                    continue;
                }
                if to.contains(&i) {
                    return true;
                }
                if avoid.contains(&i) {
                    continue;
                }
                let line = self.lines[i];
                assert!(!line.starts_with("switch "), "{line}");
                if line.starts_with("br ") {
                    let conditional = line.starts_with("br i1 ");
                    let flag = self.flag(i);
                    let decided = self.decided(i);
                    for (n, label) in self.targets(i).into_iter().enumerate() {
                        let taken = n == 0;
                        if cut.contains(&(i, n)) || decided == Some(!taken) {
                            continue;
                        }
                        let known = match flag {
                            Some(value) if known == Some((value, !taken)) => continue,
                            Some(value) => Some((value, taken)),
                            None if conditional => None,
                            None => known,
                        };
                        todo.push((self.labels[label], self.merge(i, label, known)));
                    }
                } else if !line.starts_with("ret ") && !line.starts_with("unreachable") {
                    todo.push((i + 1, known));
                }
            }
            false
        }
        /// The labels that the branch at a line can go to.
        fn targets(&self, at: usize) -> Vec<&'a str> {
            names(self.lines[at], '%')
                .filter(|n| self.labels.contains_key(n))
                .collect()
        }
        /// The definition of the condition of the branch at a line.
        fn condition(&self, at: usize) -> Option<&'a str> {
            let (condition, _) = self.lines[at].strip_prefix("br i1 %")?.split_once(',')?;
            self.def(condition)
        }
        /// The `i8` value that a branch compares with zero.
        fn flag(&self, at: usize) -> Option<&'a str> {
            let test = self.condition(at)?.strip_prefix("icmp ne i8 %")?;
            test.strip_suffix(", 0")
        }
        /// The result of the branch that skips a wipe of zero bytes, if the
        /// length is a constant.
        fn decided(&self, at: usize) -> Option<bool> {
            let test = self.condition(at)?.strip_prefix("icmp eq i64 ")?;
            Some(self.constant(test.strip_suffix(", 0")?)? == 0)
        }
        /// The name of a known value after the edge from line `at` to `label`.
        fn merge(
            &self,
            at: usize,
            label: &str,
            known: Option<(&'a str, bool)>,
        ) -> Option<(&'a str, bool)> {
            let (value, truth) = known?;
            let block = self.lines[..at]
                .iter()
                .rev()
                .find_map(|l| l.strip_suffix(':'))?;
            let edge = format!("[ %{value}, %{block} ]");
            let phis = self.lines[self.labels[label] + 1..].iter();
            phis.take_while(|l| l.contains(" = phi "))
                .find(|l| l.contains(&edge))
                .and_then(|l| Some((l.strip_prefix('%')?.split_once(' ')?.0, truth)))
                .or(known)
        }
        fn find(&self, test: impl Fn(&str) -> bool) -> Vec<usize> {
            let lines = 0..self.lines.len();
            lines.filter(|&i| test(self.lines[i])).collect()
        }
        fn calls(&self, callee: &str) -> Vec<usize> {
            let symbol = self.program.symbols[callee].as_str();
            let found = self.find(|l| l.contains("call ") && names(l, '@').any(|n| n == symbol));
            assert!(!found.is_empty(), "{callee}");
            found
        }
        /// The address in one pointer argument of the only call of `callee`.
        fn pointer(&self, callee: &str, index: usize) -> Term<'a> {
            let [call] = self.calls(callee)[..] else {
                panic!("calls of {callee}")
            };
            let mut args = arguments(self.lines[call]).into_iter();
            let word = args.by_ref().filter(|a| a.0 == "ptr").nth(index).unwrap().1;
            self.term(word)
                .unwrap_or_else(|| panic!("argument {index} of {callee}"))
        }
        /// The stack slot of a buffer. Two buffers of one size have two slots.
        fn slot(&self, buffer: &Buffer) -> &'a str {
            let &(local, callee, index, size) = buffer;
            let slot = self.pointer(callee, index).0.unwrap();
            assert_eq!(self.sizes.get(slot), Some(&size), "{local}");
            slot
        }
        /// The number of `secure_zero` calls that clear a complete slot of `size`
        /// bytes. Each one has a short and a long form in the IR.
        pub fn wipes_of(&self, size: u64) -> usize {
            let found = self.wipes.iter().filter(|w| self.sizes[w.0] == size);
            found.count() / 2
        }
        /// Every path from every write to `slot` reachable from `start` (or
        /// function entry `0` when `None`) to any return has a volatile write
        /// that clears the complete slot.
        fn wiped(&self, slot: &str, start: Option<usize>) -> bool {
            let none = Edges::new();
            let returns = self.find(|l| l.starts_with("ret "));
            let same = self.wipes.iter().filter(|w| w.0 == slot);
            let wipes: Vec<_> = same.map(|w| w.1).collect();
            let origin = start.unwrap_or(0);
            let writes: Vec<usize> = self
                .writes
                .iter()
                .filter(|w| w.1.is_none_or(|object| object == slot))
                .map(|w| w.0)
                .filter(|&at| self.reaches(origin, &[], &none, &[at]))
                .collect();
            if let Some(at) = start {
                assert!(self.reaches(at, &[], &none, &returns));
                if self.reaches(at, &wipes, &none, &returns) {
                    return false;
                }
            } else {
                assert!(!writes.is_empty(), "no writes to {slot}");
            }
            !writes
                .into_iter()
                .any(|at| self.reaches(at + 1, &wipes, &none, &returns))
        }
        /// `call` runs only if `ct_eq_enclave` accepted the tag: its operands are
        /// the output of `tag` and the tag of the caller (pointer argument 4), and
        /// a branch on its result leads to `call`.
        pub fn tag_checked(&self, tag: &str, call: &'static str) -> Result<(), MutantFail> {
            let check = "ct_eq_enclave";
            let checks = self.calls(check);
            let computed = self.pointer(tag, 4);
            assert_eq!(self.sizes[computed.0.unwrap()], 16);
            let whole = |at: usize| self.constant(arguments(self.lines[at])[1].1) == Some(16);
            let operands = self.pointer(check, 0) == computed
                && self.pointer(check, 1) == (Some(self.params[4]), Some(0))
                && checks.iter().all(|&at| whole(at))
                && !self.reaches(0, &self.calls(tag), &Edges::new(), &checks);
            self.guard(
                &|value| operands && self.defs.get(value).is_some_and(|at| checks.contains(at)),
                call,
            )
        }
        /// Is this `field == value`, where the field is at an offset in the first
        /// argument of the function?
        fn compares(&self, name: &str, field: i64, value: i64) -> bool {
            let compare = || {
                let bit = self.def(name)?.strip_prefix("zext i1 %")?;
                let test = self.def(bit.strip_suffix(" to i8")?)?;
                let (a, b) = test.strip_prefix("icmp eq i8 ")?.split_once(", ")?;
                let loaded = |word: &str| {
                    let mut from = self.def(word.strip_prefix('%')?)?;
                    if let Some(input) = from.strip_prefix(IDENTITY) {
                        from = self.def(input.strip_suffix(')')?)?;
                    }
                    let address = from.strip_prefix("load i8, ptr ")?.split(',').next()?;
                    self.term(address)
                };
                let field = Some((Some(self.params[0]), Some(field)));
                Some(
                    loaded(a) == field && self.constant(b) == Some(value)
                        || loaded(b) == field && self.constant(a) == Some(value),
                )
            };
            compare().unwrap_or(false)
        }
        pub fn has_comparison(&self, field: i64, value: i64) -> bool {
            self.defs
                .keys()
                .any(|name| self.compares(name, field, value))
        }
        /// `call` runs only if the byte at `field` of the first argument is
        /// `value`.
        pub fn field_checked(
            &self,
            field: i64,
            value: i64,
            call: &'static str,
        ) -> Result<(), MutantFail> {
            self.guard(&|name| self.compares(name, field, value), call)
        }
        /// Every path to `call` takes the true edge of a branch whose condition
        /// is true only if a value in `holds` is true.
        fn guard(
            &self,
            holds: &dyn Fn(&str) -> bool,
            call: &'static str,
        ) -> Result<(), MutantFail> {
            let calls = self.calls(call);
            assert!(self.reaches(0, &[], &Edges::new(), &calls));
            let mut edges = Edges::new();
            loop {
                let before = edges.len();
                for i in 0..self.lines.len() {
                    if let Some(value) = self.flag(i)
                        && !edges.contains(&(i, 0))
                        && self.implies(value, holds, &edges, &mut BTreeSet::new())
                    {
                        edges.insert((i, 0));
                    }
                }
                if edges.len() == before {
                    break;
                }
            }
            if self.reaches(0, &[], &edges, &calls) {
                return Err(MutantFail::Unchecked { call });
            }
            Ok(())
        }
        /// Can `value` be true only if a value in `holds` was true? Each edge in
        /// `edges` already has this property.
        fn implies(
            &self,
            value: &'a str,
            holds: &dyn Fn(&str) -> bool,
            edges: &Edges,
            seen: &mut BTreeSet<&'a str>,
        ) -> bool {
            if holds(value) {
                return true;
            }
            let (true, Some(def)) = (seen.insert(value), self.def(value)) else {
                return false;
            };
            if let Some(input) = def.strip_prefix(IDENTITY) {
                return self.implies(input.strip_suffix(')').unwrap(), holds, edges, seen);
            }
            if let Some(list) = def.strip_prefix("phi i8 ") {
                let own = self.lines[..self.defs[value]].iter().rev();
                let own = own.clone().find_map(|l| l.strip_suffix(':')).unwrap();
                let mut arms = 0usize;
                let mut rest = list;
                while let Some(open) = rest.find('[') {
                    let after_open = &rest[open + 1..];
                    let Some(close) = after_open.find(']') else {
                        return false;
                    };
                    let arm = after_open[..close].trim();
                    rest = &after_open[close + 1..];
                    let Some((val_raw, blk_raw)) = arm.split_once(',') else {
                        return false;
                    };
                    let val = val_raw.trim();
                    let Some(blk_name) = blk_raw.trim().strip_prefix('%') else {
                        return false;
                    };
                    let Some(&block) = self.labels.get(blk_name) else {
                        return false;
                    };
                    arms += 1;
                    if !self.reaches(0, &[], edges, &[block]) {
                        continue;
                    }
                    if self.constant(val) == Some(0) {
                        continue;
                    }
                    let Some(input) = val.strip_prefix('%') else {
                        // Any non-zero literal (`1`, `true`, `undef`, `poison`) fails closed.
                        return false;
                    };
                    let tail = self.lines[block..].iter();
                    let branch = block + tail.take_while(|l| !l.starts_with("br ")).count();
                    // `a && b` takes the value of `a` on its false edge.
                    let is_false =
                        self.flag(branch) == Some(input) && self.targets(branch)[0] != own;
                    if !is_false && !self.implies(input, holds, edges, seen) {
                        return false;
                    }
                }
                return arms > 0 && !rest.contains('[');
            }
            // A local `bool`: each value that the function stores must qualify.
            let Some(address) = def.strip_prefix("load i8, ptr ") else {
                return false;
            };
            let address = address.split(',').next().unwrap();
            let Some(cell @ (Some(slot), Some(_))) = self.term(address) else {
                return false;
            };
            if !self.sizes.contains_key(slot) {
                return false;
            }
            let writes = self.writes.iter();
            let mut writes = writes.filter(|w| w.1.is_none_or(|object| object == slot));
            writes.clone().count() > 0
                && writes.all(|&(at, _)| {
                    let store = self.lines[at].strip_prefix("store i8 ");
                    let Some((stored, to)) = store.and_then(|s| s.split_once(", ptr ")) else {
                        return false;
                    };
                    self.term(to.split(',').next().unwrap()) == Some(cell)
                        && (self.constant(stored) == Some(0)
                            || self.implies(&stored[1..], holds, edges, seen))
                })
        }
    }
    /// The name of a local buffer, the call and the pointer argument that show
    /// its stack slot, and its size.
    pub type Buffer = (&'static str, &'static str, usize, u64);
    /// A function, the call that starts the secret part of it (or its entry),
    /// and the buffers that hold secrets after that point.
    pub type Contract = (&'static str, Option<&'static str>, &'static [Buffer]);
    pub fn local_wipes(program: &Program, contracts: &[Contract]) -> Result<(), MutantFail> {
        for &(function, after, buffers) in contracts {
            let f = program.function(function);
            let start = after.map(|callee| {
                let [call] = f.calls(callee)[..] else {
                    panic!("calls of {callee}")
                };
                call + 1
            });
            let slots: BTreeSet<_> = buffers.iter().map(|b| f.slot(b)).collect();
            assert_eq!(slots.len(), buffers.len(), "{function} shares a slot");
            for buffer in buffers {
                let &(local, _, _, size) = buffer;
                if !f.wiped(f.slot(buffer), start) {
                    return Err(MutantFail::LocalWipe {
                        function,
                        local,
                        size,
                    });
                }
            }
        }
        Ok(())
    }
    /// A name, the changed library text and the failure that it must cause.
    pub type Mutant = (String, String, MutantFail);
    /// The release IR of the host and of the freestanding target must pass
    /// `check`, and each changed `module` must fail in both.
    pub fn kill(
        prefix: &str,
        user: &str,
        module: &str,
        mutants: &[Mutant],
        runs: &Runs,
        check: impl Fn(&Program) -> Result<(), MutantFail> + Sync,
    ) {
        let workers = 6;
        std::thread::scope(|scope| {
            for worker in 0..workers {
                let check = &check;
                scope.spawn(move || {
                    for (what, text, expected) in mutants.iter().skip(worker).step_by(workers) {
                        for target in [None, Some(super::X86)] {
                            let lane = target.unwrap_or("the host");
                            super::killed(
                                &format!("{prefix} {what}, LLVM IR for {lane}"),
                                &vec![],
                                &vec![(module, text.as_str())],
                                |replaced| check(&emit(user, replaced, target)),
                                expected,
                            );
                            runs.record(what, lane, "LLVM IR");
                        }
                    }
                });
            }
        });
    }
}

/// Lane 1: the `@enclave` AEAD (M148).
mod aead {
    use super::tee_abi_ref::*;
    use super::{
        Bytes, CHACHA, Case, DRIVER, Defect, Extra, FILL, GCM, GUARD_READ, Kind, MODES, MutantFail,
        Oracle, Runs, SECRET_FILL, STD_AEAD, Seed, build_library_mutants, check, drive, kill, llvm,
        swap_in, wasi,
    };
    use std::fmt::Write;

    const NAMES: [&str; 2] = ["aes256_gcm", "chacha20_poly1305"];
    const STREAMS: [&str; 2] = ["gcrypt", "ccrypt"];
    /// The longest text with room for one more byte on both sides.
    const TEXT: usize = 1_100;
    const ROOM: usize = TEXT + 24;
    /// Bit 0 selects ChaCha20-Poly1305 and bit 1 selects `open`.
    const OPEN: u32 = 2;
    const BOUNDS: u32 = 4;
    const PROGRAM: &str = r#"module m
import std.crypto.aead {aes256_gcm_open_enclave,aes256_gcm_seal_enclave,chacha20_poly1305_open_enclave,chacha20_poly1305_seal_enclave,aead_gcm_bounds_ok,aead_chacha_bounds_ok,aead_block_len_ok}
fn word(let raw:Slice[u8],copy i:usize)->u64{
 from_le_bytes_u64([raw[i],raw[i+1],raw[i+2],raw[i+3],raw[i+4],raw[i+5],raw[i+6],raw[i+7]])
}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let aad:Slice[u8],inout out:MutSlice[u8])->u32{
 if op==4u32 {
  var bits=0u32;
  if aead_gcm_bounds_ok(word(raw,0usize),word(raw,8usize)){bits=bits|1u32;}
  if aead_chacha_bounds_ok(word(raw,0usize),word(raw,8usize)){bits=bits|2u32;}
  if aead_block_len_ok(word(raw,16usize) as usize){bits=bits|4u32;}
  return bits;
 }
 let kl=raw[0] as usize;
 let nl=raw[1] as usize;
 let tl=raw[2] as usize;
 let cl=(raw[4] as usize)+(raw[5] as usize)*256;
 let pl=(raw[6] as usize)+(raw[7] as usize)*256;
 var key:[u8;64]@enclave=[0u8;64];
 var text:[u8;1100]@enclave=[165u8;1100];
 for i in 0..kl{key[i]=raw[i+8usize];}
 let head=kl+8usize;
 let at=head+nl;
 let nonce=raw[head..at];
 var ok=false;
 if op>=2u32 {
  let tag=raw[at..at+tl];
  let ct=raw[at+tl..at+tl+cl];
  if op==2u32 {
   ok=aes256_gcm_open_enclave(key[..kl],nonce,aad,ct,tag,inout text[..pl],d);
  } else {
   ok=chacha20_poly1305_open_enclave(key[..kl],nonce,aad,ct,tag,inout text[..pl],d);
  }
  for i in 0..1100{out[i]=declassify(text[i],d);}
 } else {
  for i in 0..pl{text[i]=raw[at+i];}
  var tag=[99u8;24];
  if op==0u32 {
   ok=aes256_gcm_seal_enclave(key[..kl],nonce,aad,text[..pl],inout out[..cl],inout tag[..tl],d);
  } else {
   ok=chacha20_poly1305_seal_enclave(key[..kl],nonce,aad,text[..pl],inout out[..cl],inout tag[..tl],d);
  }
  for i in 0..24{out[i+1100usize]=tag[i];}
 }
 secure_zero(inout key[..]);
 secure_zero(inout text[..]);
 if ok{1u32}else{0u32}
}"#;

    /// One genuine message. Longer fields have a valid first part.
    #[derive(Clone)]
    struct Message {
        alg: u32,
        key: Bytes,
        nonce: Bytes,
        aad: Bytes,
        plain: Bytes,
        cipher: Bytes,
        tag: Bytes,
    }
    impl Message {
        fn new(oracle: &mut Oracle, seed: &mut Seed, alg: u32, len: usize, aad: usize) -> Self {
            let (key, nonce) = (seed.bytes::<32>(), seed.bytes::<12>());
            let aad: Bytes = (0..aad).map(|_| seed.byte()).collect();
            let plain: Bytes = (0..len).map(|_| seed.byte()).collect();
            let mut cipher = oracle.ask(alg, &key, &nonce, &aad, &plain);
            let tag = cipher.split_off(len);
            Self {
                alg,
                key: key.into(),
                nonce: nonce.into(),
                aad,
                plain,
                cipher,
                tag,
            }
        }
        fn raw(&self, tag: usize, cipher: usize, plain: usize, parts: [&[u8]; 2]) -> Bytes {
            let byte = |n: usize| u8::try_from(n).unwrap();
            let half = |n: usize| u16::try_from(n).unwrap().to_le_bytes();
            let mut raw = vec![byte(self.key.len()), byte(self.nonce.len()), byte(tag), 0];
            raw.extend(half(cipher));
            raw.extend(half(plain));
            for part in [&self.key, &self.nonce, parts[0], parts[1]] {
                raw.extend(part);
            }
            raw
        }
        /// `open` with a plaintext buffer of `len` bytes. A refused call clears
        /// that whole buffer and nothing after it.
        fn open(&self, name: &str, len: usize, ok: bool) -> Case {
            let mut output = if ok { self.plain.clone() } else { vec![0; len] };
            output.resize(TEXT, SECRET_FILL);
            output.resize(ROOM, FILL);
            Case {
                name: format!("{} open {name}", NAMES[self.alg as usize]),
                op: self.alg | OPEN,
                raw: self.raw(
                    self.tag.len(),
                    self.cipher.len(),
                    len,
                    [&self.tag, &self.cipher],
                ),
                extra: Extra::Bytes(self.aad.clone()),
                verdict: ok.into(),
                output,
            }
        }
        /// `seal` into `cipher` and `tag` bytes. A refused call clears both.
        fn seal(&self, name: &str, cipher: usize, tag: usize, ok: bool) -> Case {
            let mut output = if ok {
                self.cipher.clone()
            } else {
                vec![0; cipher]
            };
            output.resize(TEXT, FILL);
            output.extend(if ok { self.tag.clone() } else { vec![0; tag] });
            output.resize(ROOM, FILL);
            Case {
                name: format!("{} seal {name}", NAMES[self.alg as usize]),
                op: self.alg,
                raw: self.raw(tag, cipher, self.plain.len(), [&self.plain, &[]]),
                extra: Extra::Bytes(self.aad.clone()),
                verdict: ok.into(),
                output,
            }
        }
        fn valid(&self) -> [Case; 2] {
            [
                self.open("valid", self.plain.len(), true),
                self.seal("valid", self.cipher.len(), 16, true),
            ]
        }
        /// Change the length of one of the fields that must have a fixed length.
        fn resized(&self, field: usize, len: usize) -> Self {
            let mut m = self.clone();
            let [key, nonce, tag] = [&mut m.key, &mut m.nonce, &mut m.tag];
            match field {
                0 => key,
                1 => nonce,
                _ => tag,
            }
            .resize(len, 1);
            m
        }
    }
    fn forged(mut case: Case, len: u64) -> Case {
        write!(case.name, " with {len} bytes of AAD").unwrap();
        case.extra = Extra::Forged(len);
        case
    }
    /// Each refused length and each one-bit change, with its own name.
    fn named(m: &Message) -> Vec<Case> {
        let n = m.plain.len();
        let mut cases = vec![];
        for (field, name, size) in [(0, "key", 32), (1, "nonce", 12), (2, "tag", 16)] {
            for len in [0, size - 1, size + 1] {
                let bad = m.resized(field, len);
                let name = format!("{name} of {len}");
                cases.push(bad.open(&name, n, false));
                cases.push(bad.seal(&name, n, bad.tag.len(), false));
            }
        }
        for len in [n - 1, n + 1] {
            let name = format!("text of {len} for {n}");
            cases.push(m.open(&name, len, false));
            cases.push(m.seal(&name, len, 16, false));
        }
        let flip = |name: &str, change: &dyn Fn(&mut Message)| {
            let mut bad = m.clone();
            change(&mut bad);
            bad.open(name, n, false)
        };
        cases.extend([
            flip("key flip", &|m| m.key[31] ^= 128),
            flip("nonce flip", &|m| m.nonce[11] ^= 1),
            flip("AAD flip", &|m| m.aad[0] ^= 1),
            flip("ciphertext flip", &|m| m.cipher[n - 1] ^= 1),
            flip("first tag bit", &|m| m.tag[0] ^= 1),
            flip("last tag bit", &|m| m.tag[15] ^= 128),
        ]);
        for case in [m.open("refused", n, false), m.seal("refused", n, 16, false)] {
            cases.push(forged(case, AEAD_MAX_AAD_BYTES + 1));
        }
        cases
    }
    /// The exact limits of the pure length predicates.
    fn bounds() -> Vec<Case> {
        let block = u64::MAX - AEAD_BLOCK_LEN_GUARD_MARGIN as u64;
        let (gcm, chacha) = (AES_GCM_MAX_PT_BYTES, CHACHA20_POLY1305_MAX_PT_BYTES);
        let mut cases = vec![];
        for (name, words) in [
            ("GCM limit", [gcm, AEAD_MAX_AAD_BYTES, 0]),
            ("GCM limit + 1", [gcm + 1, 0, 0]),
            ("ChaCha limit", [chacha, AEAD_MAX_AAD_BYTES, 0]),
            ("ChaCha limit + 1", [chacha + 1, 0, 0]),
            ("AAD limit + 1", [0, AEAD_MAX_AAD_BYTES + 1, 0]),
            ("largest text", [u64::MAX, 0, 0]),
            ("largest AAD", [0, u64::MAX, 0]),
            ("block limit", [0, 0, block]),
            ("block limit + 1", [0, 0, block + 1]),
            ("largest block length", [0, 0, u64::MAX]),
        ] {
            let [text, aad, len] = words;
            let aad = aad <= AEAD_MAX_AAD_BYTES;
            let bits = [text <= gcm && aad, text <= chacha && aad, len <= block];
            cases.push(Case {
                name: name.into(),
                op: BOUNDS,
                raw: words.iter().flat_map(|w| w.to_le_bytes()).collect(),
                extra: Extra::Bytes(vec![]),
                verdict: bits.iter().rev().fold(0, |v, &b| v << 1 | u32::from(b)),
                output: vec![FILL; ROOM],
            });
        }
        cases
    }
    /// A random message with at most one random fault.
    fn seeded(oracle: &mut Oracle, seed: &mut Seed, trial: usize) -> Case {
        let alg = u32::from(seed.byte() & 1);
        // Half of the lengths are next to a block boundary.
        let near = 16 * seed.index(66) + seed.index(3);
        let any = seed.index(TEXT - 1);
        let len = seed.pick(&[near, any]).max(1);
        let aad = seed.pick(&[0, 1, 15, 16, 17, 48, 63, 64, 65, 200]);
        let mut m = Message::new(oracle, seed, alg, len, aad);
        let open = seed.byte() & 1 == 0;
        let fault = seed.index(if open { 10 } else { 5 });
        let name = format!("trial {trial}, {len} bytes, {aad} of AAD, fault {fault}");
        let mut size = len;
        match fault {
            0 | 1 => {
                let [good_open, good_seal] = m.valid();
                let mut case = if open { good_open } else { good_seal };
                case.name += &name;
                return case;
            }
            2 => {
                let field = seed.index(3);
                let right = [32, 12, 16][field];
                let wrong = seed.index(24);
                m = m.resized(field, if wrong == right { right + 1 } else { wrong });
            }
            3 | 4 => {
                let any = seed.index(TEXT);
                size = seed.pick(&[len - 1, len + 1, any]);
                if size == len {
                    size += 1;
                }
            }
            _ => {
                let parts = [
                    &mut m.key,
                    &mut m.nonce,
                    &mut m.cipher,
                    &mut m.tag,
                    &mut m.aad,
                ];
                let part = parts.into_iter().nth(fault - 5).unwrap();
                if part.is_empty() {
                    part.push(0);
                } else {
                    let i = seed.index(part.len());
                    part[i] ^= 1 << seed.below(8);
                }
            }
        }
        if open {
            m.open(&name, size, false)
        } else {
            m.seal(&name, size, m.tag.len(), false)
        }
    }

    #[test]
    fn seeded_openssl_differential() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let mut cases = bounds();
        let mut starts = vec![];
        for alg in [GCM, CHACHA] {
            for len in [0, 1, 15, 16, 17, 63, 64, 65, 1_024] {
                let aad = seed.index(80);
                cases.extend(Message::new(&mut oracle, &mut seed, alg, len, aad).valid());
            }
            let m = Message::new(&mut oracle, &mut seed, alg, 65, 19);
            cases.extend(named(&m));
            starts.extend(m.valid().map(|c| forged(c, AEAD_MAX_AAD_BYTES)));
        }
        let fixed = cases.len();
        cases.extend((0..400).map(|i| seeded(&mut oracle, &mut seed, i)));
        let accepted = cases[fixed..].iter().filter(|c| c.verdict == 1).count();
        eprintln!("{accepted} of 400 seeded calls accepted");
        assert!((60..=200).contains(&accepted), "{accepted}");
        let dir = wasi::temp();
        build_library_mutants(&dir.0, PROGRAM, DRIVER, &[]);
        let cases: Vec<_> = cases.iter().collect();
        for mode in MODES {
            let probe = format!("control{mode}");
            assert_eq!(check(&dir.0, &probe, mode, &cases), Ok(()));
            // The largest valid AAD length passes the checks, so the call starts
            // to read the AAD.
            for case in &starts {
                let got = drive(&dir.0.join(&probe), ROOM, &[case]);
                assert_eq!(got.err(), Some(GUARD_READ), "{} {mode}", case.name);
            }
        }
    }

    #[test]
    fn m151_01_enclave_aead_source_mutants() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let bounds = bounds();
        let messages = [GCM, CHACHA].map(|alg| Message::new(&mut oracle, &mut seed, alg, 65, 19));
        let valid: Vec<Case> = messages.iter().flat_map(Message::valid).collect();
        let cases: Vec<Case> = messages.iter().flat_map(named).chain(bounds).collect();
        let case = |name: &str| {
            let found = cases.iter().find(|c| c.name == name);
            found.unwrap_or_else(|| panic!("{name}"))
        };
        let mut defects = vec![];
        for (alg, stream) in NAMES.into_iter().zip(STREAMS) {
            let short = if alg == NAMES[0] { "gcm" } else { "chacha" };
            let args = if alg == NAMES[0] {
                "keys, 14usize"
            } else {
                "key"
            };
            let release =
                format!("{stream}_to_enclave({args}, nonce, ciphertext, inout plaintext);");
            let limits =
                format!("!aead_{short}_bounds_ok(ciphertext.len as u64, aad.len as u64) || ");
            let forged = format!("refused with {} bytes of AAD", AEAD_MAX_AAD_BYTES + 1);
            let text = "!declassify(plaintext.len == ciphertext.len, d) || ";
            let key = "!declassify(key.len == 32usize, d) || ";
            let nonce = "nonce.len != 12usize || ";
            let gate = format!(
                "    if ok {{\n        {release}\n    }} else {{\n        secure_zero(inout plaintext);\n    }}"
            );
            let wiped = "    } else {\n        secure_zero(inout plaintext);\n    }";
            let early = "        secure_zero(inout plaintext);\n        return false;";
            for (op, what, from, to, target, kind) in [
                (
                    "open",
                    "plaintext released before the tag check",
                    &gate[..],
                    &format!("    {release}")[..],
                    "first tag bit",
                    Kind::Output,
                ),
                (
                    "open",
                    "last tag byte not checked",
                    "ct_eq_enclave(expected[..], tag, d)",
                    "ct_eq_enclave(expected[..15], tag[..15], d)",
                    "last tag bit",
                    Kind::Verdict,
                ),
                (
                    "open",
                    "no wipe after a bad tag",
                    wiped,
                    "    }",
                    "ciphertext flip",
                    Kind::Output,
                ),
                (
                    "open",
                    "no wipe after a bad length",
                    early,
                    "        return false;",
                    "key of 33",
                    Kind::Output,
                ),
                (
                    "open",
                    "no bounds predicate",
                    &limits,
                    "",
                    &forged,
                    Kind::Overread,
                ),
                (
                    "open",
                    "key length not checked",
                    key,
                    "",
                    "key of 33",
                    Kind::Verdict,
                ),
                (
                    "open",
                    "nonce length not checked",
                    nonce,
                    "",
                    "nonce of 13",
                    Kind::Verdict,
                ),
                (
                    "open",
                    "text length not checked",
                    text,
                    "",
                    "text of 66 for 65",
                    Kind::Verdict,
                ),
                (
                    "seal",
                    "no bounds predicate",
                    &limits,
                    "",
                    &forged,
                    Kind::Overread,
                ),
                (
                    "seal",
                    "ciphertext not wiped",
                    "        secure_zero(inout ciphertext);\n",
                    "",
                    "nonce of 13",
                    Kind::Output,
                ),
                (
                    "seal",
                    "tag not wiped",
                    "        secure_zero(inout tag);\n",
                    "",
                    "nonce of 13",
                    Kind::Output,
                ),
                (
                    "seal",
                    "key length not checked",
                    key,
                    "",
                    "key of 33",
                    Kind::Verdict,
                ),
                (
                    "seal",
                    "nonce length not checked",
                    nonce,
                    "",
                    "nonce of 13",
                    Kind::Verdict,
                ),
                (
                    "seal",
                    "tag length not checked",
                    "tag.len != 16usize || ",
                    "",
                    "tag of 17",
                    Kind::Verdict,
                ),
                (
                    "seal",
                    "text length not checked",
                    text,
                    "",
                    "text of 64 for 65",
                    Kind::Verdict,
                ),
            ] {
                defects.push(Defect {
                    what: format!("{alg} {op}: {what}"),
                    text: swap_in(STD_AEAD, &format!("pub fn {alg}_{op}_enclave("), from, to),
                    cases: vec![case(&format!("{alg} {op} {target}"))],
                    kind,
                });
            }
        }
        let gcm = "ct_len <= 68719476704u64 && aad_len";
        let chacha = "ct_len <= 274877906880u64 && aad_len";
        for (what, function, from, to, target) in [
            (
                "GCM text limit off by one",
                "aead_gcm",
                gcm,
                "ct_len <= 68719476705u64 && aad_len",
                "GCM limit + 1",
            ),
            (
                "GCM text limit too small",
                "aead_gcm",
                gcm,
                "ct_len < 68719476704u64 && aad_len",
                "GCM limit",
            ),
            (
                "ChaCha text limit off by one",
                "aead_chacha",
                chacha,
                "ct_len <= 274877906881u64 && aad_len",
                "ChaCha limit + 1",
            ),
            (
                "no GCM AAD limit",
                "aead_gcm",
                " && aad_len <= 2305843009213693951u64",
                "",
                "AAD limit + 1",
            ),
            (
                "no ChaCha AAD limit",
                "aead_chacha",
                " && aad_len <= 2305843009213693951u64",
                "",
                "AAD limit + 1",
            ),
            (
                "block margin off by one",
                "aead_block",
                "(!0usize) - 63usize",
                "(!0usize) - 62usize",
                "block limit + 1",
            ),
        ] {
            defects.push(Defect {
                what: what.into(),
                text: swap_in(STD_AEAD, &format!("pub fn {function}_"), from, to),
                cases: vec![case(target)],
                kind: Kind::Verdict,
            });
        }
        let valid: Vec<_> = valid.iter().collect();
        // Limit the number of concurrent builds.
        let runs = Runs::new("M151-01");
        for (i, group) in defects.chunks(12).enumerate() {
            let prefix = format!("M151-01.{}", i + 1);
            kill(&prefix, "std.crypto.aead", PROGRAM, &valid, group, &runs);
        }
        runs.finish();
    }

    /// The secret buffers of each function after the call that fills the first.
    const WIPES: [llvm::Contract; 8] = [
        ("aes256_gcm_open_enclave", Some("schedule"), GCM_TAG),
        ("aes256_gcm_seal_enclave", Some("schedule"), GCM_TAG),
        ("chacha20_poly1305_open_enclave", Some("ctag"), CHACHA_TAG),
        ("chacha20_poly1305_seal_enclave", Some("ctag"), CHACHA_TAG),
        ("gcrypt_to_enclave", Some("aes"), AES_BLOCK),
        ("gcrypt_from_enclave", Some("aes"), AES_BLOCK),
        ("ccrypt_to_enclave", Some("chacha"), CHACHA_BLOCK),
        ("ccrypt_from_enclave", Some("chacha"), CHACHA_BLOCK),
    ];
    const GCM_TAG: &[llvm::Buffer] = &[("keys", "schedule", 1, 240), ("expected", "gtag", 4, 16)];
    const CHACHA_TAG: &[llvm::Buffer] = &[("expected", "ctag", 4, 16)];
    const AES_BLOCK: &[llvm::Buffer] = &[("b", "aes", 1, 16)];
    const CHACHA_BLOCK: &[llvm::Buffer] = &[("block", "chacha", 2, 64)];
    /// The function that makes the tag and the one that releases the plaintext.
    const RELEASE: [[&str; 2]; 2] = [["gtag", "gcrypt_to_enclave"], ["ctag", "ccrypt_to_enclave"]];
    fn contract(p: &llvm::Program) -> Result<(), MutantFail> {
        llvm::local_wipes(p, &WIPES)?;
        for (alg, [tag, stream]) in NAMES.into_iter().zip(RELEASE) {
            let open = p.function(&format!("{alg}_open_enclave"));
            open.tag_checked(tag, stream)?;
        }
        Ok(())
    }
    #[test]
    fn m151_02_tag_before_decrypt_and_local_wipes() {
        let _seed = Seed::new();
        let mut mutants = vec![];
        for (function, _, buffers) in WIPES {
            for &(local, _, _, size) in buffers {
                let indent = if function.contains("crypt_") {
                    "        "
                } else {
                    "    "
                };
                let wipe = format!("{indent}secure_zero(inout {local}[..]);\n");
                let text = swap_in(STD_AEAD, &format!("fn {function}("), &wipe, "");
                let what = format!("{function} keeps `{local}`");
                let expected = MutantFail::LocalWipe {
                    function,
                    local,
                    size,
                };
                mutants.push((what, text, expected));
            }
        }
        // A wipe after the early release hides this defect from the outputs.
        for (alg, call, args) in [
            (NAMES[0], "gcrypt_to_enclave", "keys, 14usize"),
            (NAMES[1], "ccrypt_to_enclave", "key"),
        ] {
            let release = format!("{call}({args}, nonce, ciphertext, inout plaintext);");
            let function = format!("pub fn {alg}_open_enclave(");
            let verdict = "    let ok = ct_eq_enclave(";
            let text = swap_in(STD_AEAD, &function, &format!("        {release}\n"), "");
            let early = format!("    {release}\n{verdict}");
            let text = swap_in(&text, &function, verdict, &early);
            let what = format!("{alg} decrypts before the tag check");
            mutants.push((what, text, MutantFail::Unchecked { call }));
        }
        let runs = Runs::new("M151-02");
        llvm::kill(
            "M151-02",
            PROGRAM,
            "std.crypto.aead",
            &mutants,
            &runs,
            contract,
        );
        runs.finish();
    }
    /// The tag comparison still runs before the release in each of these, but its
    /// result does not decide the release.
    #[test]
    fn tag_result_must_gate_release() {
        const CONTROLS: &[&str] = &[
            "aes256_gcm ignores the result",
            "aes256_gcm inverts the result",
            "aes256_gcm releases on either edge",
            "aes256_gcm compares the tag with itself",
            "chacha20_poly1305 ignores the result",
            "chacha20_poly1305 inverts the result",
            "chacha20_poly1305 releases on either edge",
            "chacha20_poly1305 compares the tag with itself",
        ];
        let _seed = Seed::new();
        let mut mutants = vec![];
        for (alg, [_, call]) in NAMES.into_iter().zip(RELEASE) {
            let function = format!("pub fn {alg}_open_enclave(");
            let gate = format!("    if ok {{\n        {call}(");
            for (what, from, to) in [
                (
                    "ignores the result",
                    &gate[..],
                    gate.replace("if ok", "if nonce.len == 12usize"),
                ),
                ("inverts the result", &gate, gate.replace("if ok", "if !ok")),
                (
                    "releases on either edge",
                    &gate,
                    gate.replace("if ok", "if ok || nonce.len == 12usize"),
                ),
                (
                    "compares the tag with itself",
                    "ct_eq_enclave(expected[..], tag, d)",
                    "ct_eq_enclave(expected[..], expected[..], d)".into(),
                ),
            ] {
                let text = swap_in(STD_AEAD, &function, from, &to);
                mutants.push((
                    format!("{alg} {what}"),
                    text,
                    MutantFail::Unchecked { call },
                ));
            }
        }
        let runs = Runs::with("tag controls", super::IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill(
            "control",
            PROGRAM,
            "std.crypto.aead",
            &mutants,
            &runs,
            contract,
        );
        runs.finish();
    }

    const MISMATCH: Option<&str> = Some("E0401_SPACE_MISMATCH");
    const LEAK: Option<&str> = Some("E0412_SPACE_LEAK");
    const DMA: Option<&str> = Some("E0414_DMA_DIRECT_ACCESS");
    const CAP: Option<&str> = Some("E0502_MISSING_CAP");
    /// `@host` and `@dma_shared` memory cannot take the place of enclave memory,
    /// and an enclave slice cannot become a public input or output.
    #[test]
    fn space_and_capability_rejections() {
        let _seed = Seed::new();
        let d = wasi::temp();
        d.grant("\"Declassify\"");
        let check = |name: &str, params: &str, args: &str, error: Option<&str>| {
            d.source(&format!(
                "import std.crypto.aead {{{name}}} fn f(let k:Slice[u8]@enclave,let n:Slice[u8],{params})->bool{{{name}(k,n,n,{args})}}"
            ));
            d.run(&["check", "m.sx", "--no-cache"], "", error);
        };
        for alg in NAMES {
            let name = format!("{alg}_open_enclave");
            let args = "c,t,inout p,d";
            for (c, t, p, error) in [
                ("host", "host", "enclave", None),
                ("host", "host", "host", MISMATCH),
                ("host", "host", "dma_shared", DMA),
                ("enclave", "host", "enclave", LEAK),
                ("host", "enclave", "enclave", LEAK),
            ] {
                let params =
                    format!("let c:Slice[u8]@{c},let t:Slice[u8]@{t},inout p:MutSlice[u8]@{p}");
                check(
                    &name,
                    &format!("{params},let d:cap Declassify"),
                    args,
                    error,
                );
                if error.is_none() {
                    check(&name, &params, "c,t,inout p", CAP);
                }
            }
            let name = format!("{alg}_seal_enclave");
            let args = "p,inout c,inout t,d";
            for (p, c, t, error) in [
                ("enclave", "host", "host", None),
                ("host", "host", "host", None),
                ("dma_shared", "host", "host", DMA),
                ("enclave", "enclave", "host", MISMATCH),
                ("enclave", "host", "enclave", MISMATCH),
            ] {
                let params = format!(
                    "let p:Slice[u8]@{p},inout c:MutSlice[u8]@{c},inout t:MutSlice[u8]@{t}"
                );
                check(
                    &name,
                    &format!("{params},let d:cap Declassify"),
                    args,
                    error,
                );
                if error.is_none() {
                    check(&name, &params, "p,inout c,inout t", CAP);
                }
            }
        }
    }
}

/// Lane 2: SEV-SNP derived keys (M149). A script drives one channel, and a model
/// of the message format predicts every page, state and key.
mod channel {
    use super::machine::snp::{Guest, Stop};
    use super::tee_abi_ref::*;
    use super::{
        Bytes, Case, DRIVER, Defect, Extra, FILL, GCM, HKDF, Kind, MODES, MutantFail, Oracle, Runs,
        SECRET_FILL, STD_TEE, Seed, build_library_mutants, check, compile, drive, emit, image,
        kill, llvm, lower, swap_in, vp, wasi, word,
    };
    use silex_codegen_mlir::boot_image::{Format, build};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    const PROGRAM: &str = r#"module m
import std.tee {SnpGuestChannel,snp_channel,snp_channel_init,snp_channel_drop,snp_channel_has_pending,snp_channel_is_retired,snp_channel_seal_key_request,snp_channel_open_key_response,snp_channel_seal_report_request,snp_channel_open_report_response}
import std.crypto.hash {ct_is_zero_enclave,ct_eq_enclave}
import std.crypto.hkdf {hkdf_extract_sha256,hkdf_expand_sha256}
import std.crypto.aead {aes256_gcm_seal_enclave,aes256_gcm_open_enclave}
fn w16(let raw:Slice[u8],copy i:usize)->usize{(raw[i] as usize)+(raw[i+1] as usize)*256}
fn w32(let raw:Slice[u8],copy i:usize)->u32{from_le_bytes_u32([raw[i],raw[i+1],raw[i+2],raw[i+3]])}
fn w64(let raw:Slice[u8],copy i:usize)->u64{(w32(raw,i) as u64)|((w32(raw,i+4) as u64)<<32u64)}
fn state(let ch:SnpGuestChannel@enclave,let d:cap Declassify)->u8{
 var bits=0u8;
 if snp_channel_has_pending(ch,d){bits=bits|1u8;}
 if snp_channel_is_retired(ch,d){bits=bits|2u8;}
 bits
}
fn show(let buf:Slice[u8],inout out:MutSlice[u8]){
 for i in 0..buf.len{out[i]=buf[i];}
}
fn protect(let key:Slice[u8]@enclave,inout out:MutSlice[u8],let d:cap Declassify)->bool{
 let salt:[u8;16]@enclave=[21u8;16];
 let info=[22u8;8];
 let nonce=[23u8;12];
 let aad=[24u8;48];
 let data:[u8;32]@enclave=[25u8;32];
 var prk:[u8;32]@enclave=[0u8;32];
 var okm:[u8;32]@enclave=[0u8;32];
 var back:[u8;32]@enclave=[0u8;32];
 var tag=[0u8;16];
 let ok=hkdf_extract_sha256(salt[..],key,inout prk[..],d) && hkdf_expand_sha256(prk[..],info[..],inout okm[..],d)
  && aes256_gcm_seal_enclave(okm[..],nonce[..],aad[..],data[..],inout out[..32],inout tag[..],d)
  && aes256_gcm_open_enclave(okm[..],nonce[..],aad[..],out[..32],tag[..],inout back[..],d)
  && ct_eq_enclave(data[..],back[..],d);
 for i in 0..16{out[i+32usize]=tag[i];}
 secure_zero(inout prk[..]);
 secure_zero(inout okm[..]);
 secure_zero(inout back[..]);
 ok
}
fn step(inout ch:SnpGuestChannel@enclave,inout key:MutSlice[u8]@enclave,let r:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8],let d:cap Declassify)->bool{
 let kind=r[0];
 let len=w16(r,2usize);
 var ok=false;
 if kind<=1u8 {
  var page=[165u8;4100];
  if kind==0u8 {
   ok=snp_channel_seal_key_request(inout ch,w32(r,4usize),w64(r,8usize),w32(r,16usize),w32(r,20usize),w64(r,24usize),inout page[..len],d);
  } else {
   let data=[7u8;64];
   ok=snp_channel_seal_report_request(inout ch,data[..],w32(r,16usize),inout page[..len],d);
  }
  show(page[..],inout out[1..]);
 } else if kind==2u8 {
  let at=w16(r,32usize)*4096;
  for i in 0..40{key[i]=165u8;}
  ok=snp_channel_open_key_response(inout ch,extra[at..at+len],inout key[..r[1] as usize],d);
  for i in 0..40{out[i+1usize]=declassify(key[i],d);}
 } else if kind==3u8 {
  let at=w16(r,32usize)*4096;
  var report=[165u8;1184];
  ok=snp_channel_open_report_response(inout ch,extra[at..at+len],inout report[..],d);
  show(report[..],inout out[1..]);
 } else {
  ok=protect(key[..32],inout out[1..49],d);
 }
 out[0]=state(ch,d);
 ok
}
export "C" fn probe(let d:cap Declassify,copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 var ch:SnpGuestChannel@enclave=snp_channel();
 var vmpck:[u8;33]@enclave=[1u8;33];
 for i in 0..32{vmpck[i]=raw[i];}
 var key:[u8;40]@enclave=[165u8;40];
 var verdict=0u32;
 let len=raw[33] as usize;
 if snp_channel_init(inout ch,inout vmpck[..len],raw[32],w32(raw,36usize),d){verdict=1u32;}
 out[0]=state(ch,d);
 out[1]=if ct_is_zero_enclave(vmpck[..len],d){1u8}else{0u8};
 var bit=2u32;
 for s in 0..op as usize{
  let at=s*48+40usize;
  let to=s*4101+2usize;
  if step(inout ch,inout key[..],raw[at..at+48],extra,inout out[to..to+4101],d){verdict=verdict|bit;}
  bit=bit<<1u32;
 }
 snp_channel_drop(sink ch);
 secure_zero(inout key[..]);
 verdict
}"#;
    const PAGE: usize = SNP_GUEST_MSG_PAGE_SIZE;
    /// The bytes after the request page that no function may change.
    const GUARD: usize = 4;
    /// The state of the channel, and then a complete page with its guard.
    const STEP: usize = 1 + PAGE + GUARD;
    const ROOM: usize = 2 + 6 * STEP;
    const REPORT_DATA: [u8; 64] = [7; 64];
    const AAD: std::ops::Range<usize> = SNP_GUEST_MSG_OFF_ALGO..SNP_GUEST_MSG_HDR_SIZE;
    const REQUIRED: u64 = SNP_GUEST_FIELD_POLICY | SNP_GUEST_FIELD_MEASUREMENT;

    /// The fields of `MSG_KEY_REQ`.
    #[derive(Clone, Copy, Debug)]
    struct Request {
        root: u32,
        fields: u64,
        vmpl: u32,
        svn: u32,
        tcb: u64,
    }
    const PLAIN: Request = Request {
        root: SNP_KEY_ROOT_VMRK,
        fields: REQUIRED,
        vmpl: 0,
        svn: 0,
        tcb: 0,
    };
    impl Request {
        fn valid(&self) -> bool {
            let bit = |mask| self.fields & mask != 0;
            [SNP_KEY_ROOT_VMRK, SNP_KEY_ROOT_VCEK, SNP_KEY_ROOT_VLEK].contains(&self.root)
                && self.fields <= SNP_GUEST_FIELD_VALID_MASK
                && bit(SNP_GUEST_FIELD_POLICY)
                && bit(SNP_GUEST_FIELD_MEASUREMENT)
                && bit(SNP_GUEST_FIELD_TCB_VERSION) == (self.tcb != 0)
                && (bit(SNP_GUEST_FIELD_GUEST_SVN) || self.svn == 0)
                && self.vmpl < 4
        }
        fn wire(&self) -> Bytes {
            let mut b = vec![0; SNP_MSG_KEY_REQ_V1_LEN];
            b[SNP_MSG_KEY_REQ_OFF_ROOT_SELECT..][..4].copy_from_slice(&self.root.to_le_bytes());
            b[SNP_MSG_KEY_REQ_OFF_GUEST_FIELD_SELECT..][..8]
                .copy_from_slice(&self.fields.to_le_bytes());
            b[SNP_MSG_KEY_REQ_OFF_VMPL..][..4].copy_from_slice(&self.vmpl.to_le_bytes());
            b[SNP_MSG_KEY_REQ_OFF_GUEST_SVN..][..4].copy_from_slice(&self.svn.to_le_bytes());
            b[SNP_MSG_KEY_REQ_OFF_TCB_VERSION..][..8].copy_from_slice(&self.tcb.to_le_bytes());
            b
        }
    }
    fn iv(seq: u64) -> [u8; 12] {
        let mut iv = [0; 12];
        iv[..8].copy_from_slice(&seq.to_le_bytes());
        iv
    }
    /// The authenticated header of one message.
    fn header(kind: u8, size: usize, id: u8) -> [u8; SNP_GUEST_MSG_AAD_LEN] {
        let mut h = [0; SNP_GUEST_MSG_AAD_LEN];
        h[0] = SNP_AEAD_AES_256_GCM;
        h[1] = SNP_MSG_HDR_VER;
        h[2] = u8::try_from(SNP_GUEST_MSG_HDR_SIZE).unwrap();
        h[4] = kind;
        h[5] = SNP_MSG_KEY_VERSION_1;
        h[6..8].copy_from_slice(&u16::try_from(size).unwrap().to_le_bytes());
        h[12] = id;
        h
    }
    fn seal(oracle: &mut Oracle, key: &[u8; 32], seq: u64, aad: &[u8], text: &[u8]) -> Bytes {
        let mut page = vec![0; PAGE];
        let sealed = oracle.ask(GCM, key, &iv(seq), aad, text);
        let (cipher, tag) = sealed.split_at(text.len());
        page[SNP_GUEST_MSG_OFF_AUTHTAG..][..16].copy_from_slice(tag);
        page[SNP_GUEST_MSG_OFF_SEQNO..][..8].copy_from_slice(&seq.to_le_bytes());
        page[AAD].copy_from_slice(aad);
        page[SNP_GUEST_MSG_HDR_SIZE..][..text.len()].copy_from_slice(cipher);
        page
    }
    /// The plaintext of a page that is exactly the expected message.
    fn unseal(
        oracle: &mut Oracle,
        key: &[u8; 32],
        seq: u64,
        aad: &[u8],
        size: usize,
        page: &[u8],
    ) -> Option<Bytes> {
        let end = SNP_GUEST_MSG_HDR_SIZE + size;
        // CTR mode applies the same key stream in both directions.
        let cipher = &page[SNP_GUEST_MSG_HDR_SIZE..end];
        let mut text = oracle.ask(GCM, key, &iv(seq), aad, cipher);
        text.truncate(size);
        (seal(oracle, key, seq, aad, &text)[..end] == page[..end]).then_some(text)
    }

    #[derive(Clone, Copy)]
    enum Step {
        SealKey(Request, usize),
        SealReport(u32),
        /// The response length and the output length.
        OpenKey(usize, usize),
        OpenReport,
        Protect,
    }
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum State {
        Ready,
        Pending { kind: u8, seq: u64, vmpl: u32 },
        Retired,
    }
    /// A script and the results that the model gives for it.
    #[derive(Clone)]
    struct Script {
        vmpck: [u8; 32],
        id: u8,
        state: State,
        next: u64,
        limit: u64,
        key: [u8; 40],
        raw: Bytes,
        replies: Bytes,
        steps: u32,
        verdict: u32,
        output: Bytes,
    }
    impl Script {
        fn with(vmpck: [u8; 32], len: u8, id: u8, count: u32) -> Self {
            let ok = vmpck != [0; 32]
                && len == 32
                && id < 4
                && (1..=SNP_CHANNEL_MAX_REQUESTS).contains(&count);
            let mut raw = vmpck.to_vec();
            raw.extend([id, len, 0, 0]);
            raw.extend(count.to_le_bytes());
            let state = if ok { State::Ready } else { State::Retired };
            Self {
                vmpck,
                id,
                state,
                next: 1,
                limit: u64::from(count) * 2,
                key: [SECRET_FILL; 40],
                raw,
                replies: vec![],
                steps: 0,
                verdict: ok.into(),
                output: vec![if ok { 0 } else { 2 }, 1],
            }
        }
        fn new(vmpck: [u8; 32], count: u32) -> Self {
            Self::with(vmpck, 32, 2, count)
        }
        /// The sequence number of the response that the channel waits for.
        fn expected(&self) -> u64 {
            match self.state {
                State::Pending { seq, .. } => seq,
                _ => self.next,
            }
        }
        /// Reserve the next pair of sequence numbers for a request.
        fn send(&mut self, kind: u8, vmpl: u32) -> u64 {
            let seq = self.next;
            self.state = State::Pending {
                kind,
                seq: seq + 1,
                vmpl,
            };
            self.next += 2;
            seq
        }
        fn run(&mut self, oracle: &mut Oracle, step: Step, reply: &[u8]) -> bool {
            let mut record = vec![0; 48];
            let mut put = |at: usize, bytes: &[u8]| {
                record[at..at + bytes.len()].copy_from_slice(bytes);
            };
            let half = |n: usize| u16::try_from(n).unwrap().to_le_bytes();
            let mut out = vec![FILL; STEP];
            let mut page = vec![SECRET_FILL; PAGE + GUARD];
            let ok;
            match step {
                Step::SealKey(r, len) => {
                    put(2, &half(len));
                    put(4, &r.root.to_le_bytes());
                    put(8, &r.fields.to_le_bytes());
                    put(16, &r.vmpl.to_le_bytes());
                    put(20, &r.svn.to_le_bytes());
                    put(24, &r.tcb.to_le_bytes());
                    let busy = matches!(self.state, State::Pending { .. });
                    if !busy && len == PAGE {
                        page[..PAGE].fill(0);
                    }
                    let exhausted = self.next > self.limit;
                    if self.state == State::Ready && exhausted {
                        self.state = State::Retired;
                    }
                    ok = self.state == State::Ready && len == PAGE && r.valid();
                    if ok {
                        let seq = self.send(SNP_MSG_TYPE_KEY_REQ, r.vmpl);
                        let aad = header(SNP_MSG_TYPE_KEY_REQ, SNP_MSG_KEY_REQ_V1_LEN, self.id);
                        page[..PAGE].copy_from_slice(&seal(
                            oracle,
                            &self.vmpck,
                            seq,
                            &aad,
                            &r.wire(),
                        ));
                    }
                    show(&page, &mut out);
                }
                Step::SealReport(vmpl) => {
                    put(0, &[1]);
                    put(2, &half(PAGE));
                    put(16, &vmpl.to_le_bytes());
                    let busy = matches!(self.state, State::Pending { .. });
                    if !busy {
                        page[..PAGE].fill(0);
                    }
                    if self.state == State::Ready && self.next > self.limit {
                        self.state = State::Retired;
                    }
                    ok = self.state == State::Ready && vmpl < 4;
                    if ok {
                        let seq = self.send(SNP_MSG_REPORT_REQ, vmpl);
                        let aad = header(SNP_MSG_REPORT_REQ, SNP_MSG_REPORT_REQ_SIZE, self.id);
                        let mut text = REPORT_DATA.to_vec();
                        text.extend(vmpl.to_le_bytes());
                        text.extend(SNP_KEY_SEL_VCEK.to_le_bytes());
                        text.resize(SNP_MSG_REPORT_REQ_SIZE, 0);
                        page[..PAGE].copy_from_slice(&seal(oracle, &self.vmpck, seq, &aad, &text));
                    }
                    show(&page, &mut out);
                }
                Step::OpenKey(len, n) => {
                    put(0, &[2, u8::try_from(n).unwrap()]);
                    put(2, &half(len));
                    put(32, &half(self.replies.len() / PAGE));
                    let key = self
                        .derived(oracle, reply)
                        .filter(|_| len == PAGE && n == 32);
                    self.key.fill(SECRET_FILL);
                    self.key[..n].fill(0);
                    ok = key.is_some();
                    self.state = if ok { State::Ready } else { State::Retired };
                    if let Some(key) = key {
                        self.key[..32].copy_from_slice(&key);
                    }
                    out[1..41].copy_from_slice(&self.key);
                }
                Step::OpenReport => {
                    put(0, &[3]);
                    put(2, &half(PAGE));
                    put(32, &half(self.replies.len() / PAGE));
                    let report = self.report(oracle, reply);
                    ok = report.is_some();
                    self.state = if ok { State::Ready } else { State::Retired };
                    show(
                        &report.unwrap_or(vec![0; SNP_ATTESTATION_REPORT_SIZE]),
                        &mut out,
                    );
                }
                Step::Protect => {
                    put(0, &[4]);
                    ok = true;
                    let key = self.key[..32].try_into().unwrap();
                    let okm = oracle.ask(HKDF, &key, &[0; 12], &[21; 16], &[22; 8]);
                    let okm = okm.try_into().unwrap();
                    let sealed = oracle.ask(GCM, &okm, &[23; 12], &[24; 48], &[25; 32]);
                    out[1..49].copy_from_slice(&sealed);
                }
            }
            assert_eq!(page[PAGE..], [SECRET_FILL; GUARD]);
            out[0] = match self.state {
                State::Ready => 0,
                State::Pending { .. } => 1,
                State::Retired => 2,
            };
            if matches!(step, Step::OpenKey(..) | Step::OpenReport) {
                assert_eq!(reply.len(), PAGE);
                self.replies.extend(reply);
            }
            self.raw.extend(record);
            self.output.extend(out);
            self.steps += 1;
            self.verdict |= u32::from(ok) << self.steps;
            ok
        }
        /// Seal a key request that must be valid.
        fn request(&mut self, oracle: &mut Oracle) -> &mut Self {
            assert!(self.run(oracle, Step::SealKey(PLAIN, PAGE), &[]));
            self
        }
        fn open(&mut self, oracle: &mut Oracle, reply: &[u8]) -> bool {
            self.run(oracle, Step::OpenKey(PAGE, 32), reply)
        }
        fn derived(&self, oracle: &mut Oracle, reply: &[u8]) -> Option<Bytes> {
            let State::Pending {
                kind: SNP_MSG_TYPE_KEY_REQ,
                seq,
                ..
            } = self.state
            else {
                return None;
            };
            let size = SNP_MSG_KEY_RSP_V1_LEN;
            let aad = header(SNP_MSG_TYPE_KEY_RSP, size, self.id);
            let text = unseal(oracle, &self.vmpck, seq, &aad, size, reply)?;
            let (status, key) = text.split_at(SNP_MSG_KEY_RSP_OFF_DERIVED_KEY);
            let zero = |b: &[u8]| b.iter().all(|&b| b == 0);
            (zero(status) && !zero(key)).then(|| key.to_vec())
        }
        fn report(&self, oracle: &mut Oracle, reply: &[u8]) -> Option<Bytes> {
            let State::Pending {
                kind: SNP_MSG_REPORT_REQ,
                seq,
                vmpl,
            } = self.state
            else {
                return None;
            };
            let size = SNP_MSG_REPORT_RSP_SIZE;
            let aad = header(SNP_MSG_REPORT_RSP, size, self.id);
            let text = unseal(oracle, &self.vmpck, seq, &aad, size, reply)?;
            let (head, report) = text.split_at(SNP_MSG_REPORT_RSP_HDR_SIZE);
            let flags = report[SNP_REPORT_OFF_FLAGS];
            (head == report_head()
                && report[SNP_REPORT_OFF_VMPL..][..4] == vmpl.to_le_bytes()
                && report[SNP_REPORT_OFF_REPORT_DATA..][..64] == REPORT_DATA
                && flags & SNP_REPORT_FLAGS_SIGNING_KEY_MASK == SNP_SIGNING_KEY_VCEK)
                .then(|| report.to_vec())
        }
        fn case(mut self, name: &str) -> Case {
            assert!(self.output.len() <= ROOM, "{name}");
            self.output.resize(ROOM, FILL);
            Case {
                name: name.into(),
                op: self.steps,
                raw: self.raw,
                extra: Extra::Bytes(self.replies),
                verdict: self.verdict,
                output: self.output,
            }
        }
    }
    /// The probe prints every byte of a page and its guard, or of a report.
    fn show(buf: &[u8], out: &mut [u8]) {
        out[1..=buf.len()].copy_from_slice(buf);
    }
    /// Seal the first request of a script in Silex. Return the real page after a
    /// check of its guard.
    fn silex_request(exe: &std::path::Path, script: &Script, name: &str) -> Bytes {
        let case = script.clone().case(name);
        let mut results = drive(exe, ROOM, &[&case]).unwrap();
        let (verdict, output) = results.remove(0);
        // Bit 0 is `snp_channel_init` and bit 1 is the request.
        assert_eq!((script.steps, verdict), (1, 3), "{name}");
        let (page, tail) = output[3..].split_at(PAGE);
        assert_eq!(tail[..GUARD], [SECRET_FILL; GUARD], "guard: {name}");
        page.to_vec()
    }
    fn report_head() -> Bytes {
        let mut head = vec![0; SNP_MSG_REPORT_RSP_HDR_SIZE];
        let size = u32::try_from(SNP_ATTESTATION_REPORT_SIZE).unwrap();
        head[4..8].copy_from_slice(&size.to_le_bytes());
        head
    }
    /// A response before it is sealed.
    #[derive(Clone)]
    struct Reply {
        key: [u8; 32],
        seq: u64,
        aad: [u8; SNP_GUEST_MSG_AAD_LEN],
        text: Bytes,
    }
    impl Reply {
        /// The genuine key response for the pending request of `s`.
        fn to(s: &Script, derived: &[u8; 32]) -> Self {
            let mut text = vec![0; SNP_MSG_KEY_RSP_V1_LEN];
            text[SNP_MSG_KEY_RSP_OFF_DERIVED_KEY..].copy_from_slice(derived);
            Self {
                key: s.vmpck,
                seq: s.expected(),
                aad: header(SNP_MSG_TYPE_KEY_RSP, SNP_MSG_KEY_RSP_V1_LEN, s.id),
                text,
            }
        }
        fn report(s: &Script, vmpl: u32) -> Self {
            let mut text = report_head();
            let mut report = vec![0; SNP_ATTESTATION_REPORT_SIZE];
            report[SNP_REPORT_OFF_VMPL..][..4].copy_from_slice(&vmpl.to_le_bytes());
            report[SNP_REPORT_OFF_REPORT_DATA..][..64].copy_from_slice(&REPORT_DATA);
            text.extend(report);
            Self {
                aad: header(SNP_MSG_REPORT_RSP, SNP_MSG_REPORT_RSP_SIZE, s.id),
                text,
                ..Self::to(s, &[0; 32])
            }
        }
        fn page(&self, oracle: &mut Oracle) -> Bytes {
            let mut page = seal(oracle, &self.key, self.seq, &self.aad, &self.text);
            // The channel must ignore the rest of the page.
            page[SNP_GUEST_MSG_HDR_SIZE + self.text.len()..].fill(0xee);
            page
        }
        fn change(mut self, f: impl FnOnce(&mut Self)) -> Self {
            f(&mut self);
            self
        }
    }

    const FAULTS: usize = 15;
    /// Up to six steps on one channel. A fault can replace each response.
    /// `replays` counts the refused replays of an accepted key response.
    fn seeded(
        oracle: &mut Oracle,
        seed: &mut Seed,
        hits: &mut [[usize; 2]; FAULTS],
        replays: &mut usize,
    ) -> Script {
        let count = 1 + u32::try_from(seed.below(3)).unwrap();
        let mut s = Script::with(seed.bytes(), 32, seed.byte() % 4, count);
        let mut old: Vec<Bytes> = vec![];
        while s.steps < 6 {
            match s.state {
                State::Ready | State::Retired => {
                    let bit = 1u64 << seed.below(64);
                    let low = 1u32 << seed.below(32);
                    let mut r = Request {
                        root: seed.pick(&[1, 2, 4]),
                        fields: REQUIRED | seed.below(64),
                        vmpl: u32::try_from(seed.below(4)).unwrap(),
                        svn: 0,
                        tcb: 0,
                    };
                    if r.fields & SNP_GUEST_FIELD_GUEST_SVN != 0 {
                        r.svn = word(seed);
                    }
                    if r.fields & SNP_GUEST_FIELD_TCB_VERSION != 0 {
                        r.tcb = seed.next() | 1;
                    }
                    let mut len = PAGE;
                    match seed.below(14) {
                        0 => r.root = word(seed),
                        1 => r.fields ^= bit,
                        2 => r.vmpl ^= low,
                        3 => r.svn ^= low,
                        4 => r.tcb ^= bit,
                        5 => len = seed.pick(&[0, 1, PAGE - 1, PAGE + 1]),
                        _ => {}
                    }
                    if seed.below(6) == 0 {
                        s.run(oracle, Step::SealReport(r.vmpl), &[]);
                    } else {
                        s.run(oracle, Step::SealKey(r, len), &[]);
                    }
                }
                State::Pending { kind, vmpl, .. } => {
                    if seed.below(8) == 0 {
                        s.run(oracle, Step::SealKey(PLAIN, PAGE), &[]);
                        continue;
                    }
                    if kind == SNP_MSG_REPORT_REQ && seed.below(3) > 0 {
                        let page = Reply::report(&s, vmpl).page(oracle);
                        s.run(oracle, Step::OpenReport, &page);
                        continue;
                    }
                    let mut derived: [u8; 32] = seed.bytes();
                    derived[0] |= 1;
                    let mut reply = Reply::to(&s, &derived);
                    let fault = if seed.below(2) == 0 {
                        0
                    } else {
                        seed.index(FAULTS)
                    };
                    let flip = 1 << seed.below(8);
                    let (mut len, mut n) = (PAGE, 32);
                    match fault {
                        1 => reply.text[..4].copy_from_slice(&0x16u32.to_le_bytes()),
                        2 => reply.text[..4].copy_from_slice(&0x27u32.to_le_bytes()),
                        3 => reply.text[seed.index(4)] = flip,
                        4 => reply.text[4 + seed.index(28)] = flip,
                        5 => reply.text[32..].fill(0),
                        6 => reply.aad[4] = seed.pick(&[0, 3, 5, 6]),
                        7 => reply.aad[seed.index(48)] ^= flip,
                        8 => reply.seq = seed.pick(&[0, reply.seq - 1, reply.seq + 2]),
                        9 => reply.key[seed.index(32)] ^= flip,
                        10 => len = seed.pick(&[0, 96, 160, PAGE - 1]),
                        11 => n = seed.pick(&[0, 31, 33, 40]),
                        _ => {}
                    }
                    let mut page = reply.page(oracle);
                    // Without an old page, fault 14 sends the genuine response.
                    // For a report request, any key response has the wrong type.
                    let stale = fault == 14 && !old.is_empty() && kind == SNP_MSG_TYPE_KEY_REQ;
                    match fault {
                        12 => page[seed.index(SNP_MSG_KEY_RSP_SNAPSHOT_LEN)] ^= flip,
                        13 => page[SNP_MSG_KEY_RSP_SNAPSHOT_LEN + seed.index(3_936)] ^= flip,
                        14 if !old.is_empty() => page.clone_from(&old[seed.index(old.len())]),
                        _ => {}
                    }
                    let ok = s.run(oracle, Step::OpenKey(len, n), &page);
                    hits[fault][usize::from(ok)] += 1;
                    if stale {
                        assert!(!ok, "replay accepted");
                        *replays += 1;
                    }
                    if ok {
                        old.push(page);
                        if s.steps < 6 && seed.below(3) == 0 {
                            s.run(oracle, Step::Protect, &[]);
                        }
                    }
                }
            }
            if s.state == State::Retired && seed.byte() & 1 == 0 {
                break;
            }
        }
        s
    }

    #[test]
    fn seeded_key_messages() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let o = &mut oracle;
        let vmpck: [u8; 32] = seed.bytes();
        let mut cases = vec![];
        let mut seal = |o: &mut Oracle, name: String, r: Request, accept: bool| {
            let mut s = Script::new(vmpck, 1);
            assert_eq!(s.run(o, Step::SealKey(r, PAGE), &[]), accept, "{name}");
            cases.push(s.case(&name));
        };
        // Every selector byte, and every other bit of the word.
        let high = (8..32).map(|bit| 1 | 1 << bit);
        for root in (0..=255).chain(high) {
            let accept = matches!(root, 1 | 2 | 4);
            seal(o, format!("root {root}"), Request { root, ..PLAIN }, accept);
        }
        for root in [SNP_KEY_ROOT_VMRK, SNP_KEY_ROOT_VCEK, SNP_KEY_ROOT_VLEK] {
            // Every field selection, with the values that belong to it.
            for fields in (0..=255).chain((8..64).map(|bit| REQUIRED | 1 << bit)) {
                let svn = if fields & SNP_GUEST_FIELD_GUEST_SVN == 0 {
                    0
                } else {
                    0x1234_5678
                };
                let tcb = if fields & SNP_GUEST_FIELD_TCB_VERSION == 0 {
                    0
                } else {
                    1 << 63
                };
                let r = Request {
                    root,
                    fields,
                    svn,
                    tcb,
                    vmpl: 3,
                };
                let accept = fields & REQUIRED == REQUIRED && fields < 64;
                seal(o, format!("root {root}, fields {fields:#x}"), r, accept);
            }
            for vmpl in [4, 5, 1 << 31, u32::MAX] {
                seal(
                    o,
                    format!("root {root}, VMPL {vmpl}"),
                    Request {
                        root,
                        vmpl,
                        ..PLAIN
                    },
                    false,
                );
            }
            for bit in 0..32 {
                let r = Request {
                    root,
                    svn: 1 << bit,
                    ..PLAIN
                };
                seal(
                    o,
                    format!("root {root}, SVN bit {bit} not selected"),
                    r,
                    false,
                );
            }
            for bit in 0..64 {
                let r = Request {
                    root,
                    tcb: 1 << bit,
                    ..PLAIN
                };
                seal(
                    o,
                    format!("root {root}, TCB bit {bit} not selected"),
                    r,
                    false,
                );
            }
            let fields = REQUIRED | SNP_GUEST_FIELD_TCB_VERSION;
            seal(
                o,
                format!("root {root}, zero TCB"),
                Request {
                    root,
                    fields,
                    ..PLAIN
                },
                false,
            );
        }
        for (name, case) in named(o, vmpck) {
            cases.push(case.case(name));
        }
        let mut hits = [[0; 2]; FAULTS];
        let mut replays = 0;
        for trial in 0..5_000 {
            // Few trials have a replay. Another seed can need more of them.
            if trial >= 500 && replays > 0 {
                break;
            }
            let s = seeded(o, &mut seed, &mut hits, &mut replays);
            cases.push(s.case(&format!("trial {trial}")));
        }
        eprintln!(
            "{} scripts, key responses [refused, accepted] by fault: {hits:?}",
            cases.len()
        );
        eprintln!("{replays} seeded replays of an accepted key response refused");
        assert!(replays >= 1);
        for (fault, [refused, accepted]) in hits.into_iter().enumerate() {
            match fault {
                0 | 13 => assert!(refused < accepted, "{fault}"),
                14 => assert!(refused > 0, "{fault}"),
                _ => assert!(refused > 0 && accepted == 0, "{fault}"),
            }
        }
        let dir = wasi::temp();
        build_library_mutants(&dir.0, PROGRAM, DRIVER, &[]);
        let cases: Vec<_> = cases.iter().collect();
        for mode in MODES {
            assert_eq!(
                check(&dir.0, &format!("control{mode}"), mode, &cases),
                Ok(())
            );
        }
    }

    const DERIVED: [u8; 32] = [0x3c; 32];
    type Change = fn(&mut Reply);
    /// One script for each named rule.
    fn named(o: &mut Oracle, vmpck: [u8; 32]) -> Vec<(&'static str, Script)> {
        let mut out = vec![];
        let mut last = [0; 32];
        last[31] = 1;
        out.push(("zero VMPCK", Script::new([0; 32], 1)));
        out.push(("VMPCK with one bit", Script::new(last, 1)));
        for (name, len, id, count) in [
            ("VMPCK of 31 bytes", 31, 2, 1),
            ("VMPCK of 33 bytes", 33, 2, 1),
            ("VMPCK number 4", 32, 4, 1),
            ("no requests", 32, 2, 0),
            ("request limit", 32, 2, SNP_CHANNEL_MAX_REQUESTS),
            ("request limit + 1", 32, 2, SNP_CHANNEL_MAX_REQUESTS + 1),
        ] {
            out.push((name, Script::with(vmpck, len, id, count)));
        }
        // One key request and one changed response.
        let changes: [(&str, Change); 11] = [
            ("genuine", |_| {}),
            ("STATUS 0x16", |r| r.text[0] = 0x16),
            ("STATUS 0x27", |r| r.text[0] = 0x27),
            ("STATUS bit 31", |r| r.text[3] = 128),
            ("first reserved byte", |r| r.text[4] = 1),
            ("last reserved byte", |r| r.text[31] = 1),
            ("zero derived key", |r| r.text[32..].fill(0)),
            ("last key byte only", |r| r.text[32..63].fill(0)),
            ("message version 2", |r| r.aad[5] = 2),
            ("report response type", |r| r.aad[4] = SNP_MSG_REPORT_RSP),
            ("other VMPCK number", |r| r.aad[12] ^= 1),
        ];
        for (name, change) in changes {
            let mut s = Script::new(vmpck, 1);
            let page = Reply::to(s.request(o), &DERIVED).change(change).page(o);
            let accept = ["genuine", "last key byte only"].contains(&name);
            assert_eq!(s.open(o, &page), accept, "{name}");
            s.run(o, Step::Protect, &[]);
            out.push((name, s));
        }
        // These header bytes are outside of the authenticated data.
        for (name, at) in [
            ("tag padding", SNP_GUEST_MSG_OFF_AUTHTAG + 31),
            ("header sequence number", SNP_GUEST_MSG_OFF_SEQNO + 7),
            ("header reserved byte", SNP_GUEST_MSG_OFF_RSVD1),
        ] {
            let mut s = Script::new(vmpck, 1);
            let mut page = Reply::to(s.request(o), &DERIVED).page(o);
            page[at] ^= 1;
            assert!(!s.open(o, &page), "{name}");
            out.push((name, s));
        }
        // The first genuine response answers the second request.
        let mut s = Script::new(vmpck, 2);
        let page = Reply::to(s.request(o), &DERIVED).page(o);
        assert!(s.open(o, &page) && !s.request(o).open(o, &page));
        out.push(("replay", s));
        let mut s = Script::new(vmpck, 2);
        for _ in 0..2 {
            let page = Reply::to(s.request(o), &DERIVED).page(o);
            assert!(s.open(o, &page));
        }
        assert!(!s.run(o, Step::SealKey(PLAIN, PAGE), &[]));
        assert_eq!(s.state, State::Retired);
        out.push(("two rounds", s));
        // A second request while one is pending changes nothing.
        let mut s = Script::new(vmpck, 2);
        let page = Reply::to(s.request(o), &DERIVED).page(o);
        assert!(!s.run(o, Step::SealKey(PLAIN, PAGE), &[]) && s.open(o, &page));
        out.push(("request while pending", s));
        // Confusion between key and report messages, in both directions.
        let mut s = Script::new(vmpck, 1);
        assert!(s.run(o, Step::SealReport(1), &[]));
        let page = Reply::to(&s, &DERIVED).page(o);
        assert!(!s.open(o, &page));
        out.push(("key response to a report request", s));
        for (name, genuine) in [
            ("report response to a key request", true),
            ("key response opened as a report", false),
        ] {
            let mut s = Script::new(vmpck, 1);
            let reply = Reply::to(s.request(o), &DERIVED);
            let reply = if genuine { Reply::report(&s, 0) } else { reply };
            let page = reply.page(o);
            assert!(!s.run(o, Step::OpenReport, &page), "{name}");
            out.push((name, s));
        }
        let mut s = Script::new(vmpck, 1);
        assert!(s.run(o, Step::SealReport(1), &[]));
        let page = Reply::report(&s, 1).page(o);
        assert!(s.run(o, Step::OpenReport, &page));
        out.push(("genuine report", s));
        let mut s = Script::new(vmpck, 1);
        let page = Reply {
            seq: 2,
            ..Reply::to(&s, &DERIVED)
        }
        .page(o);
        assert!(!s.open(o, &page));
        out.push(("response without a request", s));
        for (name, r) in [
            ("root 0", Request { root: 0, ..PLAIN }),
            ("root 3", Request { root: 3, ..PLAIN }),
            ("root VCEK", Request { root: 2, ..PLAIN }),
            ("root VLEK", Request { root: 4, ..PLAIN }),
            ("policy only", Request { fields: 1, ..PLAIN }),
            ("measurement only", Request { fields: 8, ..PLAIN }),
            (
                "reserved field",
                Request {
                    fields: 73,
                    ..PLAIN
                },
            ),
            ("TCB not selected", Request { tcb: 1, ..PLAIN }),
            (
                "zero TCB",
                Request {
                    fields: 41,
                    ..PLAIN
                },
            ),
            ("SVN not selected", Request { svn: 1, ..PLAIN }),
            ("VMPL 4", Request { vmpl: 4, ..PLAIN }),
        ] {
            let mut s = Script::new(vmpck, 1);
            s.run(o, Step::SealKey(r, PAGE), &[]);
            out.push((name, s));
        }
        out
    }

    const INIT: &str = "pub fn snp_channel_init(";
    const SEAL: &str = "pub fn snp_channel_seal_key_request(";
    const OPEN: &str = "pub fn snp_channel_open_key_response(";
    #[test]
    fn m151_03_key_channel_source_mutants() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let cases: Vec<Case> = named(&mut oracle, seed.bytes())
            .into_iter()
            .map(|(name, s)| s.case(name))
            .collect();
        let case = |name: &str| {
            let found = cases.iter().find(|c| c.name == name);
            found.unwrap_or_else(|| panic!("{name}"))
        };
        let zeros = "ct_is_zero_enclave(plain[0..32], d)";
        let required = "(guest_field_select & required) == required";
        let fields = "SNP_GUEST_FIELD_POLICY | SNP_GUEST_FIELD_MEASUREMENT";
        let roots = "key_root == SNP_KEY_ROOT_VMRK || key_root == SNP_KEY_ROOT_VCEK || key_root == SNP_KEY_ROOT_VLEK";
        let retire = "        snp_channel_retire(inout ch);\n        secure_zero(inout out_key);";
        let busy = "    if state == 2u8 {\n        return false;\n    }\n";
        let exhausted = "req_seq > declassify(ch.limit_seqno[0], d)";
        let sequence = "let expected_seq = declassify(ch.pending_seqno[0], d);";
        let from_page = "let expected_seq = from_le_bytes_u64([resp_page[32], resp_page[33], resp_page[34], resp_page[35], resp_page[36], resp_page[37], resp_page[38], resp_page[39]]);";
        let verdict = Kind::Verdict;
        let defects: Vec<Defect> = [
            (
                INIT,
                "zero VMPCK accepted",
                "len_ok && !ct_is_zero_enclave(vmpck[..], d)",
                "len_ok",
                "zero VMPCK",
                verdict,
            ),
            (
                INIT,
                "last VMPCK byte not checked",
                "vmpck[..], d)",
                "vmpck[..31], d)",
                "VMPCK with one bit",
                verdict,
            ),
            (
                INIT,
                "VMPCK not wiped",
                "    secure_zero(inout vmpck);\n",
                "",
                "genuine",
                Kind::Output,
            ),
            (
                INIT,
                "request limit off by one",
                "max_requests <= SNP_CHANNEL_MAX_REQUESTS",
                "max_requests <= SNP_CHANNEL_MAX_REQUESTS + 1u32",
                "request limit + 1",
                verdict,
            ),
            (
                SEAL,
                "root selector not checked",
                "!root_ok || ",
                "",
                "root 0",
                verdict,
            ),
            (
                SEAL,
                "root selector bits not exclusive",
                roots,
                "key_root != 0u32 && key_root <= 4u32",
                "root 3",
                verdict,
            ),
            (
                SEAL,
                "measurement not required",
                fields,
                "SNP_GUEST_FIELD_POLICY",
                "policy only",
                verdict,
            ),
            (
                SEAL,
                "policy not required",
                fields,
                "SNP_GUEST_FIELD_MEASUREMENT",
                "measurement only",
                verdict,
            ),
            (
                SEAL,
                "one required field is enough",
                required,
                "(guest_field_select & required) != 0u64",
                "policy only",
                verdict,
            ),
            (
                SEAL,
                "reserved fields accepted",
                "(guest_field_select & !63u64) == 0u64 && ",
                "",
                "reserved field",
                verdict,
            ),
            (
                SEAL,
                "unselected TCB accepted",
                "tcb_selected != (tcb_version != 0u64)",
                "(tcb_selected && tcb_version == 0u64)",
                "TCB not selected",
                verdict,
            ),
            (
                SEAL,
                "zero TCB accepted",
                "tcb_selected != (tcb_version != 0u64)",
                "(!tcb_selected && tcb_version != 0u64)",
                "zero TCB",
                verdict,
            ),
            (
                SEAL,
                "unselected SVN accepted",
                "!svn_ok || ",
                "",
                "SVN not selected",
                verdict,
            ),
            (
                SEAL,
                "VMPL 4 accepted",
                "vmpl > 3u32",
                "vmpl > 4u32",
                "VMPL 4",
                verdict,
            ),
            (
                SEAL,
                "page cleared while busy",
                busy,
                "",
                "request while pending",
                Kind::Output,
            ),
            (
                SEAL,
                "request limit ignored",
                exhausted,
                "false",
                "two rounds",
                verdict,
            ),
            (
                SEAL,
                "sequence number reused",
                "req_seq + 2u64",
                "req_seq",
                "two rounds",
                verdict,
            ),
            (
                OPEN,
                "status not checked",
                zeros,
                "ct_is_zero_enclave(plain[4..32], d)",
                "STATUS 0x16",
                verdict,
            ),
            (
                OPEN,
                "low status byte only",
                zeros,
                "(ct_is_zero_enclave(plain[0..1], d) && ct_is_zero_enclave(plain[4..32], d))",
                "STATUS bit 31",
                verdict,
            ),
            (
                OPEN,
                "reserved bytes not checked",
                zeros,
                "ct_is_zero_enclave(plain[0..4], d)",
                "first reserved byte",
                verdict,
            ),
            (
                OPEN,
                "last reserved byte not checked",
                zeros,
                "ct_is_zero_enclave(plain[0..31], d)",
                "last reserved byte",
                verdict,
            ),
            (
                OPEN,
                "zero derived key accepted",
                "success && nonzero",
                "success",
                "zero derived key",
                verdict,
            ),
            (
                OPEN,
                "last key byte not checked",
                "plain[32..64]",
                "plain[32..63]",
                "last key byte only",
                verdict,
            ),
            (
                OPEN,
                "sequence number from the response",
                sequence,
                from_page,
                "replay",
                verdict,
            ),
            (
                OPEN,
                "header sequence number not checked",
                " && counter_ok",
                "",
                "header sequence number",
                verdict,
            ),
            (
                OPEN,
                "tag padding not checked",
                " && tag_padding_ok",
                "",
                "tag padding",
                verdict,
            ),
            (
                OPEN,
                "reserved header byte not checked",
                " && reserved_ok",
                "",
                "header reserved byte",
                verdict,
            ),
            (
                OPEN,
                "message type not checked",
                " && aad_ok",
                "",
                "report response type",
                verdict,
            ),
            (
                OPEN,
                "pending request type not checked",
                "declassify(ch.pending_msg_type[0], d) == 3u8 && ",
                "",
                "key response to a report request",
                verdict,
            ),
            (
                OPEN,
                "no output wipe",
                retire,
                "        snp_channel_retire(inout ch);",
                "response without a request",
                Kind::Output,
            ),
            (
                OPEN,
                "channel stays in use after an error",
                retire,
                "        secure_zero(inout out_key);",
                "response without a request",
                Kind::Output,
            ),
        ]
        .into_iter()
        .map(|(function, what, from, to, target, kind)| Defect {
            what: what.into(),
            text: swap_in(STD_TEE, function, from, to),
            cases: vec![case(target)],
            kind,
        })
        .collect();
        let valid = [
            "genuine",
            "root VCEK",
            "root VLEK",
            "genuine report",
            "response without a request",
        ]
        .map(case);
        let runs = Runs::new("M151-03");
        for (i, group) in defects.chunks(11).enumerate() {
            kill(
                &format!("M151-03.{}", i + 1),
                "std.tee",
                PROGRAM,
                &valid,
                group,
                &runs,
            );
        }
        runs.finish();
    }

    /// The comparison covers the last bytes of the request page too.
    #[test]
    fn request_page_tail_is_compared() {
        const CONTROLS: &[&str] = &["byte 4090", "byte 4093", "byte 4095"];
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let mut script = Script::new(seed.bytes(), 1);
        script.request(&mut oracle);
        let case = script.case("request");
        let copied = "            req_page[i] = req_tag[i];\n        }\n";
        let defects: Vec<_> = CONTROLS
            .iter()
            .map(|what| {
                let at = what.strip_prefix("byte ").unwrap();
                let to = format!("{copied}        req_page[{at}] = 1u8;\n");
                Defect {
                    what: (*what).into(),
                    text: swap_in(STD_TEE, SEAL, copied, &to),
                    cases: vec![&case],
                    kind: Kind::Output,
                }
            })
            .collect();
        let refused = Script::with([0; 32], 32, 2, 1).case("no request");
        let runs = Runs::with("page controls", super::RUNTIME_LANES, CONTROLS, &["request"]);
        kill("control", "std.tee", PROGRAM, &[&refused], &defects, &runs);
        runs.finish();
    }

    const REQUEST: &str = "snp_channel_seal_key_request";
    const RESPONSE: &str = "snp_channel_open_key_response";
    const REPORT: &str = "snp_channel_open_report_response";
    /// The offset of `pending_msg_type` in `SnpGuestChannel`.
    const PENDING_TYPE: i64 = 64;
    const SECRETS: [llvm::Contract; 3] = [
        (
            RESPONSE,
            None,
            &[
                ("plain", "aes256_gcm_open_enclave", 5, 64),
                ("iv", "aes256_gcm_open_enclave", 1, 12),
                ("snap", "aes256_gcm_open_enclave", 3, 160),
            ],
        ),
        (
            REQUEST,
            None,
            &[
                ("req_plain", "aes256_gcm_seal", 3, 32),
                ("req_ct", "aes256_gcm_seal", 4, 32),
                ("req_tag", "aes256_gcm_seal", 5, 16),
                ("req_iv", "aes256_gcm_seal", 1, 12),
                ("req_aad", "aes256_gcm_seal", 2, 48),
            ],
        ),
        (
            REPORT,
            None,
            &[
                ("plain", "aes256_gcm_open", 5, 1216),
                ("iv", "aes256_gcm_open", 1, 12),
            ],
        ),
    ];
    fn contract(p: &llvm::Program) -> Result<(), MutantFail> {
        llvm::local_wipes(p, &SECRETS)?;
        p.function(RESPONSE)
            .field_checked(PENDING_TYPE, 3, "aes256_gcm_open_enclave")?;
        p.function(REPORT)
            .field_checked(PENDING_TYPE, 5, "aes256_gcm_open")
    }
    /// M-2 and L-1 of the soundness review. No output shows these defects. The
    /// compiler clears `@enclave` slots at the end of a function, but `iv` and
    /// `snap` have only the wipe in the source.
    #[test]
    fn m151_04_local_wipes_and_report_guard() {
        let _seed = Seed::new();
        let mut mutants = vec![];
        for (function, local, size) in [
            (RESPONSE, "plain", 64),
            (RESPONSE, "iv", 12),
            (RESPONSE, "snap", 160),
            (REQUEST, "req_plain", 32),
            (REQUEST, "req_ct", 32),
            (REQUEST, "req_tag", 16),
            (REQUEST, "req_iv", 12),
            (REQUEST, "req_aad", 48),
            (REPORT, "plain", 1216),
            (REPORT, "iv", 12),
        ] {
            let wipe = format!("    secure_zero(inout {local}[..]);\n");
            let text = swap_in(STD_TEE, &format!("pub fn {function}("), &wipe, "");
            let what = format!("{function} keeps `{local}`");
            let expected = MutantFail::LocalWipe {
                function,
                local,
                size,
            };
            mutants.push((what, text, expected));
        }
        // The report path refuses a key request without this guard too, because
        // `pending_key_sel` is zero. Only the source and the IR can show it.
        for (function, value, call) in [
            (RESPONSE, 3, "aes256_gcm_open_enclave"),
            (REPORT, 5, "aes256_gcm_open"),
        ] {
            let guard = format!("declassify(ch.pending_msg_type[0], d) == {value}u8 && ");
            let text = swap_in(STD_TEE, &format!("pub fn {function}("), &guard, "");
            let what = format!("{function} without the message type guard");
            mutants.push((what, text, MutantFail::Unchecked { call }));
        }
        let runs = Runs::new("M151-04");
        llvm::kill("M151-04", PROGRAM, "std.tee", &mutants, &runs, contract);
        runs.finish();
    }
    /// Each of these keeps a wipe of the right size, but not of the right buffer,
    /// range or path, or not after the last write.
    #[test]
    fn wipes_must_clear_each_buffer() {
        const CONTROLS: &[&str] = &[
            "`req_plain` wiped twice",
            "`req_ct` wiped twice",
            "`req_ct` written after its wipe",
            "`req_ct` wiped on one path",
            "`req_ct` wiped in part",
            "`req_plain` returned before seal",
        ];
        let _seed = Seed::new();
        let wipe = |local: &str| format!("    secure_zero(inout {local}[..]);\n");
        let (plain, ct) = (wipe("req_plain"), wipe("req_ct"));
        let before_seal = "    let ok = aes256_gcm_seal(\n";
        let early_ret = format!("    if vmpl == 3u32 {{ return false; }}\n{before_seal}");
        let mutants: Vec<_> = [
            ("req_ct", ct.as_str(), plain.clone()),
            ("req_plain", plain.as_str(), ct.clone()),
            ("req_ct", ct.as_str(), format!("{ct}    req_ct[0] = selector[0];\n")),
            ("req_ct", ct.as_str(), format!("    if ok {{\n    {ct}    }}\n")),
            ("req_ct", ct.as_str(), ct.replace("[..]", "[..16]")),
            ("req_plain", before_seal, early_ret),
        ]
        .into_iter()
        .zip(CONTROLS)
        .map(|((local, from, to), what)| {
            let text = swap_in(STD_TEE, &format!("pub fn {REQUEST}("), from, &to);
            let expected = MutantFail::LocalWipe {
                function: REQUEST,
                local,
                size: 32,
            };
            ((*what).to_owned(), text, expected)
        })
        .collect();
        // A count of the wipes by size cannot see the first four defects.
        for (what, text, _) in &mutants[..4] {
            for target in [None, Some(super::X86)] {
                let p = llvm::emit(PROGRAM, &[("std.tee", text)], target);
                assert_eq!(p.function(REQUEST).wipes_of(32), 2, "{what}");
            }
        }
        let runs = Runs::with("wipe controls", super::IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", PROGRAM, "std.tee", &mutants, &runs, contract);
        runs.finish();
    }
    /// Each of these compares a byte with the right constant before the call, but
    /// the call does not depend on `pending_msg_type`.
    #[test]
    fn message_type_result_must_gate_open() {
        const CONTROLS: &[&str] = &[
            "snp_channel_open_key_response discards the result",
            "snp_channel_open_key_response accepts another condition",
            "snp_channel_open_key_response bypasses with literal true",
            "snp_channel_open_key_response compares another field",
            "snp_channel_open_report_response discards the result",
            "snp_channel_open_report_response accepts another condition",
            "snp_channel_open_report_response bypasses with literal true",
            "snp_channel_open_report_response compares another field",
        ];
        let _seed = Seed::new();
        let mut mutants = vec![];
        for (function, value, call) in [
            (RESPONSE, 3, "aes256_gcm_open_enclave"),
            (REPORT, 5, "aes256_gcm_open"),
        ] {
            let guard = format!("declassify(ch.pending_msg_type[0], d) == {value}u8");
            let start = "    if snp_channel_has_pending(ch, d) && ";
            let from = format!("{start}{guard} && ");
            for (what, to, kept) in [
                (
                    "discards the result",
                    format!("    let ignored = {guard};\n{start}"),
                    true,
                ),
                (
                    "accepts another condition",
                    format!("{start}({guard} || resp_page.len == 4096usize) && "),
                    true,
                ),
                (
                    "bypasses with literal true",
                    format!("{start}({guard} || true) && "),
                    true,
                ),
                (
                    "compares another field",
                    from.replace("pending_msg_type", "vmpck_id"),
                    false,
                ),
            ] {
                let text = swap_in(STD_TEE, &format!("pub fn {function}("), &from, &to);
                for target in [None, Some(super::X86)] {
                    let p = llvm::emit(PROGRAM, &[("std.tee", &text)], target);
                    let found = p.function(function).has_comparison(PENDING_TYPE, value);
                    assert_eq!(found, kept, "{function} {what}");
                }
                let what = format!("{function} {what}");
                mutants.push((what, text, MutantFail::Unchecked { call }));
            }
        }
        let runs = Runs::with("guard controls", super::IR_LANES, CONTROLS, &["LLVM IR"]);
        llvm::kill("control", PROGRAM, "std.tee", &mutants, &runs, contract);
        runs.finish();
    }

    const TAKE: &str = "fn take(copy id:u8,inout dst:MutSlice[u8]@enclave,let u:cap Unsafe)->bool{tee_snp_take_vmpck(id,inout dst)}";
    /// Send one page twice: the host is busy, and then it answers.
    const TRANSPORT: &str = r"fn main(sink root:RootCap,inout dma:MutSlice[u8]@dma_shared,copy dma_phys:u64){
 let u=cap_unsafe(root);
 var words=[0u64;2];
 if tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..])!=0u64 || words[0]!=0u64 || words[1]!=8589934592u64{trap();}
 if tee_snp_guest_request(inout dma,0usize,4096usize,inout words[..])!=0u64 || words[0]!=0u64 || words[1]!=0u64{trap();}
}";
    fn read<const N: usize>(g: &Guest, at: u64) -> [u8; N] {
        std::array::from_fn(|i| u8::try_from(g.load(at + i as u64, 1)).unwrap())
    }
    /// Take one VMPCK from a synthetic Secrets page.
    fn take(entry: &Guest, seed: &mut Seed, id: u8) -> [u8; 32] {
        let mut page: [u8; SNP_SECRETS_PAGE_SIZE] = seed.bytes();
        page[SNP_SECRETS_OFF_VERSION..][..4].copy_from_slice(&5u32.to_le_bytes());
        page[SNP_SECRETS_OFF_IMI_EN..][..4].fill(0);
        let slots = [
            SNP_SECRETS_OFF_VMPCK0,
            SNP_SECRETS_OFF_VMPCK1,
            SNP_SECRETS_OFF_VMPCK2,
            SNP_SECRETS_OFF_VMPCK3,
        ];
        let at = slots[usize::from(id)];
        page[at] |= 1;
        let mut g = entry.clone();
        let secrets = g.secrets.unwrap();
        for (i, b) in page.iter().enumerate() {
            g.store(secrets + i as u64, 1, (*b).into());
        }
        // An odd address below every frame of the call.
        let dst = g.r[4] - 2_049;
        (g.r[7], g.r[6], g.r[2]) = (id.into(), dst, 32);
        assert_eq!(g.run(), Stop::Returned);
        assert_eq!(g.r[0] & 0xff, 1);
        assert_eq!(read::<32>(&g, secrets + at as u64), [0; 32]);
        let key = read(&g, dst);
        assert_eq!(key[..], page[at..at + 32]);
        key
    }
    fn transport(entry: &Guest, request: &[u8], response: &[u8]) -> Bytes {
        let mut g = entry.clone();
        let dma = g.r[7];
        for (i, b) in request.iter().enumerate() {
            g.store(dma + i as u64, 1, (*b).into());
        }
        let calls = Arc::new(AtomicUsize::new(0));
        let (sent, count) = (request.to_vec(), calls.clone());
        let answer: [u8; PAGE] = response.try_into().unwrap();
        g.on_request = Some(Arc::new(move |page| {
            // A retry must send the identical bytes.
            assert_eq!(page[..], sent[..]);
            match count.fetch_add(1, Ordering::Relaxed) {
                0 => ([0xdd; PAGE], 0, 2 << 32),
                _ => (answer, 0, 0),
            }
        }));
        assert_eq!(g.run(), Stop::Returned);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        for call in &g.calls {
            assert_eq!(call[0], GHCB_SW_EXITCODE_SNP_GUEST_REQUEST);
        }
        read::<PAGE>(&g, g.calls[1][2]).into()
    }
    /// The VMPCK and the pages cross the boot image in the interpreter. The
    /// channel, HKDF and AEAD run in a host process.
    #[test]
    fn split_sealing_pipeline() {
        let mut seed = Seed::new();
        let mut oracle = Oracle::new();
        let o = &mut oracle;
        let take_image = [("m".into(), compile(&emit(&lower(TAKE)).0))];
        let take_image = build(&take_image, Format::IgvmSevSnp, 16_384).unwrap();
        let send_image = image(
            TRANSPORT,
            &[
                "--boot-format=igvm",
                "--boot-tee=sev-snp",
                "--boot-dma-shared=8192",
            ],
        );
        let enter = |image: &[u8]| {
            let mut g = Guest::vp(image, vp(1, 0));
            assert_eq!(g.run(), Stop::Main);
            g
        };
        let (taker, sender) = (enter(&take_image), enter(&send_image));
        let dir = wasi::temp();
        build_library_mutants(&dir.0, PROGRAM, DRIVER, &[]);
        let mut cases = vec![];
        for (id, root) in [(0, 1), (1, 2), (2, 4), (3, 1)] {
            let vmpck = take(&taker, &mut seed, id);
            let mut s = Script::with(vmpck, 32, id, 1);
            let r = Request { root, ..PLAIN };
            assert!(s.run(o, Step::SealKey(r, PAGE), &[]));
            let aad = header(SNP_MSG_TYPE_KEY_REQ, SNP_MSG_KEY_REQ_V1_LEN, id);
            let name = format!("pipeline with VMPCK{id} and root {root}");
            let model = seal(o, &vmpck, 1, &aad, &r.wire());
            let response = Reply::to(&s, &seed.bytes()).page(o);
            // The page that crosses the boot image comes from Silex.
            let received = MODES.map(|mode| {
                let exe = dir.0.join(format!("control{mode}"));
                let request = silex_request(&exe, &s, &name);
                assert_eq!(request, model, "{name} {mode}");
                transport(&sender, &request, &response)
            });
            for page in &received {
                assert_eq!(*page, response);
            }
            assert!(s.open(o, &received[0]) && s.run(o, Step::Protect, &[]));
            cases.push(s.case(&name));
        }
        let cases: Vec<_> = cases.iter().collect();
        for mode in MODES {
            assert_eq!(
                check(&dir.0, &format!("control{mode}"), mode, &cases),
                Ok(())
            );
        }
    }
}

/// Lane 3: the checks of signed attestation evidence (M150). OpenSSL signs every
/// field after the change, so only the check of that field can refuse it. The
/// keys and signatures are new in each run, and the seed selects the fields.
#[allow(clippy::duplicate_mod)]
mod evidence {
    use super::{
        CORE_TEE, Case, Defect, Extra, FILL, Kind, Runs, STD_TEE, STD_X509, Seed, each, kill, swap,
        swap_in, tee_abi_ref, wasi, word,
    };
    include!("common/tdx_quote.rs");
    include!("common/snp_vlek.rs");

    /// The probe input is eight lengths and then the parts.
    const PARTS: &str = r"
fn at(let raw:Slice[u8],copy n:usize)->usize{
 var p=32usize;
 for i in 0..n{p=p+(from_le_bytes_u32([raw[i*4],raw[i*4+1],raw[i*4+2],raw[i*4+3]]) as usize);}
 p
}
";
    const SNP: &str = r#"module m
import std.tee {verify_sev_snp_report_with_chain,verify_sev_snp_report_with_chain_ex,verify_sev_snp_report_with_vlek_chain}
PARTS
export "C" fn probe(copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 let now=1800000000u64;
 let report=raw[32..at(raw,1usize)];
 let leaf=raw[at(raw,1usize)..at(raw,2usize)];
 let ca=raw[at(raw,2usize)..at(raw,3usize)];
 let root=raw[at(raw,3usize)..at(raw,4usize)];
 let crl=raw[at(raw,4usize)..at(raw,5usize)];
 let data=raw[at(raw,5usize)..at(raw,6usize)];
 let measurement=raw[at(raw,6usize)..at(raw,7usize)];
 let csp=raw[at(raw,7usize)..at(raw,8usize)];
 if op==0u32 {
  return match verify_sev_snp_report_with_chain(report,leaf,ca,root,crl,now,data,measurement,0u64){Option::None=>0u32,Option::Some(id)=>1u32};
 }
 if op==3u32 {
  return match verify_sev_snp_report_with_vlek_chain(report,leaf,ca,root,crl,now,0u8,csp,data,measurement,0u64){Option::None=>0u32,Option::Some(id)=>1u32};
 }
 let generation=if op==2u32{1u8}else{0u8};
 match verify_sev_snp_report_with_chain_ex(report,leaf,ca,root,crl,now,generation,data,measurement,0u64){Option::None=>0u32,Option::Some(id)=>1u32}
}"#;
    const GPU: &str = r#"module m
import std.tee {verify_blackwell_gpu_evidence_v1}
PARTS
export "C" fn probe(copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 let bundle=raw[32..at(raw,1usize)];
 let root=raw[at(raw,1usize)..at(raw,2usize)];
 let a=raw[at(raw,2usize)..at(raw,3usize)];
 let b=raw[at(raw,3usize)..at(raw,4usize)];
 let nonce=raw[at(raw,4usize)..at(raw,5usize)];
 let fw=raw[at(raw,5usize)..at(raw,6usize)];
 let digest=raw[at(raw,6usize)..at(raw,7usize)];
 match verify_blackwell_gpu_evidence_v1(bundle,root,a,b,1800000000u64,nonce,fw,digest){Option::None=>0u32,Option::Some(id)=>1u32}
}"#;
    const OPAQUE: &str = r#"module m
import core.tee {parse_spdm_measurement_report_v1}
export "C" fn probe(copy op:u32,let raw:Slice[u8],let extra:Slice[u8],inout out:MutSlice[u8])->u32{
 match parse_spdm_measurement_report_v1(raw){Option::None=>0u32,Option::Some(id)=>1u32}
}"#;
    fn case(name: String, op: u32, raw: Bytes, ok: bool) -> Case {
        Case {
            name,
            op,
            raw,
            extra: Extra::Bytes(vec![]),
            verdict: ok.into(),
            output: vec![FILL],
        }
    }
    fn pack(parts: [&[u8]; 8]) -> Bytes {
        let sizes = parts.map(|p| u32::try_from(p.len()).unwrap().to_le_bytes());
        [sizes.concat(), parts.concat()].concat()
    }
    /// The controls of both backends give the verdict of the model in each case.
    fn differential(program: &str, cases: &[Case]) {
        let count = cases.iter().filter(|c| c.verdict == 1).count();
        eprintln!("{} cases, {count} accepted", cases.len());
        let dir = wasi::temp();
        super::build_library_mutants(&dir.0, program, super::DRIVER, &[]);
        std::thread::scope(|scope| {
            for mode in MODES {
                // The verifiers are slow on the development backend.
                for part in cases.chunks(cases.len().div_ceil(4)) {
                    let dir = &dir.0;
                    scope.spawn(move || {
                        let part: Vec<_> = part.iter().collect();
                        let got = super::check(dir, &format!("control{mode}"), mode, &part);
                        assert_eq!(got, Ok(()));
                    });
                }
            }
        });
    }
    fn find<'a>(cases: &'a [Case], name: &str) -> &'a Case {
        let found = cases.iter().find(|c| c.name == name);
        found.unwrap_or_else(|| panic!("{name}"))
    }
    /// Decode the DER signature of OpenSSL into two 48-byte scalars.
    fn signature(f: &Fixture, key: &str, msg: &[u8]) -> Bytes {
        let sig = f.openssl(&["dgst", "-sha384", "-sign", key], msg);
        let mut out = vec![0; 96];
        let mut p = 2;
        for scalar in out.chunks_exact_mut(48) {
            assert_eq!(sig[p], 2);
            let n = usize::from(sig[p + 1]);
            p += 2;
            let len = n.min(48);
            scalar[48 - len..].copy_from_slice(&sig[p + n - len..p + n]);
            p += n;
        }
        assert_eq!(p, sig.len());
        out
    }

    /// One certificate profile and the entry points that accept it.
    struct Family {
        key: &'static str,
        issuer: &'static str,
        turin: bool,
        signing: u8,
        entries: &'static [(u32, &'static str)],
        /// The TCB extension numbers and the byte of each one in the report.
        parts: &'static [(u8, usize)],
        tcb: [u8; 8],
    }
    const FAMILIES: [Family; 3] = [
        Family {
            key: "vcek",
            issuer: "ask",
            turin: false,
            signing: SNP_SIGNING_KEY_VCEK,
            entries: &[(0, "chain"), (1, "chain_ex Milan")],
            parts: &[(1, 0), (2, 1), (3, 6), (8, 7)],
            tcb: [1, 2, 0, 0, 0, 0, 3, 129],
        },
        Family {
            key: "vcek",
            issuer: "ask",
            turin: true,
            signing: SNP_SIGNING_KEY_VCEK,
            entries: &[(2, "chain_ex Turin")],
            parts: &[(9, 0), (1, 1), (2, 2), (3, 3), (8, 7)],
            tcb: [4, 1, 2, 3, 0, 0, 0, 129],
        },
        Family {
            key: "vlek",
            issuer: "asvk",
            turin: false,
            signing: SNP_SIGNING_KEY_VLEK,
            entries: &[(3, "VLEK chain")],
            parts: &[(1, 0), (2, 1), (3, 6), (8, 7)],
            tcb: [1, 2, 0, 0, 0, 0, 3, 129],
        },
    ];
    /// The fields of one report, and one changed INTEGER in its certificate.
    #[derive(Clone)]
    struct Job {
        family: usize,
        name: String,
        version: u8,
        flags: u32,
        chip: [u8; SNP_REPORT_CHIP_ID_LEN],
        spl: Option<(usize, Bytes)>,
        ok: bool,
    }
    struct Snp {
        f: Fixture,
        root: Bytes,
        crl: Bytes,
        /// The issuer and the default leaf of each family.
        certs: Vec<[Bytes; 2]>,
    }
    impl Snp {
        fn new() -> Self {
            let f = Fixture::new();
            let root = certificate(&f, "ark", "ark", 1, &ca_ext(1));
            let mut s = Self {
                crl: crl(&f, 9),
                f,
                root,
                certs: vec![],
            };
            for (i, family) in FAMILIES.iter().enumerate() {
                let ca = certificate(&s.f, "ark", family.issuer, 2, &ca_ext(0));
                let leaf = s.leaf(&Self::job(i));
                s.certs.push([ca, leaf]);
            }
            s
        }
        /// Evidence that is valid.
        fn job(family: usize) -> Job {
            let mut chip = [6; SNP_REPORT_CHIP_ID_LEN];
            if FAMILIES[family].turin {
                chip[8..].fill(0);
            }
            Job {
                family,
                name: "valid".into(),
                version: 5,
                flags: 0,
                chip,
                spl: None,
                ok: true,
            }
        }
        fn leaf(&self, job: &Job) -> Bytes {
            let family = &FAMILIES[job.family];
            let field = |suffix: &[u8], value: &[u8]| {
                let id = [&[43, 6, 1, 4, 1, 156, 120, 1][..], suffix].concat();
                ext(&id, false, value)
            };
            let mut fields = vec![field(&[1], &int(family.turin.into()))];
            fields.push(match family.key {
                "vlek" => field(&[5], &der(22, b"Acme")),
                _ if family.turin => field(&[4], &job.chip[..8]),
                _ => field(&[4], &job.chip),
            });
            for (i, &(id, at)) in family.parts.iter().enumerate() {
                let value = match &job.spl {
                    Some((part, content)) if *part == i => der(2, content),
                    _ => int(family.tcb[at]),
                };
                fields.push(field(&[3, id], &value));
            }
            certificate(&self.f, family.issuer, family.key, 0, &fields)
        }
        fn cases(&self, jobs: &[Job]) -> Vec<Case> {
            let made = each(jobs, |job| {
                let family = &FAMILIES[job.family];
                let default = Self::job(job.family);
                let leaf = if job.spl.is_none() && job.chip == default.chip {
                    self.certs[job.family][1].clone()
                } else {
                    self.leaf(job)
                };
                let mut tcb = family.tcb;
                if let Some((part, content)) = &job.spl {
                    // The value that a permissive decoder reads.
                    tcb[family.parts[*part].1] = content.last().copied().unwrap_or(0);
                }
                let mut raw = vec![0; SNP_ATTESTATION_REPORT_SIZE];
                (raw[0], raw[4], raw[8], raw[52]) = (job.version, 5, 1, 1);
                assert_eq!(job.flags & SNP_REPORT_FLAGS_SIGNING_KEY_MASK_U32, 0);
                let flags = job.flags | u32::from(family.signing);
                raw[SNP_REPORT_OFF_FLAGS..][..4].copy_from_slice(&flags.to_le_bytes());
                raw[SNP_REPORT_OFF_REPORT_DATA..][..64].fill(8);
                raw[144..192].fill(9);
                raw[384..392].copy_from_slice(&tcb);
                (raw[392], raw[393]) = (if family.turin { 26 } else { 25 }, 1);
                raw[SNP_REPORT_OFF_CHIP_ID..][..64].copy_from_slice(&job.chip);
                let sig = signature(&self.f, family.key, &raw[..672]);
                for (base, scalar) in [672, 744].into_iter().zip(sig.chunks_exact(48)) {
                    raw[base..base + 48].copy_from_slice(scalar);
                    raw[base..base + 48].reverse();
                }
                let ca = &self.certs[job.family][0];
                let parts = pack([
                    &raw, &leaf, ca, &self.root, &self.crl, &[8; 64], &[9; 48], b"Acme",
                ]);
                let entries = family.entries.iter();
                entries
                    .map(|(op, entry)| {
                        case(format!("{}, {entry}", job.name), *op, parts.clone(), job.ok)
                    })
                    .collect::<Vec<_>>()
            });
            made.into_iter().flatten().collect()
        }
    }
    const DER: [(&str, &[u8]); 7] = [
        ("INTEGER 80", &[0x80]),
        ("INTEGER FF", &[0xff]),
        ("INTEGER 00 00", &[0, 0]),
        ("INTEGER 00 05", &[0, 5]),
        ("INTEGER 00 7F", &[0, 0x7f]),
        // The check of the length refuses this one, not the check of the sign.
        ("INTEGER 00 00 FF", &[0, 0, 0xff]),
        ("empty INTEGER", &[]),
    ];
    fn jobs(seed: &mut Seed) -> Vec<Job> {
        let author = SNP_REPORT_FLAGS_AUTHOR_KEY_EN;
        let mask = SNP_REPORT_FLAGS_MASK_CHIP_KEY;
        let mut jobs = vec![];
        for (i, family) in FAMILIES.iter().enumerate() {
            let vlek = family.key == "vlek";
            let valid = Snp::job(i);
            let mut add = |name: String, ok: bool, change: &dyn Fn(&mut Job)| {
                let mut job = Job {
                    name,
                    ok,
                    ..valid.clone()
                };
                change(&mut job);
                jobs.push(job);
            };
            add("valid".into(), true, &|_| {});
            let flags = |f: u32| f & SNP_REPORT_FLAGS_RESERVED_MASK == 0 && (vlek || f & mask == 0);
            add("AUTHOR_KEY_EN".into(), true, &|j| j.flags = author);
            add("MASK_CHIP_KEY".into(), vlek, &|j| j.flags = mask);
            add("both FLAGS".into(), vlek, &|j| j.flags = author | mask);
            for bit in 5..32 {
                let value = 1 << bit | (word(seed) & author);
                assert!(value & SNP_REPORT_FLAGS_RESERVED_MASK != 0);
                add(format!("FLAGS bit {bit}"), false, &|j| j.flags = value);
            }
            for trial in 0..8 {
                let value = word(seed) & !SNP_REPORT_FLAGS_SIGNING_KEY_MASK_U32;
                let value = if trial % 2 == 0 { value & 3 } else { value };
                add(
                    format!("trial {trial}, FLAGS {value:#x}"),
                    flags(value),
                    &|j| j.flags = value,
                );
            }
            for version in 0..=6 {
                let ok = matches!(version, 2 | 3 | 5) && !(family.turin && version == 2);
                add(format!("version {version}"), ok, &|j| j.version = version);
            }
            // Both sides of the hardware ID comparison are zero.
            add("zero chip_id".into(), vlek, &|j| j.chip = [0; 64]);
            if vlek {
                add("masked chip_id".into(), true, &|j| {
                    (j.chip, j.flags) = ([0; 64], mask);
                });
            }
            let last = if family.turin { 7 } else { 63 };
            for at in [last, seed.index(last)] {
                let bit = 1 << seed.below(8);
                let name = if at == last {
                    "last chip_id byte".into()
                } else {
                    format!("chip_id byte {at}")
                };
                add(name, true, &|j| {
                    j.chip = [0; 64];
                    j.chip[at] = bit;
                });
            }
            let first = family.parts.iter().position(|p| p.0 == 1).unwrap();
            for (name, content) in DER {
                add(name.into(), false, &|j| {
                    j.spl = Some((first, content.into()));
                });
            }
            for value in [0, 1, 127, 128, 255] {
                let content = int(value)[2..].to_vec();
                add(format!("canonical {value}"), true, &|j| {
                    j.spl = Some((first, content.clone()));
                });
            }
            for trial in 0..10 {
                let part = seed.index(family.parts.len());
                let value = seed.byte();
                let minimal = int(value)[2..].to_vec();
                let content = match trial % 5 {
                    0 | 1 => minimal,
                    2 => [&[0][..], &minimal].concat(),
                    3 => vec![value | 128],
                    _ => vec![0, value & 127],
                };
                let ok = trial % 5 < 2;
                let name = format!("trial {trial}, part {part}, INTEGER {content:02x?}");
                add(name, ok, &|j| j.spl = Some((part, content.clone())));
            }
        }
        jobs
    }

    #[test]
    fn m151_05_signed_snp_fields() {
        let mut seed = Seed::new();
        let snp = Snp::new();
        let cases = snp.cases(&jobs(&mut seed));
        let program = SNP.replace("PARTS", PARTS);
        differential(&program, &cases);

        let find = |name: &str| find(&cases, name);
        let entries = ["chain", "chain_ex Milan", "chain_ex Turin", "VLEK chain"];
        let valid = entries.map(|e| find(&format!("valid, {e}")));
        let mut defects = vec![];
        for (function, entries, low) in [
            (
                "pub fn verify_sev_snp_report_with_chain(",
                &entries[..1],
                0xe2u8,
            ),
            (
                "pub fn verify_sev_snp_report_with_chain_ex(",
                &entries[1..3],
                0xe2,
            ),
            (
                "pub fn verify_sev_snp_report_with_vlek_chain(",
                &entries[3..],
                0xe0,
            ),
        ] {
            let mut add = |what: &str, from: &str, to: &str, target: &str| {
                defects.push(Defect {
                    what: format!("{} {what}", function.split(['(', ' ']).nth(2).unwrap()),
                    text: swap_in(STD_TEE, function, from, to),
                    cases: entries
                        .iter()
                        .map(|e| find(&format!("{target}, {e}")))
                        .collect(),
                    kind: Kind::Verdict,
                });
            };
            for bit in 5..8 {
                let to = format!("{:#x}u8", low & !(1 << bit));
                add(
                    &format!("without FLAGS bit {bit}"),
                    &format!("{low:#x}u8"),
                    &to,
                    &format!("FLAGS bit {bit}"),
                );
            }
            for (byte, bit) in [(73, 8), (74, 23), (75, 31)] {
                let test = format!(" || raw_report[{byte}] != 0u8");
                add(
                    &format!("without FLAGS byte {byte}"),
                    &test,
                    "",
                    &format!("FLAGS bit {bit}"),
                );
            }
            if low == 0xe2 {
                add("accepts MASK_CHIP_KEY", "0xe2u8", "0xe0u8", "MASK_CHIP_KEY");
                add(
                    "accepts a zero chip_id",
                    "if chip == 0u8 {",
                    "if chip != chip {",
                    "zero chip_id",
                );
            } else {
                add("refuses MASK_CHIP_KEY", "0xe0u8", "0xe2u8", "MASK_CHIP_KEY");
            }
        }
        defects.push(Defect {
            what: "Turin accepts version 2".into(),
            text: swap(
                STD_TEE,
                "p.version == 2u32 || family != 26u8",
                "family != 26u8",
            ),
            cases: vec![find("version 2, chain_ex Turin")],
            kind: Kind::Verdict,
        });
        let runs = Runs::new("M151-05");
        for (i, group) in defects.chunks(9).enumerate() {
            kill(
                &format!("M151-05.{}", i + 1),
                "std.tee",
                &program,
                &valid,
                group,
                &runs,
            );
        }
        let all = |name: &str| entries.map(|e| find(&format!("{name}, {e}"))).to_vec();
        let parser = [("4", "version != 3u32 && version != 4u32 && "), ("3", "")];
        let parser = parser.map(|(version, to)| Defect {
            what: format!("parser changes the rule for version {version}"),
            text: swap(CORE_TEE, "version != 3u32 && ", to),
            cases: all(&format!("version {version}")),
            kind: Kind::Verdict,
        });
        kill("M151-05 core", "core.tee", &program, &valid, &parser, &runs);
        runs.finish();

        // `x509.sx` line 120. These defects still refuse `00 00 FF`.
        let sign = "b[off] >= 128u8 || ";
        let minimal = "(n > 1usize && b[off] == 0u8 && b[off + 1] < 128u8)";
        let rule = format!("(!legacy_serial && ({sign}{minimal}))");
        let both = [&valid[..], &all("INTEGER 00 00 FF")].concat();
        let names: Vec<_> = DER[..5].iter().map(|d| d.0).collect();
        let defects: Vec<_> = [
            ("no INTEGER check", "false".to_owned(), &names[..]),
            (
                "negative INTEGER accepted",
                rule.replace(sign, ""),
                &names[..2],
            ),
            (
                "INTEGER 80 accepted",
                rule.replace("b[off] >= 128u8", "b[off] > 128u8"),
                &names[..1],
            ),
            (
                "INTEGER with a leading zero accepted",
                rule.replace(minimal, "false"),
                &names[2..5],
            ),
            (
                "INTEGER 00 7F accepted",
                rule.replace("< 128u8", "< 127u8"),
                &names[4..5],
            ),
            (
                "INTEGER 00 00 accepted",
                rule.replace(
                    "b[off + 1] < 128u8",
                    "b[off + 1] != 0u8 && b[off + 1] < 128u8",
                ),
                &names[2..3],
            ),
        ]
        .into_iter()
        .map(|(what, to, names)| Defect {
            what: what.into(),
            text: swap(STD_X509, &rule, &to),
            cases: names.iter().flat_map(|n| all(n)).collect(),
            kind: Kind::Verdict,
        })
        .collect();
        let runs = Runs::new("M151-06");
        kill(
            "M151-06",
            "std.crypto.x509",
            &program,
            &both,
            &defects,
            &runs,
        );
        runs.finish();
    }

    /// A measurement report with these opaque entries after the firmware entry.
    fn spdm(entries: &[(u16, &[u8])]) -> Bytes {
        let mut opaque = [&[20, 0, 48, 0][..], &[9; 48]].concat();
        for (id, value) in entries {
            opaque.extend(id.to_le_bytes());
            opaque.extend(u16::try_from(value.len()).unwrap().to_le_bytes());
            opaque.extend_from_slice(value);
        }
        let mut raw = vec![17, 224, 1, 255];
        raw.extend([7; 32]);
        raw.extend([3, 17, 96, 0, 3, 1, 9, 0, 0, 1, 1, 5, 0, 1, 2, 0, 11, 12]);
        raw.extend([8; 32]);
        raw.extend(u16::try_from(opaque.len()).unwrap().to_le_bytes());
        raw.extend(opaque);
        raw
    }
    #[test]
    fn m151_07_opaque_version_entry() {
        const ID: u16 = NVIDIA_OPAQUE_FIELD_ID_VERSION;
        let mut seed = Seed::new();
        let mut cases = vec![];
        let mut add = |name: &str, entries: &[(u16, &[u8])], ok: bool| {
            let mut raw = spdm(entries);
            raw.extend([0; 96]);
            cases.push(case(name.into(), 0, raw, ok));
        };
        add("no version", &[], true);
        let any = (0..30).map(|_| u16::from_le_bytes(seed.bytes()));
        for v in (0..=5).chain([255, 256, 512, 65_535]).chain(any) {
            let ok = v <= NVIDIA_OPAQUE_LEGACY_MAX_VERSION;
            add(&format!("version {v}"), &[(ID, &v.to_le_bytes())], ok);
        }
        for n in [0, 1, 3, 4, 8] {
            assert_ne!(n, NVIDIA_OPAQUE_VERSION_LEN);
            add(
                &format!("version of {n} bytes"),
                &[(ID, &[0; 8][..n])],
                false,
            );
        }
        let one: &[u8] = &[1, 0];
        add("two versions", &[(ID, one), (ID, one)], false);
        add(
            "two versions with an entry between",
            &[(ID, one), (35, &[3; 5]), (ID, one)],
            false,
        );
        add(
            "version 3 in other entries",
            &[(33, &[3, 0]), (ID, one), (35, &[3, 0])],
            true,
        );
        differential(OPAQUE, &cases);
        let find = |name: &str| find(&cases, name);
        let defects = [
            (
                "later version accepted",
                "if ver > 2u16 {",
                "if ver > 3u16 {",
                "version 3",
            ),
            (
                "version not checked",
                "if ver > 2u16 {",
                "if ver == 3u16 {",
                "version 65535",
            ),
            (
                "version 2 refused",
                "if ver > 2u16 {",
                "if ver > 1u16 {",
                "version 2",
            ),
            (
                "duplicate accepted",
                "if seen_ver || n != 2usize {",
                "if n != 2usize {",
                "two versions",
            ),
            (
                "short entry accepted",
                "seen_ver || n != 2usize",
                "seen_ver || n > 2usize",
                "version of 1 bytes",
            ),
            (
                "long entry accepted",
                "seen_ver || n != 2usize",
                "seen_ver || n < 2usize",
                "version of 3 bytes",
            ),
        ]
        .map(|(what, from, to, target)| Defect {
            what: what.into(),
            text: swap(CORE_TEE, from, to),
            cases: vec![find(target)],
            kind: Kind::Verdict,
        });
        let runs = Runs::new("M151-07");
        kill(
            "M151-07",
            "core.tee",
            OPAQUE,
            &[find("no version"), find("version 1")],
            &defects,
            &runs,
        );
        runs.finish();
    }

    const NAMES: [&str; 5] = ["leaf", "brom", "device", "intermediate", "root"];
    const FLAGS: (u8, &[u8]) = (0x87, &[0, 0x80]);
    /// `DiceTcbInfo` with these fields after the firmware digests.
    fn dice(fields: &[(u8, &[u8])]) -> Bytes {
        let hash = oid(&[96, 134, 72, 1, 101, 3, 4, 2, 2]);
        let list = [
            seq(&[hash.clone(), der(4, &[9; 48])]),
            seq(&[hash, der(4, &[0; 48])]),
        ];
        let mut all = vec![der(0xa6, &list.concat())];
        all.extend(fields.iter().map(|(tag, value)| der(*tag, value)));
        ext(&[103, 129, 5, 5, 4, 1, 1], true, &seq(&all))
    }
    struct Gpu {
        f: Fixture,
        keys: [Bytes; 5],
        certs: [Bytes; 5],
        crls: [Bytes; 2],
    }
    impl Gpu {
        fn new() -> Self {
            let f = Fixture::new();
            let keys = NAMES.map(|name| {
                let curve = "ec_paramgen_curve:secp384r1";
                f.openssl(
                    &[
                        "genpkey",
                        "-algorithm",
                        "EC",
                        "-pkeyopt",
                        curve,
                        "-out",
                        name,
                    ],
                    &[],
                );
                f.openssl(&["pkey", "-in", name, "-pubout", "-outform", "DER"], &[])
            });
            let crls = ["root", "intermediate"].map(|n| f.crl(n, int(99)));
            let mut gpu = Self {
                f,
                keys,
                certs: [const { vec![] }; 5],
                crls,
            };
            gpu.certs = [0, 1, 2, 3, 4].map(|i| gpu.cert(i, &dice(&[]), None));
            gpu
        }
        fn cert(&self, i: usize, identity: &[u8], extra: Option<Bytes>) -> Bytes {
            let parent = NAMES[(i + 1).min(4)];
            let mut fields = if i == 0 {
                vec![
                    ext(&[85, 29, 19], true, &seq(&[])),
                    ext(&[85, 29, 15], true, &der(3, &[7, 128])),
                    identity.to_vec(),
                ]
            } else {
                let mut ca = ca_ext(u8::try_from(i - 1).unwrap());
                if i < 3 {
                    ca[1] = ext(&[85, 29, 15], true, &der(3, &[2, 4]));
                }
                ca
            };
            fields.extend(extra);
            let alg = seq(&[oid(&[42, 134, 72, 206, 61, 4, 3, 3])]);
            let tbs = seq(&[
                der(160, &int(2)),
                int(u8::try_from(5 - i).unwrap()),
                alg.clone(),
                dn(parent),
                seq(&[der(23, b"240101000000Z"), der(23, b"350101000000Z")]),
                dn(NAMES[i]),
                self.keys[i].clone(),
                der(163, &seq(&fields)),
            ]);
            let mut sig = vec![0];
            sig.extend(self.f.openssl(&["dgst", "-sha384", "-sign", parent], &tbs));
            seq(&[tbs, alg, der(3, &sig)])
        }
        fn case(&self, job: &GpuJob) -> Case {
            let mut chain = self.certs.clone();
            if let Some(identity) = &job.identity {
                chain[0] = self.cert(0, identity, None);
            }
            if let Some((i, extra)) = &job.extra {
                chain[*i] = self.cert(*i, &dice(&[]), Some(extra.clone()));
            }
            let mut report = spdm(&job.opaque.map_or(vec![], |v| vec![(34, v)]));
            let digest = self
                .f
                .openssl(&["dgst", "-sha384", "-binary"], &report[45..54]);
            report.extend(signature(&self.f, "leaf", &report));
            let pem = chain.each_ref().map(|c| self.f.pem(c)).concat();
            let mut raw = b"SXGA".to_vec();
            raw.extend(1u32.to_le_bytes());
            raw.extend(3u32.to_le_bytes());
            raw.extend([7; 32]);
            for part in [&report, &pem] {
                raw.extend(u32::try_from(part.len()).unwrap().to_le_bytes());
            }
            raw.extend(&report);
            raw.extend(pem);
            // A changed root must also be the trust anchor.
            let [a, b] = &self.crls;
            let parts = pack([&raw, &chain[4], a, b, &[7; 32], &[9; 48], &digest, &[]]);
            case(job.name.clone(), 0, parts, job.ok)
        }
    }
    #[derive(Default)]
    struct GpuJob {
        name: String,
        identity: Option<Bytes>,
        extra: Option<(usize, Bytes)>,
        opaque: Option<&'static [u8]>,
        ok: bool,
    }
    #[test]
    fn m151_08_blackwell_dice_and_tcb_info() {
        const MASK: u8 = 0x8a;
        const OPMODE: u8 = TCG_DICE_FLAGS_MASK_OPMODE_BITS;
        let mut seed = Seed::new();
        let gpu = Gpu::new();
        let full: (u8, &[u8]) = (MASK, &[0, OPMODE]);
        let mut jobs = vec![GpuJob {
            name: "valid".into(),
            ok: true,
            ..GpuJob::default()
        }];
        let mut add = |name: &str, fields: &[(u8, &[u8])], ok: bool| {
            let identity = Some(dice(fields));
            jobs.push(GpuJob {
                name: name.into(),
                identity,
                ok,
                ..GpuJob::default()
            });
        };
        add("[7]", &[FLAGS], true);
        add("[7] and [10]", &[FLAGS, full], true);
        add("empty [7] and [10]", &[(0x87, &[0]), full], true);
        add("[10] without [7]", &[full], false);
        add("two [10]", &[FLAGS, full, full], false);
        add("two [7]", &[FLAGS, FLAGS], false);
        add("[10] before [7]", &[full, FLAGS], false);
        add("minimal 04 70", &[FLAGS, (MASK, &[4, 0x70])], true);
        add("two mask bytes", &[FLAGS, (MASK, &[0, 0x70, 0xff])], true);
        for (name, mask) in [("bit 1", 0x30), ("bit 2", 0x50), ("bit 3", 0x60)] {
            add(
                &format!("mask without {name}"),
                &[FLAGS, (MASK, &[0, mask])],
                false,
            );
        }
        for (name, bad) in [
            ("empty mask", &[][..]),
            ("mask without bits", &[0]),
            ("8 unused bits", &[8, 0x70]),
            ("unused bit set", &[1, 0x71]),
        ] {
            add(name, &[FLAGS, (MASK, bad)], false);
        }
        for trial in 0..24 {
            let unused = u8::try_from(seed.below(10)).unwrap();
            let mask = seed.byte() | if trial % 2 == 0 { OPMODE } else { 0 };
            let mask = if trial % 4 == 0 {
                mask & (0xff << unused.min(7))
            } else {
                mask
            };
            let ok = unused < 8 && mask & ((1 << unused) - 1) == 0 && mask & OPMODE == OPMODE;
            let name = format!("trial {trial}, mask {unused:02x} {mask:02x}");
            add(&name, &[FLAGS, (MASK, &[unused, mask])], ok);
        }
        // `extension` puts one more extension in each certificate of the chain.
        let banned = &TCG_DICE_OID_MULTI_TCB_INFO_COMP_DER[2..];
        for (what, id, critical, ok) in [
            ("MultiTcbInfoComp", banned, false, false),
            ("critical MultiTcbInfoComp", banned, true, false),
            (
                "benign extension",
                &[43, 6, 1, 4, 1, 134, 141, 31, 1][..],
                false,
                true,
            ),
        ] {
            for (i, cert) in NAMES.iter().enumerate() {
                let extra = Some((i, ext(id, critical, &seq(&[]))));
                jobs.push(GpuJob {
                    name: format!("{what} in {cert}"),
                    extra,
                    ok,
                    ..GpuJob::default()
                });
            }
        }
        for (name, opaque, ok) in [
            ("report version 2", &[2, 0], true),
            ("report version 3", &[3, 0], false),
        ] {
            jobs.push(GpuJob {
                name: name.into(),
                opaque: Some(opaque),
                ok,
                ..GpuJob::default()
            });
        }
        let cases = each(&jobs, |job| gpu.case(job));
        let program = GPU.replace("PARTS", PARTS);
        differential(&program, &cases);

        let function = "fn blackwell_dice(";
        let mask = "(b[field.off + 1] & 112u8) != 112u8";
        let order = "id < next || ";
        let flags = "!has_flags || ";
        let unused = "(b[field.end - 1] & ((1u8 << unused) - 1u8)) != 0u8";
        let edit = |from: &str, to: &str| swap_in(STD_X509, function, from, to);
        let benign: Vec<_> = NAMES
            .iter()
            .map(|c| format!("benign extension in {c}"))
            .collect();
        let mut valid: Vec<_> = benign.iter().map(|n| find(&cases, n)).collect();
        valid.push(find(&cases, "[7] and [10]"));
        let comp: Vec<_> = NAMES
            .iter()
            .map(|c| format!("MultiTcbInfoComp in {c}"))
            .collect();
        let comp: Vec<_> = comp.iter().map(String::as_str).collect();
        let defects: Vec<_> = [
            (
                "repeated field accepted",
                edit(order, ""),
                &["two [10]", "two [7]"][..],
            ),
            (
                "order of [7] and [10] not checked",
                swap_in(&edit(order, ""), function, flags, ""),
                &["[10] before [7]"],
            ),
            (
                "[10] without [7] accepted",
                edit(flags, ""),
                &["[10] without [7]"],
            ),
            (
                "minimal BIT STRING refused",
                edit("b[field.off] > 7u8", "b[field.off] > 3u8"),
                &["minimal 04 70"],
            ),
            (
                "unused bits not checked",
                edit(unused, "false"),
                &["unused bit set"],
            ),
            (
                "mask bit 1 not checked",
                edit(mask, "(b[field.off + 1] & 48u8) != 48u8"),
                &["mask without bit 1"],
            ),
            (
                "mask bit 2 not checked",
                edit(mask, "(b[field.off + 1] & 80u8) != 80u8"),
                &["mask without bit 2"],
            ),
            (
                "mask bit 3 not checked",
                edit(mask, "(b[field.off + 1] & 96u8) != 96u8"),
                &["mask without bit 3"],
            ),
            (
                "MultiTcbInfoComp accepted",
                swap(STD_X509, " || ct_eq(id, compressed[..])", ""),
                &comp,
            ),
        ]
        .into_iter()
        .map(|(what, text, names)| Defect {
            what: what.into(),
            text,
            cases: names.iter().map(|n| find(&cases, n)).collect(),
            kind: Kind::Verdict,
        })
        .collect();
        let runs = Runs::new("M151-08");
        kill(
            "M151-08",
            "std.crypto.x509",
            &program,
            &valid,
            &defects,
            &runs,
        );
        runs.finish();
    }
}

/// The stack budget must see the sum of a call chain, not only each frame.
mod stack {
    use super::{Seed, X86, each, wasi};
    use std::{collections::BTreeMap, fmt::Write};

    const ERROR: &str = "E0606_STACK_BUDGET_EXCEEDED";
    /// The label, the mode and if the target is freestanding.
    type Target = (&'static str, &'static str, bool);
    const TARGETS: [Target; 3] = [
        ("--dev", "--dev", false),
        ("--release", "--release", false),
        ("freestanding --release", "--release", true),
    ];
    /// Build an object with a stack limit and return the output.
    fn object(d: &wasi::Temp, target: Target, limit: u64, error: Option<&str>) -> String {
        let limit = format!("--max-stack-bytes={limit}");
        let mut args = vec![
            "build",
            "m.sx",
            target.1,
            "--no-cache",
            "--emit=obj",
            &limit,
        ];
        if target.2 {
            args.push("--freestanding");
        }
        d.run(&args, if target.2 { X86 } else { "" }, error)
    }
    fn number(text: &str, before: &str) -> u64 {
        let (_, tail) = text
            .split_once(before)
            .unwrap_or_else(|| panic!("{before}: {text}"));
        let end = tail.find(|c: char| !c.is_ascii_digit()).unwrap();
        tail[..end].parse().unwrap()
    }
    /// A function with one large frame. The two calls of a long callee keep
    /// `clang` from inlining it, so its frame stays separate.
    fn large(name: &str, calls: &str) -> String {
        let mut steps = String::new();
        for i in 0..40 {
            let (a, b, c) = (i * 37 % 2_000, i * 91 % 2_000, i * 53 % 2_000);
            let shift = i % 20;
            write!(
                steps,
                "b[{a}]=b[{a}]^b[{b}];x=x^((b[{c}] as u32)<<{shift}u32);"
            )
            .unwrap();
        }
        format!(
            "fn {name}(let s:Slice[u8])->u32{{var b=[1u8;2000];var x=1u32;for i in 0..2000{{b[i]=s[i%s.len];}}{steps}{calls}x}}"
        )
    }
    /// The frame of each function from `silexc inspect`. The report has no mode,
    /// because both host backends use the same estimate for the budget.
    fn inspected(d: &wasi::Temp, name: &str) -> u64 {
        let text = d.run(&["inspect", "--json", "m.sx", "--no-cache"], "", None);
        let (_, functions) = text.split_once("\"functions\":").unwrap();
        let head = format!("{{\"name\":\"{name}\",");
        assert_eq!(functions.matches(&head).count(), 1, "{name}");
        number(functions.split_once(&head).unwrap().1, "\"frame_bytes\":")
    }
    /// The frames that `clang` wrote to `.stack_sizes` of an x86-64 ELF object.
    /// This decoder does not use the one in the compiler.
    fn stack_sizes(elf: &[u8]) -> BTreeMap<String, u64> {
        let get = |at: usize, len: usize| {
            let bytes = elf[at..at + len].iter().rev();
            let n = bytes.fold(0u64, |n, b| n << 8 | u64::from(*b));
            usize::try_from(n).unwrap()
        };
        assert_eq!(elf[..6], *b"\x7fELF\x02\x01");
        assert_eq!((get(18, 2), get(58, 2)), (62, 64));
        let headers = (0..get(60, 2)).map(|i| get(40, 8) + 64 * i);
        let headers: Vec<_> = headers.collect();
        let string = |table: usize, at: usize| {
            let text = &elf[get(headers[table] + 24, 8) + at..];
            let end = text.iter().position(|b| *b == 0).unwrap();
            String::from_utf8(text[..end].to_vec()).unwrap()
        };
        // The type, section and value of a symbol, and its name.
        let symbol = |table: usize, i: usize| {
            let at = get(headers[table] + 24, 8) + 24 * i;
            let place = (get(at + 4, 1) & 15, get(at + 6, 2), get(at + 8, 8));
            (place, string(get(headers[table] + 40, 4), get(at, 4)))
        };
        let mut out = BTreeMap::new();
        for &rela in headers.iter().filter(|h| get(**h + 4, 4) == 4) {
            let target = headers[get(rela + 44, 4)];
            if string(get(62, 2), get(target, 4)) != ".stack_sizes" {
                continue;
            }
            let table = get(rela + 40, 4);
            let symbols = get(headers[table] + 32, 8) / 24;
            let relocations = get(rela + 24, 8);
            for i in 0..get(rela + 32, 8) / 24 {
                let at = relocations + 24 * i;
                // `R_X86_64_64` against a function or its section.
                assert_eq!(get(at + 8, 4), 1);
                let ((_, section, value), _) = symbol(table, get(at + 12, 4));
                let place = (2, section, value + get(at + 16, 8));
                let mut names = (0..symbols).map(|i| symbol(table, i));
                let (_, name) = names.find(|s| s.0 == place).unwrap();
                let record = get(target + 24, 8) + get(at, 8) + 8;
                let mut size = 0;
                for (i, byte) in elf[record..].iter().enumerate() {
                    size |= u64::from(byte & 127) << (7 * i);
                    if byte & 128 == 0 {
                        break;
                    }
                }
                assert!(out.insert(name, size).is_none());
            }
        }
        out
    }
    /// Each frame is below the limit and the sum is above it.
    #[test]
    fn calibration() {
        const LIMIT: u64 = 4_000;
        let _seed = Seed::new();
        let callee = large("callee", "");
        let alone = large("caller", "");
        let calls = "x=x^callee(b[..]);x=x^callee(b[1..]);";
        let both = format!("{callee} export \"C\" {}", large("caller", calls));
        let programs = [
            format!("export \"C\" {callee}"),
            format!("export \"C\" {alone}"),
            both,
        ];
        each(&TARGETS, |&target| {
            let measure = |src: &str, limit: u64| {
                let d = wasi::temp();
                d.source(src);
                let text = object(&d, target, limit, Some(ERROR));
                (d, number(&text, " requires "))
            };
            let [a, b] = [&programs[0], &programs[1]].map(|src| measure(src, 1));
            // Both frames alone fit this limit, so the error is for the chain.
            let sum = measure(&programs[2], a.1.max(b.1));
            let label = target.0;
            eprintln!(
                "{label}: callee {} B, caller {} B, chain {} B, limit {LIMIT} B",
                a.1, b.1, sum.1
            );
            assert!(a.1 < LIMIT && b.1 < LIMIT && sum.1 > LIMIT, "{label}");
            assert!(sum.1 >= a.1 + b.1, "{label}");
            // The caller has a larger frame with the two calls than alone, so read
            // both frames from the program with the chain.
            let frames = ["callee", "caller"].map(|name| inspected(&sum.0, name));
            eprintln!("{label}: frames of callee and caller in the combined build {frames:?} B");
            assert!(frames[0] < LIMIT && frames[1] < LIMIT, "{label}");
            assert!(frames[0] + frames[1] > LIMIT, "{label}");
            // The build of this target uses exactly these two frames.
            assert_eq!(frames[0] + frames[1], sum.1, "{label}");
            for (d, size) in [&a, &b] {
                object(d, target, LIMIT, None);
                object(d, target, *size, None);
            }
            for limit in [a.1.max(b.1), LIMIT, sum.1 - 1] {
                let text = object(&sum.0, target, limit, Some(ERROR));
                let message = format!(
                    "caller -> callee requires {} bytes (budget {limit} bytes)",
                    sum.1
                );
                assert!(text.contains(&message), "{label} {text}");
            }
            for limit in [sum.1, sum.1 + 1] {
                object(&sum.0, target, limit, None);
            }
            if target.2 {
                let frames = stack_sizes(&std::fs::read(sum.0.0.join("m.o")).unwrap());
                // `callee` is the first function in the IR.
                let names: Vec<_> = frames.keys().map(String::as_str).collect();
                assert_eq!(names, ["caller", "sx.0"], "{label}");
                let frames = [frames["sx.0"], frames["caller"]];
                eprintln!("{label}: `.stack_sizes` of callee and caller {frames:?} B");
                assert!(frames[0] < LIMIT && frames[1] < LIMIT, "{label}");
                assert!(frames[0] + frames[1] > LIMIT, "{label}");
                assert!(frames[0] + frames[1] <= sum.1, "{label}");
            }
        });
    }
    /// No limit accepts a chain without a known size.
    #[test]
    fn unresolved_frames() {
        let _seed = Seed::new();
        let programs = [
            (
                "recursion",
                "fn r(copy n:u32)->u32{if n==0u32{0u32}else{r(n-1u32)}} export \"C\" fn probe(copy n:u32)->u32{r(n)}",
                "recursive call graph has unbounded stack usage",
            ),
            (
                "mutual recursion",
                "fn a(copy n:u32)->u32{if n==0u32{0u32}else{b(n-1u32)}} fn b(copy n:u32)->u32{if n==0u32{1u32}else{a(n-1u32)}} export \"C\" fn probe(copy n:u32)->u32{a(n)}",
                "recursive call graph has unbounded stack usage",
            ),
            (
                "external call",
                "extern \"C\" cap(Unsafe) {fn outside(let n:u32);} export \"C\" fn probe(let u:cap Unsafe,copy n:u32){outside(n);}",
                "unknown external stack usage for outside",
            ),
        ];
        let jobs: Vec<_> = programs
            .iter()
            .flat_map(|p| TARGETS.map(|target| (p, target)))
            .collect();
        each(&jobs, |((name, src, message), target)| {
            let d = wasi::temp();
            let manifest = r#"[package]
name = "m"
version = "0.1.0"
[policy]
capabilities = ["Unsafe"]
trusted_ffi_files = ["m.sx"]
[[ffi_imports]]
symbol = "outside"
caps = ["Unsafe"]
params = ["let u32@host"]
"#;
            // A manifest cannot list an import that the program does not have.
            if src.contains("outside") {
                std::fs::write(d.0.join("silex.toml"), manifest).unwrap();
            }
            d.source(src);
            for limit in [1, 16_384, 1 << 30] {
                let text = object(&d, *target, limit, Some(ERROR));
                assert!(text.contains(message), "{name} {} {text}", target.0);
            }
        });
    }

    /// A name, the imports, the body that sets `ok`, and the limit in bytes.
    type Entry = (String, String, String, u64);
    fn entries() -> Vec<Entry> {
        let mut out = vec![];
        for (name, args, limit) in [
            (
                "verify_sev_snp_report_with_vlek_chain",
                "b[..],b[..],b[..],b[..],b[..],1800000000u64,0u8,b[..],b[..],b[..48],0u64",
                48_128,
            ),
            (
                "verify_blackwell_gpu_evidence_v1",
                "b[..],b[..],b[..],b[..],1800000000u64,b[..32],b[..48],b[..48]",
                73_728,
            ),
            (
                "verify_tdx_quote_v5_with_pcs",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0]",
                98_304,
            ),
            (
                "verify_tdx_quote_v5_with_pcs_ex",
                "b[..],b[..],b[..],b[..],b[..],b[..],b[..],1800000000u64,1u32,b[..],b[..48],false,b[..0],true",
                98_304,
            ),
        ] {
            let body = format!(
                "let b=[0u8;64];let ok=match {name}({args}){{Option::None=>false,Option::Some(id)=>true}};"
            );
            out.push((
                name.into(),
                format!("import std.tee {{{name}}}"),
                body,
                limit,
            ));
        }
        for (name, local, args) in [
            (
                "snp_channel_seal_key_request",
                "",
                "1u32,9u64,0u32,0u32,0u64,inout page[..]",
            ),
            (
                "snp_channel_open_key_response",
                "var key:[u8;32]@enclave=[0u8;32];",
                "page[..],inout key[..]",
            ),
            (
                "snp_channel_seal_report_request_ex",
                "let data=[0u8;64];",
                "data[..],0u32,2u8,inout page[..]",
            ),
            (
                "snp_channel_open_report_response",
                "var report=[0u8;1184];",
                "page[..],inout report[..]",
            ),
        ] {
            let body = format!(
                "let d=cap_declassify(root);var ch:SnpGuestChannel@enclave=snp_channel();var page=[0u8;4096];{local}let ok={name}(inout ch,{args},d);snp_channel_drop(sink ch);"
            );
            let import =
                format!("import std.tee {{SnpGuestChannel,snp_channel,snp_channel_drop,{name}}}");
            out.push((name.into(), import, body, 16_384));
        }
        for alg in ["aes256_gcm", "chacha20_poly1305"] {
            for (op, args) in [
                ("open", "c[..],t[..],inout p[..]"),
                ("seal", "p[..],inout c[..],inout t[..]"),
            ] {
                let name = format!("{alg}_{op}_enclave");
                let body = format!(
                    "let d=cap_declassify(root);var k:[u8;32]@enclave=[0u8;32];var p:[u8;17]@enclave=[1u8;17];let n=[0u8;12];var c=[0u8;17];var t=[0u8;16];let ok={name}(k[..],n[..],n[..],{args},d);secure_zero(inout p[..]);secure_zero(inout k[..]);"
                );
                out.push((
                    name.clone(),
                    format!("import std.crypto.aead {{{name}}}"),
                    body,
                    8_192,
                ));
            }
        }
        out
    }
    #[test]
    fn ceilings() {
        let _seed = Seed::new();
        let entries = entries();
        assert_eq!(entries.len(), 12);
        let jobs: Vec<_> = entries
            .iter()
            .flat_map(|e| TARGETS.map(|target| (e, target)))
            .collect();
        let lines = each(
            &jobs,
            |((name, import, body, limit), (label, mode, bare))| {
                let d = wasi::temp();
                d.grant("\"Declassify\"");
                d.source(&if *bare {
                format!("{import} fn main(sink root:RootCap){{{body}if ok{{trap();}}}}")
            } else {
                format!("{import} fn main(sink root:RootCap)->i32{{{body}if ok{{1i32}}else{{0i32}}}}")
            });
                let build = |limit: u64, error| {
                    let limit = format!("--max-stack-bytes={limit}");
                    let mut args = vec!["build", "m.sx", mode, "--no-cache", "--emit=exe", &limit];
                    if *bare {
                        args.extend(["--freestanding", "--boot-format=pvh"]);
                    }
                    d.run(&args, if *bare { X86 } else { "" }, error)
                };
                // A freestanding build also checks the frames that `clang` made.
                let text = build(*limit, None);
                assert!(
                    !text.contains("unbounded") && !text.contains("\"frame_bytes\":null"),
                    "{text}"
                );
                let size = number(&text, "\"max_call_chain_bytes\":");
                assert!(size > 0 && size <= *limit, "{name} {label} {size}");
                build(size - 1, Some(ERROR));
                format!("{name}, {label}: {size} of {limit} bytes")
            },
        );
        for line in lines {
            eprintln!("ceiling: {line}");
        }
    }
}

/// The images, sizes and inventory of the release.
#[allow(dead_code)]
mod images {
    use super::{machine, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");
    pub fn frozen() {
        // PVH and one vCPU of each IGVM type, then the shared windows.
        check_private_images();
        check_baseline();
    }
}
mod release {
    use super::tee_abi_ref::*;
    use super::{Seed, each, image, images, sha256, wasi};
    use std::{fs, path::PathBuf, process::Command};
    include!("common/release_sizes.rs");

    fn root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
    }
    #[test]
    fn frozen_digests() {
        let _seed = Seed::new();
        images::frozen();
        let pins = [
            (
                "sev-snp",
                2,
                M134_BASELINE_SNP_V2_LEN,
                M134_BASELINE_SNP_V2_SHA256,
            ),
            (
                "sev-snp",
                64,
                M134_BASELINE_SNP_V64_LEN,
                M134_BASELINE_SNP_V64_SHA256,
            ),
            (
                "tdx",
                2,
                M134_BASELINE_TDX_V2_LEN,
                M134_BASELINE_TDX_V2_SHA256,
            ),
            (
                "tdx",
                64,
                M134_BASELINE_TDX_V64_LEN,
                M134_BASELINE_TDX_V64_SHA256,
            ),
        ];
        each(&pins, |&(tee, n, len, hash)| {
            let (tee, count) = (format!("--boot-tee={tee}"), format!("--boot-vcpus={n}"));
            let bytes = image(M134_BASELINE_SOURCE, &["--boot-format=igvm", &tee, &count]);
            assert_eq!(bytes.len(), len, "{tee} {n}");
            assert_eq!(sha256::digest(bytes), hash, "{tee} {n}");
        });
    }
    #[test]
    fn release_sizes() {
        let _seed = Seed::new();
        check_release_sizes();
    }
    /// CI and the release run this gate and the mandatory MLIR 18 smoke test.
    #[test]
    fn workflows() {
        let _seed = Seed::new();
        for (file, lists) in [("ci.yml", 5), ("release.yml", 3)] {
            let text = fs::read_to_string(root().join(".github/workflows").join(file)).unwrap();
            let gate = format!("--test {}", super::GATE);
            assert_eq!(text.matches(&gate).count(), lists, "{file}");
            let smoke = "bash scripts/mlir18-smoke.sh ./target/release/silexc";
            let line = |l: &&str| l.trim().trim_start_matches("run: ") == smoke;
            assert_eq!(text.lines().filter(line).count(), 1, "{file}");
        }
    }
    /// No new dependency, unsafe Rust or diagnostic code, and one version.
    #[test]
    fn inventory() {
        let _seed = Seed::new();
        let lock = fs::read_to_string(root().join("Cargo.lock")).unwrap();
        let mut internal = 0;
        let mut external = vec![];
        for package in lock.split("[[package]]\n").skip(1) {
            let field = |name: &str| {
                let prefix = format!("{name} = \"");
                let line = package.lines().find_map(|l| l.strip_prefix(&prefix));
                line.map(|l| l.trim_end_matches('"').to_owned())
            };
            if field("source").is_some() {
                external.push(["name", "version", "source", "checksum"].map(|k| field(k).unwrap()));
            } else {
                assert_eq!(field("version").as_deref(), Some("2.19.0"));
                internal += 1;
            }
        }
        assert_eq!((external.len(), internal), (44, 10));
        external.sort_unstable();
        let rows: String = external.iter().map(|r| r.join("\t") + "\n").collect();
        let digest = include_str!("fixtures/cargo_lock_external.sha256").trim();
        assert_eq!(sha256::digest(rows.into_bytes()), digest);
        let mut crates = 0;
        for dir in fs::read_dir(root().join("crates")).unwrap() {
            let src = dir.unwrap().path().join("src");
            for name in ["lib.rs", "main.rs"] {
                if let Ok(text) = fs::read_to_string(src.join(name)) {
                    let forbid = text.lines().any(|l| l == "#![forbid(unsafe_code)]");
                    assert!(forbid, "{}", src.join(name).display());
                    crates += 1;
                }
            }
        }
        assert_eq!(crates, 10);
        let codes: Vec<_> = silex_diag::ErrorCode::ALL
            .iter()
            .map(|c| c.as_str())
            .collect();
        let count = |prefix| codes.iter().filter(|c| c.starts_with(prefix)).count();
        assert_eq!((count("E"), count("W"), codes.len()), (109, 2, 111));
        let out = Command::new(env!("CARGO_BIN_EXE_silexc"))
            .arg("--version")
            .output()
            .unwrap();
        assert!(out.status.success());
        assert_eq!(String::from_utf8(out.stdout).unwrap(), "silexc 2.19.0\n");
    }
}
