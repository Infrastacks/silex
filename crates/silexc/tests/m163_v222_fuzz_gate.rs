//! M163 release gate.
#![forbid(unsafe_code)]
#![allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[path = "../src/sha256.rs"]
mod sha256;
#[rustfmt::skip]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[path = "common/wasi.rs"]
mod wasi;
use std::{fs, process::Command};
const X86: &str = "x86_64-unknown-none-elf";
const MODES: [&str; 2] = ["--dev", "--release"];
const DEFAULT_SEED: u64 = 0x511e_7222;
const GATE: &str = "m163_v222_fuzz_gate";

include!("common/fuzz_gate.rs");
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
const VERSION: &str = "2.22.0";
include!("common/release_regression.rs");

include!("common/v221_boundaries.rs");
const TLS: &str = include_str!("../std/tls.sx");
const X509: &str = include_str!("../std/crypto/x509.sx");

#[test]
fn boundaries() {
    let _seed = Seed::new();
    // Function, root IR, hosted budget with probe, bare ELF budget (zero for hosted-only TLS).
    let entries = [
        ("x509_verify_ocsp_with_meta", 38656, 39008, 43680),
        ("x509_verify_ocsp", 39472, 39824, 44544),
        ("x509_verified_chain_depth", 208, 304, 1344),
        ("x509_verified_pin_index", 96, 192, 1344),
        ("tls_set_alpn", 1776, 2016, 0),
        ("tls_alpn_protocol", 768, 944, 0),
        ("tls_client_request_ocsp_staple", 480, 640, 0),
        ("tls_server_step_with_ocsp", 60352, 61024, 0),
        ("tls_server_step_mtls_with_ocsp", 60400, 61264, 0),
        ("tls_server_ocsp_verified", 208, 320, 0),
        ("tls_ticket_empty", 112, 192, 0),
        ("tls_ticket_wipe", 496, 592, 0),
        ("tls_ticket_drop", 3520, 3872, 0),
        ("tls_ticket_valid", 96, 208, 0),
        ("tls_read_with_ticket", 42608, 42864, 0),
        ("tls_client_init_resumed_strict", 42768, 43472, 0),
        ("tls_client_init_resumed_spiffe_strict", 42832, 43600, 0),
        ("tls_server_issue_ticket", 40704, 41264, 0),
        ("tls_server_step_resumable", 60384, 61184, 0),
        ("tls_server_step_mtls_resumable", 60416, 61344, 0),
        ("tls_is_resumed", 208, 320, 0),
        ("tls_resumed_peer_leaf_sha256", 624, 752, 0),
        ("tls_resumed_peer_anchor_index", 304, 400, 0),
    ];
    assert_eq!(entries.len(), 23);
    assert_eq!(
        entries
            .iter()
            .map(|e| e.0)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        23
    );
    // 23 standalone programs, five borrowed TLS probes and the owning main.
    stack::ceilings();
    stack::tls_ceilings();
    each(&entries, |&(name, ir, host, elf)| {
        let x = name.starts_with("x509");
        let source = if x { X509 } else { TLS };
        // Forward every parameter, retaining sink and inout modes.
        let sig = source
            .split_once(&format!("pub fn {name}("))
            .unwrap()
            .1
            .split_once('{')
            .unwrap()
            .0;
        let args = sig
            .split_once(')')
            .unwrap()
            .0
            .split(',')
            .filter_map(|param| {
                let (arg, _) = param.trim().split_once(':')?;
                Some(
                    arg.strip_prefix("let ")
                        .or_else(|| arg.strip_prefix("copy "))
                        .unwrap_or(arg),
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        let imports = if x {
            "std.crypto.x509 {X509ChainVerifier,X509Error,X509OcspCheck,X509RevocationStatus,x509_verify_init"
        } else {
            "std.tls {TlsStep,TlsSecrets,TlsWireBuf,TlsResumptionTicket"
        };
        let probe = format!("import {imports},{name}}}; fn probe({sig}{{{name}({args})}}");
        for (mode, bare) in [("--dev", false), ("--release", false), ("--release", true)] {
            if bare && !x {
                continue;
            }
            let d = wasi::temp();
            d.grant("\"Declassify\"");
            let mut flags = vec![mode, "--emit=obj"];
            if bare {
                flags.extend(["--target", X86, "--freestanding", "-g"]);
                let body = if name.contains("ocsp") {
                    format!("match {name}(a,b,c,n){{Ok(_)=>true,_=>false}}")
                } else {
                    format!("let v=x509_verify_init();{name}(v)>0usize")
                };
                d.source(&format!(r#"import {imports},{name}}}; export "C" fn probe(let a:Slice[u8],let b:Slice[u8],let c:Slice[u8],copy n:u64)->bool{{{body}}}"#));
            } else {
                d.source(&probe);
            }
            let report = d.run(
                &[
                    "inspect",
                    "m.sx",
                    "--json",
                    "--no-cache",
                    "--max-stack-bytes=65536",
                ],
                if bare { X86 } else { "" },
                None,
            );
            let chain = |id: &str| {
                stack::number(
                    report
                        .split_once(&format!("\"name\":\"{id}\",\"module\":"))
                        .expect(id)
                        .1,
                    "\"max_call_chain_bytes\":",
                )
            };
            let root = chain(name);
            assert_eq!(root, ir, "{name}");
            let total = if bare {
                let ceiling: u64 = (elf + 4096u64).min(65535);
                stack::exact(&d, &flags, root, ceiling)
            } else {
                assert_eq!(chain("probe"), host, "{name}");
                stack::limited(&d, &flags, host).unwrap();
                assert_eq!(
                    stack::limited(&d, &flags, host - 1),
                    Err(host),
                    "{name} {mode}"
                );
                host
            };
            assert!(root > 0 && root <= total && total < 65536);
        }
    });
    carried_boundaries();
}
struct Mutation {
    name: String,
    case: i32,
    source: String,
}
struct Group {
    control: String,
    mutants: Vec<Mutation>,
}
fn patch(src: &str, function: &str, old: &str, new: &str) -> String {
    if function == "constant" {
        return swap(src, old, new);
    }
    let start = src.find(&format!("fn {function}(")).expect(function);
    let end = start + src[start..].find("\n}").unwrap();
    let mut out = src.to_owned();
    out.replace_range(start..end, &swap(&src[start..end], old, new));
    out
}
impl Group {
    fn new(src: &str, driver: &str) -> Self {
        let (_, body) = src.split_once('\n').unwrap();
        Self {
            control: format!("{body}\n{driver}"),
            mutants: vec![],
        }
    }
    fn add(&mut self, name: &str, case: i32, function: &str, old: &str, new: &str) {
        self.mutants.push(Mutation {
            name: name.into(),
            case,
            source: patch(&self.control, function, old, new),
        });
    }
}
const COMPLETE: i32 = 91;
fn verdict(expected: &[(String, i32)], actual: &[(String, Option<i32>)]) -> bool {
    expected.len() == actual.len()
        && expected
            .iter()
            .zip(actual)
            .all(|((name, case), (got, status))| name == got && *status == Some(*case))
}
#[test]
fn harness_error_is_no_kill() {
    let _seed = Seed::new();
    let expected = vec![("a".into(), 11), ("b".into(), 12)];
    let mut actual = vec![("a".into(), Some(11)), ("b".into(), Some(12))];
    assert!(verdict(&expected, &actual));
    assert!(!verdict(&expected, &actual[..1]));
    for wrong in [None, Some(0), Some(1), Some(COMPLETE), Some(12)] {
        actual[0].1 = wrong;
        assert!(!verdict(&expected, &actual));
    }
    actual[1].1 = Some(11);
    assert!(!verdict(&expected, &actual));
}
fn run_group(group: &Group) {
    // Each group builds up to eight temporary programs at once.
    static BUILD: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _slot = BUILD
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut jobs = vec![("control", COMPLETE, &group.control)];
    jobs.extend(
        group
            .mutants
            .iter()
            .map(|m| (m.name.as_str(), m.case, &m.source)),
    );
    let mut expected = vec![];
    for (name, case, _) in &jobs {
        for mode in MODES {
            expected.push((format!("{name}{mode}"), *case));
        }
    }
    let actual: Vec<_> = each(&jobs, |(name, case, src)| {
        let d = wasi::temp();
        d.grant("\"Declassify\"");
        d.source(src);
        MODES.map(|mode| {
            let key = format!("{name}{mode}");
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
            let out = Command::new(d.0.join("out/m")).output().unwrap();
            assert!(
                out.stderr.is_empty() && out.stdout.is_empty(),
                "{key} {out:?}"
            );
            eprintln!("{key}: expected {case} got {:?}", out.status.code());
            (key, out.status.code())
        })
    })
    .into_iter()
    .flatten()
    .collect();
    assert!(verdict(&expected, &actual), "{expected:?} vs {actual:?}");
}
#[test]
fn layout_and_lists() {
    let _seed = Seed::new();
    let d = wasi::temp();
    d.source(
        r"
 import std.tls {TlsWireBuf,TlsSignKeyKind,TlsSecrets,TlsResumptionTicket};
 import std.crypto.x509 {X509ChainVerifier};
 fn main(sink root:RootCap)->i32{
 if size_of[TlsWireBuf]()!=108808usize||align_of[TlsWireBuf]()!=8usize{return 1i32;}
 if size_of[X509ChainVerifier]()!=360usize||align_of[X509ChainVerifier]()!=8usize{return 2i32;}
 if size_of[TlsSignKeyKind]()!=1usize||align_of[TlsSignKeyKind]()!=1usize{return 3i32;}
 if size_of[TlsSecrets]()!=280usize||align_of[TlsSecrets]()!=8usize{return 4i32;}
 if size_of[TlsResumptionTicket]()!=1216usize||align_of[TlsResumptionTicket]()!=8usize{return 5i32;}
 0i32
 }",
    );
    for mode in MODES {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ],
            "",
            None,
        );
        assert_eq!(
            Command::new(d.0.join("out/m")).status().unwrap().code(),
            Some(0),
            "{mode}"
        );
    }
    release::inventory();
    let codes: std::collections::BTreeSet<_> = include_str!("../../../docs/CLI_AND_DIAGNOSTICS.md")
        .lines()
        .filter_map(|l| l.strip_prefix("| `")?.split_once("` |").map(|p| p.0))
        .filter(|s| {
            s.starts_with(['E', 'W']) && s.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
        })
        .collect();
    assert_eq!(codes.len(), 111);
    for code in silex_diag::ErrorCode::ALL {
        assert!(codes.contains(code.as_str()));
    }
    let required = include_str!("m49.rs")
        .split_once("const REQUIRED: [&str; 38] = [")
        .unwrap()
        .1
        .split_once("];")
        .unwrap()
        .0;
    for workflow in [
        include_str!("../../../.github/workflows/ci.yml"),
        include_str!("../../../.github/workflows/release.yml"),
    ] {
        let lists = release::test_lists(workflow);
        assert!(!lists.is_empty());
        for name in [
            "m160_tls_alpn",
            "m161_ocsp_verify",
            "m161_ocsp_stapling",
            "m162_tls_resumption",
            GATE,
        ] {
            assert_eq!(required.matches(&format!("\"{name}\"")).count(), 1);
            for list in &lists {
                assert_eq!(list.iter().filter(|n| **n == name).count(), 1, "{name}");
            }
        }
    }
}

mod alpn {
    include!("common/alpn_cases.rs");
    pub(super) fn cases() -> [(&'static str, &'static str); 3] {
        [
            (PEERS, LOOPBACK_REUSE_AND_CLOSE),
            (PEERS, CLIENT_HELLO_ALERTS),
            (PEERS, ENCRYPTED_EXTENSION_ALERTS),
        ]
    }
}
mod staple {
    use super::{Command, wasi};
    include!("common/staple_cases.rs");
    pub(super) fn cases() -> [(&'static str, String); 2] {
        let d = wasi::temp();
        [
            (
                PEERS,
                MUTUAL_HANDSHAKE_AND_REUSE.replace("FIXTURE", &fixture(&d, true)),
            ),
            (PEERS, ENCRYPTED_WIRE_ALERTS.into()),
        ]
    }
}
mod resume {
    use super::{Command, Seed, wasi};
    fn build(d: &wasi::Temp, mode: &str) {
        d.run(
            &[
                "build",
                "m.sx",
                mode,
                "--no-cache",
                "--emit=exe",
                "--out",
                "out",
            ],
            "",
            None,
        );
    }
    include!("common/resumption_cases.rs");
    pub(super) fn setup() -> String {
        fixture(&wasi::temp())
    }
    pub(super) fn cases() -> [(&'static str, String); 4] {
        [
            (PEERS, loopback_case().replace("FIXTURE", &setup())),
            (PEERS, HELLO_AND_EXTENSION_ALERTS.into()),
            (PEERS, TICKET_POLICY_AND_FINISHED.into()),
            (PEERS, CAPTURE_GUARDS_AND_SPIFFE.into()),
        ]
    }
    #[test]
    fn lane3_live() {
        run_interop(Seed::new().byte() | 1);
    }
    #[test]
    fn lane3_single_use() {
        check_linear_ticket();
    }
}
// Name, expected process exit, function, unique source fragment, replacement.
type Change = (&'static str, i32, &'static str, &'static str, &'static str);
const ALPN: &[&[Change]] = &[
    &[
        (
            "offer-limit",
            75,
            "valid_alpn_list",
            "protocols.len > TLS_ALPN_MAX_OFFER_BYTES",
            "protocols.len > 129usize",
        ),
        (
            "name-limit",
            76,
            "valid_alpn_list",
            "n > TLS_ALPN_MAX_PROTOCOL_LEN",
            "n > 65usize",
        ),
        (
            "count-limit",
            77,
            "valid_alpn_list",
            "count == TLS_ALPN_MAX_PROTOCOLS",
            "count == 9usize",
        ),
        (
            "truncated-name",
            78,
            "valid_alpn_list",
            "if count == TLS_ALPN_MAX_PROTOCOLS",
            "if end > protocols.len {return true;} if count == TLS_ALPN_MAX_PROTOCOLS",
        ),
        (
            "duplicate-protocol",
            70,
            "valid_alpn_list",
            "if alpn_contains",
            "if false && alpn_contains",
        ),
        (
            "zero-protocol",
            71,
            "valid_alpn_list",
            "n == 0usize || ",
            "",
        ),
        ("server-order", 10, "client_alpn", "break;", "p = p + 0;"),
        (
            "open-pin",
            28,
            "application",
            "w.phase = OPEN;",
            "w.phase = OPEN; secure_zero(inout w.id_pin[..]);",
        ),
        ("closing", 72, "session_open", " && !w.closing", ""),
        ("sent-close", 73, "session_open", " && !w.sent_close", ""),
        ("peer-close", 74, "session_open", " && !w.got_close", ""),
    ],
    &[(
        "disjoint-alert",
        30,
        "parse_hello",
        "return 120u8;",
        "return 47u8;",
    )],
    &[
        (
            "unsolicited-alpn",
            50,
            "encrypted_extensions",
            "if !w.alpn_configured",
            "if false",
        ),
        (
            "unoffered-alpn",
            16,
            "encrypted_extensions",
            "if !alpn_contains",
            "if false && !alpn_contains",
        ),
        (
            "required-alpn",
            57,
            "encrypted_extensions",
            "return 120u8;",
            "return 47u8;",
        ),
    ],
];
const STAPLE: &[&[Change]] = &[
    &[
        (
            "verify-phase",
            8,
            "constant",
            "const VERIFY_OCSP: usize = 9usize",
            "const VERIFY_OCSP: usize = 99usize",
        ),
        (
            "required-omission",
            83,
            "staple_alert",
            "if w.ocsp_len == 0usize ||",
            "if w.ocsp_len == 0usize {return 0u8;} if",
        ),
        ("revoked-accepted", 84, "staple_alert", "=> 44u8", "=> 0u8"),
        (
            "invalid-113",
            25,
            "staple_alert",
            "Err(_) => 113u8",
            "Err(_) => 44u8",
        ),
        (
            "intermediate",
            34,
            "staple_alert",
            "if depth > 0usize",
            "if false",
        ),
        (
            "pin-index",
            20,
            "staple_alert",
            "let pin = x509_verified_pin_index(w.verifier);",
            "let pin = 1usize;",
        ),
        (
            "leaf-pin",
            89,
            "staple_alert",
            "if ct_eq(leaf, anchor) {\n            return 113u8;",
            "if ct_eq(leaf, anchor) {\n            return 0u8;",
        ),
        (
            "response-bounds-alert",
            92,
            "staple_alert",
            // Report a missed bound before forming a slice. A trap is never a kill.
            "w.ocsp_len > w.msg.len - w.ocsp_off {\n        return 113u8;",
            "w.ocsp_len > w.msg.len { return 113u8; }\n    if w.ocsp_len > w.msg.len - w.ocsp_off { return 44u8;",
        ),
        (
            "leaf-deadline",
            13,
            "verify_peer",
            "w.auth_deadline = expiry as u64;",
            "w.auth_deadline = now_utc_secs + 604800u64;",
        ),
    ],
    &[
        (
            "unsolicited-status",
            10,
            "certificate_extensions",
            " || !w.ocsp_requested",
            "",
        ),
        (
            "non-leaf",
            11,
            "certificate_extensions",
            "w.count != 0usize || ",
            "",
        ),
        (
            "client-certificate",
            12,
            "certificate_extensions",
            "w.server || ",
            "",
        ),
    ],
];
const RESUME: &[&[Change]] = &[
    &[
        (
            "rfc8448-master",
            1,
            "res_master",
            "res master",
            "res masteR",
        ),
        ("rfc8448-psk", 2, "derive_psk", "resumption", "resumptioN"),
        (
            "finished-transcript",
            10,
            "consume",
            "remember(inout w);\n            w.have",
            "w.have",
        ),
        (
            "required-after-init",
            4,
            "tls_client_request_ocsp_staple",
            " || (required && w.psk_offered)",
            "",
        ),
        (
            "ticket-nonces",
            16,
            "seal_ticket",
            "msg[13] = w.tickets as u8;",
            "msg[13] = 0u8;",
        ),
        (
            "capture-deadline",
            16,
            "capture",
            "ticket_deadline(w.auth_deadline, now, life)",
            "now + (life as u64)",
        ),
    ],
    &[
        (
            "unsolicited-psk",
            42,
            "parse_hello",
            "if !w.psk_offered",
            "if false",
        ),
        (
            "psk-last",
            17,
            "parse_hello",
            "if p + n != b.len",
            "if false",
        ),
        (
            "early-client",
            23,
            "parse_hello",
            "else if t == 42usize",
            "else if t == 65534usize",
        ),
        (
            "early-encrypted",
            53,
            "encrypted_extensions",
            "(t == 0usize && !ip)",
            "t == 42usize || (t == 0usize && !ip)",
        ),
        (
            "dhe-mode",
            30,
            "parse_hello",
            "w.peer_psk_dhe = true;",
            "w.peer_psk_dhe = false;",
        ),
        (
            "dhe-first",
            31,
            "parse_hello",
            "b[p + 1 + i] == 1u8",
            "b[p + n - 1] == 1u8",
        ),
        (
            "dhe-last",
            32,
            "parse_hello",
            "b[p + 1 + i] == 1u8",
            "b[p + 1] == 1u8",
        ),
        (
            "psk-only",
            33,
            "parse_hello",
            "w.peer_psk_dhe = false;",
            "w.peer_psk_dhe = true;",
        ),
        (
            "alpn-lost",
            52,
            "encrypted_extensions",
            "if w.resumed_pending &&",
            "if w.alpn_sel_len != 0u8 && w.resumed_pending &&",
        ),
    ],
    &[
        (
            "psk-exchange",
            32,
            "exchange",
            "if w.resumed_pending",
            "if false",
        ),
        (
            "rotated-anchor",
            29,
            "policy_identity_digest",
            "sha256_update(inout h, anchors);",
            "if w.server && anchors.len > 0usize {sha256_update(inout h, anchors[..anchors.len - 1]);} else {sha256_update(inout h, anchors);}",
        ),
        (
            "policy-aad",
            19,
            "ticket_aad",
            "move_bytes(inout aad[19..], w.id_pin[..]);",
            "if !w.require_client_auth {move_bytes(inout aad[19..], w.id_pin[..]);}",
        ),
        (
            "binder",
            6,
            "select_ticket",
            " && ct_eq_enclave(mac[..n], w.msg[q + 1..q + 1 + n], d)",
            "",
        ),
        (
            "binder-alert",
            6,
            "select_ticket",
            "return 51u8;",
            "return 47u8;",
        ),
        (
            "pending-identity",
            29,
            "tls_resumed_peer_leaf_sha256",
            "tls_is_resumed(w)",
            "(tls_is_resumed(w) || w.resumed_pending)",
        ),
        (
            "pending-anchor",
            29,
            "tls_resumed_peer_anchor_index",
            "tls_is_resumed(w)",
            "(tls_is_resumed(w) || w.resumed_pending)",
        ),
        (
            "alpn-gained",
            16,
            "eligible",
            "let size = declassify(plain[28], d);",
            "let size = declassify(plain[28], d); if size == 0u8 && w.alpn_sel_len > 0u8 {return true;}",
        ),
    ],
    &[
        (
            "mask-narrowing",
            9,
            "stage_ticket",
            " || (mask & (1u8 << (anchor - 1u8))) == 0u8",
            "",
        ),
        (
            "zero-tek",
            10,
            "valid_tek",
            " && !ct_is_zero_enclave(tek, d)",
            "",
        ),
        (
            "full-only",
            51,
            "tls_server_issue_ticket",
            " || w.resumed",
            "",
        ),
        (
            "late-capture",
            26,
            "post",
            "now <= w.auth_deadline && !capture(w, s, inout saved, now, d)",
            "!capture(w, s, inout saved, if now > w.auth_deadline {w.auth_deadline} else {now}, d)",
        ),
    ],
];
fn group(source: &str, driver: &str, changes: &[Change]) -> Group {
    let mut group = Group::new(source, driver);
    for &(name, case, f, old, new) in changes {
        group.add(name, case, f, old, new);
    }
    group
}
fn tls_cases<const N: usize>(cases: [(&str, String); N], changes: &[&[Change]]) {
    let mut seed = Seed::new();
    assert_eq!(N, changes.len());
    for ((peers, case), mutants) in cases.into_iter().zip(changes) {
        let peers = swap(peers, ";rc\n", ";if rc==0i32{91i32}else{rc}\n");
        let case = case
            .replace("[5u8;64]", &format!("[{}u8;64]", seed.byte() | 1))
            .replace("[1u8;64]", &format!("[{}u8;64]", seed.byte() | 1));
        run_group(&group(TLS, &format!("{peers}\n{case}"), mutants));
    }
}
#[test]
fn lane1_alpn() {
    let setup = resume::setup();
    let mut cases = alpn::cases().map(|(p, c)| (p, c.replace("FIXTURE", &setup)));
    cases[0].1 = cases[0].1.replace(
        "var a=tls_wire();",
        r"
 var list=[1u8;129];list[0]=64u8;list[65]=63u8;
 if valid_alpn_list(list[..]){return 75i32;}
 list[0]=65u8;if valid_alpn_list(list[..66]){return 76i32;}
 for i in 0..9{list[i*2]=1u8;list[i*2+1]=i as u8;}
 if valid_alpn_list(list[..18]){return 77i32;}
 list[0]=2u8;if valid_alpn_list(list[..2]){return 78i32;}
 let dup=[1u8,88u8,1u8,88u8];let empty=[0u8,1u8,88u8];
 if valid_alpn_list(dup[..]){return 70i32;}
 if valid_alpn_list(empty[..1])||valid_alpn_list(empty[..]){return 71i32;}
 var a=tls_wire();a.phase=OPEN;
 a.closing=true;if session_open(a){return 72i32;}a.closing=false;
 a.sent_close=true;if session_open(a){return 73i32;}a.sent_close=false;
 a.got_close=true;if session_open(a){return 74i32;}tls_wire_wipe(inout a);",
    );
    tls_cases(cases, ALPN);
}
#[test]
fn lane2_staple() {
    let mut cases = staple::cases();
    cases[0].1 = cases[0].1.replace(
        "var a=tls_wire();",
        r"
 var a=tls_wire();a.ocsp_off=a.msg.len-1;a.ocsp_len=2usize;
 if staple_alert(a,anchor[..],pins[..],now)!=113u8{return 92i32;}tls_wire_wipe(inout a);",
    );
    tls_cases(cases, STAPLE);
}
#[test]
fn lane3_resume() {
    let mut cases = resume::cases();
    cases[2].1 = cases[2]
        .1
        .replace("for i in 0..19{", "for i in 0..20{")
        .replace(
            "if i==9usize{swapped}else{anchors}",
            "if i==9usize{swapped}else if i==19usize{[1u8,3u8]}else{anchors}",
        );
    tls_cases(cases, RESUME);
}
const OCSP: &[Change] = &[
    (
        "sha256-certid",
        1,
        "ocsp_cert_id",
        "sha256(subject)",
        "sha256(key)",
    ),
    (
        "sha384-certid",
        2,
        "ocsp_cert_id",
        "sha384(subject)",
        "sha384(key)",
    ),
    (
        "sha1-rejection",
        3,
        "ocsp_cert_id",
        "else if !ct_eq",
        "else if false && !ct_eq",
    ),
    (
        "by-key",
        4,
        "x509_verify_ocsp_with_meta",
        "if id.tag == 162u8",
        "if false",
    ),
    ("generalized-time", 1, "ocsp_time", "1970usize", "2050usize"),
    (
        "distribution-point",
        1,
        "x509_verify_ocsp_with_meta",
        "cert_leaf_serial(",
        "crl_leaf_serial(",
    ),
    (
        "direct-key-usage",
        10,
        "ocsp_authorize",
        "(issuer.policy.usage && !issuer.policy.sign) || ",
        "",
    ),
    (
        "duplicate-certid",
        5,
        "ocsp_responses",
        "found != 0u8 || ",
        "",
    ),
    (
        "next-update",
        6,
        "ocsp_responses",
        "var next = -1i64;",
        "var next = now;",
    ),
    (
        "delegated-eku",
        8,
        "ocsp_authorize",
        " || !policy.ocsp_signing",
        "",
    ),
    (
        "delegated-nocheck",
        9,
        "ocsp_authorize",
        " || !policy.ocsp_nocheck",
        "",
    ),
    (
        "response-signature",
        7,
        "ocsp_authorize",
        "if !signature(\n        scheme,",
        "if false && !signature(\n        scheme,",
    ),
];
mod offline {
    use super::{Command, Seed, wasi};
    use std::{fmt::Write, fs};
    include!("common/ocsp_cases.rs");
    pub(super) fn driver() -> String {
        let d = wasi::temp();
        let mut seed = Seed::new();
        let (leaf, ca, _) = fixtures(&d, "ed25519", "");
        let request = "-sha256 -cert leaf.pem";
        let opts = "-ndays 1 -resp_no_certs";
        let good = response(&d, "ca", request, opts, "good");
        let mut bad = good.clone();
        let pos = bad.len() - 1 - seed.index(64);
        bad[pos] ^= 1 << seed.index(8);
        let mut cases = vec![
            (good, "Good"),
            (
                response(&d, "ca", "-sha384 -cert leaf.pem", opts, "good"),
                "Good",
            ),
            (
                response(&d, "ca", "-sha1 -cert leaf.pem", opts, "good"),
                "Unsupported",
            ),
            (
                response(&d, "ca", request, "-ndays 1 -resp_key_id", "good"),
                "Unsupported",
            ),
            (
                response(
                    &d,
                    "ca",
                    "-sha256 -cert leaf.pem -sha384 -cert leaf.pem",
                    opts,
                    "good",
                ),
                "Der",
            ),
            (response(&d, "ca", request, "-resp_no_certs", "good"), "Der"),
            (bad, "Signature"),
        ];
        for extensions in [
            RESP.replace("OCSPSigning", "serverAuth"),
            RESP.replace("\nnoCheck=ignored", ""),
        ] {
            issue(&d, "res", "ca", &extensions, "-days 365");
            cases.push((
                response(&d, "res", request, "-ndays 1", "good"),
                "Untrusted",
            ));
        }
        let restricted = issue(
            &d,
            "ca",
            "root",
            &CA.replace("digitalSignature,", ""),
            "-days 365",
        );
        cases.push((response(&d, "ca", request, opts, "good"), "Untrusted"));
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut src = format!(
            "fn main(sink root:RootCap)->i32{{let leaf={};let ca={};let restricted={};",
            literal(&leaf),
            literal(&ca),
            literal(&restricted)
        );
        for (i, (der, status)) in cases.iter().enumerate() {
            let n = i + 1;
            let issuer = if n == 10 { "restricted" } else { "ca" };
            let result = if *status == "Good" {
                "Ok(X509RevocationStatus::Good)".into()
            } else {
                format!("Err(X509Error::{status})")
            };
            writeln!(src,"let b{n}={};match x509_verify_ocsp(leaf[..],{issuer}[..],b{n}[..],{now}u64){{{result}=>{{}},_=>return {n}i32}}",literal(der)).unwrap();
        }
        src.push_str("91i32}");
        src
    }
}
#[test]
fn lane2_ocsp() {
    run_group(&group(X509, &offline::driver(), OCSP));
}
#[test]
fn lane3_wipe() {
    // Generic code must consume T. Return ownership to a new binding and
    // distinguish the call's result pointer from the moved argument pointer.
    let d = wasi::temp();
    d.source(
        r"
import std.tls {TlsResumptionTicket,tls_ticket_empty,tls_ticket_drop}
fn probe(){
 var t:TlsResumptionTicket@enclave=tls_ticket_empty();
 var o:Option[TlsResumptionTicket]@enclave=Option::Some(sink t);
 drop_opt(sink o);
}
fn drop_opt(sink x:Option[TlsResumptionTicket]@enclave){
 match sink x{Option::Some(t)=>tls_ticket_drop(sink t),Option::None=>{}}
}
fn generic(){
 var t:TlsResumptionTicket@enclave=tls_ticket_empty();
 var y:TlsResumptionTicket@enclave=drop_gen(sink t);tls_ticket_drop(sink y);
}
fn drop_gen[T](sink x:T)->T{sink x}
 ",
    );
    for mode in MODES {
        d.run(
            &["build", "m.sx", mode, "--no-cache", "--emit=ir,obj"],
            "",
            None,
        );
        let ir = fs::read_to_string(d.0.join("m.sx.ir")).unwrap();
        for (index, len) in [(1, 1224), (3, 1216)] {
            let probe = ir.split("InternalFast fn ").nth(index).unwrap();
            let slot = probe
                .lines()
                .find_map(|line| {
                    line.trim()
                        .strip_suffix(&format!(" = alloca {len} align 8 @enclave"))
                })
                .unwrap();
            let ptr = format!("{slot}:i64@enclave");
            let mut lines = probe.lines();
            let call = lines
                .find(|l| l.contains("Call(") && l.ends_with(&format!("{ptr}])")))
                .unwrap();
            assert_eq!(call.contains("@enclave, "), len == 1216);
            assert_eq!(
                lines.next().unwrap().trim(),
                format!("VolatileZeroize {{ ptr: {ptr}, len: {len} }}"),
                "{mode} {call}"
            );
        }
    }
}

#[test]
fn mutant_inventory() {
    let expected = [
        "offer-limit:75 name-limit:76 count-limit:77 truncated-name:78 duplicate-protocol:70",
        "zero-protocol:71 server-order:10 open-pin:28 closing:72 sent-close:73",
        "peer-close:74 disjoint-alert:30 unsolicited-alpn:50 unoffered-alpn:16 required-alpn:57 verify-phase:8 required-omission:83",
        "revoked-accepted:84 invalid-113:25 intermediate:34 pin-index:20 leaf-pin:89",
        "response-bounds-alert:92 leaf-deadline:13 unsolicited-status:10 non-leaf:11 client-certificate:12",
        "rfc8448-master:1 rfc8448-psk:2 finished-transcript:10 required-after-init:4 ticket-nonces:16",
        "capture-deadline:16 unsolicited-psk:42 psk-last:17 early-client:23 early-encrypted:53",
        "dhe-mode:30 dhe-first:31 dhe-last:32 psk-only:33 alpn-lost:52",
        "psk-exchange:32 rotated-anchor:29 policy-aad:19 binder:6 binder-alert:6",
        "pending-identity:29 pending-anchor:29 alpn-gained:16 mask-narrowing:9 zero-tek:10",
        "full-only:51 late-capture:26 sha256-certid:1 sha384-certid:2 sha1-rejection:3",
        "by-key:4 generalized-time:1 distribution-point:1 direct-key-usage:10 duplicate-certid:5",
        "next-update:6 delegated-eku:8 delegated-nocheck:9 response-signature:7",
    ].join(" ");
    let count = |groups: &[&[Change]]| groups.iter().map(|g| g.len()).sum::<usize>();
    assert_eq!(
        (count(ALPN), count(STAPLE) + OCSP.len(), count(RESUME)),
        (15, 24, 27)
    );
    let mut names = std::collections::BTreeSet::new();
    let mut patches = std::collections::BTreeSet::new();
    let mut inventory = Vec::new();
    for (src, changes) in [
        (TLS, ALPN),
        (TLS, STAPLE),
        (TLS, RESUME),
        (X509, &[OCSP][..]),
    ] {
        for list in changes {
            for m in group(src, "", list).mutants {
                assert!(names.insert(m.name.clone()));
                assert!(patches.insert(m.source));
                inventory.push(format!("{}:{}", m.name, m.case));
            }
        }
    }
    assert_eq!(inventory.join(" "), expected);
    assert_eq!(names.len(), 66);
}
