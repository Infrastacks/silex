#![forbid(unsafe_code)]
//! Replay any lane with `SILEX_SIM_SEED` (decimal or hexadecimal).
//! The suite includes fixed M132, M133 and M134 checks and seeded trials.
//! The tests are independent and run in no fixed order.
#[allow(dead_code)]
#[path = "../../silex-codegen-mlir/src/boot_image/igvm/machine.rs"]
mod machine;
#[allow(dead_code)]
#[path = "../src/sha256.rs"]
mod sha256;
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
#[path = "common/wasi.rs"]
mod wasi;

struct Seed(u64);
impl Seed {
    fn new() -> Self {
        let seed = std::env::var("SILEX_SIM_SEED").map_or(0x511e_7215, |v| {
            let s = v.replace('_', "");
            s.strip_prefix("0x")
                .map_or_else(|| s.parse(), |h| u64::from_str_radix(h, 16))
                .expect("SILEX_SIM_SEED must be a decimal or hexadecimal u64")
        });
        eprintln!("SILEX_SIM_SEED={seed}");
        Self(seed)
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
    fn index(&mut self, n: usize) -> usize {
        usize::try_from(self.below(n as u64)).unwrap()
    }
}

/// The control must pass, and the mutant must return exactly `expected`. Nothing
/// catches a panic here, so an unrelated assertion fails the gate.
fn killed<T, E: std::fmt::Debug + PartialEq>(
    name: &str,
    control: &T,
    mutant: &T,
    check: impl Fn(&T) -> Result<(), E>,
    expected: E,
) {
    assert_eq!(check(control), Ok(()), "control: {name}");
    assert_eq!(check(mutant), Err(expected), "mutant: {name}");
    eprintln!("killed: {name}");
}
fn find(bytes: &[u8], pattern: &[u8]) -> Vec<usize> {
    bytes
        .windows(pattern.len())
        .enumerate()
        .filter_map(|(i, w)| (w == pattern).then_some(i))
        .collect()
}
fn only(bytes: &[u8], pattern: &[u8]) -> usize {
    let [at] = find(bytes, pattern)[..] else {
        panic!("pattern {pattern:x?} is not unique")
    };
    at
}
/// Replace the six-byte conditional branch after a unique comparison with NOPs.
fn drop_branch(image: &[u8], compare: &[u8], condition: u8) -> Vec<u8> {
    let at = only(image, &[compare, &[0x0f, condition]].concat()) + compare.len();
    let mut out = image.to_vec();
    out[at..at + 6].fill(0x90);
    out
}

mod snp {
    use super::{Seed, drop_branch, find, killed, machine, only, sha256, tee_abi_ref, wasi};
    include!("common/snp_mmio.rs");
    use machine::snp::GhcbReject;

    type Store = (u64, usize, u64);
    /// One variant for each assertion that can kill an SNP mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        NegotiationRefused {
            info: u64,
            stop: Stop,
            requests: Vec<u64>,
        },
        UnsupportedAccepted {
            info: u64,
            features: u64,
        },
        Ghcb(GhcbReject),
        MsrNotRearmed {
            writes: Vec<u64>,
        },
        AliasedStores {
            ptr: u64,
            stores: Vec<Store>,
        },
    }

    const SEV_INFO: [u64; 2] = [0x0002_0001_3300_0001, 0x0002_0002_3300_0001];

    #[test]
    fn deterministic() {
        Seed::new();
        check_all_widths();
        check_negotiation_fails_closed();
        check_guards();
        check_reject_hosted_ir();
        check_authority_and_targets();
        check_fail_closed_links();
    }

    #[test]
    fn baseline_digests() {
        Seed::new();
        check_private_images();
        check_baseline();
    }

    #[test]
    fn hostile_negotiation() {
        let mut seed = Seed::new();
        let launch = guest(32, false, false);
        let pick = |seed: &mut Seed, good: u64, bits: u32| match seed.below(4) {
            0 => seed.next() & ((1 << bits) - 1),
            1 => good ^ 1 << seed.below(bits.into()),
            _ => good,
        };
        let mut outcomes = [0; 2];
        let fixed = SEV_INFO.map(Some).into_iter();
        for literal in fixed.chain([None; 190]) {
            let mut m = launch.clone();
            let (max, min) = (pick(&mut seed, 2, 16), pick(&mut seed, 1, 16));
            let (cbit, code) = (pick(&mut seed, 51, 8), pick(&mut seed, 1, 12));
            m.info = max << 48 | min << 32 | cbit << 24 | code;
            m.features = pick(&mut seed, 0x1081, 64 - 1);
            let psc = pick(&mut seed, 0x15, 63);
            m.psc_replies.push_back(psc);
            if let Some(info) = literal {
                m.info = info;
                m.features = 0x1081;
                m.psc_replies = [0x15].into();
            }
            let psc = m.psc_replies[0];
            let info = m.info;
            // Decode the fields here, independent of the emitted comparisons.
            let ok = info & 0xfff == 1
                && info >> 24 & 0xff == 51
                && info >> 32 & 0xffff <= 2
                && info >> 48 >= 2
                && m.features & 0xfff == 0x81
                && m.features & 0x1000 != 0
                && psc == 0x15;
            let stop = m.run();
            let label = format!("{info:x} {:x} {psc:x}", m.features);
            assert_eq!(stop, if ok { Stop::Main } else { Stop::Park }, "{label}");
            assert!(m.pvalidates.is_empty());
            if !ok {
                assert_eq!(m.msr, GHCB_TERM_BOOT_NEG, "{label}");
                // Termination precedes REP STOSQ.
                assert_eq!(m.writes, [(launch.r[4] - 8, 8, launch.ip + 10)], "{label}");
                assert!(m.registered.is_none(), "{label}");
            }
            outcomes[usize::from(ok)] += 1;
        }
        assert!(outcomes.iter().all(|&n| n > 1), "{outcomes:?}");
    }

    #[derive(Clone, Copy)]
    struct Call {
        region: [u64; 4],
        off: u64,
        value: u64,
        out: [u64; 2],
    }
    /// Enter the probe with a region and an output of any shape.
    fn invoke(entry: &Guest, write: bool, call: Call, response: [u64; 3]) -> (Guest, Stop) {
        try_invoke(entry, write, call, response).unwrap()
    }
    fn try_invoke(
        entry: &Guest,
        write: bool,
        call: Call,
        response: [u64; 3],
    ) -> Result<(Guest, Stop), GhcbReject> {
        let mut m = entry.clone();
        let region = m.r[4] - 640;
        for (i, v) in call.region.into_iter().enumerate() {
            m.store(region + 8 * i as u64, 8, v);
        }
        m.writes.clear();
        m.r[7] = region;
        m.r[6] = call.off;
        let regs = if write { [1, 8] } else { [2, 1] };
        if write {
            m.r[2] = call.value;
        }
        for (reg, v) in regs.into_iter().zip(call.out) {
            m.r[reg] = v;
        }
        m.response = response;
        let stop = m.try_run()?;
        Ok((m, stop))
    }
    /// The callee can push registers into its own frame. The output, region and
    /// GHCB all lie outside the 64 bytes below the entry RSP.
    fn stores(m: &Guest, entry: &Guest) -> Vec<Store> {
        let frame = entry.r[4] - 64..entry.r[4];
        m.writes
            .iter()
            .filter(|(a, _, _)| !frame.contains(a))
            .copied()
            .collect()
    }
    fn silent(m: &Guest, entry: &Guest, g: u64) {
        let stores = stores(m, entry);
        assert!(
            stores.is_empty(),
            "stores through aliased output: {stores:x?}"
        );
        assert!(m.requests.is_empty() && m.msr_writes.is_empty());
        assert_eq!(m.msr, g);
    }

    #[test]
    fn seeded_accesses() {
        let mut seed = Seed::new();
        for bits in [8u32, 16, 32, 64] {
            for write in [false, true] {
                let entry = probe(bits, write, |ir| ir);
                let g = entry.registered.unwrap();
                let out = entry.r[4] - 512;
                let width = u64::from(bits / 8);
                let mask = u64::MAX >> (64 - bits);
                for trial in 0..12 {
                    let base = 0x100_0000 + seed.below((1 << 38) - (1 << 12)) * P;
                    let call = Call {
                        region: [base, P, 3, 15],
                        off: seed.below(P / width) * width,
                        value: seed.next(),
                        out: [out, 2 + seed.below(8)],
                    };
                    let status = if trial % 2 == 0 { 0 } else { seed.next() | 1 };
                    let response = [status, seed.next(), seed.next()];
                    let (m, stop) = invoke(&entry, write, call, response);
                    assert_eq!((stop, m.r[0]), (Stop::Returned, 0));
                    assert_eq!((&m.requests[..], &m.msr_writes[..]), (&[g][..], &[g][..]));
                    let code = if write {
                        SVM_VMGEXIT_MMIO_WRITE
                    } else {
                        SVM_VMGEXIT_MMIO_READ
                    };
                    let sent = if write { call.value & mask } else { 0 };
                    assert_eq!(m.calls, [[code, base + call.off, width, g + 0x800, sent]]);
                    let data = match (status, write) {
                        (0, true) => 0,
                        (0, false) => response[2] & mask,
                        _ => response[1],
                    };
                    assert_eq!((m.load(out, 8), m.load(out + 8, 8)), (status, data));
                    for off in [0x3f0, 0x3f8, 0x800] {
                        assert_eq!(m.load(g + off, 8), 0, "scrub {off:x}");
                    }

                    // Any overlap, including a one-word output, stores nothing.
                    let len = 1 + seed.below(6);
                    let first = g - 8 * (len - 1);
                    let ptr = first + 8 * seed.below((g + P - first) / 8);
                    let aliased = Call {
                        out: [ptr, len],
                        ..call
                    };
                    let (m, stop) = invoke(&entry, write, aliased, response);
                    assert_eq!((stop, m.r[0]), (Stop::Returned, u64::MAX));
                    silent(&m, &entry, g);

                    // Region faults trap before any store or MSR write.
                    let mut bad = call;
                    match seed.below(if width > 1 { 5 } else { 4 }) {
                        0 => bad.off = P + seed.below(1 << 40) * width,
                        1 => bad.region[2] = if write { 1 } else { 2 },
                        2 => bad.region[3] = 15 ^ [4, 8, 1, 2][width.ilog2() as usize],
                        3 => bad.region[0] = 0,
                        _ => bad.off |= 1,
                    }
                    let (m, stop) = invoke(&entry, write, bad, response);
                    assert_eq!(stop, Stop::Trap, "{:x?} {:x}", bad.region, bad.off);
                    silent(&m, &entry, g);
                }
            }
        }
    }

    fn main_image() -> Vec<u8> {
        let d = wasi::temp();
        d.grant("\"Unsafe\"");
        d.source(&main_src(32, false, false));
        image(&d, SNP)
    }
    fn negotiates((image, info): &(Vec<u8>, u64)) -> Result<(), MutantFail> {
        let mut m = Guest::new(image);
        m.info = *info;
        match m.run() {
            Stop::Main => Ok(()),
            stop => Err(MutantFail::NegotiationRefused {
                info: *info,
                stop,
                requests: m.requests,
            }),
        }
    }
    /// The guest ends in `SEV_INFO` decoding, before the feature request.
    fn refused(info: u64) -> MutantFail {
        MutantFail::NegotiationRefused {
            info,
            stop: Stop::Park,
            requests: vec![GHCB_MSR_SEV_INFO_REQ, GHCB_TERM_BOOT_NEG],
        }
    }
    fn refuses(image: &[u8], info: u64, features: u64) -> Result<(), MutantFail> {
        let mut m = Guest::new(image);
        m.info = info;
        m.features = features;
        let stop = m.run();
        if stop == Stop::Main {
            return Err(MutantFail::UnsupportedAccepted { info, features });
        }
        assert_eq!((stop, m.msr), (Stop::Park, GHCB_TERM_BOOT_NEG));
        Ok(())
    }

    #[test]
    fn mutant_sev_info_fields() {
        Seed::new();
        let image = main_image();
        for info in SEV_INFO {
            let control = (image.clone(), info);
            // Exchange max with min, then the C-bit with its neighbor bytes.
            let fields = [2u64, info >> 32 & 0xffff];
            for swapped in [
                1 << 48 | 2 << 32 | 0x3300_0001,
                fields[0] << 48 | 0x33 << 32 | fields[1] << 24 | 1,
                fields[0] << 48 | fields[1] << 32 | 0x33 << 16 | 1,
            ] {
                killed(
                    &format!("swapped SEV_INFO response {swapped:x}"),
                    &control,
                    &(image.clone(), swapped),
                    negotiates,
                    refused(swapped),
                );
            }
        }
        // The guest tests `max >= 2` against the min field: CMP EDX, 2 << 16
        // becomes CMP DX, 2 and two NOPs, and the JB that follows is unchanged.
        let mut bad = image.clone();
        let at = only(&bad, &[0x81, 0xfa, 0, 0, 2, 0, 0x0f, 0x82]);
        bad[at..at + 6].copy_from_slice(&[0x66, 0x83, 0xfa, 2, 0x90, 0x90]);
        // Both decoders reject (max=1, min=1) and accept (max=2, min=2).
        let (low, inverted) = (0x0001_0001_3300_0001, 0x0001_0002_3300_0001);
        for decoder in [&image, &bad] {
            assert_eq!(negotiates(&(decoder.clone(), low)), Err(refused(low)));
            assert_eq!(negotiates(&(decoder.clone(), SEV_INFO[1])), Ok(()));
        }
        // Only the swapped decoder rejects (max=2, min=1) and accepts (max=1, min=2).
        killed(
            "swapped SEV_INFO decoder, supported range",
            &(image.clone(), SEV_INFO[0]),
            &(bad.clone(), SEV_INFO[0]),
            negotiates,
            refused(SEV_INFO[0]),
        );
        killed(
            "swapped SEV_INFO decoder",
            &image,
            &bad,
            |i| refuses(i, inverted, 0x1081),
            MutantFail::UnsupportedAccepted {
                info: inverted,
                features: 0x1081,
            },
        );
    }

    #[test]
    fn mutant_missing_negotiation() {
        Seed::new();
        let image = main_image();
        for (name, compare, cc, info, features) in [
            (
                "C-bit",
                &[0x3d, 1, 0, 0, 0x33][..],
                0x85,
                0x0002_0001_3200_0001u64,
                0x1081u64,
            ),
            (
                "minimum version",
                &[0x66, 0x83, 0xfa, 3],
                0x83,
                0x0003_0003_3300_0001,
                0x1081,
            ),
            (
                "maximum version",
                &[0x81, 0xfa, 0, 0, 2, 0],
                0x82,
                0x0001_0001_3300_0001,
                0x1081,
            ),
            (
                "SNP feature",
                &[0x3d, 0x81, 0x10, 0, 0],
                0x85,
                SEV_INFO[0],
                0x81,
            ),
        ] {
            let bad = drop_branch(&image, compare, cc);
            assert_eq!(negotiates(&(bad.clone(), SEV_INFO[0])), Ok(()));
            killed(
                &format!("missing {name} check"),
                &image,
                &bad,
                |i| refuses(i, info, features),
                MutantFail::UnsupportedAccepted { info, features },
            );
        }
    }

    #[test]
    fn mutant_wrmsr_rearm() {
        let mut seed = Seed::new();
        let image = main_image();
        let g = boot(&mut Guest::new(&image), false);
        // The page begins with the boot stub. Skip its own WRMSR instructions.
        let main = super::code_offset(&image) + 1024;
        let exits = find(&image[main..], &[0x0f, 0x30, 0xf3, 0x0f, 1, 0xd9]);
        assert_eq!(exits.len(), 2, "tee_vmgexit, then MMIO");
        let mut bad = image.clone();
        bad[main + exits[1]..][..2].fill(0x90);
        let rearms = |image: &[u8], hostile: u64| {
            let mut m = Guest::new(image);
            boot(&mut m, false);
            m.info = hostile;
            let stop = m.try_run().map_err(MutantFail::Ghcb)?;
            assert_eq!(stop, Stop::Returned);
            if m.msr_writes != [2, g] {
                return Err(MutantFail::MsrNotRearmed {
                    writes: m.msr_writes,
                });
            }
            assert_eq!(m.requests, [2, g]);
            Ok(())
        };
        for _ in 0..16 {
            assert_eq!(rearms(&image, seed.next()), Ok(()));
        }
        // The host replies with garbage, another page, or the correct address.
        for (hostile, expected) in [
            (
                SEV_INFO[0],
                MutantFail::Ghcb(GhcbReject::UnknownRequest { msr: SEV_INFO[0] }),
            ),
            (
                g ^ P,
                MutantFail::Ghcb(GhcbReject::UnregisteredPage {
                    registered: Some(g),
                    used: g ^ P,
                }),
            ),
            (g, MutantFail::MsrNotRearmed { writes: vec![2] }),
        ] {
            killed(
                &format!("removed WRMSR, hostile MSR {hostile:x}"),
                &image,
                &bad,
                |i| rearms(i, hostile),
                expected,
            );
        }
    }

    #[test]
    fn mutant_bitmap_and_overlap() {
        Seed::new();
        let good = probe(32, false, |ir| ir);
        let g = good.registered.unwrap();
        let call = Call {
            region: [DEVICE, P, 3, 1],
            off: 4,
            value: 0,
            out: [good.r[4] - 512, 2],
        };
        let accepts = |entry: &Guest| {
            let (m, stop) = try_invoke(entry, false, call, [0, 0, 42]).map_err(MutantFail::Ghcb)?;
            assert_eq!((stop, m.load(call.out[0] + 8, 8)), (Stop::Returned, 42));
            Ok(())
        };
        let store = "store volatile i8 60, ptr ";
        let bitmap = probe(32, false, |ir| {
            assert_eq!(ir.matches(store).count(), 1);
            ir.replace(store, "store volatile i8 61, ptr ")
        });
        killed(
            "bad valid_bitmap byte",
            &good,
            &bitmap,
            accepts,
            MutantFail::Ghcb(GhcbReject::ValidBitmap {
                found: 0x3d << 48,
                expected: 0x3c << 48,
            }),
        );
        let guard = probe(32, false, |ir| {
            let line = ir.lines().find(|l| l.contains("unsafe = or i1 ")).unwrap();
            let (overflow, _) = line.split_once(", ").unwrap();
            assert_eq!(ir.matches(line).count(), 1);
            ir.replace(line, &format!("{overflow}, false"))
        });
        // Without an alias the mutant behaves like the control.
        assert_eq!(accepts(&guard), Ok(()));
        assert_eq!(guard.registered, Some(g));
        let plain = stores(&invoke(&guard, false, call, [0, 0, 42]).0, &guard);
        for ptr in [g, g + P - 16] {
            // The mutant performs the same stores, with the output in the GHCB.
            let output = call.out[0]..call.out[0] + 16;
            let expected: Vec<_> = plain
                .iter()
                .map(|&(a, n, v)| {
                    let moved = output.contains(&a);
                    (if moved { a - output.start + ptr } else { a }, n, v)
                })
                .collect();
            assert!(expected.contains(&(ptr + 8, 8, 42)));
            killed(
                "removed GHCB overlap guard",
                &good,
                &guard,
                |entry| {
                    let aliased = Call {
                        out: [ptr, 2],
                        ..call
                    };
                    let (m, stop) = invoke(entry, false, aliased, [0, 0, 42]);
                    assert_eq!(stop, Stop::Returned);
                    let stores = stores(&m, entry);
                    if !stores.is_empty() {
                        return Err(MutantFail::AliasedStores { ptr, stores });
                    }
                    silent(&m, entry, g);
                    assert_eq!(m.r[0], u64::MAX);
                    Ok(())
                },
                MutantFail::AliasedStores {
                    ptr,
                    stores: expected,
                },
            );
        }
    }
}

mod quote {
    use super::{Seed, tee_abi_ref};
    include!("common/tdx_quote.rs");

    impl Fixture {
        /// Check the quote signature with OpenSSL and the key in the quote.
        fn signature_valid(&self, q: &[u8], end: usize) -> bool {
            let (scalars, key) = q[end + 4..end + 132].split_at(64);
            let sig: Vec<_> = scalars
                .chunks_exact(32)
                .map(|n| {
                    let n = &n[n.iter().take_while(|&&b| b == 0).count()..];
                    let sign = &[0][..usize::from(n[0] >= 128)];
                    der(2, &[sign, n].concat())
                })
                .collect();
            let algorithm = seq(&[
                oid(&[42, 134, 72, 206, 61, 2, 1]),
                oid(&[42, 134, 72, 206, 61, 3, 1, 7]),
            ]);
            let key = seq(&[algorithm, der(3, &[&[0, 4], key].concat())]);
            fs::write(self.0.join("embedded.der"), key).unwrap();
            fs::write(self.0.join("quote.sig"), seq(&sig)).unwrap();
            let mut cmd = Command::new("openssl");
            cmd.current_dir(&self.0).args([
                "dgst",
                "-sha256",
                "-keyform",
                "DER",
                "-verify",
                "embedded.der",
                "-signature",
                "quote.sig",
            ]);
            let o = run(cmd, &q[..end]);
            // Do not take an OpenSSL usage or decoding error for a bad signature.
            match (o.status.code(), o.stdout.to_ascii_lowercase().as_slice()) {
                (Some(0), b"verified ok\n") => true,
                (Some(1), b"verification failure\n") => false,
                _ => panic!("openssl: {o:?}"),
            }
        }
        /// A policy fixture must have valid framing on both backends and a valid
        /// signature. Its rejection then comes from the policy or TCB stage.
        fn reaches_policy(&self, label: &str, q: &[u8], end: usize) {
            let raw = [q, &[], &[], &[], &[], &[], &[], &[]];
            self.check(&format!("{label}: framing"), 2, raw, true);
            assert!(self.signature_valid(q, end), "{label}: signature");
        }
    }

    #[test]
    fn stack_budgets() {
        Seed::new();
        check_stack();
        check_pcs_identity_is_sealed();
        check_freestanding();
    }

    /// Each expected verdict below follows from the mutation, and every quote
    /// runs on both backends. Quotes passed to `verify` are signed again.
    #[test]
    fn signed_policy() {
        let mut seed = Seed::new();
        check_signed_evidence(|f, verify, [td10, td15, service]| {
            // The same TD10 bytes pass or fail on `require_td15` alone.
            verify("anti-downgrade control", td10, false, &[], true);
            f.reaches_policy("anti-downgrade", td10, 638);
            verify("anti-downgrade", td10, true, &[], false);
            for (q, end) in [(td10, 638usize), (td15, 702)] {
                // The signature control must detect a change in either half.
                for off in [238, end + 4 + 63] {
                    let mut m = q.to_vec();
                    m[off] ^= 1;
                    assert!(!f.signature_valid(&m, end), "unsigned change at {off}");
                }
                let signed = |label: &str, off: usize, value: u8, ok| {
                    let mut m = q.to_vec();
                    assert_ne!(m[off], value, "{label}");
                    m[off] = value;
                    f.resign(&mut m, end);
                    // The parser itself rejects the DEBUG attribute.
                    if (off, value & 1) == (174, 1) {
                        assert!(f.signature_valid(&m, end), "{label}: signature");
                    } else {
                        f.reaches_policy(label, &m, end);
                    }
                    verify(label, &m, false, &[], ok);
                };
                for _ in 0..3 {
                    // MRCONFIGID through RTMR3 carry no policy. This control
                    // proves that signing a changed quote can still pass.
                    let off = 238 + seed.index(574 - 238);
                    signed("signed benign field", off, q[off] ^ 0x80, true);
                    let byte = 1 + u8::try_from(seed.below(255)).unwrap();
                    signed("SEAM attributes", 166 + seed.index(8), byte, false);
                    let bit = 1 << seed.below(8);
                    signed("low TD attributes", 174, bit, false);
                    let off = 56 + seed.index(14);
                    signed("stale launch SVN", off, 2, false);
                    if end == 702 {
                        // The other SVN remains fresh in both stale cases.
                        let off = 640 + seed.index(14);
                        signed("stale current SVN", off, 2, false);
                    }
                }
                signed("MIGRATABLE", 177, 1 << 5, false);
                if end == 702 {
                    signed("launch module version alone", 55, 2, false);
                    signed("current module version alone", 639, 0, false);
                }
                fuzz_parser(f, &mut seed, q, end);
            }
            for _ in 0..3 {
                let mut pin = [0u8; 48];
                for word in pin.chunks_exact_mut(8) {
                    word.copy_from_slice(&seed.next().to_le_bytes());
                }
                let mut m = service.to_vec();
                m[654..702].copy_from_slice(&pin);
                f.resign(&mut m, 702);
                // One quote serves every pin below, so only the pin decides.
                f.reaches_policy("service TD", &m, 702);
                verify("service TD", &m, true, &pin, true);
                verify("service TD without a pin", &m, true, &[], false);
                let mut wrong = pin;
                wrong[seed.index(48)] ^= 1 << seed.below(8);
                verify("service TD mismatch", &m, true, &wrong, false);
                let n = 1 + seed.index(47);
                verify("service TD pin length", &m, true, &pin[..n], false);
            }
        });
    }

    fn fuzz_parser(f: &Fixture, seed: &mut Seed, q: &[u8], end: usize) {
        let parse = |label: &str, raw: &[u8], ok| {
            f.check(label, 2, [raw, &[], &[], &[], &[], &[], &[], &[]], ok);
        };
        parse("parser control", q, true);
        for _ in 0..6 {
            let mut m = q.to_vec();
            let (kind, size) = (seed.below(6), 584 + 64 * seed.below(3));
            if (kind, size) != (u64::from(q[48]), u64::from(q[50]) | u64::from(q[51]) << 8) {
                m[48] = u8::try_from(kind).unwrap();
                m[50..52].copy_from_slice(&u16::try_from(size).unwrap().to_le_bytes());
                parse(&format!("descriptor {kind} {size}"), &m, false);
            }
            let cut = seed.index(q.len());
            parse(&format!("truncated to {cut}"), &q[..cut], false);
            let mut m = q.to_vec();
            m.resize(q.len() + 1 + seed.index(64), seed.next().to_le_bytes()[0]);
            parse("trailing bytes", &m, false);
            // Signature length, certification length and auth_len.
            let (off, n) =
                [(end, 4), (end + 134, 4), (end + 593, 4), (end + 586, 2)][seed.index(4)];
            let mut m = q.to_vec();
            m[off + n - 1] |= 0x80 >> seed.below(7);
            parse(&format!("oversized length at {off}"), &m, false);
        }
    }
}

fn code_offset(image: &[u8]) -> usize {
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let page = |at: usize| u64::from_le_bytes(image[at + 8..at + 16].try_into().unwrap());
    let mut at = 72;
    while word(at) != tee_abi_ref::IGVM_VHT_PAGE_DATA || page(at) != 0x10_0000 {
        at += tee_abi_ref::igvm_vht_aligned_size(word(at + 4) as usize);
    }
    word(at + 20) as usize
}

mod multi {
    use super::{Seed, drop_branch, find, killed, machine, only, sha256, tee_abi_ref, wasi};
    include!("common/igvm_multi.rs");
    use machine::snp::Claim;
    use walk::DirectiveReject;

    /// One variant for each assertion that can kill a multi-vCPU mutant.
    #[derive(Debug, PartialEq, Eq)]
    enum MutantFail {
        Directive(DirectiveReject),
        MissingLockPrefix(Claim),
        DuplicateBsp {
            mains: usize,
        },
        LaunchRefused {
            count: u32,
            stop: Stop,
            fatal: Option<u64>,
        },
        CountMismatchAccepted {
            count: u32,
        },
    }

    #[test]
    fn launch_matrix() {
        let mut seed = Seed::new();
        walk::check_variable_directives();
        let mut counts = vec![2, 4, 64];
        for _ in 0..3 {
            counts.push(2 + u32::try_from(seed.below(63)).unwrap());
        }
        for n in counts {
            for tdx in [false, true] {
                for shared in [false, true] {
                    check_launch(tdx, n, shared, &[seed.next(), seed.next()]);
                }
            }
        }
    }

    #[test]
    fn cli_rejections() {
        Seed::new();
        check_invalid_counts();
    }

    /// Recompute the header checksum so that a mutant reaches the walker.
    fn seal(mut image: Vec<u8>) -> Vec<u8> {
        let end = 24 + u32::from_le_bytes(image[12..16].try_into().unwrap()) as usize;
        image[20..24].fill(0);
        let mut crc = !0u32;
        for &byte in &image[..end] {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            }
        }
        image[20..24].copy_from_slice(&(!crc).to_le_bytes());
        image
    }

    #[test]
    fn mutant_directives() {
        let mut seed = Seed::new();
        let image = fixture(false, 4, false);
        assert_eq!(seal(image.clone()), image);
        let header = [
            IGVM_VHT_VP_CONTEXT.to_le_bytes(),
            IGVM_VHT_VP_CONTEXT_PAYLOAD_LEN.to_le_bytes(),
        ]
        .concat();
        let contexts = find(
            &image,
            &[&header[..], &SEV_SNP_INITIAL_VMSA_GPA.to_le_bytes()].concat(),
        );
        assert_eq!(contexts.len(), 4);
        let context = seed.index(4);
        let at = contexts[context];
        let inspect = |image: &Vec<u8>| {
            walk::try_parse_all(image, false).map_err(MutantFail::Directive)?;
            walk::inspect_multi(image, false, 4, false);
            Ok(())
        };
        let mut bad = image.clone();
        bad[at..at + 4].copy_from_slice(&IGVM_VHT_PARAMETER_AREA.to_le_bytes());
        killed(
            "swapped directive ID",
            &image,
            &seal(bad),
            inspect,
            MutantFail::Directive(DirectiveReject::UnexpectedId {
                context,
                id: IGVM_VHT_PARAMETER_AREA,
                len: IGVM_VHT_VP_CONTEXT_PAYLOAD_LEN,
            }),
        );
        let mut bad = image.clone();
        bad[at + 8..at + 16].copy_from_slice(&(SEV_SNP_INITIAL_VMSA_GPA - P).to_le_bytes());
        killed(
            "wrong VMSA GPA",
            &image,
            &seal(bad),
            inspect,
            MutantFail::Directive(DirectiveReject::VpContextGpa {
                context,
                gpa: SEV_SNP_INITIAL_VMSA_GPA - P,
            }),
        );
    }

    #[test]
    fn mutant_bsp_claim() {
        let mut seed = Seed::new();
        for tdx in [false, true] {
            let image = fixture(tdx, 4, false);
            let (state, code) = walk::inspect_multi(&image, tdx, 4, false);
            let at = code + only(&image[code..code + 1024], &[0xf0, 0x48, 0x0f, 0xba, 0x2d]);
            let mut bad = image.clone();
            bad[at] = 0x90;
            killed(
                &format!("removed LOCK prefix, tdx={tdx}"),
                &image,
                &bad,
                |i| {
                    let (g, stop) = Guest::interleave(i, &[vp(4, 0)], 42).pop().unwrap();
                    assert_eq!(stop, Stop::Main);
                    if let Some(claim) = g.claims.iter().find(|c| !c.has_lock_prefix) {
                        return Err(MutantFail::MissingLockPrefix(*claim));
                    }
                    locked(&g, state, false);
                    Ok(())
                },
                MutantFail::MissingLockPrefix(Claim {
                    has_lock_prefix: false,
                    target: state,
                    bit: 0,
                    previous: false,
                }),
            );
            // Keep the locked instruction and ignore its carry result.
            let bad = drop_branch(&image, &image[at..at + 10], 0x82);
            for _ in 0..4 {
                let order = seed.next();
                killed(
                    &format!("removed BSP claim branch, tdx={tdx}"),
                    &image,
                    &bad,
                    |i| {
                        let vps = Guest::interleave(i, &[vp(4, 0); 2], order);
                        assert!(vps.iter().all(|(g, _)| g.claims[0].has_lock_prefix));
                        let mains = vps.iter().filter(|(_, stop)| *stop == Stop::Main).count();
                        if mains > 1 {
                            return Err(MutantFail::DuplicateBsp { mains });
                        }
                        assert_eq!(mains, 1);
                        let (loser, _) = vps.iter().find(|(g, _)| g.claims[0].previous).unwrap();
                        if tdx {
                            assert_eq!(loser.fatal, Some(31 << 32));
                        } else {
                            assert_eq!(loser.requests, [GHCB_TERM_DUP_BSP]);
                        }
                        Ok(())
                    },
                    MutantFail::DuplicateBsp { mains: 2 },
                );
            }
        }
    }

    #[test]
    fn mutant_vcpu_count() {
        let mut seed = Seed::new();
        let n = 2 + u32::try_from(seed.below(62)).unwrap();
        let image = fixture(true, n, false);
        let start =
            |image: &[u8], count| Guest::interleave(image, &[vp(count, 0)], 9).pop().unwrap();
        for count in [n - 1, n + 1, 0, u32::MAX] {
            killed(
                &format!("NUM_VCPUS={count} for N={n}"),
                &n,
                &count,
                |&count| {
                    let (g, stop) = start(&image, count);
                    assert!(g.claims.is_empty() || stop == Stop::Main);
                    if stop != Stop::Main {
                        let fatal = g.fatal;
                        return Err(MutantFail::LaunchRefused { count, stop, fatal });
                    }
                    Ok(())
                },
                MutantFail::LaunchRefused {
                    count,
                    stop: Stop::Park,
                    fatal: Some(0),
                },
            );
        }
        let compare = [0x41, 0x83, 0xf8, u8::try_from(n).unwrap()];
        let bad = drop_branch(&image, &compare, 0x85);
        killed(
            "removed NUM_VCPUS check",
            &image,
            &bad,
            |i| {
                let (g, stop) = start(i, n + 1);
                if stop == Stop::Main {
                    return Err(MutantFail::CountMismatchAccepted { count: n + 1 });
                }
                assert_eq!((stop, g.fatal), (Stop::Park, Some(0)));
                assert!(g.claims.is_empty() && g.writes.is_empty());
                Ok(())
            },
            MutantFail::CountMismatchAccepted { count: n + 1 },
        );
    }
}

mod baselines {
    use super::{Seed, wasi};
    use std::{fs, path::PathBuf, process::Command};
    include!("common/release_sizes.rs");

    #[test]
    fn release_sizes() {
        Seed::new();
        check_release_sizes();
    }
}
