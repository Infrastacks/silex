#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
#[allow(dead_code)]
mod fixtures {
    use super::tee_abi_ref;
    include!("common/tdx_quote.rs");

    #[test]
    fn stack() {
        check_stack();
    }

    #[test]
    fn signed_updates() {
        let f = Fixture::new();
        f.probes();
        let e = evidence(&f);
        let qe = f.envelope("enclaveIdentity", &e.qe_body);
        let td15 = f.quote(&e.key, &e.certs, true, 0);
        let cross = f.update(&td15, (1, 5), (2, 0));
        let one = module_identity(1, &levels(3));
        let two = module_identity(2, &levels(0));
        let both = format!("{one},{two}");
        let info = tcb_body(1, &both);
        let verify = |label: &str, op, q: &[u8], body: &str, identity: &str, pin: &[u8], ok| {
            let tcb = f.envelope("tcbInfo", body);
            f.check(
                label,
                op,
                [
                    q,
                    &e.root,
                    &e.pck_crl,
                    &e.signing,
                    &e.crl,
                    tcb.as_bytes(),
                    identity.as_bytes(),
                    pin,
                ],
                ok,
            );
        };
        let check = |label: &str, q: &[u8], body: &str, ok| {
            verify(label, 1, q, body, &qe, &[], ok);
        };
        check("SVN reset", &cross, &info, true);
        check(
            "version only",
            &f.update(&td15, (1, 5), (2, 5)),
            &info,
            true,
        );
        check("SVN only", &td15, &info, true);
        check(
            "microcode only",
            &f.update(&td15, (1, 3), (1, 3)),
            &info,
            true,
        );
        check(
            "reversed identities",
            &cross,
            &tcb_body(1, &format!("{two},{one}")),
            true,
        );
        check(
            "version downgrade despite SVN increase",
            &f.update(&td15, (2, 0), (1, 5)),
            &info,
            false,
        );
        check(
            "same version SVN downgrade",
            &f.update(&td15, (1, 5), (1, 4)),
            &info,
            false,
        );

        let base = f.update(&td15, (0, 3), (1, 3));
        let zero = module_identity(0, &levels(0));
        let base_info = tcb_body(0, &format!("{zero},{one},{zero}"));
        check("base to version one", &base, &tcb_body(0, &one), true);
        check("ignore duplicate TDX_00", &base, &base_info, true);
        check(
            "TDX_00 cannot override base",
            &base,
            &base_info.replacen("0c0c", "ffff", 1),
            false,
        );
        check(
            "TDX_00 cannot replace missing base",
            &base,
            &base_info.replace("\"tdxModule\":", "\"other\":"),
            false,
        );

        let stale = |entry: &str| entry.replace("UpToDate", "OutOfDate");
        let first_bad = levels(0)
            .replace("UpToDate", "Revoked")
            .replace("OutOfDate", "UpToDate");
        for (label, identities) in [
            ("TD_RELAUNCH_ADVISED", format!("{},{two}", stale(&one))),
            ("current OutOfDate", format!("{one},{}", stale(&two))),
            (
                "current revoked",
                format!("{one},{}", two.replace("UpToDate", "Revoked")),
            ),
            (
                "first matching level revoked",
                format!("{one},{}", module_identity(2, &first_bad)),
            ),
            ("missing launch", two.clone()),
            ("missing current", one.clone()),
            ("duplicate launch", format!("{both},{one}")),
            ("duplicate current", format!("{both},{two},{two}")),
            (
                "current signer",
                format!("{one},{}", two.replace("0c0c", "ffff")),
            ),
            (
                "current attributes",
                format!(
                    "{one},{}",
                    two.replace("0000000000000000", "0100000000000000")
                ),
            ),
            (
                "duplicate identity key",
                both.replace("\"TDX_02\"", "\"TDX_02\",\"id\":\"TDX_02\""),
            ),
        ] {
            check(label, &cross, &tcb_body(1, &identities), false);
        }
        let high = f.update(&td15, (1, 5), (0xab, 0));
        let hex_info = tcb_body(1, &format!("{one},{}", module_identity(0xab, &levels(0))));
        check("uppercase selector", &high, &hex_info, true);
        check(
            "lowercase selector",
            &high,
            &hex_info.replace("TDX_AB", "TDX_ab"),
            false,
        );
        for (label, key, value) in [
            ("duplicate tcbInfo key", "version", "3"),
            ("duplicate base key", "attributes", r#""0000000000000000""#),
        ] {
            let field = format!(r#""{key}":{value}"#);
            let bad = info.replacen(&field, &format!("{field},{field}"), 1);
            assert_ne!(bad, info);
            check(label, &cross, &bad, false);
        }
        let bad_qe = f.envelope(
            "enclaveIdentity",
            &e.qe_body
                .replace("\"version\":2", "\"version\":2,\"version\":2"),
        );
        verify("duplicate QE key", 1, &cross, &info, &bad_qe, &[], false);

        let td10 = f.quote(&e.key, &e.certs, false, 0);
        assert_ne!(
            td10[TDX_QUOTE_V5_OFF_MODULE_VER],
            td10[TDX_QUOTE_V5_OFF_MODULE_VER_2]
        );
        let single = tcb_body(1, &one);
        verify("TD10 selectors", 0, &td10, &single, &qe, &[], true);
        check("require TD15", &td10, &single, false);
        verify("TD10 service pin", 0, &td10, &single, &qe, &[0; 48], false);
        let mut v4 = [&td10[..48], &td10[54..]].concat();
        v4[0] = 4;
        f.resign(&mut v4, 632);
        assert_ne!(v4[TDX_QUOTE_V4_OFF_MODULE_VER], v4[55]);
        verify("v4 selector", 3, &v4, &single, &qe, &[], true);
        for n in [
            0,
            49,
            TDX_QUOTE_V4_MIN_LEN - 1,
            TDX_QUOTE_V4_MIN_LEN,
            v4.len() - 1,
        ] {
            verify("v4 truncation", 3, &v4[..n], &single, &qe, &[], false);
        }
        v4[0] = 5;
        f.resign(&mut v4, 632);
        verify("v4 header", 3, &v4, &single, &qe, &[], false);

        for (label, off, value) in [
            ("unsupported TD15EX", TDX_QUOTE_V5_DESC_OFF, 4),
            ("MIGRATABLE", TDX_QUOTE_V5_OFF_TDATTRIBUTES + 3, 32),
        ] {
            let mut bad = cross.clone();
            bad[off] = value;
            f.resign(&mut bad, TDX_QUOTE_V5_TD15_SIGNED_LEN);
            check(label, &bad, &info, false);
        }
        let service = f.update(&f.quote(&e.key, &e.certs, true, 23), (1, 5), (2, 0));
        for (pin, ok) in [
            (&[23u8; 48][..], true),
            (&[], false),
            (&[22; 48], false),
            (&[23; 47], false),
        ] {
            verify("service policy", 1, &service, &info, &qe, pin, ok);
        }
    }
}
