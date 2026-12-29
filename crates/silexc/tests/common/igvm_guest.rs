fn build(d: &wasi::Temp, src: &str, flags: &[&str]) -> Vec<u8> {
    let mut args = vec![
        "build",
        src,
        "--out",
        "out",
        "--release",
        "--freestanding",
        "--emit=exe",
        "--no-cache",
    ];
    args.extend(flags);
    d.run(&args, X86, None);
    fs::read(d.0.join(if src == "m.sx" { "out/m" } else { "out/main" })).unwrap()
}
fn private_baselines() {
    for (flags, size, hash) in [
        (
            &["--boot-format=pvh"][..],
            12288,
            "304194708754f6ae23dba166382c177b8c0cfb1eee309933be50468ac46c3b6c",
        ),
        (
            &["--boot-format=igvm", TEES[0]],
            65536,
            "b5c7a46efa72458e1d978671403c1f61f679f87c956127f46824140613d7f6b4",
        ),
        (
            &["--boot-format=igvm", TEES[1]],
            65536,
            "65d25bd318d74f17e3241e346dd97c52fde919eb40c5c57f43c4efa40cfb8aea",
        ),
    ] {
        let b = build(
            &wasi::temp(),
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/freestanding_vm/main.sx"
            ),
            flags,
        );
        assert_eq!(b.len(), size);
        assert_eq!(sha256::digest(b), hash);
    }
}
fn fault(code: &[u8], target: usize, tdx: bool, special: bool) {
    let mut events = vec![];
    run(code, Some(target), |e, r| {
        assert_eq!(r[4], u64::MAX);
        match e {
            Fatal => assert_eq!(r[12], if special { 20 << 32 } else { 0 }),
            Write => assert_eq!(
                (r[1], r[0], r[2]),
                (MSR, if special { 0x001d_2100 } else { 0x100 }, 0)
            ),
            Exit | Park => (),
            _ => panic!("{e:?}"),
        }
        events.push(e);
    });
    assert_eq!(
        events,
        if tdx {
            vec![Fatal, Park]
        } else {
            vec![Write, Exit, Park]
        }
    );
    if special {
        assert_eq!(&code[code.len() - 3..], &[0xfa, 0xeb, 0xfe]);
    }
}

fn psc(code: &[u8], response: u64, len: u64) {
    let mut pages = 0;
    let mut events = vec![];
    run(code, Some(0), |e, r| {
        let cur = START + pages * P;
        match e {
            Write => {
                assert_eq!(r[1], MSR);
                if r[0] == 0x100 {
                    assert_eq!(r[2], 0);
                } else {
                    assert_eq!((r[8], r[9]), (cur, len / P - pages));
                    assert_eq!(
                        (r[0], r[2]),
                        ((cur & 0xffff_ffff) | 0x14, (cur >> 32) | (2 << 20))
                    );
                }
            }
            Exit => r[1] = u64::MAX, // Force a fresh MSR selector before rdmsr.
            Read => {
                assert_eq!(r[1], MSR);
                let reply = if pages == (len / P - 1).min(1) {
                    response
                } else {
                    0x15
                };
                r[0] = reply & 0xffff_ffff;
                r[2] = reply >> 32;
                pages += 1;
            }
            Args => assert_eq!([r[0], r[1], r[2], r[8], r[9]], [0; 5]),
            Main => assert_eq!((r[7], r[6], r[2]), (START, len, START)),
            Park => (),
            _ => panic!("{e:?}"),
        }
        events.push(e);
    });
    let mut expected = vec![];
    for _ in 0..if response == 0x15 {
        len / P
    } else {
        (len / P).min(2)
    } {
        expected.extend([Write, Exit, Read]);
    }
    if response == 0x15 {
        expected.extend([Args, Main]);
    } else {
        expected.extend([Write, Exit, Park]);
    }
    assert_eq!(events, expected);
}

fn check_info(code: &[u8]) {
    for (reg, value) in [(9, 1), (0, 1 << 32), (1, 52), (2, (1 << 28) | 1), (2, 0)] {
        let mut events = vec![];
        run(code, Some(0), |e, r| {
            assert_eq!(r[4], u64::MAX);
            if e == Info {
                info(r);
                r[reg] = value;
            }
            if e == Fatal {
                assert_eq!(r[12], 0);
            }
            events.push(e);
        });
        assert_eq!(
            events,
            if reg == 9 {
                vec![Info, Park]
            } else {
                vec![Info, Fatal, Park]
            }
        );
    }
}
fn map_cases(code: &[u8], len: u64) {
    let check = |replies: &[(u64, u64, u64)], ok| machine::tdx(code, START, len, replies, ok);
    let first = TAG | START;
    let ok = (0, 0, u64::MAX);
    let retry = |next| (0, 1, next);
    let stall = retry(first);
    let step = retry(first + P);
    check(&[ok], true);
    check(&[step, retry(first + 3 * P), ok], true);
    check(&[stall, stall, stall, ok], true);
    check(&[stall; 4], false);
    check(&[stall, stall, stall, step, step, step, step, ok], true);
    for bad in [
        first - P,
        first + len,
        first + 1,
        START,
        first | (1 << 48),
        first | (1 << 63),
    ] {
        check(&[retry(bad)], false);
    }
    check(&[step, stall], false);
    check(&[(1 << 32, 0, first)], false);
    check(&[(0, 2, first)], false);
    check(&[(0, (1 << 32) | 1, first)], false);
}
