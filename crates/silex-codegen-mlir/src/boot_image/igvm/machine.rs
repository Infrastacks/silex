//! Test-only decoder shared by the linked-image tests and synthetic GPA tests.
//! Only register operands are accepted after the fixed reset transition.
pub const TAG: u64 = 1 << 47;
pub const P: u64 = 4096;
pub const TOP: u64 = 0x0010_8000;
pub const MAIN: usize = 0x450;
pub type Registers = [u64; 16];
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    Info,
    Map,
    Fatal,
    Write,
    Exit,
    Read,
    Args,
    Main,
    Park,
}
use Event::*;

fn word(b: &[u8]) -> u64 {
    u32::from_le_bytes(b[..4].try_into().unwrap()).into()
}

// A linear pass decodes even unreachable bytes and checks instruction boundaries.
// Execution uses the same decoder, with a finite instruction limit.
pub fn run(code: &[u8], entry: Option<usize>, mut event: impl FnMut(Event, &mut Registers)) {
    let scan = entry.is_none();
    let mut ip = entry.unwrap_or_default();
    let mut starts = vec![false; code.len()];
    let mut targets: Vec<usize> = vec![];
    let mut calls = 0;
    let mut r = [u64::MAX; 16];
    let (mut zero, mut carry) = (false, false);
    let mut cli = false;
    for _ in 0..250_000 {
        if scan && ip == code.len() {
            assert_eq!(calls, 1);
            for t in targets {
                assert!(starts[t], "branch into operand at {t}");
            }
            return;
        }
        starts[ip] = true;
        let b = &code[ip..];
        let mut jump = None;
        let mut notify = None;
        let size = match b {
            // Descriptor loads and control register moves have no effect on
            // conversion registers after the reset code sets EAX to INFO.
            [15, 1, 0x15, ..] => 7,
            [15, 0x20, 0xe0 | 0xc0, ..] | [15, 0x22, 0xe0 | 0xd8 | 0xc0, ..] => 3,
            [0xea, _, _, _, _, 8, 0, ..] => {
                jump = Some((usize::try_from(word(&b[1..]) - 0x0010_0000).unwrap(), true));
                7
            }
            [0x66, 0xb8, 16, 0, ..] => {
                r[0] = 16;
                4
            }
            [0x8e, 0xd8 | 0xc0 | 0xd0, ..] => 2,
            [15, 1, 0x1c, 0x25, ..] => 8,
            [0x48, 0xc7, 0xc4, ..] => {
                r[4] = word(&b[3..]);
                7
            }
            [0x66, 15, 1, 0xcc, ..] => {
                if !scan {
                    notify = Some(match (r[0], r[1], r[10], r[11]) {
                        (1, 0, 0, 0) => Info,
                        (0, 0x3c00, 0, 0x10001) => Map,
                        (0, 0x1c00, 0, 0x10003) => Fatal,
                        _ => panic!("unexpected tdcall {r:x?}"),
                    });
                }
                4
            }
            [15, 0x30, ..] => {
                notify = Some(Write);
                2
            }
            [0xf3, 15, 1, 0xd9, ..] => {
                notify = Some(Exit);
                4
            }
            [15, 0x32, ..] => {
                notify = Some(Read);
                2
            }
            [0xfa, ..] => {
                cli = true;
                1
            }
            [0xeb, 0xfe, ..] => {
                assert!(cli || code[ip - 4..ip] == [0xf3, 15, 1, 0xd9]);
                if !scan {
                    event(Park, &mut r);
                    return;
                }
                jump = Some((ip, true));
                2
            }
            [0xe8, ..] => {
                assert_eq!(relative(ip, 5, &b[1..]), MAIN);
                calls += 1;
                if !scan {
                    event(Main, &mut r);
                    return;
                }
                5
            }
            [0xe9, ..] => {
                jump = Some((relative(ip, 5, &b[1..]), true));
                5
            }
            [15, cc @ 0x82..=0x85, ..] => {
                let take = match cc {
                    0x82 => carry,
                    0x83 => !carry,
                    0x84 => zero,
                    _ => !zero,
                };
                jump = Some((relative(ip, 6, &b[2..]), take));
                6
            }
            [0x0d, ..] => {
                r[0] = (r[0] | word(&b[1..])) & 0xffff_ffff;
                5
            }
            _ => {
                let (rex, prefix) = if (0x40..=0x4f).contains(&b[0]) {
                    (b[0], 1)
                } else {
                    (0, 0)
                };
                let op = b[prefix];
                let mask = if rex & 8 != 0 { u64::MAX } else { 0xffff_ffff };
                let ext = usize::from(rex & 1) * 8;
                if (0xb8..=0xbf).contains(&op) {
                    let dst = ext + usize::from(op - 0xb8);
                    if dst == 7 && !scan {
                        event(Args, &mut r);
                    }
                    let data = &b[prefix + 1..];
                    if rex & 8 != 0 {
                        r[dst] = u64::from_le_bytes(data[..8].try_into().unwrap());
                        prefix + 9
                    } else {
                        r[dst] = word(data);
                        prefix + 5
                    }
                } else {
                    let modrm = b[prefix + 1];
                    assert_eq!(modrm >> 6, 3, "memory operand at {ip}");
                    let dst = ext + usize::from(modrm & 7);
                    let group = (modrm >> 3) & 7;
                    let src = usize::from(group) + usize::from(rex & 4) * 2;
                    let lhs = r[dst] & mask;
                    let rhs = r[src] & mask;
                    let data = &b[prefix + 2..];
                    let (value, extra) = match (op, group) {
                        (0x89, _) => {
                            r[dst] = rhs;
                            ip += prefix + 2;
                            continue;
                        }
                        (0x31, _) => (lhs ^ rhs, 0),
                        (0x09, _) => (lhs | rhs, 0),
                        (0x29 | 0x39, _) => (lhs.wrapping_sub(rhs), 0),
                        (0x85, _) => (lhs & rhs, 0),
                        (0xff, 1) => (lhs.wrapping_sub(1), 0),
                        (0x81, 0) => (lhs.wrapping_add(word(data)), 4),
                        (0x81, 1) => (lhs | word(data), 4),
                        (0x83, 4) => (lhs & u64::from(data[0]), 1),
                        (0x83, 7) => (lhs.wrapping_sub(u64::from(data[0])), 1),
                        (0xf7, 0) => (lhs & word(data), 4),
                        (0xc1, 5) => (lhs >> data[0], 1),
                        _ => panic!("unknown instruction at {ip}: {op:02x} {modrm:02x}"),
                    };
                    zero = value & mask == 0;
                    carry = match op {
                        0x29 | 0x39 => lhs < rhs,
                        0xff => carry,
                        0x83 if group == 7 => lhs < u64::from(data[0]),
                        _ => false,
                    };
                    if !matches!(op, 0x85 | 0x39 | 0xf7) && (op, group) != (0x83, 7) {
                        r[dst] = value & mask;
                    }
                    prefix + 2 + extra
                }
            }
        };
        ip += size;
        if let Some((target, take)) = jump {
            assert!(target < code.len());
            if scan {
                targets.push(target);
            } else if take {
                ip = target;
            }
        }
        if !scan && let Some(e) = notify {
            event(e, &mut r);
        }
    }
    panic!("instruction limit exceeded");
}
fn relative(ip: usize, size: usize, data: &[u8]) -> usize {
    (ip + size)
        .checked_add_signed(i32::from_le_bytes(data[..4].try_into().unwrap()) as isize)
        .unwrap()
}

pub fn info(r: &mut Registers) {
    assert_eq!(r[4], u64::MAX);
    r[0] = 0;
    r[1] = 48;
    r[2] = 1 << 28;
    r[9] = 0;
}

pub fn tdx(code: &[u8], start: u64, len: u64, replies: &[(u64, u64, u64)], success: bool) {
    let mut cur = start;
    let mut calls = 0;
    let mut events = vec![];
    run(code, Some(0), |e, r| {
        match e {
            Info => info(r),
            Map => {
                assert_eq!(r[4], TOP);
                assert_eq!(
                    (r[8], r[9], r[12], r[13]),
                    (cur, start + len - cur, cur | TAG, start + len - cur)
                );
                assert_eq!(r[3], (len / P * 4 + 16).min(4096) - calls as u64);
                let (status, result, next) = replies[calls];
                calls += 1;
                r[0] = status;
                r[1] = 0xfeed_0000 + calls as u64;
                r[10..14].copy_from_slice(&[
                    result,
                    next,
                    0xdead_0000 + calls as u64,
                    0xbeef_0000 + calls as u64,
                ]);
                cur = next ^ TAG;
                return;
            }
            Args => {
                for i in [0, 1, 2, 3, 5, 6, 8, 9, 10, 11, 12, 13] {
                    assert_eq!(r[i], 0, "register {i}");
                }
            }
            Main => assert_eq!((r[7], r[6], r[2]), (start, len, start)),
            Fatal => assert_eq!(r[12], 0),
            Park => (),
            _ => panic!("{e:?}"),
        }
        events.push(e);
    });
    assert_eq!(calls, replies.len());
    assert_eq!(
        events,
        if success {
            [Info, Args, Main]
        } else {
            [Info, Fatal, Park]
        }
    );
}
