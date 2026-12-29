//! Test-only decoder shared by the linked-image tests and synthetic GPA tests.
//! The M129 scanner uses register operands. The SNP guest also models memory.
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

// Unlike the register-only scanner above, fetch through the launch mappings.
#[allow(dead_code)]
pub mod snp {
    use super::{P, Registers};
    use std::collections::{BTreeMap, VecDeque};
    const C: u64 = 1 << 51;
    const NX: u64 = 1 << 63;
    const MASK: u64 = C - P;
    fn q(b: &[u8], i: usize) -> u64 {
        u64::from_le_bytes(b[i..i + 8].try_into().unwrap())
    }
    fn d(b: &[u8], i: usize) -> usize {
        u32::from_le_bytes(b[i..i + 4].try_into().unwrap()) as usize
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Rmp {
        UnvalidatedPrivate,
        PrivateValidated,
        Shared,
    }
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Stop {
        Main,
        Returned,
        Trap,
        Park,
    }
    #[derive(Clone)]
    pub struct Guest {
        pub r: Registers,
        pub ip: u64,
        pub msr: u64,
        pub msr_writes: Vec<u64>,
        pub requests: Vec<u64>,
        pub writes: Vec<(u64, usize, u64)>,
        pub reads: Vec<(u64, usize)>,
        pub registered: Option<u64>,
        pub info: u64,
        pub features: u64,
        pub psc_replies: VecDeque<u64>,
        pub pvalidates: Vec<u64>,
        pub echo_xor: u64,
        pub response: [u64; 3],
        pub calls: Vec<[u64; 5]>,
        pub leaves: BTreeMap<u64, u64>,
        pub rmp: BTreeMap<u64, Rmp>,
        mem: BTreeMap<u64, Box<[u8; 4096]>>,
        cf: bool,
        zf: bool,
        df: bool,
        xmm0: Option<[u64; 2]>,
        depth: usize,
    }
    impl Guest {
        pub fn new(image: &[u8]) -> Self {
            let v = &image[image.len() - 4096..];
            let mut g = Self {
                r: [0; 16],
                ip: q(v, 0x178),
                msr: 0,
                msr_writes: vec![],
                requests: vec![],
                writes: vec![],
                reads: vec![],
                registered: None,
                info: 0x0002_0001_3300_0001,
                features: 0x1081,
                psc_replies: VecDeque::new(),
                pvalidates: vec![],
                echo_xor: 0,
                response: [0, 0, 0],
                calls: vec![],
                leaves: BTreeMap::new(),
                rmp: BTreeMap::new(),
                mem: BTreeMap::new(),
                cf: false,
                zf: false,
                xmm0: None,
                df: q(v, 0x170) & 1024 != 0,
                depth: 0,
            };
            g.r[4] = q(v, 0x1d8);
            for h in image[72..24 + d(image, 12)]
                .chunks_exact(32)
                .filter(|h| d(h, 0) == 0x302)
            {
                let a = q(h, 8);
                let mut page = Box::new([0; 4096]);
                let off = d(h, 20);
                if off != 0 {
                    page.copy_from_slice(&image[off..off + 4096]);
                }
                assert!(g.mem.insert(a, page).is_none());
                g.rmp.insert(a, Rmp::PrivateValidated);
            }
            g.walk(q(v, 0x150), 39, 0);
            g
        }
        fn walk(&mut self, entry: u64, shift: u32, va: u64) {
            assert_eq!(entry & C, C, "shared page table");
            let base = entry & MASK;
            assert_eq!(self.rmp[&base], Rmp::PrivateValidated);
            for i in 0..512 {
                let e = q(&self.mem[&base][..], 8 * i);
                if e & 1 == 0 {
                    continue;
                }
                let a = va | ((i as u64) << shift);
                if shift > 12 {
                    assert_eq!(e & (NX | 0x83), 3);
                    self.walk(e, shift - 9, a);
                } else {
                    let pa = e & MASK;
                    assert_eq!(pa, a, "nonidentity leaf");
                    self.leaves.insert(a, e);
                    self.rmp.entry(pa).or_insert(Rmp::UnvalidatedPrivate);
                    self.mem.entry(pa).or_insert_with(|| Box::new([0xa5; 4096]));
                }
            }
        }
        pub fn pvalidate_rescind(&mut self, a: u64) -> bool {
            let s = self.rmp.get_mut(&a).unwrap();
            if *s == Rmp::UnvalidatedPrivate {
                return true;
            }
            assert_eq!(*s, Rmp::PrivateValidated);
            *s = Rmp::UnvalidatedPrivate;
            false
        }
        pub fn translate(&self, a: u64, write: bool, exec: bool) -> Option<u64> {
            let e = *self.leaves.get(&(a & !(P - 1)))?;
            let pa = e & MASK;
            if write && e & 2 == 0
                || exec && e & NX != 0
                || self.rmp[&pa]
                    != if e & C == 0 {
                        Rmp::Shared
                    } else {
                        Rmp::PrivateValidated
                    }
            {
                return None;
            }
            Some(pa | (a & (P - 1)))
        }
        fn byte(&self, a: u64, exec: bool) -> u8 {
            let pa = self
                .translate(a, false, exec)
                .unwrap_or_else(|| panic!("read fault {a:x} at {:x}", self.ip));
            self.mem[&(pa & MASK)][(pa % P) as usize]
        }
        pub fn load(&self, a: u64, n: usize) -> u64 {
            (0..n).fold(0, |v, i| {
                v | (u64::from(self.byte(a + i as u64, false)) << (8 * i))
            })
        }
        pub fn store(&mut self, a: u64, n: usize, v: u64) {
            self.writes.push((a, n, v));
            for (i, b) in v.to_le_bytes()[..n].iter().enumerate() {
                let pa = self
                    .translate(a + i as u64, true, false)
                    .unwrap_or_else(|| panic!("write fault {a:x} at {:x}", self.ip));
                self.mem.get_mut(&(pa & MASK)).unwrap()[(pa % P) as usize] = *b;
            }
        }
        fn exit(&mut self) {
            let req = self.msr;
            self.requests.push(req);
            let g = req & !(P - 1);
            self.msr = match req & 4095 {
                2 => self.info,
                0x80 => self.features,
                0x14 => {
                    assert_eq!(req >> 52, 2);
                    let a = g & MASK;
                    assert_eq!(self.rmp[&a], Rmp::UnvalidatedPrivate);
                    let reply = self.psc_replies.pop_front().unwrap_or(0x15);
                    if reply == 0x15 {
                        self.rmp.insert(a, Rmp::Shared);
                    }
                    reply
                }
                0x12 => {
                    assert_eq!(self.rmp[&g], Rmp::Shared);
                    assert!(self.mem[&g].iter().all(|&v| v == 0));
                    self.registered = Some(g);
                    (g | 0x13) ^ self.echo_xor
                }
                0x100 => req,
                0 => {
                    assert_eq!(self.registered, Some(g));
                    let call = [0x390, 0x398, 0x3a0, 0x3a8, 0x800].map(|off| self.load(g + off, 8));
                    assert!(matches!(call[0], 0x8000_0001 | 0x8000_0002));
                    self.calls.push(call);
                    assert_eq!(self.load(g + 0x3f0, 8), 0);
                    assert_eq!(self.load(g + 0x3f8, 8), 0x3c << 48);
                    assert_eq!(self.load(g + 0xffa, 2), 2);
                    assert_eq!(self.load(g + 0xffc, 4), 0);
                    let page = self.mem.get_mut(&g).unwrap();
                    for (off, v) in [0x398, 0x3a0, 0x800].into_iter().zip(self.response) {
                        page[off..off + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    page[0x3f0..0x400].fill(0xff);
                    g
                }
                _ => panic!("unknown GHCB request {req:x}"),
            };
        }
        fn take(&mut self, n: usize) -> u64 {
            let mut v = 0;
            for i in 0..n {
                v |= u64::from(self.byte(self.ip, true)) << (8 * i);
                self.ip += 1;
            }
            v
        }
        fn next(&mut self) -> u8 {
            u8::try_from(self.take(1)).unwrap()
        }
        fn signed(&mut self, n: usize) -> u64 {
            let shift = 64 - 8 * n;
            ((self.take(n) << shift).cast_signed() >> shift).cast_unsigned()
        }
        fn cond(&self, cc: u8) -> bool {
            match cc & 15 {
                2 => self.cf,
                3 => !self.cf,
                4 => self.zf,
                5 => !self.zf,
                6 => self.cf || self.zf,
                7 => !self.cf && !self.zf,
                _ => panic!("condition {cc:x}"),
            }
        }
        fn reg(&mut self, i: usize, n: usize, v: u64) {
            let mask = u64::MAX >> (64 - 8 * n);
            self.r[i] = (if n < 4 { self.r[i] & !mask } else { 0 }) | (v & mask);
        }
        fn push(&mut self, v: u64) {
            self.r[4] -= 8;
            self.store(self.r[4], 8, v);
        }
        fn pop(&mut self) -> u64 {
            let a = self.r[4];
            self.r[4] += 8;
            self.load(a, 8)
        }
        pub fn run(&mut self) -> Stop {
            for _ in 0..250_000 {
                let start = self.ip;
                let mut op = self.next();
                let short = op == 0x66;
                if short {
                    op = self.next();
                }
                let rex = if (0x40..=0x4f).contains(&op) {
                    let b = op;
                    op = self.next();
                    b
                } else {
                    0
                };
                let ext = usize::from(rex & 1) * 8;
                let mut width = if rex & 8 != 0 {
                    8
                } else if short {
                    2
                } else {
                    4
                };
                let escape = op == 15;
                if escape {
                    op = self.next();
                }
                match (escape, op) {
                    (false, 0xfa) => continue,
                    (false, 0xfc) => {
                        self.df = false;
                        continue;
                    }
                    (false, 0xf2) => {
                        assert_eq!(self.take(3), 0x00ff_010f);
                        assert_eq!((self.r[1], self.r[2]), (0, 0), "expected 4K rescind");
                        self.pvalidates.push(self.r[0]);
                        self.cf = self.pvalidate_rescind(self.r[0]);
                        self.r[0] = 0;
                        continue;
                    }
                    (false, 0xf3) => {
                        match self.next() {
                            15 => {
                                assert_eq!(self.take(2), 0xd901);
                                self.exit();
                            }
                            0x48 => {
                                assert_eq!(self.next(), 0xab);
                                assert!(self.r[1] <= 512);
                                while self.r[1] != 0 {
                                    self.store(self.r[7], 8, self.r[0]);
                                    self.r[7] = if self.df {
                                        self.r[7] - 8
                                    } else {
                                        self.r[7] + 8
                                    };
                                    self.r[1] -= 1;
                                }
                            }
                            _ => panic!("rep at {start:x}"),
                        }
                        continue;
                    }
                    (true, 0x30 | 0x32) => {
                        assert_eq!(self.r[1] & 0xffff_ffff, 0xc001_0130);
                        if op == 0x30 {
                            self.msr = self.r[2] << 32 | self.r[0] & 0xffff_ffff;
                            self.msr_writes.push(self.msr);
                        } else {
                            self.r[0] = self.msr & 0xffff_ffff;
                            self.r[2] = self.msr >> 32;
                        }
                        continue;
                    }
                    (true, 0x0b) => return Stop::Trap,
                    (false, 0x50..=0x57) => {
                        self.push(self.r[ext + usize::from(op & 7)]);
                        continue;
                    }
                    (false, 0x58..=0x5f) => {
                        self.r[ext + usize::from(op & 7)] = self.pop();
                        continue;
                    }
                    (false, 0xe8) => {
                        let disp = self.signed(4);
                        self.push(self.ip);
                        self.ip = self.ip.wrapping_add(disp);
                        self.depth += 1;
                        if self.depth == 1 {
                            return Stop::Main;
                        }
                        continue;
                    }
                    (false, 0xc3) => {
                        self.ip = self.pop();
                        self.depth -= 1;
                        if self.depth == 0 {
                            return Stop::Returned;
                        }
                        continue;
                    }
                    (false, 0xeb | 0xe9 | 0x72..=0x77) | (true, 0x82..=0x87) => {
                        let delta = self.signed(if escape || op == 0xe9 { 4 } else { 1 });
                        if op == 0xeb || op == 0xe9 || self.cond(op) {
                            self.ip = self.ip.wrapping_add(delta);
                        }
                        if self.ip == start {
                            return Stop::Park;
                        }
                        continue;
                    }
                    (false, 0xb8..=0xbf) => {
                        let v = self.take(width);
                        self.reg(ext + usize::from(op & 7), width, v);
                        continue;
                    }
                    (false, 0x0d | 0x25 | 0x3d) => {
                        let v = self.signed(4);
                        let address = self.r[0];
                        let mask = if width == 8 { u64::MAX } else { 0xffff_ffff };
                        self.cf = op == 0x3d && address & mask < v & mask;
                        let x = match op {
                            0x0d => address | v,
                            0x25 => address & v,
                            _ => address.wrapping_sub(v),
                        };
                        self.zf = x & mask == 0;
                        if op != 0x3d {
                            self.reg(0, width, x);
                        }
                        continue;
                    }
                    _ => {}
                }
                // ModRM and SIB. RIP-relative addresses use the end of the entire
                // instruction, including the immediate on address memory store.
                let modrm = self.next();
                let mode = modrm >> 6;
                let group = (modrm >> 3) & 7;
                let src = usize::from(group) + usize::from(rex & 4) * 2;
                let dst = usize::from(modrm & 7) + ext;
                let mut address = 0;
                let mut rip = false;
                if mode != 3 {
                    let mut base = dst;
                    let sib = modrm & 7 == 4;
                    if sib {
                        let s = self.next();
                        base = usize::from(s & 7) + ext;
                        let index = usize::from((s >> 3) & 7) + usize::from(rex & 2) * 4;
                        if index != 4 {
                            address = self.r[index] << (s >> 6);
                        }
                    }
                    if mode == 0 && base % 8 == 5 {
                        rip = !sib;
                        address = address.wrapping_add(self.signed(4));
                    } else {
                        address = address.wrapping_add(self.r[base]);
                        if mode != 0 {
                            address =
                                address.wrapping_add(self.signed(if mode == 1 { 1 } else { 4 }));
                        }
                    }
                }
                if !escape && matches!(op, 0xc6 | 0x84 | 0x20 | 0x08 | 0x88 | 0xf6 | 0x80) {
                    width = 1;
                }
                let imm = match (escape, op) {
                    (false, 0xc6 | 0xc7 | 0x81 | 0xf6 | 0xf7 | 0x80) => self.signed(width.min(4)),
                    (false, 0x83 | 0xc1) => self.signed(1),
                    _ => 0,
                };
                if rip {
                    address = address.wrapping_add(self.ip);
                }
                match (escape, op) {
                    (true, 0x92..=0x97) => {
                        assert_eq!(mode, 3);
                        self.reg(dst, 1, u64::from(self.cond(op)));
                        continue;
                    }
                    (true, 0x57) => {
                        assert_eq!(modrm, 0xc0);
                        self.xmm0 = Some([0; 2]);
                        continue;
                    }
                    (true, 0x11) => {
                        assert_eq!(src, 0);
                        let [lo, hi] = self.xmm0.unwrap();
                        self.store(address, 8, lo);
                        self.store(address + 8, 8, hi);
                        continue;
                    }
                    (false, 0x8d) => {
                        self.reg(src, width, address);
                        continue;
                    }
                    (false, 0x89 | 0x88 | 0xc6 | 0xc7) => {
                        let x = if op >= 0xc6 { imm } else { self.r[src] };
                        if mode == 3 {
                            self.reg(dst, width, x);
                        } else {
                            self.store(address, width, x);
                        }
                        continue;
                    }
                    _ => {}
                }
                let load_n = match (escape, op) {
                    (true, 0xb6) => 1,
                    (true, 0xb7) => 2,
                    _ => width,
                };
                let x = if mode == 3 {
                    self.r[dst]
                } else {
                    self.reads.push((address, load_n));
                    self.load(address, load_n)
                } & (u64::MAX >> (64 - 8 * load_n));
                if matches!((escape, op), (true, 0xb6 | 0xb7) | (false, 0x8b)) {
                    self.reg(src, width, x);
                    continue;
                }
                if escape && (0x42..=0x47).contains(&op) {
                    if self.cond(op) {
                        self.reg(src, width, x);
                    }
                    continue;
                }
                assert!(!escape, "unknown 0f {op:x} at {start:x}");
                let mask = u64::MAX >> (64 - 8 * width);
                let y = self.r[src] & mask;
                let (kind, rhs) = match op {
                    0x81 | 0x83 | 0x80 => (group, imm & mask),
                    0x01 => (0, y),
                    0x09 | 0x08 => (1, y),
                    0x20 | 0x21 => (4, y),
                    0x29 => (5, y),
                    0x31 => (6, y),
                    0x39 => (7, y),
                    0x85 | 0x84 => (8, y),
                    0xf6 | 0xf7 if group == 0 => (8, imm),
                    0xff if group == 1 => (9, 1),
                    0xc1 if group == 5 => (10, imm),
                    0xc1 if group == 4 => (11, imm),
                    _ => panic!("unknown {op:02x} {modrm:02x} at {start:x}"),
                };
                let v = match kind {
                    0 => x.wrapping_add(rhs),
                    1 => x | rhs,
                    4 | 8 => x & rhs,
                    5 | 7 | 9 => x.wrapping_sub(rhs),
                    6 => x ^ rhs,
                    10 => x >> rhs,
                    11 => x << rhs,
                    _ => panic!("group {kind}"),
                } & mask;
                self.cf = match kind {
                    0 => v < x,
                    5 | 7 => x < rhs,
                    9 => self.cf,
                    10 => x >> (rhs - 1) & 1 != 0,
                    11 => x >> (8 * width as u64 - rhs) & 1 != 0,
                    _ => false,
                };
                self.zf = v == 0;
                if !matches!(kind, 7 | 8) {
                    assert_eq!(mode, 3);
                    self.reg(dst, width, v);
                }
            }
            panic!("SNP instruction limit")
        }
    }
}
