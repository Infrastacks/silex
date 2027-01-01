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
                let target = relative(ip, 5, &b[1..]);
                assert!(
                    matches!(target, 0x446 | 0x448 | MAIN),
                    "unexpected silex_main offset {target:#x}"
                );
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
    /// A `VMGEXIT` that the modelled host refuses. `run` panics on it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum GhcbReject {
        UnknownRequest { msr: u64 },
        UnregisteredPage { registered: Option<u64>, used: u64 },
        ValidBitmap { found: u64, expected: u64 },
    }
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Claim {
        pub has_lock_prefix: bool,
        pub target: u64,
        pub bit: u8,
        pub previous: bool,
    }

    #[derive(Clone, Copy)]
    pub struct VpInfo {
        pub status: u64,
        pub rcx: u64,
        pub rdx: u64,
        pub count: u32,
        pub index: u32,
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Mode {
        Reset,
        Paged,
        Long,
    }

    pub type GuestRequest = std::sync::Arc<
        dyn Fn(&[u8; 4096]) -> ([u8; 4096], u64, u64) + Send + Sync + std::panic::RefUnwindSafe,
    >;

    // Response page, certificate bytes, SW_EXITINFO2 and RBX.
    pub type ExtendedRequest = std::sync::Arc<
        dyn Fn(&[u8; 4096], u64) -> ([u8; 4096], Vec<u8>, u64, u64)
            + Send
            + Sync
            + std::panic::RefUnwindSafe,
    >;

    pub type QuoteRequest = std::sync::Arc<
        dyn Fn(&[u8]) -> (u64, u64, Option<Vec<u8>>) + Send + Sync + std::panic::RefUnwindSafe,
    >;

    #[derive(Clone)]
    pub struct Guest {
        pub secrets: Option<u64>,
        pub on_quote: Option<QuoteRequest>,
        pub quotes: Vec<(u64, u64)>,
        // Each subsequent read starting at the header can advance the VMM script.
        pub quote_polls: std::collections::VecDeque<Vec<u8>>,
        pub quote_reads: usize,
        dma_window: Option<(u64, u64)>,
        pub on_extended: Option<ExtendedRequest>,
        pub on_request: Option<GuestRequest>,
        pub r: Registers,
        pub ip: u64,
        pub claims: Vec<Claim>,
        pub pauses: usize,
        pub maps: Vec<(u64, u64)>,
        pub fatal: Option<u64>,
        pub info_calls: usize,
        pub report_status: u64,
        pub reports: Vec<(u64, u64)>,
        pub cr3: u64,
        pub gdtr: u64,
        pub gs: u64,
        pub worker_calls: Vec<[u64; 6]>,
        pub idtr: u64,
        tdx: Option<VpInfo>,
        mode: Mode,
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
        xmm: [Option<[u64; 2]>; 16],
        depth: usize,
        main_return: Option<u64>,
        stack_top: u64,
    }
    impl Guest {
        pub fn new(image: &[u8]) -> Self {
            let (mut guest, contexts) = Self::image(image);
            assert_eq!(contexts.len(), 1);
            guest.start_snp(contexts[0]);
            guest
        }

        /// Firmware supplies this private page before the first guest instruction.
        pub fn with_secrets(image: &[u8], page: &[u8; 4096]) -> Self {
            let mut guest = Self::new(image);
            let addr = guest.secrets.expect("missing Secrets directive");
            guest.mem.get_mut(&addr).unwrap().copy_from_slice(page);
            guest
        }

        pub fn vp(image: &[u8], info: VpInfo) -> Self {
            let (mut vp, contexts) = Self::image(image);
            if contexts.is_empty() {
                vp.tdx = Some(info);
                vp.ip = 0xffff_fff0;
                vp.r[4] = u64::MAX;
            } else {
                vp.start_snp(contexts[info.index as usize]);
            }
            vp
        }
        pub fn step(&mut self) -> Option<Stop> {
            self.execute(1).unwrap()
        }
        pub fn share_memory(&mut self, other: &mut Self) {
            std::mem::swap(&mut self.mem, &mut other.mem);
            std::mem::swap(&mut self.rmp, &mut other.rmp);
        }
        // The default IDT target follows the main call and optional shutdown store.
        fn main_target(&self) -> u64 {
            let handler = self.load(self.idtr, 2)
                | (self.load(self.idtr + 6, 2) << 16)
                | (self.load(self.idtr + 8, 4) << 32);
            let ret = if handler >= 0x10_0000 + 11
                && self.load(handler - 11, 3) == 0x05_c748
                && self.load(handler - 4, 4) == 0xffff_ffff
            {
                handler - 11
            } else {
                handler
            };
            assert_eq!(self.load(ret - 5, 1), 0xe8);
            ret.wrapping_add_signed(i64::from(
                u32::try_from(self.load(ret - 4, 4)).unwrap().cast_signed(),
            ))
        }
        fn image(image: &[u8]) -> (Self, Vec<&[u8]>) {
            let mut g = Self {
                r: [0; 16],
                ip: 0,
                claims: vec![],
                pauses: 0,
                maps: vec![],
                fatal: None,
                info_calls: 0,
                on_quote: None,
                quotes: vec![],
                quote_polls: std::collections::VecDeque::new(),
                quote_reads: 0,
                dma_window: None,
                report_status: 0,
                reports: vec![],
                cr3: 0,
                gdtr: 0,
                gs: 0,
                worker_calls: vec![],
                idtr: 0,
                tdx: None,
                mode: Mode::Reset,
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
                secrets: None,
                on_extended: None,
                on_request: None,
                response: [0, 0, 0],
                calls: vec![],
                leaves: BTreeMap::new(),
                rmp: BTreeMap::new(),
                mem: BTreeMap::new(),
                cf: false,
                zf: false,
                xmm: [None; 16],
                df: false,
                depth: 0,
                main_return: None,
                stack_top: 0,
            };
            let mut contexts = vec![];
            let mut headers = &image[72..24 + d(image, 12)];
            while !headers.is_empty() {
                let (h, rest) = headers.split_at(8 + d(headers, 4).next_multiple_of(8));
                headers = rest;
                if d(h, 0) == 0x304 {
                    assert_eq!(d(h, 24), contexts.len());
                    let off = d(h, 20);
                    contexts.push(&image[off..off + 4096]);
                    continue;
                }
                assert_eq!(d(h, 0), 0x302);
                let a = q(h, 8);
                if h[28] == 1 {
                    assert!(g.secrets.replace(a).is_none());
                }
                let mut page = Box::new([0; 4096]);
                let off = d(h, 20);
                if off != 0 {
                    page.copy_from_slice(&image[off..off + 4096]);
                }
                assert!(g.mem.insert(a, page).is_none());
                g.rmp.insert(a, Rmp::PrivateValidated);
            }
            (g, contexts)
        }
        fn start_snp(&mut self, v: &[u8]) {
            self.gs = q(v, 0x58);
            self.ip = q(v, 0x178);
            self.r[4] = q(v, 0x1d8);
            self.stack_top = self.r[4];
            self.df = q(v, 0x170) & 1024 != 0;
            self.cr3 = q(v, 0x150);
            self.gdtr = q(v, 0x68);
            self.idtr = q(v, 0x88);
            assert_eq!(
                (q(v, 0xd0), q(v, 0x148), q(v, 0x158)),
                (0x1d00, 0x660, 0x8001_0033)
            );
            self.mode = Mode::Long;
            self.walk(self.cr3, 39, 0);
        }

        // Only the scheduled VP owns the physical pages and RMP during a step.
        // Translation caches, registers, flags and event logs stay local to each VP.
        pub fn interleave(image: &[u8], infos: &[VpInfo], mut seed: u64) -> Vec<(Self, Stop)> {
            let (mut template, contexts) = Self::image(image);
            let mut mem = std::mem::take(&mut template.mem);
            let mut rmp = std::mem::take(&mut template.rmp);
            let mut vps = Vec::new();
            for &info in infos {
                let mut vp = template.clone();
                if contexts.is_empty() {
                    vp.tdx = Some(info);
                    vp.ip = 0xffff_fff0;
                    vp.r[4] = u64::MAX;
                } else {
                    std::mem::swap(&mut vp.mem, &mut mem);
                    std::mem::swap(&mut vp.rmp, &mut rmp);
                    vp.start_snp(contexts[info.index as usize]);
                    std::mem::swap(&mut vp.mem, &mut mem);
                    std::mem::swap(&mut vp.rmp, &mut rmp);
                }
                vps.push((vp, None));
            }
            let mut live: Vec<_> = (0..vps.len()).collect();
            for _ in 0..250_000 {
                if live.is_empty() {
                    return vps
                        .into_iter()
                        .map(|(vp, stop)| (vp, stop.unwrap()))
                        .collect();
                }
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                let slot = (seed >> 32) as usize % live.len();
                let (vp, stop) = &mut vps[live[slot]];
                std::mem::swap(&mut vp.mem, &mut mem);
                std::mem::swap(&mut vp.rmp, &mut rmp);
                *stop = vp.execute(1).unwrap_or_else(|e| panic!("{e:x?}"));
                std::mem::swap(&mut vp.mem, &mut mem);
                std::mem::swap(&mut vp.rmp, &mut rmp);
                if stop.is_some() {
                    live.swap_remove(slot);
                }
            }
            panic!("multi-VP instruction limit")
        }
        fn physical(&self, entry: u64) -> u64 {
            if self.tdx.is_some() {
                entry & MASK & !super::TAG
            } else {
                entry & MASK
            }
        }
        fn walk(&mut self, entry: u64, shift: u32, va: u64) {
            let tag = if self.tdx.is_some() { super::TAG } else { C };
            assert_eq!(
                entry & tag,
                if self.tdx.is_some() { 0 } else { C },
                "shared page table"
            );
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
                    let pa = self.physical(e);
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
            let pa = self.physical(e);
            let shared = if self.tdx.is_some() {
                e & super::TAG != 0
            } else {
                e & C == 0
            };
            let expected = if shared {
                Rmp::Shared
            } else {
                Rmp::PrivateValidated
            };
            if write && e & 2 == 0 || exec && e & NX != 0 || self.rmp[&pa] != expected {
                return None;
            }
            Some(pa | (a & (P - 1)))
        }
        fn byte(&self, a: u64, exec: bool) -> u8 {
            if self.tdx.is_some() && self.mode == Mode::Reset {
                return self.mem[&(a & MASK)][(a % P) as usize];
            }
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
        fn exit(&mut self) -> Result<(), GhcbReject> {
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
                    if self.registered != Some(g) {
                        return Err(GhcbReject::UnregisteredPage {
                            registered: self.registered,
                            used: g,
                        });
                    }
                    let code = self.load(g + 0x390, 8);
                    let (low, expected) = match code {
                        0x8000_0001 | 0x8000_0002 => (0, 0x3c << 48),
                        0x8000_0011 => (0, 0x1c << 48),
                        0x8000_0012 => (1 << 63, 0x001c_0008_0000_0000),
                        _ => panic!("unexpected GHCB exit {code:x}"),
                    };
                    let mut call = [
                        code,
                        self.load(g + 0x398, 8),
                        self.load(g + 0x3a0, 8),
                        self.load(g + 0x3a8, 8),
                        0,
                    ];
                    if code < 0x8000_0011 {
                        call[4] = self.load(g + 0x800, 8);
                    }
                    self.calls.push(call);
                    assert_eq!(self.load(g + 0x3f0, 8), low);
                    let found = self.load(g + 0x3f8, 8);
                    if found != expected {
                        return Err(GhcbReject::ValidBitmap { found, expected });
                    }
                    assert_eq!(self.load(g + 0xffa, 2), 2);
                    assert_eq!(self.load(g + 0xffc, 4), 0);
                    let mut reply = self.response;
                    let words = if code >= 0x8000_0011 {
                        let [_, req, resp, scratch, _] = call;
                        assert_eq!(scratch, 0);
                        assert_ne!(req, resp);
                        let base = g - self.load(self.gs, 8);
                        let end = base + self.load(self.gs + 8, 8) + P;
                        for addr in [req, resp] {
                            assert_eq!(addr % P, 0);
                            assert_eq!(self.rmp[&addr], Rmp::Shared);
                            assert!(addr < base - P || addr >= end);
                        }
                        if code == 0x8000_0012 {
                            let cert = self.load(g + 504, 8);
                            let pages = self.load(g + 792, 8);
                            assert!((1..=512).contains(&pages));
                            assert_eq!(cert % P, 0);
                            for i in 0..pages {
                                let addr = cert + i * P;
                                assert_ne!(addr, req);
                                assert_ne!(addr, resp);
                                assert_eq!(self.rmp[&addr], Rmp::Shared);
                                assert!(addr < base - P || addr >= end);
                            }
                            let callback = self
                                .on_extended
                                .as_ref()
                                .expect("unexpected extended request");
                            let (response, bytes, status, rbx) = callback(&self.mem[&req], pages);
                            **self.mem.get_mut(&resp).unwrap() = response;
                            self.write_vmm_bytes(cert, pages * P, &bytes);
                            self.mem.get_mut(&g).unwrap()[792..800]
                                .copy_from_slice(&rbx.to_le_bytes());
                            reply = [req, status, 0];
                        } else if let Some(callback) = &self.on_request {
                            let (response, info1, info2) = callback(&self.mem[&req]);
                            **self.mem.get_mut(&resp).unwrap() = response;
                            reply = [info1, info2, 0];
                        }
                        2
                    } else {
                        3
                    };
                    let page = self.mem.get_mut(&g).unwrap();
                    for (off, v) in [0x398, 0x3a0, 0x800].into_iter().zip(reply).take(words) {
                        page[off..off + 8].copy_from_slice(&v.to_le_bytes());
                    }
                    page[0x3f0..0x400].fill(0xff);
                    g
                }
                _ => return Err(GhcbReject::UnknownRequest { msr: req }),
            };
            Ok(())
        }
        fn write_vmm_bytes(&mut self, start: u64, len: u64, bytes: &[u8]) {
            assert!(bytes.len() as u64 <= len);
            for (a, &b) in (start..).zip(bytes) {
                // VMM writes are separate from the guest write trace.
                self.mem.get_mut(&(a & MASK)).unwrap()[(a % P) as usize] = b;
            }
        }
        fn guest_load(&mut self, address: u64, n: usize) -> u64 {
            if let Some(&(start, len)) = self.quotes.last()
                && address == start
            {
                if self.quote_reads != 0
                    && let Some(bytes) = self.quote_polls.pop_front()
                {
                    self.write_vmm_bytes(start, len, &bytes);
                }
                self.quote_reads += 1;
            }
            self.reads.push((address, n));
            self.load(address, n)
        }
        fn tdcall(&mut self) {
            let info = self.tdx.unwrap();
            assert!(self.mode == Mode::Long && self.idtr != 0 && self.gdtr == self.idtr + 512);
            match (self.r[0], self.r[1], self.r[10], self.r[11]) {
                (4, report, _, _) => {
                    let data = self.r[2];
                    assert_eq!(report % 1024, 0);
                    assert_eq!(data % 64, 0);
                    assert_eq!(self.r[8..12], [0; 4]);
                    let end = report.checked_add(1024).unwrap();
                    let data_end = data.checked_add(64).unwrap();
                    assert!(end <= data || data_end <= report);
                    for a in (report..end).chain(data..data_end) {
                        assert_eq!(self.translate(a, true, false), Some(a));
                        assert_eq!(self.rmp[&(a & MASK)], Rmp::PrivateValidated);
                    }
                    self.reports.push((report, data));
                    let mut bytes = [0u8; 1024];
                    if self.report_status == 0 {
                        bytes[0] = 0x81;
                        for (a, b) in (data..data_end).zip(&mut bytes[128..192]) {
                            *b = self.byte(a, false);
                        }
                        for (i, b) in (1u8..=48).zip(&mut bytes[528..576]) {
                            *b = i;
                        }
                    } else {
                        bytes.fill(0xa5);
                    }
                    for (a, b) in (report..end).zip(bytes) {
                        assert_eq!(self.byte(a, false), 0);
                        self.store(a, 1, b.into());
                    }
                    self.r[0] = self.report_status;
                }
                (1, 0, 0, 0) => {
                    assert_eq!(self.r[4], u64::MAX);
                    self.info_calls += 1;
                    self.r[0] = info.status;
                    self.r[1] = info.rcx;
                    self.r[2] = info.rdx;
                    self.r[8] = 0xfeed_0000_0000_0000 | u64::from(info.count);
                    self.r[9] = 0xbeef_0000_0000_0000 | u64::from(info.index);
                }
                (0, 0x3c00, 0, 0x10002) => {
                    assert_eq!(self.r[14], 0);
                    assert_eq!(self.r[12] & super::TAG, super::TAG);
                    let start = self.r[12] ^ super::TAG;
                    let len = self.r[13];
                    assert_eq!(start % P, 0);
                    assert!((P..=2_097_152).contains(&len) && len.is_multiple_of(P));
                    let end = start.checked_add(len).unwrap();
                    let (base, size) = self.dma_window.expect("GetQuote needs shared DMA");
                    assert!(
                        end < super::TAG && start >= base && end <= base.checked_add(size).unwrap()
                    );
                    for pa in (start..end).step_by(4096) {
                        assert_eq!(self.rmp[&pa], Rmp::Shared);
                        assert_eq!(self.leaves[&pa], pa | super::TAG | NX | 3);
                    }
                    self.quotes.push((start, len));
                    self.quote_reads = 0;
                    let request: Vec<_> = (start..end).map(|a| self.byte(a, false)).collect();
                    let (rax, r10, reply) =
                        self.on_quote.as_ref().expect("unexpected GetQuote")(&request);
                    if let Some(bytes) = reply {
                        self.write_vmm_bytes(start, len, &bytes);
                    }
                    self.r[0] = rax;
                    self.r[10] = r10;
                    // Clobber VMM-exposed scratch registers R11-R13 so guests cannot rely on preservation.
                    self.r[11] = 0xdead_beef_cafe_0011;
                    self.r[12] = 0xdead_beef_cafe_0012;
                    self.r[13] = 0xdead_beef_cafe_0013;
                }
                (0, 0x3c00, 0, 0x10001) => {
                    let start = self.r[12] ^ super::TAG;
                    let len = self.r[13];
                    self.maps.push((start, len));
                    for pa in (start..start + len).step_by(4096) {
                        assert_eq!(self.leaves[&pa], pa | super::TAG | NX | 3);
                        assert_eq!(
                            self.rmp.insert(pa, Rmp::Shared),
                            Some(Rmp::UnvalidatedPrivate)
                        );
                    }
                    self.r[0] = 0;
                    self.r[10] = 0;
                }
                (0, 0x1c00, 0, 0x10003) => {
                    assert!(self.fatal.replace(self.r[12]).is_none());
                }
                _ => panic!("unexpected TDCALL"),
            }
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
            if i == 4 && n == 8 && self.r[4] == u64::MAX {
                self.stack_top = v;
            }
            let mask = u64::MAX >> (64 - 8 * n);
            self.r[i] = (if n < 4 { self.r[i] & !mask } else { 0 }) | (v & mask);
        }
        fn reg8(&self, i: usize, rex: u8) -> u64 {
            if rex == 0 && i >= 4 {
                (self.r[i - 4] >> 8) & 255
            } else {
                self.r[i] & 255
            }
        }
        fn set_reg8(&mut self, i: usize, rex: u8, v: u64) {
            if rex == 0 && i >= 4 {
                let r = i - 4;
                self.r[r] = (self.r[r] & !0xff00) | ((v & 255) << 8);
            } else {
                self.reg(i, 1, v);
            }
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
            self.try_run().unwrap_or_else(|e| panic!("{e:x?}"))
        }
        /// Return a refused GHCB exit as a value. Any other fault still panics.
        pub fn try_run(&mut self) -> Result<Stop, GhcbReject> {
            Ok(self.execute(250_000)?.expect("SNP instruction limit"))
        }
        fn execute(&mut self, limit: usize) -> Result<Option<Stop>, GhcbReject> {
            for _ in 0..limit {
                let start = self.ip;
                let mut op = self.next();
                let gs = op == 0x65;
                if gs {
                    op = self.next();
                }
                let locked = op == 0xf0;
                if locked {
                    op = self.next();
                }
                // Scalar SSE moves use F3 as a mandatory prefix, not REP.
                let movss = op == 0xf3
                    && self.byte(self.ip, true) == 15
                    && matches!(self.byte(self.ip + 1, true), 0x10 | 0x11);
                if movss {
                    op = self.next();
                }
                let short = op == 0x66;
                while op == 0x66 {
                    op = self.next();
                }
                // LLVM pads hot loop headers with long CS-prefixed NOPs.
                if op == 0x2e {
                    assert_eq!(self.byte(self.ip, true), 15);
                    assert_eq!(self.byte(self.ip + 1, true), 0x1f);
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
                if locked {
                    assert!(matches!(
                        (escape, op),
                        (true, 0xba) | (false, 0x81 | 0x83 | 0x09 | 0x21)
                    ));
                }
                match (escape, op) {
                    (false, 0xe9) if start == 0xffff_fff0 => {
                        let delta = self.signed(4);
                        self.ip = self.ip.wrapping_add(delta) & 0xffff_ffff;
                        assert_eq!(self.ip, 0x10_0000);
                        continue;
                    }
                    (true, 0x01) if short => {
                        assert_eq!(self.next(), 0xcc);
                        self.tdcall();
                        continue;
                    }
                    (true, 0x01) if self.tdx.is_some() => {
                        match self.next() {
                            0x15 => {
                                assert_eq!(self.mode, Mode::Reset);
                                let ptr = self.take(4);
                                assert_eq!(self.load(ptr, 2), 23);
                                self.gdtr = self.load(ptr + 2, 4);
                            }
                            0x1c => {
                                assert_eq!(self.mode, Mode::Long);
                                assert_eq!(self.next(), 0x25);
                                let ptr = self.take(4);
                                assert_eq!(self.load(ptr, 2), 511);
                                self.idtr = self.load(ptr + 2, 8);
                            }
                            _ => panic!("descriptor load"),
                        }
                        continue;
                    }
                    (true, 0x20 | 0x22) if self.tdx.is_some() => {
                        match (op, self.next()) {
                            (0x20, 0xe0) => self.r[0] = 0x40,
                            (0x22, 0xe0) => assert_eq!(self.r[0], 0x660),
                            (0x22, 0xd8) => self.cr3 = self.r[0],
                            (0x20, 0xc0) => self.r[0] = 1,
                            (0x22, 0xc0) => {
                                assert_eq!(self.r[0], 0x8001_0001);
                                self.walk(self.cr3, 39, 0);
                                self.mode = Mode::Paged;
                            }
                            _ => panic!("control register"),
                        }
                        continue;
                    }
                    (false, 0xea) => {
                        assert_eq!(self.mode, Mode::Paged);
                        let target = self.take(4);
                        assert_eq!(self.take(2), 8);
                        assert_eq!(self.load(self.gdtr + 8, 8), 0x00af_9b00_0000_ffff);
                        self.ip = target;
                        self.mode = Mode::Long;
                        continue;
                    }
                    (false, 0x8e) => {
                        assert!(matches!(self.next(), 0xd8 | 0xc0 | 0xd0));
                        assert_eq!(self.r[0] & 0xffff, 16);
                        assert_eq!(self.load(self.gdtr + 16, 8), 0x00cf_9300_0000_ffff);
                        continue;
                    }
                    (false, 0x69) => {
                        assert_eq!((rex, self.next()), (0x41, 0xc1));
                        let factor = self.take(4);
                        self.reg(0, 4, self.r[9].wrapping_mul(factor));
                        continue;
                    }
                    (false, 0x05) => {
                        let value = self.take(4);
                        self.reg(0, 4, self.r[0].wrapping_add(value));
                        continue;
                    }
                    (true, 0xba) => {
                        assert_eq!((rex, self.next()), (0x48, 0x2d));
                        let disp = self.signed(4);
                        let bit = self.next();
                        let target = self.ip.wrapping_add(disp);
                        assert!(
                            bit == 1
                                || self.maps.is_empty()
                                    && self.msr_writes.is_empty()
                                    && self.requests.is_empty()
                        );
                        let old = self.load(target, 8);
                        let mask = 1u64 << (bit & 63);
                        self.cf = old & mask != 0;
                        self.claims.push(Claim {
                            has_lock_prefix: locked,
                            target,
                            bit,
                            previous: self.cf,
                        });
                        self.store(target, 8, old | mask);
                        continue;
                    }
                    (false, 0xfa | 0x90) => continue, // CLI or NOP
                    (false, 0xfc | 0xfd) => {
                        self.df = op == 0xfd;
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
                            0x90 => {
                                if self.byte(self.ip, true) != 0xeb
                                    || self.byte(self.ip + 1, true) != 0xfc
                                {
                                    continue;
                                }
                                self.pauses += 1;
                                if self.pauses == 2 {
                                    return Ok(Some(Stop::Park));
                                }
                            }
                            15 => {
                                assert_eq!(self.take(2), 0xd901);
                                self.exit()?;
                            }
                            op @ (0xaa | 0xa4) => {
                                let step = if self.df { u64::MAX } else { 1 };
                                assert!(self.r[1] <= 16 << 20);
                                while self.r[1] != 0 {
                                    let value = if op == 0xa4 {
                                        let b = self.guest_load(self.r[6], 1);
                                        self.r[6] = self.r[6].wrapping_add(step);
                                        b
                                    } else {
                                        self.r[0] & 255
                                    };
                                    self.store(self.r[7], 1, value);
                                    self.r[7] = self.r[7].wrapping_add(step);
                                    self.r[1] -= 1;
                                }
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
                        if op == 0x30 && self.r[1] == 0xc000_0101 {
                            assert!(self.tdx.is_some());
                            self.gs = self.r[2] << 32 | self.r[0] & 0xffff_ffff;
                            continue;
                        }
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
                    (true, 0x0b) => return Ok(Some(Stop::Trap)),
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
                        if self.ip == self.main_target() {
                            if self.tdx.is_some() && self.maps.contains(&(self.r[7], self.r[6])) {
                                self.dma_window = Some((self.r[7], self.r[6]));
                            }
                            self.main_return = Some(self.load(self.r[4], 8));
                            return Ok(Some(Stop::Main));
                        }
                        continue;
                    }
                    (false, 0xff) if self.byte(self.ip, true) == 0xd0 => {
                        self.next();
                        assert_eq!(self.r[4] % 16, 0);
                        self.worker_calls
                            .push([7, 6, 2, 1, 8, 9].map(|i| self.r[i]));
                        self.push(self.ip);
                        self.ip = self.r[0];
                        self.depth += 1;
                        continue;
                    }
                    (false, 0xb0..=0xb7) => {
                        let val = self.take(1);
                        self.reg(ext + usize::from(op & 7), 1, val);
                        continue;
                    }
                    (false, 0xc3) => {
                        self.ip = self.pop();
                        self.depth -= 1;
                        if self.depth == 0 && self.main_return == Some(self.ip) {
                            self.main_return = None;
                            return Ok(Some(Stop::Returned));
                        }
                        continue;
                    }
                    (false, 0xeb | 0xe9 | 0x72..=0x77) | (true, 0x82..=0x87) => {
                        let delta = self.signed(if escape || op == 0xe9 { 4 } else { 1 });
                        if op == 0xeb || op == 0xe9 || self.cond(op) {
                            self.ip = self.ip.wrapping_add(delta);
                        }
                        if self.ip == start {
                            return Ok(Some(Stop::Park));
                        }
                        continue;
                    }
                    (false, 0xb8..=0xbf) => {
                        let v = self.take(width);
                        self.reg(ext + usize::from(op & 7), width, v);
                        continue;
                    }
                    (false, 0x0d | 0x25 | 0x3d | 0xa9) => {
                        let v = self.signed(4);
                        let address = self.r[0];
                        let mask = if width == 8 { u64::MAX } else { 0xffff_ffff };
                        self.cf = op == 0x3d && address & mask < v & mask;
                        let x = match op {
                            0x0d => address | v,
                            0x25 | 0xa9 => address & v,
                            _ => address.wrapping_sub(v),
                        };
                        self.zf = x & mask == 0;
                        if !matches!(op, 0x3d | 0xa9) {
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
                if !escape
                    && matches!(
                        op,
                        0x00 | 0x02
                            | 0x08
                            | 0x0a
                            | 0x18
                            | 0x1a
                            | 0x20
                            | 0x22
                            | 0x28
                            | 0x2a
                            | 0x30
                            | 0x32
                            | 0x38
                            | 0x3a
                            | 0x80
                            | 0x84
                            | 0x88
                            | 0x8a
                            | 0xc0
                            | 0xc6
                            | 0xf6
                            | 0xfe
                    )
                {
                    width = 1;
                }
                if gs {
                    assert_ne!(mode, 3);
                    // Log the resolved GS address in the common load path below.
                    address = address.wrapping_add(self.gs);
                }
                if locked {
                    assert!(mode != 3 && (matches!(op, 0x09 | 0x21) || matches!(group, 1 | 4)));
                }
                if !escape && matches!(op, 0xf6 | 0xf7) && group == 6 {
                    assert_eq!(mode, 3);
                    if op == 0xf6 {
                        let dividend = self.r[0] & 65535;
                        let divisor = self.r[dst] & 255;
                        let q = dividend / divisor;
                        assert!(q <= 255);
                        self.reg(0, 2, q | ((dividend % divisor) << 8));
                    } else {
                        let mask = u64::MAX >> (64 - width * 8);
                        let dividend = (u128::from(self.r[2] & mask) << (width * 8))
                            | u128::from(self.r[0] & mask);
                        let divisor = u128::from(self.r[dst] & mask);
                        let quotient = u64::try_from(dividend / divisor).unwrap();
                        assert!(quotient <= mask);
                        self.reg(0, width, quotient);
                        self.reg(2, width, u64::try_from(dividend % divisor).unwrap());
                    }
                    continue;
                }
                if !escape && matches!(op, 0xf6 | 0xf7) && group == 3 {
                    assert_eq!(mode, 3);
                    if op == 0xf6 {
                        let x = self.reg8(dst, rex);
                        self.set_reg8(dst, rex, x.wrapping_neg());
                        self.cf = x != 0;
                        self.zf = x == 0;
                    } else {
                        let x = self.r[dst] & (u64::MAX >> (64 - width * 8));
                        self.reg(dst, width, x.wrapping_neg());
                        self.cf = x != 0;
                        self.zf = x == 0;
                    }
                    continue;
                }
                let imm = match (escape, op) {
                    (false, 0xc6 | 0xc7 | 0x81 | 0xf6 | 0xf7 | 0x80) => self.signed(width.min(4)),
                    (false, 0x83 | 0xc0 | 0xc1) => self.signed(1),
                    _ => 0,
                };
                if rip {
                    address = address.wrapping_add(self.ip);
                }
                match (escape, op) {
                    (true, 0x1f) if group == 0 => continue,
                    (true, 0xaf) if mode == 3 => {
                        self.reg(src, width, self.r[src].wrapping_mul(self.r[dst]));
                        continue;
                    }
                    (true, 0xb6) if mode == 3 && rex == 0 && dst >= 4 => {
                        self.reg(src, width, (self.r[dst - 4] >> 8) & 255);
                        continue;
                    }
                    (true, 0x92..=0x97) => {
                        let flag = u64::from(self.cond(op));
                        if mode == 3 {
                            self.reg(dst, 1, flag);
                        } else {
                            self.store(address, 1, flag);
                        }
                        continue;
                    }
                    (true, 0x57) => {
                        assert_eq!(mode, 3);
                        assert_eq!(src, dst);
                        self.xmm[src] = Some([0; 2]);
                        continue;
                    }
                    (true, 0x10) if movss && mode != 3 => {
                        self.reads.push((address, 4));
                        self.xmm[src] = Some([self.load(address, 4), 0]);
                        continue;
                    }
                    (true, 0x11) if movss && mode != 3 => {
                        self.store(address, 4, self.xmm[src].unwrap()[0]);
                        continue;
                    }
                    (true, 0x10 | 0x28) if mode != 3 => {
                        if op == 0x28 {
                            assert_eq!(address % 16, 0);
                        }
                        self.reads.push((address, 8));
                        self.reads.push((address + 8, 8));
                        self.xmm[src] = Some([self.load(address, 8), self.load(address + 8, 8)]);
                        continue;
                    }
                    (true, 0x11 | 0x29) if mode != 3 => {
                        if op == 0x29 {
                            assert_eq!(address % 16, 0);
                        }
                        let [lo, hi] = self.xmm[src].unwrap();
                        self.store(address, 8, lo);
                        self.store(address + 8, 8, hi);
                        continue;
                    }
                    (false, 0x8d) => {
                        self.reg(src, width, address);
                        continue;
                    }
                    (false, 0x89 | 0x88 | 0xc6 | 0xc7) => {
                        let x = if op >= 0xc6 {
                            imm
                        } else if width == 1 {
                            self.reg8(src, rex)
                        } else {
                            self.r[src]
                        };
                        if mode == 3 {
                            if width == 1 {
                                self.set_reg8(dst, rex, x);
                            } else {
                                self.reg(dst, width, x);
                            }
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
                    if load_n == 1 {
                        self.reg8(dst, rex)
                    } else {
                        self.r[dst]
                    }
                } else {
                    self.guest_load(address, load_n)
                } & (u64::MAX >> (64 - 8 * load_n));
                if !escape && op == 0x8a {
                    self.set_reg8(src, rex, x);
                    continue;
                }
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
                let y = if width == 1 {
                    self.reg8(src, rex)
                } else {
                    self.r[src] & mask
                };
                if matches!(op, 0x3a | 0x3b) {
                    self.cf = y < x;
                    self.zf = y == x;
                    continue;
                }
                // ALU r, r/m reloads spilled locals or SETcc values into a register.
                if matches!(
                    op,
                    0x02 | 0x03
                        | 0x0a
                        | 0x0b
                        | 0x1a
                        | 0x1b
                        | 0x22
                        | 0x23
                        | 0x2a
                        | 0x2b
                        | 0x32
                        | 0x33
                ) {
                    let (v, cf) = match op {
                        0x02 | 0x03 => {
                            let sum = y.wrapping_add(x) & mask;
                            (sum, sum < y)
                        }
                        0x0a | 0x0b => ((y | x) & mask, false),
                        0x1a | 0x1b => (
                            y.wrapping_sub(x).wrapping_sub(u64::from(self.cf)) & mask,
                            y < x || (y == x && self.cf),
                        ),
                        0x22 | 0x23 => ((y & x) & mask, false),
                        0x2a | 0x2b => (y.wrapping_sub(x) & mask, y < x),
                        _ => ((y ^ x) & mask, false),
                    };
                    if width == 1 {
                        self.set_reg8(src, rex, v);
                    } else {
                        self.reg(src, width, v);
                    }
                    (self.cf, self.zf) = (cf, v == 0);
                    continue;
                }
                let (kind, rhs) = match op {
                    0x81 | 0x83 | 0x80 => (group, imm & mask),
                    0x00 | 0x01 => (0, y),
                    0x08 | 0x09 => (1, y),
                    0x18 | 0x19 => (3, y),
                    0x20 | 0x21 => (4, y),
                    0x28 | 0x29 => (5, y),
                    0x30 | 0x31 => (6, y),
                    0x38 | 0x39 => (7, y),
                    0x84 | 0x85 => (8, y),
                    0xf6 | 0xf7 if group == 0 => (8, imm & mask),
                    0xfe | 0xff if group == 0 => (12, 1), // INC preserves CF
                    0xfe | 0xff if group == 1 => (9, 1),
                    0xc0 | 0xc1 if group == 5 => (10, imm),
                    0xc0 | 0xc1 if group == 4 => (11, imm),
                    _ => panic!("unknown {op:02x} {modrm:02x} at {start:x}"),
                };
                let v = match kind {
                    0 | 12 => x.wrapping_add(rhs),
                    1 => x | rhs,
                    3 => x.wrapping_sub(rhs).wrapping_sub(u64::from(self.cf)),
                    4 | 8 => x & rhs,
                    5 | 7 | 9 => x.wrapping_sub(rhs),
                    6 => x ^ rhs,
                    10 => x >> rhs,
                    11 => x << rhs,
                    _ => panic!("group {kind}"),
                } & mask;
                self.cf = match kind {
                    0 => v < x,
                    3 => x < rhs || (x == rhs && self.cf),
                    5 | 7 => x < rhs,
                    9 | 12 => self.cf,
                    10 => x >> (rhs - 1) & 1 != 0,
                    11 => x >> (8 * width as u64 - rhs) & 1 != 0,
                    _ => false,
                };
                self.zf = v == 0;
                if !matches!(kind, 7 | 8) {
                    if mode == 3 {
                        if width == 1 {
                            self.set_reg8(dst, rex, v);
                        } else {
                            self.reg(dst, width, v);
                        }
                    } else {
                        // Clang may perform unlocked RMW ops on spilled locals within this
                        // vCPU's private stack frame; any write outside the stack must be locked.
                        let on_private_stack = self.stack_top != 0
                            && address >= self.r[4]
                            && address
                                .checked_add(width as u64)
                                .is_some_and(|end| end <= self.stack_top)
                            && self.rmp.get(&(address & MASK)) == Some(&Rmp::PrivateValidated);
                        if !on_private_stack {
                            assert!(locked);
                        }
                        self.store(address, width, v);
                    }
                }
            }
            Ok(None)
        }
    }
}
