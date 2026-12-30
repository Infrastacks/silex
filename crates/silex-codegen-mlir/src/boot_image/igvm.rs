//! IGVM v1, one BSP and optional application processors. The ownership map drives both leaf permissions
//! and launch directives, including zero-backed and firmware-owned pages.
mod conversion;
#[cfg(test)]
mod machine;
use super::{BASE, LIMIT, Layout, PAGE, Result, add, align, bytes, index, put};
use super::{Windows, imm};
use conversion::{branch, patch};
use silex_diag::ErrorCode;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
const BFV: u64 = 0xffff_f000;

const SLOT: u64 = 5 * PAGE;
const PARK: [u8; 4] = [0xf3, 0x90, 0xeb, 0xfc];

#[derive(Clone, Copy)]
pub(super) struct Smp {
    pub dispatch: bool,
    pub state: u64,
    pub aps: u8,
}
// aps is bounded by 63. The span excludes the two outer guards.
pub(super) fn ghcb_span(aps: u8) -> u64 {
    (2 * u64::from(aps) + 1) * PAGE
}

impl Smp {
    // Index zero denotes the first guard. Each subsequent boundary is an AP's RSP.
    pub fn top(self, index: u8) -> Result<u64> {
        add(add(self.state, PAGE)?, mul(u64::from(index), SLOT)?)
    }
    fn claim(self, code: &mut Vec<u8>) -> Result<usize> {
        // LOCK BTS qword [RIP + disp32], 0. RIP includes the trailing imm8.
        let next = add(BASE, code.len() as u64 + 10)?;
        let disp = i32::try_from(i128::from(self.state) - i128::from(next))
            .map_err(|_| "BSP claim out of range")?;
        code.extend([0xf0, 0x48, 15, 0xba, 0x2d]);
        code.extend(disp.to_le_bytes());
        code.push(0);
        Ok(branch(code, &[15, 0x82])) // jc duplicate
    }
}

// All state fields are naturally aligned. x86 TSO supplies acquire on
// the epoch read and release on the completion and shutdown stores.
fn ap_loop(code: &mut Vec<u8>, smp: Smp) -> Result<()> {
    if smp.dispatch && smp.aps > 0 {
        for (reg, off) in [(0x24, 16), (0x3c, 24)] {
            imm(code, &[0x65, 0x4c, 0x8b, reg, 0x25], off); // r12=id, r15=count
        }
        imm(code, &[0x41, 0xbe], smp.state);
        code.extend([0x45, 0x31, 0xed]); // last epoch (r13)
        let poll = code.len();
        code.extend([0xf3, 0x90, 0x49, 0x8b, 0x46, 8, 0x4c, 0x39, 0xe8]); // pause; rax=epoch; cmp rax,r13
        let same = branch(code, &[15, 0x84]);
        patch(code, same, poll)?;
        code.extend([0x48, 0x83, 0xf8, 0xff]);
        let shutdown = branch(code, &[15, 0x84]);
        code.extend([
            0x49, 0x89, 0xc5, // r13=epoch
            0x49, 0x8b, 0x46, 56, 0x31, 0xd2, 0x49, 0xf7, 0xf7, // rax=base, rdx=rem
            0x4d, 0x89, 0xe0, 0x4c, 15, 0xaf, 0xc0, // r8=id*base
            0x45, 0x31, 0xc9, 0x49, 0x39, 0xd4, // r9=0; cmp id,rem
            0x49, 15, 0x42, 0xd4, 0x41, 15, 0x92, 0xc1, // rdx=min(id,rem); r9b=id<rem
            0x49, 0x01, 0xd0, 0x49, 0x01, 0xc1, // r8=start; r9=len
            0x49, 0x8b, 0x46, 48, 0x49, 0x01, 0xc0, // r8+=out
            0xb8, 1, 0, 0, 0, 0x4d, 0x85, 0xc9, 0x4c, 15, 0x44, 0xc0, // empty sentinel
            0x44, 0x89, 0xe7, 0x44, 0x89, 0xfe, // edi=id; esi=count
            0x49, 0x8b, 0x56, 32, 0x49, 0x8b, 0x4e, 40, // input
            0x49, 0x8b, 0x46, 24, 0xff, 0xd0, // call rax
            0x31, 0xc0, 0x31, 0xc9, 0x31, 0xd2, 0x31, 0xf6, 0x31, 0xff, 0x45, 0x31, 0xc0, 0x45,
            0x31, 0xc9, 0x45, 0x31, 0xd2, 0x45, 0x31, 0xdb, 0x4f, 0x89, 0xac, 0xe6, 0, 2, 0,
            0, // [r14+r12*8+512]=r13
        ]);
        let again = branch(code, &[0xe9]);
        patch(code, again, poll)?;
        let park = code.len();
        patch(code, shutdown, park)?;
    }
    code.extend(PARK);
    Ok(())
}

const C: u64 = 1 << 51;
const NX: u64 = 1 << 63;
const TERMINATE: [u8; 20] = [
    0xb9, 0x30, 1, 1, 0xc0, // mov ecx, GHCB MSR
    0xb8, 0, 1, 0, 0, // mov eax, termination request
    0x31, 0xd2, 0x0f, 0x30, // xor edx,edx; wrmsr
    0xf3, 0x0f, 1, 0xd9, 0xeb, 0xfe, // vmgexit; jmp .
];

#[derive(Clone, Copy)]
enum Role {
    Code,
    ReadOnly,
    Data,
    Zero,
    Tables,
    Descriptors,
    Secrets,
    Cpuid,
    Guard,
    Reset,
    Ghcb,
    DmaShared,
    Mmio,
}
impl Role {
    fn flags(self, secrets_writable: bool) -> u64 {
        match self {
            Self::Code => 1,
            Self::Data | Self::Zero | Self::Ghcb | Self::DmaShared => NX | 3,
            Self::Mmio => NX | 0x1b,
            Self::Secrets if secrets_writable => NX | 3,
            Self::ReadOnly | Self::Tables | Self::Descriptors | Self::Secrets | Self::Cpuid => {
                NX | 1
            }
            Self::Guard | Self::Reset => 0,
        }
    }
}

/// Keys are (depth, concatenated 9-bit indices from the root).
/// Sorting by depth keeps parents first and preserves the original low layout.
#[derive(Default)]
pub struct IgvmPageTables {
    buckets: BTreeSet<(u8, u64)>,
    #[cfg(test)]
    visits: usize,
}
impl IgvmPageTables {
    /// Includes the PML4 root.
    pub fn pages(&self) -> u64 {
        1 + self.buckets.len() as u64
    }

    /// Plan a nonempty, page-aligned, half-open range. Discard the plan on error.
    pub fn reserve(&mut self, range: Range<u64>) -> Result<()> {
        let invalid = || {
            format!(
                "{:?}: invalid IGVM range or table budget exceeded",
                ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED
            )
        };
        if range.start >= range.end
            || range.end > 1 << 47
            || !(range.start | range.end).is_multiple_of(PAGE)
        {
            return Err(invalid());
        }
        for (depth, shift) in [(1, 39), (2, 30), (3, 21)] {
            for prefix in range.start >> shift..=(range.end - 1) >> shift {
                #[cfg(test)]
                {
                    self.visits += 1;
                }
                let key = (depth, prefix);
                if self.pages() == 64 && !self.buckets.contains(&key) {
                    return Err(invalid());
                }
                self.buckets.insert(key);
            }
        }
        Ok(())
    }

    pub(super) fn layout(&mut self, tables: u64, windows: &Windows, tdx: bool) -> Result<u64> {
        for &(base, size) in windows.regions() {
            self.reserve(base..add(base, size)?)?;
        }
        // Private-only images historically cover all eight low PT buckets.
        if windows.regions().is_empty() && windows.dma_bytes().is_none() {
            self.reserve(0..LIMIT)?;
        }
        // The tables themselves can extend the image into another PT bucket.
        loop {
            let pages = self.pages();
            let end = add(tables, (pages + if tdx { 1 } else { 3 }) * PAGE)?;
            if end > LIMIT {
                return Err("boot memory limit exceeded".into());
            }
            self.reserve(BASE..end)?;
            if pages == self.pages() {
                return Ok(end);
            }
        }
    }

    fn encode(
        &self,
        base: u64,
        map: &PhysicalMap,
        tdx: bool,
        secrets_writable: bool,
    ) -> Result<Vec<u8>> {
        let (private, shared) = if tdx { (0, 1 << 47) } else { (C, 0) };
        let mut bytes = vec![0; index(self.pages() * PAGE)?];
        let mut offsets = BTreeMap::from([((0, 0), 0)]);
        for (i, &(depth, prefix)) in self.buckets.iter().enumerate() {
            let offset = (i as u64 + 1) * PAGE;
            let parent = offsets[&(depth - 1, prefix >> 9)];
            put(
                &mut bytes,
                index(parent + (prefix & 511) * 8)?,
                (base + offset) | private | 3,
                8,
            );
            offsets.insert((depth, prefix), offset);
        }
        for (addr, role) in map.mapped() {
            let bit = match role {
                Role::Ghcb | Role::DmaShared | Role::Mmio => shared,
                Role::Code
                | Role::ReadOnly
                | Role::Data
                | Role::Zero
                | Role::Tables
                | Role::Descriptors
                | Role::Secrets
                | Role::Cpuid => private,
                Role::Guard | Role::Reset => return Err("unmappable IGVM page role".into()),
            };
            let pt = offsets[&(3, addr >> 21)];
            put(
                &mut bytes,
                index(pt + ((addr >> 12) & 511) * 8)?,
                addr | bit | role.flags(secrets_writable),
                8,
            );
        }
        Ok(bytes)
    }
}

fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or_else(|| "IGVM size overflow".into())
}
fn word(n: u64) -> Result<u32> {
    u32::try_from(n).map_err(|_| "IGVM offset overflow".into())
}

fn descriptors(default: u64, special: Option<(usize, u64)>) -> [u8; 4096] {
    let mut page = [0; 4096];
    // IST=0 uses the current stack. If it is exhausted, a fault during
    // exception delivery can shut down the VP before the handler runs.
    for (vector, gate) in page[..512].chunks_exact_mut(16).enumerate() {
        let handler = match special {
            Some((v, addr)) if v == vector => addr,
            _ => default,
        };
        put(gate, 0, handler, 2);
        put(gate, 2, 8, 2);
        gate[5] = 0x8e;
        put(gate, 6, handler >> 16, 2);
        put(gate, 8, handler >> 32, 4);
    }
    put(&mut page, 520, 0x00af_9b00_0000_ffff, 8);
    put(&mut page, 528, 0x00cf_9300_0000_ffff, 8);
    page
}

fn vmsa(l: &Layout, idt: u64, rip: u64, rsp: u64) -> Result<[u8; 4096]> {
    let mut v = [0; 4096];
    for seg in v[..96].chunks_exact_mut(16) {
        put(seg, 0, 0x10, 2);
        put(seg, 2, 0x93, 2);
        put(seg, 4, 0xffff_ffff, 4);
    }
    put(&mut v, 0x10, 8, 2);
    put(&mut v, 0x12, 0x29b, 2);
    put(&mut v, 0x64, 23, 4);
    put(&mut v, 0x68, add(idt, 512)?, 8);
    put(&mut v, 0x84, 511, 4);
    put(&mut v, 0x88, idt, 8);
    for (offset, value) in [
        (0xd0, 0x1d00),
        (0x148, 0x660),
        (0x150, l.tables | C),
        (0x158, 0x8001_0033),
        (0x160, 0x400),
        (0x168, 0xffff_0ff0),
        (0x170, 2),
        (0x178, rip),
        (0x1d8, rsp),
        (0x268, 0x0007_0406_0007_0406),
        (0x3b0, 1),
        (0x3e8, 1),
    ] {
        put(&mut v, offset, value, 8);
    }
    put(&mut v, 0x408, 0x1f80, 4);
    put(&mut v, 0x410, 0x37f, 2);
    Ok(v)
}

fn crc32(headers: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in headers {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb8_8320 } else { 0 };
        }
    }
    !crc
}

#[derive(Default)]
struct PhysicalMap(Vec<(Range<u64>, Role)>);

impl PhysicalMap {
    fn reserve(&mut self, start: u64, size: u64, role: Role) -> Result<()> {
        let invalid = || {
            format!(
                "{:?}: invalid IGVM physical range",
                ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED
            )
        };
        let end = start.checked_add(size).ok_or_else(invalid)?;
        if !(start | size).is_multiple_of(PAGE) {
            return Err(invalid());
        }
        if size == 0 {
            return Ok(());
        }
        if self.0.iter().any(|(r, _)| start < r.end && r.start < end) {
            return Err(invalid());
        }
        self.0.push((start..end, role));
        Ok(())
    }

    fn layout(l: &Layout, idt: u64, tdx: bool, windows: &Windows) -> Result<Self> {
        let mut map = Self::default();
        for (start, end, role) in [
            (BASE, l.ro, Role::Code),
            (l.ro, l.guard, Role::ReadOnly),
            (l.guard, l.stack, Role::Guard),
            (l.stack, l.data, Role::Zero),
            (l.data, l.bss, Role::Data),
            (
                l.bss,
                l.ghcb
                    .or(l.dma.map(|(start, _)| start))
                    .map_or(l.smp.map_or(l.tables, |v| v.state), |start| start - PAGE),
                Role::Zero,
            ),
            (l.tables, idt, Role::Tables),
        ] {
            map.reserve(
                start,
                end.checked_sub(start).ok_or("reversed IGVM region")?,
                role,
            )?;
        }
        if let Some(v) = l.smp {
            map.reserve(v.state, PAGE, Role::Zero)?;
            for k in 0..v.aps {
                let guard = v.top(k)?;
                map.reserve(guard, PAGE, Role::Guard)?;
                map.reserve(add(guard, PAGE)?, SLOT - PAGE, Role::Zero)?;
            }
        }
        if let Some(g) = l.ghcb {
            map.reserve(g - PAGE, PAGE, Role::Guard)?;
            for i in 0..=windows.aps {
                let page = add(g, u64::from(i) * 2 * PAGE)?;
                map.reserve(page, PAGE, Role::Ghcb)?;
                map.reserve(add(page, PAGE)?, PAGE, Role::Guard)?;
            }
        }
        if let Some((start, len)) = l.dma {
            map.reserve(start - PAGE, PAGE, Role::Guard)?;
            map.reserve(start, len, Role::DmaShared)?;
            map.reserve(add(start, len)?, PAGE, Role::Guard)?;
        }
        for &(base, size) in windows.regions() {
            map.reserve(base, size, Role::Mmio)?;
        }
        map.reserve(idt, PAGE, Role::Descriptors)?;
        let next = add(idt, PAGE)?;
        if tdx {
            map.reserve(BFV, PAGE, Role::Reset)?;
        } else {
            map.reserve(next, PAGE, Role::Secrets)?;
            map.reserve(add(next, PAGE)?, PAGE, Role::Cpuid)?;
        }
        if l.end > LIMIT
            || l.end != add(next, if tdx { 0 } else { 2 * PAGE })?
            || l.stack != add(l.guard, PAGE)?
        {
            return Err("invalid IGVM layout".into());
        }
        Ok(map)
    }

    fn mapped(&self) -> impl Iterator<Item = (u64, Role)> + '_ {
        self.0
            .iter()
            .filter(|(_, role)| match role {
                Role::Code
                | Role::ReadOnly
                | Role::Data
                | Role::Zero
                | Role::Tables
                | Role::Descriptors
                | Role::Secrets
                | Role::Cpuid
                | Role::Ghcb
                | Role::DmaShared
                | Role::Mmio => true,
                Role::Guard | Role::Reset => false,
            })
            .flat_map(|(range, role)| range.clone().step_by(4096).map(move |addr| (addr, *role)))
    }

    fn measured(&self) -> impl Iterator<Item = (u64, Role)> + '_ {
        self.0
            .iter()
            .filter(|(_, role)| {
                matches!(
                    role,
                    Role::Code
                        | Role::ReadOnly
                        | Role::Data
                        | Role::Zero
                        | Role::Tables
                        | Role::Descriptors
                        | Role::Secrets
                        | Role::Cpuid
                        | Role::Reset
                )
            })
            .flat_map(|(range, role)| range.clone().step_by(4096).map(move |addr| (addr, *role)))
    }
}

// KVM/TDX enters at 0xffff_fff0 in flat 32-bit protected
// mode with CR0.PE, EFER.LME and EFER.NXE set. EIP wraps at 4 GiB.
fn reset_page() -> [u8; 4096] {
    let mut page = [0xcc; 4096];
    page[0xff0] = 0xe9;
    page[0xff1..0xff5].copy_from_slice(&super::ENTRY.wrapping_sub(0xffff_fff5).to_le_bytes());
    page
}

fn call_main(code: &mut Vec<u8>, l: &Layout, main: u64) -> Result<u64> {
    if let Some((start, len)) = l.dma {
        // The device receives the untagged GPA even on TDX.
        for (op, value) in [(0xbf, start), (0xbe, len), (0xba, start)] {
            if u32::try_from(value).is_ok() {
                imm(code, &[op], value);
            } else {
                code.extend([0x48, op]);
                code.extend(value.to_le_bytes());
            }
        }
    }
    code.push(0xe8);
    let handler = add(BASE, code.len() as u64 + 4)?;
    let displacement = i32::try_from(main.checked_sub(handler).ok_or("invalid IGVM entry")?)
        .map_err(|_| "IGVM call out of range")?;
    code.extend(displacement.to_le_bytes());
    if let Some(v) = l.smp
        && v.dispatch
        && v.aps > 0
    {
        code.extend([0x48, 0xc7, 0x05]);
        let disp = i32::try_from(i128::from(add(v.state, 8)?) - i128::from(add(handler, 11)?))
            .map_err(|_| "shutdown out of range")?;
        code.extend(disp.to_le_bytes());
        code.extend((-1i32).to_le_bytes());
    }
    // All fault paths enter after the normal-return shutdown publication.
    add(BASE, code.len() as u64)
}

fn tdx_start(l: &Layout, main: u64, idt: u64, shared: bool) -> Result<(Vec<u8>, u64)> {
    let mut code = Vec::new();
    imm(&mut code, &[0x0f, 1, 0x15], add(idt, 536)?); // lgdt [gdtr]
    code.extend([0x0f, 0x20, 0xe0]); // read CR4, preserve MCE
    imm(&mut code, &[0x0d], 0x620);
    code.extend([0x0f, 0x22, 0xe0]);
    imm(&mut code, &[0xb8], l.tables);
    code.extend([0x0f, 0x22, 0xd8, 0x0f, 0x20, 0xc0]); // CR3, read CR0
    imm(&mut code, &[0x0d], 0x8001_0000);
    code.extend([0x0f, 0x22, 0xc0]);
    let entry = add(BASE, add(code.len() as u64, 7)?)?;
    imm(&mut code, &[0xea], entry);
    code.extend([8, 0]); // far jump to CS=8
    code.extend([0x66, 0xb8, 0x10, 0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0]); // DS ES SS
    imm(&mut code, &[0x0f, 1, 0x1c, 0x25], add(idt, 544)?); // lidt [idtr]
    imm(&mut code, &[0xb8], 1); // TDG.VP.INFO
    code.extend([
        0x31, 0xc9, 0x31, 0xd2, // ecx, edx
        0x45, 0x31, 0xc0, 0x45, 0x31, 0xc9, // r8d, r9d
        0x45, 0x31, 0xd2, 0x45, 0x31, 0xdb, // r10d, r11d
        0x66, 0x0f, 1, 0xcc,
    ]);
    let wide = shared || l.smp.is_some();
    let check = |code: &mut Vec<u8>, op: u8| {
        if wide {
            branch(code, &[15, op + 0x10])
        } else {
            code.extend([op, 0]);
            code.len() - 1
        }
    };
    let mut checks = Vec::new();
    let legacy_ap = l.smp.is_none().then(|| {
        code.extend([0x45, 0x85, 0xc9]); // test r9d,r9d
        check(&mut code, 0x75)
    });
    code.extend([0x48, 0x85, 0xc0]); // TDCALL status
    let status = check(&mut code, 0x75);
    code.extend([0x83, 0xe1, 0x3f, 0x83, 0xf9, 48]);
    let gpaw = check(&mut code, 0x75);
    imm(&mut code, &[0xf7, 0xc2], 1); // DEBUG
    let debug = check(&mut code, 0x75);
    imm(&mut code, &[0xf7, 0xc2], 1 << 28); // SEPT_VE_DISABLE
    let ve = check(&mut code, 0x74);
    checks.extend([status, gpaw, debug, ve]);
    let ap = l.smp.map(|v| {
        let n = v.aps + 1;
        code.extend([0x41, 0x83, 0xf8, n]); // cmp r8d,N
        checks.push(check(&mut code, 0x75));
        code.extend([0x41, 0x83, 0xf9, n]); // cmp r9d,N
        checks.push(check(&mut code, 0x73)); // jae fatal
        if v.dispatch {
            imm(&mut code, &[0x41, 0x69, 0xc1], 32);
            imm(&mut code, &[0x05], idt + 1024);
            imm(&mut code, &[0xb9], 0xc000_0101);
            code.extend([0x31, 0xd2, 15, 0x30]); // EDX:EAX = descriptor GPA
        }
        code.extend([0x45, 0x85, 0xc9]);
        check(&mut code, 0x75)
    });
    imm(&mut code, &[0x48, 0xc7, 0xc4], l.data); // aligned RSP, BSP only
    if l.smp.is_some_and(|v| v.dispatch) {
        code.extend([
            0x65, 0x48, 0x83, 0x3c, 0x25, 16, 0, 0, 0, 0, 0x74, 2, 15, 11,
        ]); // cmp gs:[16],0; je claim; ud2
    }
    let duplicate = l.smp.map(|v| v.claim(&mut code)).transpose()?;
    let failures = if let Some((start, len)) = l.dma {
        conversion::map_gpa(&mut code, start, len)?
    } else {
        Vec::new()
    };
    let handler = call_main(&mut code, l, main)?;
    let fatal = code.len();
    let park = report_fatal(&mut code, 0);
    for site in failures {
        patch(&mut code, site, fatal)?;
    }
    if let (Some(v), Some(ap), Some(duplicate)) = (l.smp, ap, duplicate) {
        let dup = code.len();
        patch(&mut code, duplicate, dup)?;
        report_fatal(&mut code, 31);
        let setup = code.len();
        patch(&mut code, ap, setup)?;
        // The checked index is 1..63. All slots lie below LIMIT.
        imm(&mut code, &[0x41, 0x69, 0xc1], SLOT); // imul eax,r9d,SLOT
        imm(&mut code, &[0x05], v.top(0)?); // add eax,slots
        code.extend([0x89, 0xc4]); // mov esp,eax
        ap_loop(&mut code, v)?;
    }
    for pos in checks.into_iter().chain(legacy_ap) {
        let target = if Some(pos) == legacy_ap { park } else { fatal };
        if wide {
            patch(&mut code, pos, target)?;
            continue;
        }
        code[pos] = i8::try_from(target - pos - 1)
            .map_err(|_| "TDX branch out of range")?
            .cast_unsigned();
    }
    Ok((code, handler))
}

fn report_fatal(code: &mut Vec<u8>, subcode: u64) -> usize {
    code.extend([0x31, 0xc0]);
    imm(code, &[0xb9], 0x1c00);
    code.extend([0x45, 0x31, 0xd2]);
    imm(code, &[0x41, 0xbb], 0x10003);
    if subcode == 0 {
        code.extend([0x45, 0x31, 0xe4]);
    } else {
        code.extend([0x49, 0xbc]);
        code.extend((subcode << 32).to_le_bytes());
    }
    code.extend([0x66, 15, 1, 0xcc]);
    let park = code.len();
    code.extend([0xfa, 0xeb, 0xfe]);
    park
}

fn validate_dma(start: u64, len: u64) -> Result<()> {
    if start < PAGE
        || !(start | len).is_multiple_of(PAGE)
        || len == 0
        || start >= 1 << 47
        || len > (1 << 47) - start
    {
        return Err(format!(
            "{:?}: invalid IGVM DMA range",
            ErrorCode::E0609_BOOT_IMAGE_LINK_FAILED
        ));
    }
    Ok(())
}

pub(super) fn emit(
    l: &Layout,
    linked: &[u8],
    main: u64,
    tdx: bool,
    windows: &Windows,
    plan: &IgvmPageTables,
) -> Result<Vec<u8>> {
    if let Some((start, len)) = l.dma {
        validate_dma(start, len)?;
    }
    if l.dma.map(|(_, len)| len) != windows.dma_bytes() {
        return Err("inconsistent IGVM DMA layout".into());
    }
    let shared = windows.dma_bytes().is_some() || !windows.regions().is_empty();
    let idt = add(l.tables, plan.pages() * PAGE)?;
    let map = PhysicalMap::layout(l, idt, tdx, windows)?;
    let mut init = None;
    let (mut stub, handler) = if tdx {
        tdx_start(l, main, idt, shared)?
    } else {
        let mut stub = Vec::new();
        let wrong_id = l.smp.filter(|v| v.dispatch).map(|_| {
            stub.extend([0x65, 0x48, 0x83, 0x3c, 0x25, 16, 0, 0, 0, 0]); // cmp gs:[16],0
            branch(&mut stub, &[15, 0x85])
        });
        let duplicate = l.smp.map(|v| v.claim(&mut stub)).transpose()?;
        let bsp_call = l.ghcb.map(|g| {
            imm(&mut stub, &[0xbb], g);
            (g, branch(&mut stub, &[0xe8]))
        });
        let dma_failures = l
            .dma
            .map(|(start, len)| conversion::psc(&mut stub, start, len))
            .transpose()?;
        if let (Some(g), Some(_)) = (l.ghcb, l.dma) {
            conversion::restore(&mut stub, g);
        }
        let handler = call_main(&mut stub, l, main)?;
        let terminate = stub.len();
        if let Some(sites) = dma_failures {
            for site in sites {
                patch(&mut stub, site, terminate)?;
            }
        }
        stub.extend(TERMINATE);
        if let Some((g, site)) = bsp_call {
            let entry = stub.len();
            init = Some((g, entry));
            patch(&mut stub, site, entry)?;
            let failures = conversion::ghcb_init(&mut stub)?;
            let fatal = stub.len();
            for site in failures {
                patch(&mut stub, site, fatal)?;
            }
            imm(&mut stub, &[0xb9], 0xc001_0130);
            imm(&mut stub, &[0xb8], 0x001e_2100);
            stub.extend([0x31, 0xd2, 15, 0x30, 0xf3, 15, 1, 0xd9, 0xfa, 0xeb, 0xfe]);
        }
        if let Some(site) = duplicate {
            let dup = stub.len();
            patch(&mut stub, site, dup)?;
            if let Some(site) = wrong_id {
                patch(&mut stub, site, dup)?;
            }
            imm(&mut stub, &[0xb9], 0xc001_0130);
            imm(&mut stub, &[0xb8], 0x001f_2100);
            stub.extend([0x31, 0xd2, 15, 0x30, 0xf3, 15, 1, 0xd9, 0xfa, 0xeb, 0xfe]);
        }
        (stub, handler)
    };
    let special = if shared {
        let addr = add(BASE, stub.len() as u64)?;
        if tdx {
            report_fatal(&mut stub, 20);
            Some((20, addr))
        } else {
            imm(&mut stub, &[0xb9], 0xc001_0130);
            imm(&mut stub, &[0xb8], 0x001d_2100);
            stub.extend([0x31, 0xd2, 15, 0x30, 0xf3, 15, 1, 0xd9, 0xfa, 0xeb, 0xfe]);
            Some((29, addr))
        }
    } else {
        None
    };
    let ap_park = add(BASE, stub.len() as u64)?;
    if !tdx
        && let Some(v) = l.smp
        && v.aps > 0
    {
        if let Some((g, entry)) = init {
            imm(&mut stub, &[0x65, 0x48, 0x8b, 0x1c, 0x25], 0); // rbx = gs:[0]
            imm(&mut stub, &[0x48, 0x81, 0xc3], g);
            let call = branch(&mut stub, &[0xe8]);
            patch(&mut stub, call, entry)?;
        }
        ap_loop(&mut stub, v)?;
    }
    if stub.len() as u64 > super::STUB || main < BASE + super::STUB {
        return Err("IGVM stub too large".into());
    }
    let mut desc = descriptors(handler, special);
    let per_vcpu = l.ghcb.is_some() || l.smp.is_some_and(|v| v.dispatch);
    if per_vcpu {
        for i in 0..=windows.aps {
            let off = 1024 + usize::from(i) * 32;
            if l.ghcb.is_some() {
                put(&mut desc, off, u64::from(i) * 2 * PAGE, 8);
                put(&mut desc, off + 8, ghcb_span(windows.aps), 8);
            }
            put(&mut desc, off + 16, u64::from(i), 8);
            put(&mut desc, off + 24, u64::from(windows.aps) + 1, 8);
        }
    }
    if tdx {
        put(&mut desc, 536, 23, 2);
        put(&mut desc, 538, add(idt, 512)?, 4);
        put(&mut desc, 544, 511, 2);
        put(&mut desc, 546, idt, 8);
    }
    let reset = reset_page();
    let tables = plan.encode(l.tables, &map, tdx, l.secrets_writable)?;

    let directive = |payload| add(8, align(payload, 8)?);
    let page_size = directive(24)?;
    let context_size = directive(20)?;
    let contexts = if tdx {
        0
    } else {
        l.smp.map_or(1, |v| v.aps + 1)
    };
    let variable = add(
        mul(2, directive(16)?)?,
        add(
            mul(map.measured().count() as u64, page_size)?,
            mul(u64::from(contexts), context_size)?,
        )?,
    )?;
    let headers = add(24, variable)?;
    let mut out = vec![0; index(align(headers, PAGE)?)?];
    for (o, v) in [
        (0, 0x4d56_4749),
        (4, 1),
        (8, 24),
        (12, word(variable)?),
        (24, 1),
        (28, 16),
        (32, 1),
        (48, 0x101),
        (52, 16),
        (64, 1),
    ] {
        put(&mut out, o, u64::from(v), 4);
    }
    out[37] = if tdx { 3 } else { 2 };
    if tdx {
        put(&mut out, 40, 1 << 47, 8);
    }
    out[38] = 1;
    put(&mut out, 56, if tdx { 2 } else { 0x0003_0000 }, 8);
    let mut pos = 72u64;
    for (addr, role) in map.measured() {
        let header = index(pos)?;
        pos = add(pos, page_size)?;
        let offset = out.len();
        let h = &mut out[header..index(pos)?];
        put(h, 0, 0x302, 4);
        put(h, 4, 24, 4);
        put(h, 8, addr, 8);
        put(h, 16, 1, 4);
        let data = match role {
            Role::Zero => continue,
            Role::Secrets | Role::Cpuid => {
                h[28] = if matches!(role, Role::Secrets) { 1 } else { 2 };
                continue;
            }
            Role::Reset => &reset[..],
            Role::Descriptors => &desc[..],
            Role::Tables => bytes(
                &tables,
                addr.checked_sub(l.tables).ok_or("invalid table")?,
                PAGE,
            )?,
            Role::Guard | Role::Ghcb | Role::DmaShared | Role::Mmio => {
                return Err("non-private IGVM directive".into());
            }
            Role::Code | Role::ReadOnly | Role::Data => bytes(linked, l.file_offset(addr)?, PAGE)?,
        };
        put(h, 20, u64::from(word(offset as u64)?), 4);
        out.extend_from_slice(data);
        if addr == BASE {
            out[offset..offset + stub.len()].copy_from_slice(&stub);
        }
    }
    for index_vp in 0..contexts {
        let offset = word(out.len() as u64)?;
        let header = index(pos)?;
        pos = add(pos, context_size)?;
        let vp = &mut out[header..index(pos)?];
        put(vp, 0, 0x304, 4);
        put(vp, 4, 20, 4);
        put(vp, 8, 0xffff_ffff_f000, 8);
        put(vp, 16, 1, 4);
        put(vp, 20, u64::from(offset), 4);
        put(vp, 24, u64::from(index_vp), 2);
        let (rip, rsp) = if index_vp == 0 {
            (BASE, l.data)
        } else {
            (ap_park, l.smp.ok_or("missing AP layout")?.top(index_vp)?)
        };
        let mut page = vmsa(l, idt, rip, rsp)?;
        if per_vcpu {
            put(&mut page, 0x58, idt + 1024 + 32 * u64::from(index_vp), 8);
        }
        out.extend_from_slice(&page);
    }
    let size = word(out.len() as u64)?;
    put(&mut out, 16, u64::from(size), 4);
    let checksum = crc32(&out[..index(headers)?]);
    put(&mut out, 20, u64::from(checksum), 4);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversion_limits() {
        use machine::{MAIN, TAG, TOP, tdx};
        for (start, len) in [
            (PAGE, 0),
            (PAGE + 1, PAGE),
            (PAGE, PAGE + 1),
            (TAG, PAGE),
            (TAG - PAGE, 2 * PAGE),
            (u64::MAX, PAGE),
        ] {
            assert!(validate_dma(start, len).is_err());
        }
        let stub = |start, len| {
            validate_dma(start, len).unwrap();
            let layout = Layout {
                secrets_writable: false,
                smp: None,
                ghcb: None,
                dma: Some((start, len)),
                data: TOP,
                tables: TOP + PAGE,
                runs: vec![],
                ro: 0,
                guard: 0,
                stack: 0,
                bss: 0,
                end: 0,
            };
            let (code, _) = tdx_start(&layout, BASE + MAIN as u64, TOP + 5 * PAGE, true).unwrap();
            assert!(code.len() as u64 <= super::super::STUB);
            machine::run(&code, None, |_, _| unreachable!());
            code
        };
        let last = TAG - PAGE;
        let ok = (0, 0, u64::MAX);
        tdx(&stub(last, PAGE), last, PAGE, &[ok], true);
        tdx(
            &stub(last - PAGE, 2 * PAGE),
            last - PAGE,
            2 * PAGE,
            &[(0, 1, TAG | last), ok],
            true,
        );
        // Four calls per page cannot exhaust the uncapped formula. Use a
        // synthetic window large enough to hit the hard limit with valid GPAs.
        let start = TOP + PAGE;
        let len = 1025 * PAGE;
        let code = stub(start, len);
        let mut responses: Vec<_> = (1..=4096)
            .map(|n| (0, 1, TAG | (start + n / 4 * PAGE)))
            .collect();
        tdx(&code, start, len, &responses, false);
        responses[4095] = ok;
        tdx(&code, start, len, &responses, true);

        // Verify SEV-SNP PSC high-address (> 4 GiB) EDX encoding.
        let high_start = 0x1_0000_2000u64;
        let high_len = 2 * PAGE;
        validate_dma(high_start, high_len).unwrap();
        let snp_layout = Layout {
            secrets_writable: false,
            smp: None,
            ghcb: None,
            dma: Some((high_start, high_len)),
            data: TOP,
            tables: TOP + PAGE,
            runs: vec![],
            ro: 0,
            guard: 0,
            stack: 0,
            bss: 0,
            end: 0,
        };
        let mut snp_code = Vec::new();
        let failures = conversion::psc(&mut snp_code, high_start, high_len).unwrap();
        call_main(&mut snp_code, &snp_layout, BASE + MAIN as u64).unwrap();
        let terminate = snp_code.len();
        for site in failures {
            patch(&mut snp_code, site, terminate).unwrap();
        }
        snp_code.extend(TERMINATE);
        assert!(snp_code.len() as u64 <= super::super::STUB);
        let mut snp_pages = 0u64;
        machine::run(&snp_code, Some(0), |e, r| match e {
            machine::Event::Write => {
                let cur = high_start + snp_pages * PAGE;
                assert_eq!(r[1], 0xc001_0130);
                assert_eq!(r[0], (cur & 0xffff_ffff) | 0x14);
                assert_eq!(r[2], (cur >> 32) | (2 << 20));
            }
            machine::Event::Exit => r[1] = u64::MAX,
            machine::Event::Read => {
                assert_eq!(r[1], 0xc001_0130);
                r[0] = 0x15;
                r[2] = 0;
                snp_pages += 1;
            }
            machine::Event::Args | machine::Event::Main => {}
            other => panic!("unexpected SNP high-addr event {other:?}"),
        });
        assert_eq!(snp_pages, 2);
    }

    #[test]
    fn checked_physical_intervals() {
        let mut map = PhysicalMap::default();
        map.reserve(BASE, PAGE, Role::Code).unwrap();
        map.reserve(BASE + PAGE, PAGE, Role::Guard).unwrap();
        map.reserve(BASE + 2 * PAGE, PAGE, Role::DmaShared).unwrap();
        map.reserve(LIMIT, PAGE, Role::Mmio).unwrap();
        map.reserve(BFV, PAGE, Role::Reset).unwrap();
        for (start, size) in [
            (u64::MAX - PAGE + 1, PAGE),
            (BASE + 3 * PAGE + 1, PAGE),
            (BASE + 3 * PAGE, PAGE - 1),
            (BASE - PAGE, 2 * PAGE),
            (BASE + PAGE, PAGE),
            (BASE + 2 * PAGE, PAGE),
            (LIMIT, PAGE),
            (BFV - PAGE, 2 * PAGE),
        ] {
            let error = map.reserve(start, size, Role::Data).unwrap_err();
            assert!(error.starts_with("E0609_BOOT_IMAGE_LINK_FAILED"), "{error}");
        }
        assert_eq!(
            map.measured().map(|(a, _)| a).collect::<Vec<_>>(),
            [BASE, BFV]
        );
        assert_eq!(
            map.mapped().map(|(a, _)| a).collect::<Vec<_>>(),
            [BASE, BASE + 2 * PAGE, LIMIT]
        );
    }
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    #[test]
    fn bounded_planning() {
        let mut exact = IgvmPageTables::default();
        exact.reserve(0..61 << 21).unwrap();
        assert_eq!(exact.pages(), 64);
        for range in [0..62 << 21, (1 << 32)..(1 << 47)] {
            let mut plan = IgvmPageTables::default();
            let start = std::time::Instant::now();
            let error = plan.reserve(range).unwrap_err();
            let elapsed = start.elapsed();
            assert!(error.starts_with("E0609_BOOT_IMAGE_LINK_FAILED"));
            assert_eq!((plan.pages(), plan.visits), (64, 64));
            assert!(elapsed < std::time::Duration::from_millis(1), "{elapsed:?}");
        }
    }
}
