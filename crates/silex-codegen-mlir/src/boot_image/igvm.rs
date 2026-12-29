//! IGVM v1, one active SNP or TDX VP. The ownership map drives both leaf permissions
//! and launch directives, including zero-backed and firmware-owned pages.
use super::Windows;
use super::{BASE, LIMIT, Layout, PAGE, Result, add, align, bytes, index, put};
use silex_diag::ErrorCode;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
const BFV: u64 = 0xffff_f000;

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
    DmaShared,
    Mmio,
}
impl Role {
    fn flags(self) -> u64 {
        match self {
            Self::Code => 1,
            Self::Data | Self::Zero | Self::DmaShared => NX | 3,
            Self::Mmio => NX | 0x1b,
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

    fn encode(&self, base: u64, map: &PhysicalMap, tdx: bool) -> Result<Vec<u8>> {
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
                Role::DmaShared | Role::Mmio => shared,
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
                addr | bit | role.flags(),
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

fn descriptors(handler: u64) -> [u8; 4096] {
    let mut page = [0; 4096];
    // IST=0 uses the current stack. If it is exhausted, a fault during
    // exception delivery can shut down the VP before the handler runs.
    for gate in page[..512].chunks_exact_mut(16) {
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

fn vmsa(l: &Layout, idt: u64) -> Result<[u8; 4096]> {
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
        (0x178, BASE),
        (0x1d8, l.data),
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
                l.dma.map_or(l.tables, |(start, _)| start - PAGE),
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
        super::imm(code, &[0xbf], start);
        super::imm(code, &[0xbe], len);
        super::imm(code, &[0xba], start);
    }
    code.push(0xe8);
    let handler = add(BASE, code.len() as u64 + 4)?;
    let displacement = i32::try_from(main.checked_sub(handler).ok_or("invalid IGVM entry")?)
        .map_err(|_| "IGVM call out of range")?;
    code.extend(displacement.to_le_bytes());
    Ok(handler)
}

fn tdx_start(l: &Layout, main: u64, idt: u64) -> Result<(Vec<u8>, u64)> {
    use super::imm;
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
    // No VP may use the stack until all checks pass. Patch forward rel8
    // branches once the fatal handler and permanent stop addresses are known.
    let branch = |code: &mut Vec<u8>, op| {
        code.extend([op, 0]);
        code.len() - 1
    };
    code.extend([0x45, 0x85, 0xc9]); // test r9d,r9d
    let ap = branch(&mut code, 0x75);
    code.extend([0x48, 0x85, 0xc0]); // TDCALL status
    let status = branch(&mut code, 0x75);
    code.extend([0x83, 0xe1, 0x3f, 0x83, 0xf9, 48]);
    let gpaw = branch(&mut code, 0x75);
    imm(&mut code, &[0xf7, 0xc2], 1); // DEBUG
    let debug = branch(&mut code, 0x75);
    imm(&mut code, &[0xf7, 0xc2], 1 << 28); // SEPT_VE_DISABLE
    let ve = branch(&mut code, 0x74);
    imm(&mut code, &[0x48, 0xc7, 0xc4], l.data); // aligned RSP, BSP only
    let handler = call_main(&mut code, l, main)?;
    let fatal = code.len();
    code.extend([0x31, 0xc0]); // TDG.VP.VMCALL ReportFatalError
    imm(&mut code, &[0xb9], 0x1c00);
    code.extend([0x45, 0x31, 0xd2]);
    imm(&mut code, &[0x41, 0xbb], 0x10003);
    code.extend([0x45, 0x31, 0xe4, 0x66, 0x0f, 1, 0xcc]);
    let park = code.len();
    code.extend([0xfa, 0xeb, 0xfe]); // cli; jmp .
    for pos in [ap, status, gpaw, debug, ve] {
        let target = if pos == ap { park } else { fatal };
        code[pos] = i8::try_from(target - pos - 1)
            .map_err(|_| "TDX branch out of range")?
            .cast_unsigned();
    }
    Ok((code, handler))
}

pub(super) fn emit(
    l: &Layout,
    linked: &[u8],
    main: u64,
    tdx: bool,
    windows: &Windows,
    plan: &IgvmPageTables,
) -> Result<Vec<u8>> {
    let idt = add(l.tables, plan.pages() * PAGE)?;
    let map = PhysicalMap::layout(l, idt, tdx, windows)?;
    let (stub, handler) = if tdx {
        tdx_start(l, main, idt)?
    } else {
        let mut stub = Vec::new();
        let handler = call_main(&mut stub, l, main)?;
        stub.extend(TERMINATE);
        (stub, handler)
    };
    if stub.len() as u64 > super::STUB {
        return Err("IGVM stub too large".into());
    }
    let mut desc = descriptors(handler);
    if tdx {
        put(&mut desc, 536, 23, 2);
        put(&mut desc, 538, add(idt, 512)?, 4);
        put(&mut desc, 544, 511, 2);
        put(&mut desc, 546, idt, 8);
    }
    let reset = reset_page();
    let tables = plan.encode(l.tables, &map, tdx)?;

    // Platform and policy take 24 bytes each. Each directive takes 32,
    // including the four bytes of padding after the 20-byte VP context.
    let variable = add(
        48,
        mul(add(map.measured().count() as u64, u64::from(!tdx))?, 32)?,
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
        pos = add(pos, 32)?;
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
            Role::Guard | Role::DmaShared | Role::Mmio => {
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
    if !tdx {
        let offset = word(out.len() as u64)?;
        let vp = &mut out[index(pos)?..index(headers)?];
        put(vp, 0, 0x304, 4);
        put(vp, 4, 20, 4);
        put(vp, 8, 0xffff_ffff_f000, 8);
        put(vp, 16, 1, 4);
        put(vp, 20, u64::from(offset), 4);
        out.extend_from_slice(&vmsa(l, idt)?);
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
