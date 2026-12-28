//! IGVM v1, one SNP VP. The ownership map drives both leaf permissions
//! and launch directives, including zero-backed and firmware-owned pages.
use super::{BASE, LIMIT, Layout, PAGE, Result, add, align, bytes, index, put};
use std::collections::BTreeMap;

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
}
impl Role {
    fn flags(self) -> u64 {
        match self {
            Self::Code => C | 1,
            Self::Data | Self::Zero => C | NX | 3,
            _ => C | NX | 1,
        }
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

pub(super) fn emit(l: &Layout, linked: &[u8], main: u64) -> Result<Vec<u8>> {
    let idt = add(l.tables, 11 * PAGE)?;
    let secrets = add(idt, PAGE)?;
    let cpuid = add(secrets, PAGE)?;
    let mut pages = BTreeMap::new();
    for (mut addr, end, role) in [
        (BASE, l.ro, Role::Code),
        (l.ro, l.guard, Role::ReadOnly),
        (l.stack, l.data, Role::Zero),
        (l.data, l.bss, Role::Data),
        (l.bss, l.tables, Role::Zero),
        (l.tables, idt, Role::Tables),
        (idt, secrets, Role::Descriptors),
        (secrets, cpuid, Role::Secrets),
        (cpuid, l.end, Role::Cpuid),
    ] {
        if addr < BASE || addr > end || end > LIMIT || !(addr | end).is_multiple_of(PAGE) {
            return Err("invalid IGVM page range".into());
        }
        while addr < end {
            if addr == l.guard || pages.insert(addr, role).is_some() {
                return Err("conflicting IGVM page".into());
            }
            addr = add(addr, PAGE)?;
        }
    }
    let handler = add(BASE, 5)?;
    let displacement = i32::try_from(main.checked_sub(handler).ok_or("invalid IGVM entry")?)
        .map_err(|_| "IGVM call out of range")?;
    let desc = descriptors(handler);
    let mut tables = vec![0; 11 * 4096];
    // PML4 -> PDPT -> PD -> eight PTs covering the low 16 MiB.
    for (n, slot) in [0, PAGE]
        .into_iter()
        .chain((2 * PAGE..2 * PAGE + 64).step_by(8))
        .enumerate()
    {
        let child = add(l.tables, mul(add(n as u64, 1)?, PAGE)?)?;
        put(&mut tables, index(slot)?, child | C | 3, 8);
    }
    for (&addr, &role) in &pages {
        let slot = add(3 * PAGE, mul(addr / PAGE, 8)?)?;
        put(&mut tables, index(slot)?, addr | role.flags(), 8);
    }

    // Platform and policy take 24 bytes each. Each directive takes 32,
    // including the four bytes of padding after the 20-byte VP context.
    let variable = add(48, mul(add(pages.len() as u64, 1)?, 32)?)?;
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
    out[37] = 2;
    out[38] = 1;
    put(&mut out, 56, 0x0003_0000, 8);
    let mut pos = 72u64;
    for (addr, role) in pages {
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
            Role::Descriptors => &desc[..],
            Role::Tables => bytes(
                &tables,
                addr.checked_sub(l.tables).ok_or("invalid table")?,
                PAGE,
            )?,
            _ => bytes(linked, l.file_offset(addr)?, PAGE)?,
        };
        put(h, 20, u64::from(word(offset as u64)?), 4);
        out.extend_from_slice(data);
        if addr == BASE {
            let stub = &mut out[offset..];
            stub[0] = 0xe8;
            stub[1..5].copy_from_slice(&displacement.to_le_bytes());
            stub[5..25].copy_from_slice(&TERMINATE);
        }
    }
    let offset = word(out.len() as u64)?;
    let vp = &mut out[index(pos)?..index(headers)?];
    put(vp, 0, 0x304, 4);
    put(vp, 4, 20, 4);
    put(vp, 8, 0xffff_ffff_f000, 8);
    put(vp, 16, 1, 4);
    put(vp, 20, u64::from(offset), 4);
    out.extend_from_slice(&vmsa(l, idt)?);
    let size = word(out.len() as u64)?;
    put(&mut out, 16, u64::from(size), 4);
    let checksum = crc32(&out[..index(headers)?]);
    put(&mut out, 20, u64::from(checksum), 4);
    Ok(out)
}
