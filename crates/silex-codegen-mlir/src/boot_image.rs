//! Closed-world linker for the x86-64 freestanding compiler object subset.
//! Low guest RAM is bounded by LIMIT. File offsets in
//! input objects are never used as machine addresses.
//! The VMM must supply the static 16 MiB low-memory layout and reserve each
//! requested MMIO range outside RAM. The stub does not discover the memory map.
//! PCD | PWT selects UC with the standard x86 reset PAT. The VMM must retain it.
use std::collections::BTreeMap;

mod igvm;
pub use igvm::IgvmPageTables;

type Result<T> = std::result::Result<T, String>;
const PAGE: u64 = 4096;
const ENTRY: u32 = 0x0010_0000;
const BASE: u64 = ENTRY as u64;
const GDT: u64 = 768;
const LIMIT: u64 = 16 << 20;
const STUB: u64 = 1024;
const HELPERS: [(&str, &[u8]); 4] = [
    // SysV leaf routines. No pushes, spills, nested calls or red zone.
    // memset: save dst, rep stosb, return dst.
    (
        "memset",
        &[
            0x49, 0x89, 0xf8, 0x89, 0xf0, 0x48, 0x89, 0xd1, 0xf3, 0xaa, 0x4c, 0x89, 0xc0, 0xc3,
        ],
    ),
    (
        "memcpy",
        &[0x48, 0x89, 0xf8, 0x48, 0x89, 0xd1, 0xf3, 0xa4, 0xc3],
    ),
    // memmove: forward if dst <= src, otherwise copy backwards and restore DF.
    (
        "memmove",
        &[
            0x48, 0x89, 0xf8, 0x48, 0x89, 0xd1, 0x48, 0x39, 0xf7, 0x76, 0x0b, 0x48, 0x8d, 0x7c,
            0x17, 0xff, 0x48, 0x8d, 0x74, 0x16, 0xff, 0xfd, 0xf3, 0xa4, 0xfc, 0xc3,
        ],
    ),
    // memcmp: zero length leaves ZF set. Subtract unsigned mismatched bytes.
    (
        "memcmp",
        &[
            0x48, 0x89, 0xd1, 0x31, 0xc0, 0xf3, 0xa6, 0x74, 0x0a, 0x0f, 0xb6, 0x47, 0xff, 0x0f,
            0xb6, 0x56, 0xff, 0x29, 0xd0, 0xc3,
        ],
    ),
];

#[derive(Clone, Copy, Debug)]
pub enum Format {
    Pvh,
    Multiboot2,
    IgvmSevSnp,
    IgvmTdx,
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or_else(|| "offset overflow".into())
}
fn align(n: u64, a: u64) -> Result<u64> {
    Ok(add(n, a - 1)? & !(a - 1))
}
fn index(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| "ELF index too large".into())
}
fn bytes(b: &[u8], off: u64, len: u64) -> Result<&[u8]> {
    let end = usize::try_from(add(off, len)?).map_err(|_| "offset too large")?;
    b.get(index(off)?..end)
        .ok_or_else(|| "truncated ELF".into())
}
fn number(b: &[u8], off: u64, n: u64) -> Result<u64> {
    let mut v = [0; 8];
    v[..index(n)?].copy_from_slice(bytes(b, off, n)?);
    Ok(u64::from_le_bytes(v))
}
fn string(b: &[u8], off: u64) -> Result<&str> {
    let tail = b.get(index(off)?..).ok_or("invalid string offset")?;
    let n = tail
        .iter()
        .position(|&v| v == 0)
        .ok_or("unterminated string")?;
    std::str::from_utf8(&tail[..n]).map_err(|_| "invalid name".into())
}
#[derive(Default)]
struct Extents(BTreeMap<u64, u64>);
impl Extents {
    fn reserve(&mut self, start: u64, len: u64) -> Result<()> {
        if len == 0 {
            return Ok(());
        }
        let end = add(start, len)?;
        if self
            .0
            .range(..end)
            .next_back()
            .is_some_and(|(_, e)| *e > start)
        {
            return Err("overlapping ELF ranges".into());
        }
        self.0.insert(start, end);
        Ok(())
    }
}

#[derive(Default)]
struct Section<'a> {
    name_offset: u64,
    name: &'a str,
    kind: u64,
    flags: u64,
    link: usize,
    info: usize,
    align: u64,
    size: u64,
    entsize: u64,
    data: &'a [u8],
    group: Option<usize>,
    addr: u64,
}
struct Object<'a> {
    sections: Vec<Section<'a>>,
    sym: usize,
}
impl<'a> Object<'a> {
    fn parse(b: &'a [u8]) -> Result<Self> {
        let h = |o, n| number(b, o, n);
        if bytes(b, 0, 16)? != b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0"
            || h(16, 2)? != 1
            || h(18, 2)? != 62
            || h(20, 4)? != 1
            || h(24, 8)? != 0
            || h(32, 8)? != 0
            || h(48, 4)? != 0
            || h(52, 2)? != 64
            || h(54, 4)? != 0
            || h(58, 2)? != 64
        {
            return Err("invalid x86-64 relocatable ELF header".into());
        }
        let table = h(40, 8)?;
        let count = h(60, 2)?;
        let names = index(h(62, 2)?)?;
        if table % 8 != 0 || !(2..0xff00).contains(&count) || names >= index(count)? {
            return Err("invalid section table".into());
        }
        let headers = bytes(b, table, count * 64)?;
        if headers[..64] != [0; 64] {
            return Err("invalid null section".into());
        }
        let mut ranges = Extents::default();
        ranges.reserve(0, 64)?;
        ranges.reserve(table, count * 64)?;
        let mut sections = vec![Section::default()];
        let mut sym = None;
        for raw in headers.chunks_exact(64).skip(1) {
            let f = |o| number(raw, o, 4);
            let q = |o| number(raw, o, 8);
            let kind = f(4)?;
            let flags = q(8)?;
            let off = q(24)?;
            let size = q(32)?;
            let link = index(f(40)?)?;
            let info = index(f(44)?)?;
            let alignment = q(48)?.max(1);
            if !alignment.is_power_of_two()
                || alignment > PAGE
                || q(16)? != 0
                || link >= index(count)?
                || kind == 0
                || kind == 9
                || off > b.len() as u64
                || off % alignment != 0
            {
                return Err("invalid section metadata".into());
            }
            let data = if kind == 8 {
                &[][..]
            } else {
                ranges.reserve(off, size)?;
                bytes(b, off, size)?
            };
            if kind == 2 && sym.replace(sections.len()).is_some() {
                return Err("multiple symbol tables".into());
            }
            sections.push(Section {
                name_offset: f(0)?,
                kind,
                flags,
                link,
                info,
                align: alignment,
                size,
                entsize: q(56)?,
                data,
                ..Default::default()
            });
        }
        let sym = sym.ok_or("missing symbol table")?;
        if sections[names].kind != 3 || sections[sections[sym].link].kind != 3 {
            return Err("invalid string table link".into());
        }
        let strings = sections[names].data;
        for s in &mut sections[1..] {
            let name = string(strings, s.name_offset)?;
            s.name = name;
            if s.kind == 3 && (s.data.first() != Some(&0) || s.data.last() != Some(&0)) {
                return Err(format!("{}: invalid string table", s.name));
            }
            match s.kind {
                2 if s.entsize == 24
                    && s.size % 24 == 0
                    && s.info > 0
                    && s.info as u64 <= s.size / 24
                    && s.data.starts_with(&[0; 24]) => {}
                4 if s.entsize == 24
                    && s.size % 24 == 0
                    && s.link == sym
                    && s.info > 0
                    && s.info < index(count)? => {}
                1 | 3 | 8 if s.link == 0 && s.info == 0 => (),
                1 if name == ".stack_sizes" && s.flags == 128 && s.link != 0 => (),
                0x6fff_4c03 if s.link == sym => (),
                _ => return Err(format!("{}: unsupported section or invalid link", s.name)),
            }
            if s.flags & 2 != 0 {
                let family = |prefix: &str| {
                    name == prefix
                        || name
                            .strip_prefix(prefix)
                            .is_some_and(|tail| tail.starts_with('.'))
                };
                s.group = Some(match (s.kind, s.flags) {
                    (1, 6) if family(".text") => 0,
                    (1, 2 | 18 | 50) if family(".rodata") => 1,
                    (1, 3) if family(".data") => 2,
                    (8, 3) if family(".bss") => 3,
                    _ => return Err(format!("{}: unknown allocated section", s.name)),
                });
                if s.link != 0 || s.info != 0 {
                    return Err(format!("{}: linked allocated section", s.name));
                }
            }
        }
        for s in &sections {
            if s.kind == 4 && sections[s.info].kind != 1
                || s.flags & 128 != 0
                    && (s.name != ".stack_sizes"
                        || !matches!(sections[s.link].group, Some(0 | 1)))
            {
                return Err(format!("{}: invalid section target", s.name));
            }
        }
        Ok(Self { sections, sym })
    }
    fn references(&self, symbol: &str) -> Result<bool> {
        let sym = &self.sections[self.sym];
        let strings = self.sections[sym.link].data;
        for rela in self
            .sections
            .iter()
            .filter(|s| s.kind == 4 && self.sections[s.info].group.is_some())
        {
            for r in rela.data.chunks_exact(24) {
                let i = index(number(r, 12, 4)?)?;
                if let Some(raw) = sym.data.chunks_exact(24).nth(i)
                    && number(raw, 6, 2)? == 0
                    && string(strings, number(raw, 0, 4)?)? == symbol
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }
    fn link(
        &self,
        out: &mut [u8],
        layout: &Layout,
        helpers: &BTreeMap<&str, u64>,
        entry: &mut Option<u64>,
    ) -> Result<()> {
        let sym = &self.sections[self.sym];
        let strings = self.sections[sym.link].data;
        let mut values = vec![("", None)];
        for (i, raw) in sym.data.chunks_exact(24).enumerate().skip(1) {
            let name = string(strings, number(raw, 0, 4)?)?;
            let info = raw[4];
            let index = index(number(raw, 6, 2)?)?;
            let offset = number(raw, 8, 8)?;
            let size = number(raw, 16, 8)?;
            if (i < sym.info) != (info >> 4 == 0) || info >> 4 > 1 || info & 15 > 4 || raw[5] > 3 {
                return Err(format!("{name}: invalid symbol attributes"));
            }
            let value = match index {
                0 if offset == 0 && size == 0 && matches!(info, 16 | 18) => Some(
                    *helpers
                        .get(name)
                        .ok_or_else(|| format!("{name}: undefined external symbol"))?,
                ),
                0xfff1 if info == 4 && offset == 0 && size == 0 => None,
                0 | 0xfff1 => return Err(format!("{name}: invalid symbol definition")),
                _ => {
                    let s = self
                        .sections
                        .get(index)
                        .ok_or_else(|| format!("{name}: invalid symbol section"))?;
                    if offset.checked_add(size).is_none_or(|end| end > s.size)
                        || helpers.contains_key(name)
                    {
                        return Err(format!("{name}: invalid symbol extent or helper collision"));
                    }
                    if name == "silex_main"
                        && (info != 18
                            || s.group != Some(0)
                            || size == 0
                            || entry.replace(add(s.addr, offset)?).is_some())
                    {
                        return Err(format!("{name}: invalid or duplicate entry"));
                    }
                    s.group.map(|_| add(s.addr, offset)).transpose()?
                }
            };
            values.push((name, value));
        }
        let mut writes = Extents::default();
        for rela in self.sections.iter().filter(|s| s.kind == 4) {
            let target = &self.sections[rela.info];
            for r in rela.data.chunks_exact(24) {
                let off = number(r, 0, 8)?;
                let kind = number(r, 8, 4)?;
                let idx = index(number(r, 12, 4)?)?;
                let Some(&(name, Some(value))) = values.get(idx) else {
                    return Err(format!("{}: invalid relocation symbol #{idx}", rela.name));
                };
                let context = |reason: &str| format!("{}+{off:#x} ({name}): {reason}", rela.name);
                let a = number(r, 16, 8)?.cast_signed();
                let width = match kind {
                    1 => 8,
                    2 | 4 | 10 | 11 => 4,
                    _ => return Err(context("unsupported relocation")),
                };
                if off.checked_add(width).is_none_or(|end| end > target.size) {
                    return Err(context("relocation outside section"));
                }
                let place = add(target.addr, off)?;
                let v = relocate(kind, value, a, place).map_err(|e| context(&e))?;
                if target.group.is_none() {
                    continue;
                }
                writes.reserve(place, width).map_err(|e| context(&e))?;
                layout
                    .write(out, place, &v[..index(width)?])
                    .map_err(|e| context(&e))?;
            }
        }
        Ok(())
    }
}
fn relocate(kind: u64, s: u64, a: i64, p: u64) -> Result<[u8; 8]> {
    let v = i128::from(s) + i128::from(a);
    let err = "relocation overflow";
    let v = match kind {
        1 => u64::try_from(v).map_err(|_| err)?,
        2 | 4 => u64::from(
            i32::try_from(v - i128::from(p))
                .map_err(|_| err)?
                .cast_unsigned(),
        ),
        10 => u64::from(u32::try_from(v).map_err(|_| err)?),
        11 => u64::from(i32::try_from(v).map_err(|_| err)?.cast_unsigned()),
        _ => return Err("unsupported relocation".into()),
    };
    Ok(v.to_le_bytes())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Windows {
    aps: u8,
    regions: [(u64, u64); 8],
    count: usize,
    dma: Option<u64>,
}
impl Windows {
    pub fn set_vcpus(&mut self, count: u8) -> Result<()> {
        if !(1..=64).contains(&count) {
            return Err("expected 1..64 boot vCPUs".into());
        }
        self.aps = count - 1;
        Ok(())
    }
    pub fn dma_bytes(&self) -> Option<u64> {
        self.dma
    }
    pub fn regions(&self) -> &[(u64, u64)] {
        &self.regions[..self.count]
    }
    pub fn push(&mut self, base: u64, size: u64) -> Result<()> {
        let end = add(base, size)?;
        if self.count == 8
            || base < LIMIT
            || size == 0
            || !base.is_multiple_of(PAGE)
            || !size.is_multiple_of(PAGE)
            || base >> 21 != (end - 1) >> 21
            || self.regions().iter().any(|&(a, n)| base < a + n && a < end)
            || self.regions().iter().map(|r| r.1).sum::<u64>() + size > 512 * PAGE
        {
            return Err(format!(
                "invalid, overlapping or excessive boot MMIO window {base:#x}:{size:#x}"
            ));
        }
        self.regions[self.count] = (base, size);
        self.count += 1;
        Ok(())
    }
    pub fn set_dma(&mut self, size: u64) -> Result<()> {
        if self.dma.is_some() || !(PAGE..=512 * PAGE).contains(&size) || !size.is_multiple_of(PAGE)
        {
            return Err("expected one page-aligned DMA size from 4096 to 2097152".into());
        }
        self.dma = Some(size);
        Ok(())
    }
    fn tables(&self, tables: u64) -> (u64, Vec<(u64, u64, u64)>) {
        let mut next = tables + 11 * PAGE;
        let mut runs = Vec::new();
        let mut dirs = BTreeMap::from([(0, tables + 2 * PAGE)]);
        let mut pts = BTreeMap::new();
        for &(base, size) in self.regions() {
            let gib = base >> 30;
            let pd = *dirs.entry(gib).or_insert_with(|| {
                let page = next;
                next += PAGE;
                runs.push((tables + PAGE + 8 * gib, page | 3, 1));
                page
            });
            let pt = *pts.entry(base >> 21).or_insert_with(|| {
                let page = next;
                next += PAGE;
                runs.push((pd + 8 * ((base >> 21) & 511), page | 3, 1));
                page
            });
            runs.push((pt + 8 * ((base >> 12) & 511), base | 0x1b, size / PAGE));
        }
        (next, runs)
    }
}

struct Layout {
    secrets_writable: bool,
    smp: Option<igvm::Smp>,
    ghcb: Option<u64>,
    dma: Option<(u64, u64)>,
    runs: Vec<(u64, u64, u64)>,
    ro: u64,
    guard: u64,
    stack: u64,
    data: u64,
    bss: u64,
    tables: u64,
    end: u64,
}

fn put(buf: &mut [u8], off: usize, v: u64, n: usize) {
    buf[off..off + n].copy_from_slice(&v.to_le_bytes()[..n]);
}
fn imm(code: &mut Vec<u8>, op: &[u8], v: u64) {
    code.extend(op);
    code.extend(&v.to_le_bytes()[..4]);
}

impl Layout {
    // The guard and stack have no file backing.
    fn file_offset(&self, addr: u64) -> Result<u64> {
        let gap = if addr >= self.data {
            self.data
                .checked_sub(self.guard)
                .ok_or("invalid stack gap")?
        } else {
            0
        };
        add(
            PAGE,
            addr.checked_sub(add(BASE, gap)?)
                .ok_or("invalid segment address")?,
        )
    }

    fn write(&self, out: &mut [u8], addr: u64, data: &[u8]) -> Result<()> {
        let start = index(self.file_offset(addr)?)?;
        let end = start
            .checked_add(data.len())
            .ok_or("file offset overflow")?;
        out.get_mut(start..end)
            .ok_or("invalid file range")?
            .copy_from_slice(data);
        Ok(())
    }

    fn stub(&self, main: u64) -> Result<Vec<u8>> {
        // Start in flat protected mode. No memory below BASE is needed, even
        // for the transition. Clear the whole NOBITS tail including all tables.
        let mut c = vec![0xfa, 0xfc, 0x31, 0xc0]; // cli; cld; xor eax,eax
        imm(&mut c, &[0xbf], self.bss);
        imm(&mut c, &[0xb9], (self.end - self.bss) / 4);
        c.extend([0xf3, 0xab]); // rep stosd
        // PML4[0], PDPT[0], PD[0..8]. Upper address halves were cleared above.
        for (slot, page) in [(0, 1), (PAGE, 2)]
            .into_iter()
            .chain((0..8).map(|i| (2 * PAGE + i * 8, 3 + i)))
        {
            imm(&mut c, &[0xc7, 0x05], self.tables + slot);
            imm(&mut c, &[], self.tables + page * PAGE + 3);
        }
        // Each run fills consecutive 4 KiB PTEs. Leave the guard and all
        // addresses outside the image absent. NX occupies bit 31 of EDX.
        let mut ram = vec![
            (BASE, self.ro, 1, 0),
            (self.ro, self.guard, 1, 1),
            (
                self.stack,
                self.dma.map_or(self.tables, |(start, _)| start - PAGE),
                3,
                1,
            ),
        ];
        if let Some((start, len)) = self.dma {
            ram.push((start, start + len, 3, 1));
        }
        ram.push((self.tables, self.end, 1, 1));
        for (lo, hi, flags, nx) in ram {
            imm(&mut c, &[0xbf], self.tables + 3 * PAGE + lo / PAGE * 8);
            imm(&mut c, &[0xb8], lo + flags);
            imm(&mut c, &[0xba], nx << 31);
            imm(&mut c, &[0xb9], (hi - lo) / PAGE);
            // mov [edi],eax; mov [edi+4],edx; add eax,4096; add edi,8; loop
            c.extend([
                0x89, 0x07, 0x89, 0x57, 4, 0x05, 0, 0x10, 0, 0, 0x83, 0xc7, 8, 0xe2, 0xf1,
            ]);
        }
        // Descriptors after the halt loop: destination, low dword, run length.
        // Only leaf entries have PWT set. Shift that bit into NX in EDX.
        let patch = c.len() + 1;
        if !self.runs.is_empty() {
            imm(&mut c, &[0xbe], 0); // esi = descriptor pointer
            imm(&mut c, &[0xbb], self.runs.len() as u64);
            let outer = c.len();
            c.extend([0xad, 0x97, 0xad, 0x91, 0xad, 0x91]); // edi, eax, ecx
            c.extend([0x89, 0xc2, 0x83, 0xe2, 8, 0xc1, 0xe2, 28]);
            c.extend([
                0x89, 7, 0x89, 0x57, 4, 0x05, 0, 0x10, 0, 0, 0x83, 0xc7, 8, 0xe2, 0xf1,
            ]);
            c.extend([0x4b, 0x75, 0]); // dec ebx; jnz outer
            let end = c.len();
            c[end - 1] = u8::try_from(256 + outer - end).map_err(|_| "descriptor loop too long")?;
        }
        imm(&mut c, &[0xb8], self.tables);
        c.extend([
            0x0f, 0x22, 0xd8, // cr3
            0x0f, 0x20, 0xe0, 0x83, 0xc8, 0x20, 0x0f, 0x22, 0xe0, // cr4.PAE
            0xb9, 0x80, 0, 0, 0xc0, 0x0f, 0x32, 0x0d, 0, 9, 0, 0, 0x0f, 0x30, // EFER
            0x0f, 0x20, 0xc0, 0x0d, 0, 0, 1, 0x80, 0x0f, 0x22, 0xc0,
        ]); // cr0.PG|WP
        imm(&mut c, &[0x0f, 0x01, 0x15], BASE + GDT + 24); // lgdt
        let long = BASE + c.len() as u64 + 7;
        imm(&mut c, &[0xea], long);
        c.extend([
            8, 0, // far jump selector
            0x66, 0xb8, 16, 0, 0x8e, 0xd8, 0x8e, 0xc0, 0x8e, 0xd0, // ds, es, ss
            0x0f, 0x20, 0xc0, 0x48, 0x83, 0xe0, 0xf3, 0x48, 0x83, 0xc8, 2, 0x0f, 0x22,
            0xc0, // clear EM/TS, MP
            0x0f, 0x20, 0xe0, 0x0d, 0, 6, 0, 0, 0x0f, 0x22, 0xe0,
        ]); // OSFXSR|OSXMMEXCPT
        c.extend([0xdb, 0xe3]); // fninit
        // RIP-relative operands follow the six-byte GDTR in the stub.
        let mxcsr = GDT + 30;
        let disp = mxcsr - (c.len() as u64 + 7);
        imm(&mut c, &[0x0f, 0xae, 0x15], disp); // ldmxcsr
        let disp = mxcsr + 4 - (c.len() as u64 + 7);
        imm(&mut c, &[0x0f, 0x01, 0x1d], disp); // lidt
        imm(&mut c, &[0xbc], self.data); // mov esp, stack_top (zero extends)
        if let Some((start, len)) = self.dma {
            imm(&mut c, &[0xbf], start);
            imm(&mut c, &[0xbe], len);
            imm(&mut c, &[0xba], start);
        }
        let next = BASE + c.len() as u64 + 5;
        imm(
            &mut c,
            &[0xe8],
            main.checked_sub(next).ok_or("invalid call target")?,
        );
        c.extend([0xfa, 0xf4, 0xeb, 0xfc]);
        if !self.runs.is_empty() {
            let addr = BASE + c.len() as u64;
            put(&mut c, patch, addr, 4);
            for &(dst, low, count) in &self.runs {
                for n in [dst, low, count] {
                    imm(&mut c, &[], n);
                }
            }
        }
        if c.len() > index(GDT)? {
            return Err("oversized boot code".into());
        }
        c.resize(index(GDT)?, 0);
        // Set descriptor accessed bits in advance: the GDT itself is read-only.
        for desc in [0u64, 0x00af_9b00_0000_ffff, 0x00cf_9300_0000_ffff] {
            c.extend(desc.to_le_bytes());
        }
        c.extend([23, 0]);
        imm(&mut c, &[], BASE + GDT);
        c.extend(0x1f80u32.to_le_bytes());
        c.extend([0; 10]); // zero IDT limit and base
        Ok(c)
    }
    fn headers(&self, b: &mut [u8], format: Format) -> Result<()> {
        b[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        for (o, v, n) in [
            (16, 2, 2),
            (18, 62, 2),
            (20, 1, 4),
            (24, BASE, 8),
            (32, 64, 8),
            (52, 64, 2),
            (54, 56, 2),
            (56, if matches!(format, Format::Pvh) { 5 } else { 4 }, 2),
        ] {
            put(b, o, v, n);
        }
        let mut ph = |i: usize, kind, flags, off, addr, file, mem, a| {
            let p = 64 + 56 * i;
            put(b, p, kind, 4);
            put(b, p + 4, flags, 4);
            for (j, v) in [off, addr, addr, file, mem, a].into_iter().enumerate() {
                put(b, p + 8 + j * 8, v, 8);
            }
        };
        ph(0, 1, 5, PAGE, BASE, self.ro - BASE, self.ro - BASE, PAGE);
        ph(
            1,
            1,
            4,
            PAGE + self.ro - BASE,
            self.ro,
            self.guard - self.ro,
            self.guard - self.ro,
            PAGE,
        );
        ph(
            2,
            1,
            6,
            PAGE + self.guard - BASE,
            self.stack,
            0,
            self.data - self.stack,
            PAGE,
        );
        ph(
            3,
            1,
            6,
            self.file_offset(self.data)?,
            self.data,
            self.bss - self.data,
            self.end - self.data,
            PAGE,
        );
        match format {
            Format::IgvmSevSnp | Format::IgvmTdx => return Err("IGVM has no ELF headers".into()),
            Format::Pvh => {
                ph(4, 4, 4, 512, 0, 20, 20, 4);
                for (i, v) in [4, 4, 18, 0x006e_6558, BASE].into_iter().enumerate() {
                    put(b, 512 + i * 4, v, 4);
                }
            }
            Format::Multiboot2 => {
                let magic = 0xe852_50d6_u32;
                for (i, v) in [
                    magic,
                    0,
                    40,
                    0u32.wrapping_sub(magic + 40),
                    3,
                    12,
                    ENTRY,
                    0,
                    0,
                    8,
                ]
                .into_iter()
                .enumerate()
                {
                    put(b, 512 + i * 4, u64::from(v), 4);
                }
            }
        }
        Ok(())
    }
}

/// Link checked compiler objects, returning no partial bytes on failure.
pub fn build(inputs: &[(String, Vec<u8>)], format: Format, stack_bytes: u64) -> Result<Vec<u8>> {
    build_with_windows(inputs, format, stack_bytes, Windows::default())
}

pub fn build_with_windows(
    inputs: &[(String, Vec<u8>)],
    format: Format,
    stack_bytes: u64,
    windows: Windows,
) -> Result<Vec<u8>> {
    let is_igvm = matches!(format, Format::IgvmSevSnp | Format::IgvmTdx);
    // The legacy stub writes only the low 32 bits of MMIO addresses.
    let ceiling = if is_igvm { 1 << 47 } else { 0xffff_f000 };
    if windows
        .regions()
        .iter()
        .any(|&(base, size)| base + size > ceiling)
    {
        return Err("boot MMIO window exceeds address limit".into());
    }
    let mut objects = inputs
        .iter()
        .map(|(name, b)| Object::parse(b).map_err(|e| format!("{name}: {e}")))
        .collect::<Result<Vec<_>>>()?;
    let mut cursor = add(BASE, STUB)?;
    let mut helpers = BTreeMap::new();
    for (name, body) in HELPERS {
        helpers.insert(name, cursor);
        cursor = add(cursor, body.len() as u64)?;
    }
    let mut place = |group, start| -> Result<u64> {
        let mut pos = start;
        for ((name, _), obj) in inputs.iter().zip(&mut objects) {
            for s in obj.sections.iter_mut().filter(|s| s.group == Some(group)) {
                s.addr = align(pos, s.align)?;
                pos = s
                    .addr
                    .checked_add(s.size)
                    .filter(|end| *end <= LIMIT)
                    .ok_or_else(|| format!("{name}: {}: boot memory limit exceeded", s.name))?;
            }
        }
        Ok(pos)
    };
    let ro = align(place(0, cursor)?, PAGE)?;
    if matches!(format, Format::IgvmTdx) {
        helpers.insert(super::native_verify::TDX_REPORT, ro);
        if windows.dma.is_some() {
            helpers.insert(super::native_verify::TDX_GET_QUOTE, ro);
        }
    }
    let guard = align(place(1, ro)?.max(add(ro, 1)?), PAGE)?;
    let stack = add(guard, PAGE)?;
    // Allow a page for return addresses outside measured frame sizes.
    let data = add(stack, add(align(stack_bytes, PAGE)?, PAGE)?)?;
    if data > LIMIT || stack_bytes == 0 {
        return Err("invalid boot stack size".into());
    }
    let bss = align(place(2, data)?, if is_igvm { PAGE } else { 4 })?;
    let tail = align(place(3, bss)?, PAGE)?;
    let mut ghcb = None;
    if matches!(format, Format::IgvmSevSnp) {
        for (symbol, allowed) in [
            (super::native_verify::GHCB, !windows.regions().is_empty()),
            (super::native_verify::SNP_GUEST_REQ, windows.dma.is_some()),
        ] {
            if allowed {
                for obj in &objects {
                    if obj.references(symbol)? {
                        let page = add(tail, PAGE)?;
                        helpers.insert(symbol, page);
                        ghcb = Some(page);
                        break;
                    }
                }
            }
        }
    }
    let tail = if let Some(g) = ghcb {
        // [guard, GHCB, guard, ..., GHCB, guard]. The symbol names page zero.
        let lo = g.checked_sub(PAGE).ok_or("GHCB guard underflow")?;
        let hi = add(add(g, igvm::ghcb_span(windows.aps))?, PAGE)?;
        if lo < BASE + PAGE || hi > LIMIT {
            return Err("GHCB envelope outside boot memory".into());
        }
        hi
    } else {
        tail
    };
    let dma = windows.dma.map(|len| (tail + PAGE, len));
    let tables = dma.map_or(tail, |(start, len)| start + len + PAGE);
    let mut dispatch = false;
    for obj in &objects {
        if obj.references(super::native_verify::SMP)? {
            if !is_igvm {
                return Err("__silex_smp_state: undefined external symbol outside IGVM".into());
            }
            helpers.insert(super::native_verify::SMP, tables);
            dispatch = true;
        }
    }
    let smp = (windows.aps != 0 || dispatch).then_some(igvm::Smp {
        dispatch,
        state: tables,
        aps: windows.aps,
    });
    let tables = if let Some(vps) = smp {
        if !is_igvm {
            return Err("multiple vCPUs require IGVM".into());
        }
        vps.top(vps.aps)?
    } else {
        tables
    };
    let tdx = matches!(format, Format::IgvmTdx);
    let mut plan = IgvmPageTables::default();
    let (end, runs) = if is_igvm {
        (plan.layout(tables, &windows, tdx)?, Vec::new())
    } else {
        windows.tables(tables)
    };
    if end > LIMIT || (!is_igvm && end == LIMIT) {
        return Err("boot memory limit exceeded".into());
    }
    let mut secrets_writable = false;
    if matches!(format, Format::IgvmSevSnp) {
        for obj in &objects {
            if obj.references(super::native_verify::SNP_SECRETS)? {
                let secrets_gpa = add(add(tables, plan.pages() * PAGE)?, PAGE)?;
                if add(secrets_gpa, PAGE)? > LIMIT {
                    return Err("SNP secrets page exceeds boot memory limit".into());
                }
                helpers.insert(super::native_verify::SNP_SECRETS, secrets_gpa);
                secrets_writable = true;
                break;
            }
        }
    }
    let layout = Layout {
        secrets_writable,
        smp,
        ghcb,
        dma,
        runs,
        ro,
        guard,
        stack,
        data,
        bss,
        tables,
        end,
    };
    let mut out = vec![0; index(layout.file_offset(bss)?)?];
    if !is_igvm {
        layout.headers(&mut out, format)?;
    }
    for (name, body) in HELPERS {
        layout.write(&mut out, helpers[name], body)?;
    }
    let mut entry = None;
    for ((name, _), obj) in inputs.iter().zip(objects) {
        for s in &obj.sections {
            if s.group.is_some() && !s.data.is_empty() {
                layout.write(&mut out, s.addr, s.data)?;
            }
        }
        obj.link(&mut out, &layout, &helpers, &mut entry)
            .map_err(|e| format!("{name}: {e}"))?;
    }
    let main = entry.ok_or("missing silex_main")?;
    if is_igvm {
        return igvm::emit(&layout, &out, main, tdx, &windows, &plan);
    }
    let stub = layout.stub(main)?;
    out[index(PAGE)?..index(PAGE)? + stub.len()].copy_from_slice(&stub);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::relocate;

    #[test]
    fn exact_relocation_limits() {
        for kind in [2, 4, 11] {
            let place = if kind == 11 { 0 } else { 4096 };
            for limit in [i32::MIN, i32::MAX] {
                let encoded = relocate(kind, place, i64::from(limit), place).unwrap();
                assert_eq!(encoded[..4], limit.to_le_bytes());
            }
            for overflow in [i64::from(i32::MIN) - 1, i64::from(i32::MAX) + 1] {
                assert!(relocate(kind, place, overflow, place).is_err());
            }
        }
        let max = u64::from(u32::MAX);
        assert!(relocate(10, max, 0, 0).is_ok());
        assert!(relocate(10, max, 1, 0).is_err());
        assert!(relocate(10, 0, -1, 0).is_err());
        assert!(relocate(1, u64::MAX, 0, 0).is_ok());
        assert!(relocate(1, u64::MAX, 1, 0).is_err());
        assert!(relocate(1, 0, -1, 0).is_err());
    }
}
