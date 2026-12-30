//! Clang emits one `SHF_LINK_ORDER` stack table per code section. Resolve
//! relocations before matching addresses: function order need not match IR.
use super::{Check, Reader, require};
use std::collections::BTreeMap;

fn uleb(r: &mut Reader<'_>) -> Check<u64> {
    let mut n = 0;
    for shift in (0..64).step_by(7) {
        let byte = r.take(1)?.0[0];
        require(shift != 63 || byte <= 1, "stack size overflow")?;
        n |= u64::from(byte & 127) << shift;
        if byte < 128 {
            require(shift == 0 || byte != 0, "noncanonical stack size")?;
            return Ok(n);
        }
    }
    Err("unterminated stack size".into())
}
pub(crate) fn parse(bytes: &[u8]) -> Check<BTreeMap<&str, u64>> {
    let r = Reader(bytes);
    let wide = match r.array::<6>(0)? {
        [127, 69, 76, 70, 1, 1] => false,
        [127, 69, 76, 70, 2, 1] => true,
        _ => return Err("expected little-endian ELF".into()),
    };
    let machine = r.short(18)?;
    let abs = match (wide, machine) {
        (true, 183) => 257,
        (false, 40) => 2,
        (false, 243) | (true, 62) => 1,
        _ => return Err("unexpected ELF machine".into()),
    };
    let (header, stride, word, sym_size) = if wide {
        (64, 64, 8, 24)
    } else {
        (52, 40, 4, 16)
    };
    require(
        r.short(16)? == 1
            && r.short(header - 12)? == header
            && r.short(header - 6)? == stride
            && r.uint(20)? == 1
            && r.array::<1>(6)? == [1],
        "invalid ELF header",
    )?;
    let count = r.short(header - 4)?;
    let sections: Vec<_> = r
        .table(r.word(if wide { 40 } else { 32 }, wide)?, count, stride)?
        .collect();
    let section = |idx: usize| sections.get(idx).copied().ok_or("invalid section index");
    let data = |s: Reader<'_>| r.slice(s.word(8 + 2 * word, wide)?, s.word(8 + 3 * word, wide)?);
    let link = |s: Reader<'_>| s.uint(8 + 4 * word);
    let strings = |idx| {
        let s = section(idx)?;
        require(s.uint(4)? == 3, "expected string table")?;
        data(s)
    };
    let names = strings(r.short(header - 2)?)?;
    let mut syms = None;
    let mut tables = vec![];
    let mut relocations = BTreeMap::new();
    for (i, &s) in sections.iter().enumerate() {
        let kind = s.uint(4)?;
        if kind == 2 {
            require(syms.replace((i, s)).is_none(), "multiple symbol tables")?;
        }
        if names.name(s.uint(0)?)? == ".stack_sizes" {
            require(
                kind == 1 && s.word(8, wide)? & 128 != 0,
                "bad stack section",
            )?;
            tables.push((i, s));
        }
        if matches!(kind, 4 | 9) {
            let target = s.uint(12 + 4 * word)?;
            if names.name(section(target)?.uint(0)?)? == ".stack_sizes" {
                require(
                    relocations.insert(target, s).is_none(),
                    "duplicate relocation table",
                )?;
            }
        }
    }
    let (sym_id, sym) = syms.ok_or("missing symbol table")?;
    let strings = strings(link(sym)?)?;
    let symbols = data(sym)?;
    require(
        sym.word(stride - word, wide)? == sym_size && symbols.0.len().is_multiple_of(sym_size),
        "invalid symbol table",
    )?;
    let mut functions = BTreeMap::new();
    let mut addresses = vec![];
    let info = if wide { 4 } else { 12 };
    for b in symbols.0.chunks_exact(sym_size) {
        let s = Reader(b);
        let kind = b[info] & 15;
        let idx = s.short(info + 2)?;
        let mut addr = s.word(if wide { 8 } else { 4 }, wide)?;
        if machine == 40 && kind == 2 {
            addr &= !1;
        }
        addresses.push((idx, addr, kind));
        if kind == 2 && idx != 0 {
            let name = strings.name(s.uint(0)?)?;
            let text = section(idx)?;
            require(
                !name.is_empty()
                    && text.uint(4)? == 1
                    && text.word(8, wide)? & 4 != 0
                    && addr < data(text)?.0.len()
                    && functions.insert((idx, addr), name).is_none(),
                "bad function address",
            )?;
        }
    }
    let mut frames = BTreeMap::new();
    for (i, s) in tables {
        let linked = section(link(s)?)?;
        // Clang 18/19 can emit a second SHF_LINK_ORDER .stack_sizes section linked
        // to an allocated SHT_PROGBITS section (.rodata jump tables) while its
        // relocations still reference defined STT_FUNC symbols in .text.
        require(
            linked.uint(4)? == 1 && linked.word(8, wide)? & 2 != 0,
            "bad stack section link",
        )?;
        let mut entries = data(s)?;
        let rel = relocations.remove(&i).ok_or("missing stack relocations")?;
        let rela = rel.uint(4)? == 4;
        let size = word * if rela { 3 } else { 2 };
        let reloc = data(rel)?;
        require(
            link(rel)? == sym_id
                && rel.word(stride - word, wide)? == size
                && !reloc.0.is_empty()
                && reloc.0.len().is_multiple_of(size),
            "invalid stack relocations",
        )?;
        let mut targets = BTreeMap::new();
        for chunk in reloc.0.chunks_exact(size) {
            let a = Reader(chunk);
            let pos = a.word(0, wide)?;
            let info = a.word(word, wide)?;
            let shift = if wide { 32 } else { 8 };
            let symbol = info
                .checked_shr(shift)
                .ok_or("unsupported relocation width")?;
            let kind = if wide { info & 0xffff_ffff } else { info & 255 };
            let &(idx, base, ty) = addresses.get(symbol).ok_or("invalid relocation symbol")?;
            require(
                kind == abs && matches!(ty, 0 | 2 | 3),
                "invalid stack relocation",
            )?;
            let addend = if rela {
                a.word(2 * word, wide)?
            } else {
                entries.word(pos, wide)?
            };
            let addr = base.checked_add(addend).ok_or("stack address overflow")?;
            require(
                targets.insert(pos, (idx, addr)).is_none(),
                "duplicate stack relocation",
            )?;
        }
        let len = entries.0.len();
        while !entries.0.is_empty() {
            let target = targets
                .remove(&(len - entries.0.len()))
                .ok_or("unresolved stack address")?;
            entries.take(word)?;
            let name = functions
                .remove(&target)
                .ok_or("unknown stack function")?;
            require(
                frames.insert(name, uleb(&mut entries)?).is_none(),
                "duplicate stack record",
            )?;
        }
        require(targets.is_empty(), "unused stack relocations")?;
    }
    require(functions.is_empty(), "missing function stack measurements")?;
    Ok(frames)
}

#[cfg(test)]
mod tests {
    use super::{Reader, parse, uleb};
    use crate::{OptLevel, ReleaseCodegenOptions, clang};
    #[test]
    fn clang_rel_and_rela() {
        for target in [
            "thumbv7em-none-eabihf",
            "aarch64-unknown-none-elf",
            "x86_64-unknown-none-elf",
        ] {
            let o = ReleaseCodegenOptions {
                target_triple: Some(target.into()),
                freestanding: true,
                opt_level: OptLevel::O0,
                ..ReleaseCodegenOptions::default()
            };
            let bytes=clang("define i32 @small(){ ret i32 1 }\ndefine ptr @large(){ %p = alloca [8192 x i8]\n ret ptr %p }\n",&o,true).unwrap();
            let frames = parse(&bytes).unwrap();
            assert_eq!(frames.len(), 2);
            assert!(
                frames["small"] < 4096 && frames["large"] > 4096,
                "{target}: {frames:?}"
            );
            for end in 0..bytes.len() {
                assert!(parse(&bytes[..end]).is_err(), "{target} length {end}");
            }
            // Corrupt the size immediately after the last address in the table.
            let wide = bytes[4] == 2;
            let r = Reader(&bytes);
            let header = if wide { 64 } else { 52 };
            let stride = r.short(header - 6).unwrap();
            let base = r.word(if wide { 40 } else { 32 }, wide).unwrap();
            let mut bad = bytes.clone();
            for s in r.table(base, r.short(header - 4).unwrap(), stride).unwrap() {
                if s.uint(4).unwrap() == 1 && s.word(8, wide).unwrap() & 128 != 0 {
                    let end = s.word(if wide { 24 } else { 16 }, wide).unwrap()
                        + s.word(if wide { 32 } else { 20 }, wide).unwrap();
                    bad[end - 1] |= 128;
                }
            }
            assert!(parse(&bad).is_err());
        }
    }
    #[test]
    fn rv32_stack_relocation() {
        // ELF32 with a shared string table, one function and an R_RISCV_32 RELA.
        let mut b = vec![0u8; 352];
        b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        b[16] = 1;
        b[18] = 243;
        b[20] = 1;
        b[32] = 52;
        b[40] = 52;
        b[46] = 40;
        b[48] = 6;
        b[50] = 2;
        let mut section = |index: usize, fields: [u32; 10]| {
            let start = 52 + index * 40;
            for (dst, field) in b[start..start + 40].chunks_exact_mut(4).zip(fields) {
                dst.copy_from_slice(&field.to_le_bytes());
            }
        };
        section(1, [0, 1, 6, 0, 292, 4, 0, 0, 4, 0]);
        section(2, [0, 3, 0, 0, 352, 16, 0, 0, 1, 0]);
        section(3, [0, 2, 0, 0, 296, 32, 2, 1, 4, 16]);
        section(4, [1, 1, 128, 0, 328, 6, 1, 0, 1, 0]);
        section(5, [0, 4, 0, 0, 336, 12, 3, 4, 4, 12]);
        b.extend_from_slice(b"\0.stack_sizes\0f\0");
        b[312] = 14;
        b[324] = 0x12;
        b[326] = 1;
        b[332..334].copy_from_slice(&[0x80, 0x02]);
        b[340..344].copy_from_slice(&0x101u32.to_le_bytes());
        assert_eq!(parse(&b).unwrap()["f"], 256);
        b[340] = 2; // R_RISCV_64 is invalid here.
        assert!(parse(&b).is_err());
    }

    #[test]
    fn rodata_linked_stack_sizes() {
        // ELF32 with .text (sec 1), .rodata (sec 6, SHT_PROGBITS|SHF_ALLOC),
        // .strtab (sec 2), .symtab (sec 3), .stack_sizes (sec 4 linked to .rodata),
        // and .rela.stack_sizes (sec 5 relocating to f in .text).
        let mut b = vec![0u8; 392];
        b[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
        b[16] = 1;
        b[18] = 243;
        b[20] = 1;
        b[32] = 52;
        b[40] = 52;
        b[46] = 40;
        b[48] = 7;
        b[50] = 2;
        let set_section = |buf: &mut [u8], index: usize, fields: [u32; 10]| {
            let start = 52 + index * 40;
            for (dst, field) in buf[start..start + 40].chunks_exact_mut(4).zip(fields) {
                dst.copy_from_slice(&field.to_le_bytes());
            }
        };
        set_section(&mut b, 1, [0, 1, 6, 0, 332, 4, 0, 0, 4, 0]);
        set_section(&mut b, 2, [0, 3, 0, 0, 392, 16, 0, 0, 1, 0]);
        set_section(&mut b, 3, [0, 2, 0, 0, 336, 32, 2, 1, 4, 16]);
        set_section(&mut b, 4, [1, 1, 128, 0, 368, 6, 6, 0, 1, 0]); // sh_link = 6 (.rodata)
        set_section(&mut b, 5, [0, 4, 0, 0, 376, 12, 3, 4, 4, 12]);
        set_section(&mut b, 6, [0, 1, 2, 0, 332, 4, 0, 0, 4, 0]); // .rodata (SHT_PROGBITS, SHF_ALLOC)
        b.extend_from_slice(b"\0.stack_sizes\0f\0");
        b[352] = 14;
        b[364] = 0x12; // STT_FUNC
        b[366] = 1; // in .text (sec 1)
        b[372..374].copy_from_slice(&[0x80, 0x02]);
        b[380..384].copy_from_slice(&0x101u32.to_le_bytes());
        assert_eq!(parse(&b).unwrap()["f"], 256);

        // Negative: sh_link pointing to non-allocated .strtab (sec 2) must fail.
        let mut bad_link = b.clone();
        set_section(&mut bad_link, 4, [1, 1, 128, 0, 368, 6, 2, 0, 1, 0]);
        assert!(parse(&bad_link).is_err());

        // Negative: relocation pointing to a non-function symbol in .rodata must fail.
        let mut bad_sym = b.clone();
        bad_sym[366] = 6; // symbol in .rodata (not SHF_EXECINSTR)
        assert!(parse(&bad_sym).is_err());

        // Negative: `f` stays a function in .text, but the record names a separate
        // section symbol in .rodata.
        let mut other = b.clone();
        let symbols = u32::try_from(other.len()).unwrap();
        other.extend_from_slice(&b[336..368]);
        let mut symbol = [0u8; 16];
        symbol[12] = 3; // STT_SECTION
        symbol[14] = 6; // in .rodata (sec 6)
        other.extend_from_slice(&symbol);
        set_section(&mut other, 3, [0, 2, 0, 0, symbols, 48, 2, 1, 4, 16]);
        assert_eq!(parse(&other).unwrap()["f"], 256);
        other[380..384].copy_from_slice(&0x201u32.to_le_bytes());
        assert_eq!(parse(&other).unwrap_err(), "unknown stack function");
    }

    #[test]
    fn bounded_uleb() {
        for b in [
            &[128][..],
            &[128, 0],
            &[255; 10],
            &[128; 11],
            &[255, 255, 255, 255, 255, 255, 255, 255, 255, 2],
        ] {
            assert!(uleb(&mut Reader(b)).is_err());
        }
        assert_eq!(
            uleb(&mut Reader(&[
                255, 255, 255, 255, 255, 255, 255, 255, 255, 1
            ]))
            .unwrap(),
            u64::MAX
        );
    }
}
