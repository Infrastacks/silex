//! DWARF 4 for little-endian 64-bit native objects. All offsets within
//! `.debug_info` are CU-relative. ELF section references need linker fixups.
use crate::Res;
use cranelift_object::{
    ObjectProduct,
    object::{
        Architecture, BinaryFormat, RelocationEncoding, RelocationFlags, RelocationKind,
        SectionKind,
        write::{Object, Relocation, SectionId, SymbolId},
    },
};
use silex_diag::{FileId, SourceMap, Span};
use silex_ir::{DebugKind, FunctionDebug, IrProgram};
use std::collections::BTreeMap;

pub(super) struct Code {
    pub index: usize,
    pub id: cranelift_module::FuncId,
    pub lines: Vec<(u32, Span)>,
    pub offsets: BTreeMap<usize, (i64, u64)>,
    pub size: u32,
}

// Abbreviation number is the one-based index. Each attribute/form pair
// uses a single-byte ULEB. Keep in sync with the corresponding DIE writers.
fn abbreviations() -> Vec<u8> {
    let mut out = vec![];
    for (i, (tag, children, attrs)) in [
        (0x11, 1, &[3, 14, 0x1b, 14, 0x10, 0x17, 0x13, 5][..]), // unit: name, directory, stmt_list, language
        (0x2e, 1, &[3, 14, 0x11, 1, 0x12, 6, 0x3a, 15, 0x3b, 15]), // function
        (0x05, 0, &[3, 14, 0x49, 0x13, 0x3a, 15, 0x3b, 15, 2, 0x18]), // parameter
        (0x34, 0, &[3, 14, 0x49, 0x13, 0x3a, 15, 0x3b, 15, 2, 0x18]), // local
        (0x24, 0, &[3, 14, 0x0b, 15, 0x3e, 11]),                // base
        (0x13, 1, &[3, 14, 0x0b, 15]),                          // structure
        (0x0d, 0, &[3, 14, 0x49, 0x13, 0x38, 15]),              // member
        (0x0f, 0, &[0x49, 0x13, 0x0b, 15]),                     // pointer
        (0x01, 1, &[0x49, 0x13]),                               // array
        (0x21, 0, &[0x37, 15]),                                 // subrange count
        (0x04, 1, &[3, 14, 0x0b, 15]),                          // enumeration
        (0x28, 0, &[3, 14, 0x1c, 15]),                          // enumerator
        (
            0x2e,
            1,
            &[3, 14, 0x11, 1, 0x12, 6, 0x3a, 15, 0x3b, 15, 0x49, 0x13],
        ), // typed function
    ]
    .iter()
    .enumerate()
    {
        out.extend([i.to_le_bytes()[0] + 1, *tag, *children]);
        out.extend(*attrs);
        out.extend([0, 0]);
    }
    out.push(0);
    out
}
fn uleb(b: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        b.push((n.to_le_bytes()[0]) | 128);
        n >>= 7;
    }
    b.push(n.to_le_bytes()[0]);
}
fn sleb(b: &mut Vec<u8>, mut n: i64) {
    loop {
        let x = n.to_le_bytes()[0] & 127;
        n >>= 7;
        if (n == 0 && x < 64) || (n == -1 && x >= 64) {
            b.push(x);
            break;
        }
        b.push(x | 128);
    }
}
fn patch(b: &mut [u8], at: usize, n: usize) -> Res<()> {
    let end = at.checked_add(4).ok_or("offset overflow")?;
    b.get_mut(at..end)
        .ok_or("missing DWARF offset")?
        .copy_from_slice(&u32::try_from(n)?.to_le_bytes());
    Ok(())
}
#[derive(Default)]
struct Section {
    bytes: Vec<u8>,
    relocs: Vec<Relocation>,
}
impl Section {
    fn reference(&mut self, symbol: Option<SymbolId>, offset: u32, size: u8) {
        if let Some(symbol) = symbol {
            self.relocs.push(Relocation {
                offset: self.bytes.len() as u64,
                symbol,
                addend: i64::from(offset),
                flags: RelocationFlags::Generic {
                    kind: RelocationKind::Absolute,
                    encoding: RelocationEncoding::Generic,
                    size,
                },
            });
            self.bytes.extend(vec![0; usize::from(size / 8)]);
        } else {
            self.bytes.extend(offset.to_le_bytes());
        }
    }
    fn finish(mut self, obj: &mut Object<'_>, id: SectionId) -> Res<()> {
        let len = self.bytes.len().checked_sub(4).ok_or("empty DWARF unit")?;
        if len >= 0xffff_fff0 {
            return Err("oversized DWARF unit".into());
        }
        patch(&mut self.bytes, 0, len)?;
        obj.set_section_data(id, self.bytes, 1);
        for r in self.relocs {
            obj.add_relocation(id, r)?;
        }
        Ok(())
    }
}
struct Info {
    unit: Section,
    strings: Vec<u8>,
    str_symbol: Option<SymbolId>,
}
impl Info {
    fn name(&mut self, s: &str) -> Res<()> {
        if s.contains('\0') {
            return Err("invalid DWARF string".into());
        }
        self.unit
            .reference(self.str_symbol, self.strings.len().try_into()?, 32);
        self.strings.extend(s.as_bytes());
        self.strings.push(0);
        Ok(())
    }
    fn types(&mut self, d: &FunctionDebug) -> Res<Vec<u32>> {
        use DebugKind::{Array, Boolean, Enum, Pointer, Record, Signed, Unsigned};
        let mut offsets = vec![];
        let mut refs = vec![];
        let mut reference = |b: &mut Vec<u8>, id: usize| {
            refs.push((b.len(), id));
            b.extend([0; 4]);
        };
        for t in &d.types {
            offsets.push(u32::try_from(self.unit.bytes.len())?);
            let b = &mut self.unit.bytes;
            match &t.kind {
                Pointer(i) => {
                    b.push(8);
                    reference(b, *i);
                    uleb(b, t.bytes);
                }
                Array(i, n) => {
                    b.push(9);
                    reference(b, *i);
                    b.push(10);
                    uleb(b, *n);
                    b.push(0);
                }
                Boolean | Signed | Unsigned => {
                    b.push(5);
                    self.name(&t.name)?;
                    uleb(&mut self.unit.bytes, t.bytes);
                    self.unit.bytes.push(match t.kind {
                        Boolean => 2,
                        Signed => 5,
                        _ => 7,
                    });
                }
                Record(fields) => {
                    b.push(6);
                    self.name(&t.name)?;
                    uleb(&mut self.unit.bytes, t.bytes);
                    for (name, id, offset) in fields {
                        self.unit.bytes.push(7);
                        self.name(name)?;
                        reference(&mut self.unit.bytes, *id);
                        uleb(&mut self.unit.bytes, *offset);
                    }
                    self.unit.bytes.push(0);
                }
                Enum(names) => {
                    b.push(11);
                    self.name(&t.name)?;
                    uleb(&mut self.unit.bytes, t.bytes);
                    for (n, name) in names.iter().enumerate() {
                        self.unit.bytes.push(12);
                        self.name(name)?;
                        uleb(&mut self.unit.bytes, n as u64);
                    }
                    self.unit.bytes.push(0);
                }
            }
        }
        for (at, id) in refs {
            patch(
                &mut self.unit.bytes,
                at,
                *offsets.get(id).ok_or("invalid type reference")? as usize,
            )?;
        }
        Ok(offsets)
    }
}
fn position(map: &SourceMap, files: &BTreeMap<FileId, u64>, s: Span) -> Res<(u64, u32)> {
    Ok((
        *files.get(&s.file).ok_or("missing DWARF file")?,
        map.get(s.file)
            .ok_or("unknown source")?
            .line_col(s.start)
            .line,
    ))
}
fn line_program(
    line: &mut Section,
    code: &Code,
    (sym, offset): (SymbolId, u32),
    map: &SourceMap,
    files: &BTreeMap<FileId, u64>,
) -> Res<()> {
    line.bytes.extend([0, 9, 2]); // DW_LNE_set_address
    line.reference(Some(sym), offset, 64);
    let (mut pc, mut row, mut file) = (0, 1, 1);
    for &(addr, span) in &code.lines {
        let (f, n) = position(map, files, span)?;
        if addr > code.size {
            return Err("invalid machine code range".into());
        }
        let b = &mut line.bytes;
        if f != file {
            b.push(4);
            uleb(b, f);
            file = f;
        }
        if n != row {
            b.push(3);
            sleb(b, i64::from(n) - i64::from(row));
            row = n;
        }
        if addr != pc {
            b.push(2);
            uleb(
                b,
                u64::from(addr.checked_sub(pc).ok_or("unsorted source ranges")?),
            );
            pc = addr;
        }
        b.push(1);
    }
    line.bytes.push(2);
    uleb(&mut line.bytes, u64::from(code.size - pc));
    line.bytes.extend([0, 1, 1]);
    Ok(())
}
pub(super) fn emit(
    product: &mut ObjectProduct,
    ir: &IrProgram,
    map: &SourceMap,
    code: Vec<Code>,
) -> Res<()> {
    let obj = &mut product.object;
    let macho = obj.format() == BinaryFormat::MachO;
    let mut section = |name: &str| {
        if macho {
            obj.add_section(
                b"__DWARF".to_vec(),
                format!("__debug_{name}").into_bytes(),
                SectionKind::Debug,
            )
        } else {
            obj.add_section(
                vec![],
                format!(".debug_{name}").into_bytes(),
                SectionKind::Debug,
            )
        }
    };
    let abbrev = section("abbrev");
    let info = section("info");
    let lines = section("line");
    let strings = section("str");
    obj.set_section_data(abbrev, abbreviations(), 1);
    let mut symbol = |id| (!macho).then(|| obj.section_symbol(id));
    let mut di = Info {
        unit: Section::default(),
        strings: vec![],
        str_symbol: symbol(strings),
    };
    di.unit.bytes.extend([0, 0, 0, 0, 4, 0]);
    di.unit.reference(symbol(abbrev), 0, 32);
    di.unit.bytes.extend([8, 1]);
    let mut line = Section::default();
    // Length, version, header length, instruction length, operations per
    // instruction, default_is_stmt, line base/range and standard opcode sizes.
    line.bytes.extend([
        0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 1, 1, 1, 251, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1, 0,
    ]);
    let mut files = BTreeMap::new();
    let mut entry = None;
    for id in (0..).map(FileId) {
        let Some(src) = map.get(id) else { break };
        let Some(name) = silex_ir::debug_path(&src.path)? else {
            continue;
        };
        if entry.is_none() || ir.source_file.as_deref() == Some(&src.path) {
            entry = Some(name.clone());
        }
        files.insert(id, files.len() as u64 + 1);
        line.bytes.extend(name.as_bytes());
        line.bytes.extend([0; 4]);
    }
    line.bytes.push(0);
    let header = line.bytes.len() - 10;
    patch(&mut line.bytes, 6, header)?;
    di.name(&entry.ok_or("missing debug source")?)?;
    di.name("/silex")?;
    di.unit.reference(symbol(lines), 0, 32);
    di.unit.bytes.extend(12u16.to_le_bytes());
    let fp = if obj.architecture() == Architecture::Aarch64 {
        29
    } else {
        6
    };
    for c in code {
        let f = ir.functions.get(c.index).ok_or("missing function")?;
        let sym = product
            .functions
            .get(c.id)
            .and_then(|x| *x)
            .ok_or("missing symbol")?
            .0;
        // Mach-O debug readers use the in-place section offset before linking.
        let (sym, offset) = if macho {
            let (section, value) = obj
                .symbol_section_and_offset(sym)
                .ok_or("missing code section")?;
            (section, u32::try_from(value)?)
        } else {
            (sym, 0)
        };
        line_program(&mut line, &c, (sym, offset), map, &files)?;
        let types = di.types(&f.debug)?;
        let ty = |id: usize| types.get(id).ok_or("missing debug type");
        di.unit
            .bytes
            .push(if f.debug.result.is_some() { 13 } else { 2 });
        di.name(&f.source_name)?;
        di.unit.reference(Some(sym), offset, 64);
        di.unit.bytes.extend(c.size.to_le_bytes());
        let (file, n) = position(map, &files, f.span)?;
        uleb(&mut di.unit.bytes, file);
        uleb(&mut di.unit.bytes, n.into());
        if let Some(i) = f.debug.result {
            di.unit.bytes.extend(ty(i)?.to_le_bytes());
        }
        for v in &f.debug.variables {
            di.unit.bytes.push(if v.arg.is_some() { 3 } else { 4 });
            di.name(&v.name)?;
            di.unit.bytes.extend(ty(v.ty)?.to_le_bytes());
            let (file, n) = position(map, &files, v.span)?;
            uleb(&mut di.unit.bytes, file);
            uleb(&mut di.unit.bytes, n.into());
            let mut expr = vec![];
            if let Some(&(offset, align)) = c.offsets.get(&v.address.id) {
                expr.push(0x70 + fp);
                sleb(&mut expr, offset);
                if f.pointers.get(v.address.id) == Some(&true) {
                    expr.push(0x06); // DW_OP_deref, load the saved address
                }
                if align > 16 {
                    expr.push(0x23);
                    uleb(&mut expr, align - 1);
                    expr.push(0x10);
                    uleb(&mut expr, !(align - 1));
                    expr.push(0x1a);
                }
            } else {
                return Err("missing debug variable storage".into());
            }
            uleb(&mut di.unit.bytes, expr.len() as u64);
            di.unit.bytes.extend(expr);
        }
        di.unit.bytes.push(0);
    }
    di.unit.bytes.push(0);
    obj.set_section_data(strings, di.strings, 1);
    di.unit.finish(obj, info)?;
    line.finish(obj, lines)
}
