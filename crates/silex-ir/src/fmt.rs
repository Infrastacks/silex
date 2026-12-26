use crate::IrProgram;
use std::fmt::Write;
impl IrProgram {
    pub fn to_text(&self) -> String {
        let mut s = format!(
            "module {} {:?}\n",
            self.module_path.join("."),
            self.source_file
        );
        for (i, data) in self.rodata.iter().enumerate() {
            writeln!(s, "rodata @{i} = {data:?}").unwrap();
        }
        for f in &self.functions {
            writeln!(
                s,
                "{:?} fn {}({:?}) -> {:?} probe={}",
                f.linkage, f.name, f.params, f.ret, f.stack_probe
            )
            .unwrap();
            for l in &f.locals {
                writeln!(
                    s,
                    "  {} = alloca {} align {} @{}",
                    l.ptr,
                    l.size,
                    l.align,
                    if l.shared {
                        "gpu_shared"
                    } else {
                        l.ptr.space.name()
                    }
                )
                .unwrap();
            }
            for (i, b) in f.blocks.iter().enumerate() {
                writeln!(s, "bb{i}({:?}):", b.params).unwrap();
                for inst in &b.insts {
                    for v in &inst.outputs {
                        write!(s, "  {v}:{}@{} =", v.ty, v.space.name()).unwrap();
                    }
                    if let crate::IrInst::GpuLaunch {
                        confidential,
                        kernel,
                        grid_x,
                        block_x,
                        args,
                    } = &inst.kind
                        && let Some(target) = self.functions.get(*kernel)
                    {
                        writeln!(
                            s,
                            "  GpuLaunch @{} grid_x={grid_x} block_x={block_x} confidential: {confidential} args={args:?}",
                            target.name
                        )
                        .unwrap();
                    } else {
                        writeln!(s, "  {:?}", inst.kind).unwrap();
                    }
                }
                writeln!(s, "  {:?}", b.term).unwrap();
            }
        }
        s
    }
}
