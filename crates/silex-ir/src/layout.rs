pub use silex_typeck::layout::{Layout, layout};
#[cfg(test)]
mod tests {
    use super::layout;
    use silex_ast::{IntPrim, PrimType};
    use silex_typeck::{TypedProgram, types::Ty};

    #[test]
    fn checked_arrays_and_aligned_payloads() {
        let p = TypedProgram::default();
        let word = Ty::Prim(PrimType::Int(IntPrim::U64));
        let array = |len| Ty::Array {
            elem: Box::new(word.clone()),
            len,
        };
        let empty = layout(&p, &array(0)).unwrap();
        assert_eq!((empty.size, empty.align), (0, 1));
        assert!(layout(&p, &array(u64::MAX)).is_err());
        let result = layout(
            &p,
            &Ty::Result {
                ok: Box::new(Ty::Prim(PrimType::Bool)),
                err: Box::new(array(2)),
            },
        )
        .unwrap();
        assert_eq!((result.size, result.align), (24, 8));
        assert_eq!(result.variants, [vec![8], vec![8]]);
    }
}

#[test]
fn atomic_storage_is_indirect_and_naturally_aligned() {
    use silex_ast::IntPrim;
    use silex_typeck::{TypedProgram, types::Ty};
    let p = TypedProgram::default();
    for (i, n) in [(IntPrim::U32, 4), (IntPrim::U64, 8)] {
        let cell = layout(&p, &Ty::Atomic(i)).unwrap();
        assert_eq!((cell.size, cell.align, cell.indirect()), (n, n, true));
    }
    let region = layout(&p, &Ty::MmioRegion).unwrap();
    assert_eq!((region.size, region.align), (32, 8));
}
