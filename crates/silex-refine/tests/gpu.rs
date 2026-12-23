use silex_diag::{DiagBag, FileId};
#[test]
fn gpu_indices_are_unknown_until_guarded() {
    for builtin in [
        "gpu_thread_id_x",
        "gpu_block_id_x",
        "gpu_block_dim_x",
        "gpu_grid_dim_x",
    ] {
        for (body, proofs) in [("out[i]=a[i];", 0), ("if i<out.len(){out[i]=a[i];}", 1)] {
            let src = format!(
                "module m\nkernel fn k(let a:Slice[u8]@gpu,inout out:MutSlice[u8]@gpu){{let i={builtin}();{body}}}"
            );
            let mut diags = DiagBag::new();
            let module = silex_parser::parse_module(FileId(0), &src, &mut diags).unwrap();
            let prog = silex_typeck::check_module(&module, &mut diags).unwrap();
            assert_eq!(
                silex_refine::verify_program(&prog, &mut diags)
                    .unwrap()
                    .count(),
                proofs,
                "{src}"
            );
        }
    }
}
