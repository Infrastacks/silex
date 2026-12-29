#![forbid(unsafe_code)]
#[path = "common/tee_abi_ref.rs"]
mod tee_abi_ref;
include!("common/tdx_quote.rs");

#[test]
fn pcs_identity_is_sealed() {
    check_pcs_identity_is_sealed();
}
#[test]
fn stack() {
    check_stack();
}
#[test]
fn freestanding() {
    check_freestanding();
}
#[test]
fn signed_evidence() {
    check_signed_evidence(|_, _, _| {});
}
