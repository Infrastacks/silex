#!/usr/bin/env bash
# Validate the MLIR of the three v2.18 TEE intrinsics and lower it to LLVM IR.
# The CI and release workflows both run this script. It uses only the MLIR 18
# executables that it checks first.
# The conversion passes of MLIR 18 skip unreachable blocks, such as the block
# after `trap()`. `--canonicalize` removes those blocks first.
# Usage: scripts/mlir18-smoke.sh <silexc>
set -euo pipefail
silexc="${1:?usage: scripts/mlir18-smoke.sh <silexc>}"
mlir_opt="$(command -v mlir-opt-18)"
mlir_translate="$(command -v mlir-translate-18)"
"$mlir_opt" --version | grep -F 'LLVM version 18.'
"$mlir_translate" --version | grep -F 'LLVM version 18.'
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/silex.toml" <<'EOF'
[package]
name = "smoke"
version = "0.1.0"
[policy]
capabilities = ["Unsafe"]
EOF

cat > "$tmp/snp_take_vmpck_smoke.sx" <<'EOF'
module ci.snp_take_vmpck_smoke
fn main(sink root:RootCap)
{
    let u = cap_unsafe(root);
    var key:[u8;32]@enclave = [0u8; 32];
    let ok = tee_snp_take_vmpck(0u8, inout key[..]);
    if !ok { trap(); }
}
EOF
"$silexc" build --no-cache "$tmp/snp_take_vmpck_smoke.sx" \
  --release --freestanding --target x86_64-unknown-none-elf \
  --emit=mlir --out "$tmp/out_snp_take_vmpck" --name snp_take_vmpck_smoke
grep -Fq 'llvm.mlir.global external @__silex_snp_secrets() {alignment = 4096 : i64, dso_local}' "$tmp/out_snp_take_vmpck/snp_take_vmpck_smoke.mlir"
grep -Fq 'llvm.store volatile' "$tmp/out_snp_take_vmpck/snp_take_vmpck_smoke.mlir"
"$mlir_opt" --verify-diagnostics "$tmp/out_snp_take_vmpck/snp_take_vmpck_smoke.mlir" >/dev/null
"$mlir_opt" --convert-scf-to-cf --canonicalize --convert-cf-to-llvm --convert-arith-to-llvm --convert-func-to-llvm --reconcile-unrealized-casts "$tmp/out_snp_take_vmpck/snp_take_vmpck_smoke.mlir" -o "$tmp/out_snp_take_vmpck/snp_take_vmpck_smoke.llvm.mlir"
"$mlir_translate" --mlir-to-llvmir "$tmp/out_snp_take_vmpck/snp_take_vmpck_smoke.llvm.mlir" >/dev/null

cat > "$tmp/snp_ext_guest_req_smoke.sx" <<'EOF'
module ci.snp_ext_guest_req_smoke
fn main(sink root:RootCap, inout dma:MutSlice[u8]@dma_shared, copy dma_phys:u64)
{
    let u = cap_unsafe(root);
    var words = [0u64; 3];
    let rc = tee_snp_extended_guest_request(inout dma, 0usize, 4096usize, 8192usize, 2usize, inout words[..]);
    if rc != 0u64 || words[1] != 0u64 || words[2] != 0u64 { trap(); }
}
EOF
"$silexc" build --no-cache "$tmp/snp_ext_guest_req_smoke.sx" \
  --release --freestanding --target x86_64-unknown-none-elf \
  --emit=mlir --out "$tmp/out_snp_ext_guest_req" --name snp_ext_guest_req_smoke
grep -Fq '.byte 0xf3, 0x0f, 0x01, 0xd9' "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir"
grep -Fq 'llvm.mlir.global external @__silex_snp_guest_req() {alignment = 4096 : i64, dso_local}' "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir"
grep -Fq 'arith.constant 2147483666 : i64' "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir"
grep -Fq 'arith.constant 128 : i8' "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir"
grep -Fq 'arith.constant 8 : i8' "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir"
grep -Fq 'arith.constant 28 : i8' "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir"
"$mlir_opt" --verify-diagnostics "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir" >/dev/null
"$mlir_opt" --convert-scf-to-cf --canonicalize --convert-cf-to-llvm --convert-arith-to-llvm --convert-func-to-llvm --reconcile-unrealized-casts "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.mlir" -o "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.llvm.mlir"
"$mlir_translate" --mlir-to-llvmir "$tmp/out_snp_ext_guest_req/snp_ext_guest_req_smoke.llvm.mlir" >/dev/null

cat > "$tmp/tdx_get_quote_smoke.sx" <<'EOF'
module ci.tdx_get_quote_smoke
fn main(sink root:RootCap, inout dma:MutSlice[u8]@dma_shared, copy dma_phys:u64)
{
    let u = cap_unsafe(root);
    var words = [0u64; 1];
    let rc = tee_tdx_get_quote(inout dma, 0usize, 8192usize, inout words[..]);
    if rc != 0u64 || words[0] != 0u64 { trap(); }
}
EOF
"$silexc" build --no-cache "$tmp/tdx_get_quote_smoke.sx" \
  --release --freestanding --target x86_64-unknown-none-elf \
  --emit=mlir --out "$tmp/out_tdx_get_quote" --name tdx_get_quote_smoke
grep -Fq '.byte 0x66, 0x0f, 0x01, 0xcc' "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir"
grep -Fq 'llvm.mlir.global external @__silex_tdx_get_quote() {dso_local} : i8' "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir"
grep -Fq 'arith.constant 15360 : i64' "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir"
grep -Fq 'arith.constant 65538 : i64' "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir"
grep -Fq 'arith.constant 140737488355328 : i64' "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir"
"$mlir_opt" --verify-diagnostics "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir" >/dev/null
"$mlir_opt" --convert-scf-to-cf --canonicalize --convert-cf-to-llvm --convert-arith-to-llvm --convert-func-to-llvm --reconcile-unrealized-casts "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.mlir" -o "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.llvm.mlir"
"$mlir_translate" --mlir-to-llvmir "$tmp/out_tdx_get_quote/tdx_get_quote_smoke.llvm.mlir" >/dev/null
